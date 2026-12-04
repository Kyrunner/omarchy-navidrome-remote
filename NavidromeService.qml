// Owns the poll, the parsed state, the async cover worker, and transport commands.
// Knows nothing about how any of it is drawn.
import QtQuick
import Quickshell.Io

Item {
  id: svc

  property int refreshIntervalSec: 5
  readonly property string pluginDir: {
    var raw = Qt.resolvedUrl(".").toString().replace(/^file:\/\//, "").replace(/\/+$/, "")
    try { return decodeURIComponent(raw) } catch (e) { return raw }
  }

  // ---- state the panel reads ----
  property bool ok: false
  property string error: "starting"
  property string endpoint: ""        // "lan" | "public"
  property var sessions: []
  property bool stale: false

  // True only once a failure has persisted past the grace window, or when the
  // problem is a configuration/policy one, which is never transient. Panels
  // render errors from this, not from !ok, so a cold boot stays quiet.
  readonly property bool faulted: readiness.faulted
                                  || svc.error === "not configured"
                                  || svc.error === "bad config"
                                  || svc.error.indexOf("must be https") >= 0
                                  || svc.error.indexOf("must not include") >= 0
                                  || svc.error.indexOf("not allowed") >= 0
                                  || svc.error.indexOf("invalid") >= 0
                                  || svc.error.indexOf("refused") >= 0

  // Seconds since the last authoritative poll. The panel adds this to a
  // session's position so the progress bar creeps every second instead of
  // jumping by refreshIntervalSec. The poll resets it, so drift can never
  // accumulate past one interval.
  property int tick: 0

  property string busyKey: ""         // "<player>/<action>" while in flight
  property string actionError: ""

  property bool pollTimedOut: false
  property bool pollHandled: true
  property bool actionTimedOut: false
  property bool actionHandled: true

  // Async cover art worker state + 5-minute negative-cache cooldown so
  // failed or rejected covers never spin.
  readonly property int coverFailCooldownMs: 300000
  property var coverFailedAt: ({})
  property var coverQueue: []
  property string coverInFlight: ""
  property bool coverTimedOut: false
  property bool coverHandled: true

  readonly property int count: sessions ? sessions.length : 0
  readonly property bool anyPlaying: {
    for (let i = 0; i < count; i++) if (!sessions[i].paused) return true
    return false
  }
  readonly property string barSummary: {
    if (!ok) return error
    if (count === 0) return "nothing playing"
    var s = sessions[0]
    var head = s.title + (s.artist ? " — " + s.artist : "")
    return count === 1 ? head : count + " devices playing"
  }

  function finishPoll(raw) {
    pollExitGuard.stop()
    if (svc.pollHandled) return
    svc.pollHandled = true
    var timedOut = svc.pollTimedOut
    svc.pollTimedOut = false
    if (raw === "") {
      svc.stale = svc.count > 0
      svc.ok = false
      svc.error = timedOut ? "timed out" : "no output"
      readiness.failed()
      return
    }
    try {
      let d = JSON.parse(raw)
      svc.ok = !!d.ok
      svc.error = d.error ? String(d.error) : ""
      if (d.ok) {
        var nextSessions = Array.isArray(d.sessions) ? d.sessions : []
        svc.sessions = nextSessions
        svc.endpoint = d.endpoint ? String(d.endpoint) : ""
        svc.stale = false
        svc.tick = 0
        readiness.succeeded()
        svc.queueMissingCovers(nextSessions)
      } else {
        svc.stale = svc.count > 0
        readiness.failed()
      }
    } catch (e) {
      svc.ok = false
      svc.error = "unparseable"
      svc.stale = svc.count > 0
      readiness.failed()
    }
  }

  function finishAction(raw) {
    actionExitGuard.stop()
    if (svc.actionHandled) return
    svc.actionHandled = true
    var timedOut = svc.actionTimedOut
    svc.actionTimedOut = false
    var good = false
    var msg = timedOut ? "timed out" : "failed"
    if (raw !== "") {
      try {
        let d = JSON.parse(raw)
        good = !!d.ok
        msg = d.error ? String(d.error) : (timedOut ? "timed out" : "failed")
      } catch (e) {}
    }
    svc.actionError = good ? "" : String(msg)
    svc.busyKey = ""
    // The client is the authority on what happened; re-poll rather than
    // guessing the new state locally.
    svc.refresh()
  }

  function isCoverCooledDown(cid) {
    var ts = svc.coverFailedAt[cid]
    if (!ts) return false
    var age = Date.now() - ts
    if (age >= 0 && age < svc.coverFailCooldownMs) return true
    delete svc.coverFailedAt[cid]
    return false
  }

  function recordCoverFailure(cid) {
    if (!cid) return
    var map = svc.coverFailedAt
    map[cid] = Date.now()
    var keys = Object.keys(map)
    if (keys.length > 200) {
      keys.sort(function(a, b) { return map[a] - map[b] })
      for (var i = 0; i < keys.length - 200; i++) delete map[keys[i]]
    }
    svc.coverFailedAt = map
  }

  function queueMissingCovers(list) {
    if (!Array.isArray(list) || list.length === 0) return
    var q = svc.coverQueue.slice()
    for (var i = 0; i < list.length; i++) {
      var s = list[i]
      if (!s || s.cover || !s.cover_id) continue
      var cid = String(s.cover_id)
      if (cid === svc.coverInFlight) continue
      if (q.indexOf(cid) >= 0) continue
      if (svc.isCoverCooledDown(cid)) continue
      if (q.length >= 20) break
      q.push(cid)
    }
    svc.coverQueue = q
    svc.pumpCoverQueue()
  }

  function pumpCoverQueue() {
    if (coverProc.running || svc.coverInFlight !== "" || svc.coverQueue.length === 0) return
    var q = svc.coverQueue.slice()
    var cid = q.shift()
    svc.coverQueue = q
    if (!cid || svc.isCoverCooledDown(cid)) {
      svc.pumpCoverQueue()
      return
    }
    svc.coverInFlight = cid
    svc.coverTimedOut = false
    svc.coverHandled = false
    coverProc.command = ["bash", svc.pluginDir + "/backend.sh", "cover", String(cid)]
    coverProc.running = true
  }

  function applyCoverUri(cid, uri) {
    if (!cid || !uri || !Array.isArray(svc.sessions) || svc.sessions.length === 0) return
    var changed = false
    var updated = []
    for (var i = 0; i < svc.sessions.length; i++) {
      var s = svc.sessions[i]
      if (s && s.cover_id === cid && s.cover !== uri) {
        var copy = Object.assign({}, s)
        copy.cover = uri
        updated.push(copy)
        changed = true
      } else {
        updated.push(s)
      }
    }
    if (changed) svc.sessions = updated
  }

  function finishCover(raw) {
    coverExitGuard.stop()
    if (svc.coverHandled) return
    svc.coverHandled = true
    var cid = svc.coverInFlight
    svc.coverInFlight = ""
    var timedOut = svc.coverTimedOut
    svc.coverTimedOut = false

    var applied = false
    if (!timedOut && raw !== "") {
      try {
        let d = JSON.parse(raw)
        if (d && d.ok && typeof d.cover === "string" && d.cover !== "") {
          if (svc.coverFailedAt[cid]) delete svc.coverFailedAt[cid]
          svc.applyCoverUri(cid, d.cover)
          applied = true
        }
      } catch (e) {}
    }
    if (!applied && cid) svc.recordCoverFailure(cid)
    svc.pumpCoverQueue()
  }

  Process {
    id: poll
    command: ["bash", svc.pluginDir + "/backend.sh"]
    running: false
    onExited: function() {
      if (svc.pollHandled) return
      if (svc.pollTimedOut) svc.finishPoll("")
      else pollExitGuard.restart()
    }
    onRunningChanged: {
      if (!running && !svc.pollHandled) {
        if (svc.pollTimedOut) svc.finishPoll("")
        else pollExitGuard.restart()
      }
    }
    stdout: StdioCollector {
      id: pollStdout
      onStreamFinished: svc.finishPoll(this.text ? this.text.trim() : "")
    }
  }

  // Fallback recovery if poll exits without StdioCollector emitting onStreamFinished.
  Timer {
    id: pollExitGuard
    interval: 100
    repeat: false
    onTriggered: {
      if (!svc.pollHandled && !poll.running)
        svc.finishPoll(pollStdout.text ? pollStdout.text.trim() : "")
    }
  }

  // Hard wall-clock backstop for a stalled poll process (> backend.sh 15s cap).
  Timer {
    id: pollWatchdog
    interval: 18000
    running: poll.running
    repeat: false
    onTriggered: {
      if (!poll.running) return
      svc.pollTimedOut = true
      poll.running = false
    }
  }

  Process {
    id: action
    running: false
    onExited: function() {
      if (svc.actionHandled) return
      if (svc.actionTimedOut) svc.finishAction("")
      else actionExitGuard.restart()
    }
    onRunningChanged: {
      if (!running && !svc.actionHandled) {
        if (svc.actionTimedOut) svc.finishAction("")
        else actionExitGuard.restart()
      }
    }
    stdout: StdioCollector {
      id: actionStdout
      onStreamFinished: svc.finishAction(this.text ? this.text.trim() : "")
    }
  }

  Timer {
    id: actionExitGuard
    interval: 100
    repeat: false
    onTriggered: {
      if (!svc.actionHandled && !action.running)
        svc.finishAction(actionStdout.text ? actionStdout.text.trim() : "")
    }
  }

  // Hard wall-clock backstop for control / star / unstar actions (> backend.sh 15s cap).
  Timer {
    id: actionWatchdog
    interval: 18000
    running: action.running
    repeat: false
    onTriggered: {
      if (!action.running) return
      svc.actionTimedOut = true
      action.running = false
    }
  }

  Process {
    id: coverProc
    running: false
    onExited: function() {
      if (svc.coverHandled) return
      if (svc.coverTimedOut) svc.finishCover("")
      else coverExitGuard.restart()
    }
    onRunningChanged: {
      if (!running && !svc.coverHandled) {
        if (svc.coverTimedOut) svc.finishCover("")
        else coverExitGuard.restart()
      }
    }
    stdout: StdioCollector {
      id: coverStdout
      onStreamFinished: svc.finishCover(this.text ? this.text.trim() : "")
    }
  }

  Timer {
    id: coverExitGuard
    interval: 100
    repeat: false
    onTriggered: {
      if (!svc.coverHandled && !coverProc.running)
        svc.finishCover(coverStdout.text ? coverStdout.text.trim() : "")
    }
  }

  // Hard wall-clock backstop for async cover art downloads (> backend.sh 12s cap).
  Timer {
    id: coverWatchdog
    interval: 15000
    running: coverProc.running
    repeat: false
    onTriggered: {
      if (!coverProc.running) return
      svc.coverTimedOut = true
      coverProc.running = false
    }
  }

  function refresh() {
    if (poll.running) return
    svc.pollTimedOut = false
    svc.pollHandled = false
    poll.running = true
  }

  function control(player, act) {
    if (action.running || busyKey !== "") return
    busyKey = player + "/" + act
    actionError = ""
    actionTimedOut = false
    actionHandled = false
    action.command = ["bash", pluginDir + "/backend.sh", "control", String(player), String(act)]
    action.running = true
  }

  // Starring is server-side library metadata, not playback, so it works for a
  // session that cannot be controlled at all -- you can favourite a track
  // playing on your phone even though nothing can pause it.
  function toggleStar(songId, currentlyStarred) {
    if (action.running || busyKey !== "" || !songId) return
    busyKey = songId + "/star"
    actionError = ""
    actionTimedOut = false
    actionHandled = false
    action.command = ["bash", pluginDir + "/backend.sh",
                      currentlyStarred ? "unstar" : "star", String(songId)]
    action.running = true
  }

  Readiness {
    // On the public endpoint the poll backs off hard: 17k requests a day through
    // a rate-limited public edge is a good way to get your own IP banned. The
    // RETRY cadence follows it there rather than staying at the 5s default,
    // because a public endpoint that is failing is exactly when hammering it
    // gets the IP banned -- and being rate-limited is one of the ways it fails.
    // On the LAN the default 5s retry stands: a local box does not care.
    id: readiness
    refreshIntervalSec: svc.endpoint === "public" ? Math.max(20, svc.refreshIntervalSec * 4)
                                                  : Math.max(3, svc.refreshIntervalSec)
    retrySec: svc.endpoint === "public" ? Math.max(20, svc.refreshIntervalSec * 4) : 5
    onPoll: svc.refresh()
  }

  // 1 Hz clock for the live progress bar. Gated on something actually playing so
  // an idle server costs zero per-second wakeups on a laptop.
  Timer {
    interval: 1000
    running: svc.anyPlaying
    repeat: true
    onTriggered: svc.tick += 1
  }
}

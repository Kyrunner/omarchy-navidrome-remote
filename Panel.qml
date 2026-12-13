// Bar button + popout. Presentation only: every value comes from NavidromeService.qml.
// Structure follows ky.seerr-requests / ky.jellyfin-nowplaying, the working
// references for Omarchy's bar-widget contract on this machine.
import QtQuick
import QtQuick.Layouts
import qs.Commons
import qs.Commons as Commons
import qs.Ui

Panel {
  id: root
  moduleName: "ky.navidrome-remote"
  ipcTarget: "ky.navidrome-remote"
  manageIpc: false

  // Bar orientation and geometry from PluginBarApi (Panel does not inherit BarWidget).
  property string fixedEdge: "center"
  readonly property bool vertical: bar ? bar.vertical : false
  readonly property int barSize: (bar && bar.barSize > 0)
    ? bar.barSize
    : (vertical ? Style.bar.sizeVertical : Style.bar.sizeHorizontal)

  // ⛔ WITHOUT THESE THE WIDGET IS INVISIBLE. A Panel with no implicit size gets
  // allocated zero extent by the bar: it loads, runs, logs nothing fatal, and
  // never appears. Nothing playing -> zero extent along the bar; a FAULT keeps
  // its slot, so broken and silent never look the same. A failure that has NOT
  // yet faulted is undecided, and stays hidden ONLY while there is nothing to
  // show -- which is the case at boot, before the first poll has ever landed.
  // Once sessions are known the widget keeps showing them (marked stale) through
  // a failing poll, so a mid-session blip cannot make it vanish under an open popout.
  readonly property bool barButtonShown: !((nd.ok && nd.count === 0 && root.hideWhenIdle)
                                           || (!nd.ok && !nd.faulted && nd.count === 0))

  // Collapse along the bar's main axis (width on horizontal bars, height on
  // vertical bars) while keeping the cross-axis matched to root.barSize.
  implicitWidth: root.vertical
                 ? root.barSize
                 : (root.barButtonShown ? button.implicitWidth : 0)
  implicitHeight: root.vertical
                  ? (root.barButtonShown ? button.implicitHeight : 0)
                  : root.barSize

  readonly property color foreground: bar ? bar.foreground : Commons.Color.foreground
  readonly property color urgent: bar ? bar.urgent : Commons.Color.urgent
  // The `bar` object carries foreground/urgent/fontFamily but NOT accent;
  // reading that off it yields undefined, which QML paints black and only
  // reports as a runtime warning.
  readonly property color background: Commons.Color.bar.background
  readonly property color accent: Commons.Color.accent
  readonly property color dim: Qt.darker(foreground, 1.55)
  readonly property string fontFamily: bar ? bar.fontFamily : Style.font.family

  readonly property bool hideWhenIdle: (root.settings && root.settings.hideWhenIdle !== undefined)
                                       ? root.settings.hideWhenIdle : true

  // Polled position plus seconds elapsed since that poll. Reads `nd.tick` so the
  // binding re-evaluates every second; frozen while paused, and never allowed
  // past the duration (a track that ends between polls would otherwise run on).
  function livePos(s) {
    if (!s) return 0
    var p = Math.floor(s.position_ms / 1000) + (s.paused ? 0 : nd.tick)
    return (s.duration_sec > 0 && p > s.duration_sec) ? s.duration_sec : p
  }

  function fmtTime(sec) {
    if (sec < 0) sec = 0
    var m = Math.floor(sec / 60), x = Math.floor(sec % 60)
    return m + ":" + (x < 10 ? "0" : "") + x
  }

  // Only pass locally cached, sanitized SHA-256 cover URIs to Qt Image.
  function safeCoverUri(u) {
    if (typeof u !== "string" || u === "") return ""
    if (!/^file:\/\/\/[^\x00-\x1f?#]+\/[0-9a-f]{32}\.(png|jpg|webp|gif)$/.test(u)) return ""
    if (/[\\]|(?:^|\/)\.\.(?:\/|$)|%2e|%2f|%5c/i.test(u)) return ""
    return u
  }

  // Only allow http(s) URLs to be handed to the external browser.
  function safeWebUrl(u) {
    if (typeof u !== "string" || u === "") return ""
    return /^https?:\/\/[^\s\x00-\x1f]+$/i.test(u) ? u : ""
  }

  NavidromeService {
    id: nd
    refreshIntervalSec: (root.settings && root.settings.refreshIntervalSec) ? root.settings.refreshIntervalSec : 5
  }

  BarIconButton {
    id: button
    anchors.fill: parent
    // A zero-extent slot still paints its icon over the neighbours in 4.5+.
    visible: root.barButtonShown
    bar: root.bar
    // iconComponent hides the glyph Text (BarIconButton.qml:32), so `text` stays
    // empty or both would count as content.
    text: ""
    iconComponent: Component {
      // No anchors: Omarchy 4.5's BarIconContent sizes an unsized wrapper to the
      // icon canvas itself. anchors.fill on the Loader collapses it to 0x0.
      Item {
        Image {
          anchors.fill: parent
          source: Qt.resolvedUrl("navidrome.svg")
          // Rasterise at 2x the slot: scaling the SVG at its intrinsic size
          // leaves it soft on a HiDPI bar.
          sourceSize.width: 64
          sourceSize.height: 64
          fillMode: Image.PreserveAspectFit
          smooth: true
          opacity: nd.faulted ? 0.55 : (nd.anyPlaying ? 1.0 : 0.6)
        }

        // Count when more than one device is going, "!" on a fault. A fault takes
        // the urgent colour AND its own glyph, so a dead server can never be read
        // as a quiet one.
        Rectangle {
          id: badge
          visible: nd.faulted || nd.count > 1
          anchors.right: parent.right
          anchors.top: parent.top
          height: Math.round(parent.height * 0.46)
          width: Math.max(height, badgeText.implicitWidth + Style.space(4))
          radius: height / 2
          color: nd.faulted ? root.urgent : root.accent
          border.width: 1
          border.color: root.background

          Text {
            textFormat: Text.PlainText
            id: badgeText
            anchors.centerIn: parent
            text: nd.faulted ? "!" : String(nd.count)
            color: root.background
            font.family: root.fontFamily
            font.pixelSize: Math.round(badge.height * 0.7)
            font.bold: true
          }
        }
      }
    }
    dimmed: nd.ok && !nd.anyPlaying
    tooltipText: "Navidrome: " + nd.barSummary
                 + (nd.endpoint === "public" ? " (public)" : "")
                 + (nd.stale ? " (showing last known)" : "")
    onPressed: function(buttonCode) {
      if (buttonCode === Qt.MiddleButton) nd.refresh()
      else root.toggle()
    }
  }

  KeyboardPanel {
    id: panel
    anchorItem: button
    owner: root
    bar: root.bar
    open: root.opened
    focusTarget: keyCatcher
    contentWidth: panel.fittedContentWidth(Style.space(420))
    contentHeight: panel.fittedContentHeight(column.implicitHeight, Style.space(560))

    PanelKeyCatcher {
      id: keyCatcher
      anchors.fill: parent
      onCloseRequested: root.close()
      onTextKey: function(t) {
        if (t === "r" || t === "R") nd.refresh()
        // Space toggles the first controllable session — the common case is one
        // device, and reaching for the mouse to pause is the thing this widget
        // exists to avoid.
        if (t === " " && nd.count > 0 && !nd.stale && nd.sessions[0].controllable)
          nd.control(nd.sessions[0].player, "playpause")
      }

      Flickable {
        anchors.fill: parent
        contentWidth: width
        contentHeight: column.implicitHeight
        clip: true

        ColumnLayout {
          id: column
          width: parent.width
          spacing: Style.space(12)

          RowLayout {
            Layout.fillWidth: true
            Text {
              textFormat: Text.PlainText
              Layout.fillWidth: true
              text: "Navidrome"
              color: root.foreground
              font.family: root.fontFamily
              font.pixelSize: Style.font.title
              font.bold: true
            }
            // Worth surfacing: on the Public Endpoint the poll is slower and
            // LAN-only Controllers cannot be reached, so the UI should say
            // which endpoint is active rather than leave that a mystery.
            Text {
              textFormat: Text.PlainText
              visible: nd.endpoint === "public"
              text: "public"
              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption
            }
          }

          Text {
            textFormat: Text.PlainText
            Layout.fillWidth: true
            visible: nd.faulted
            text: "Not available — " + nd.error + (nd.stale ? " (showing last known)" : "")
            color: root.urgent
            font.family: root.fontFamily
            wrapMode: Text.WordWrap
          }

          Text {
            textFormat: Text.PlainText
            Layout.fillWidth: true
            visible: nd.faulted && nd.error === "not configured"
            text: "Create ~/.config/omarchy-navidrome/config.json with url, user and password."
            color: root.dim
            font.family: root.fontFamily
            font.pixelSize: Style.font.caption
            wrapMode: Text.WordWrap
          }

          Text {
            textFormat: Text.PlainText
            Layout.fillWidth: true
            visible: nd.ok && nd.count === 0
            text: "Nothing playing on any device."
            color: root.dim
            font.family: root.fontFamily
          }

          Text {
            textFormat: Text.PlainText
            Layout.fillWidth: true
            visible: nd.actionError !== ""
            text: "Command failed — " + nd.actionError
            color: root.urgent
            font.family: root.fontFamily
            font.pixelSize: Style.font.caption
            wrapMode: Text.WordWrap
          }

          Repeater {
            model: nd.sessions
            delegate: ColumnLayout {
              required property var modelData
              Layout.fillWidth: true
              spacing: Style.space(6)

              readonly property bool busy: nd.busyKey.indexOf(modelData.player + "/") === 0
              readonly property bool canControl: !!modelData.controllable && !nd.stale
              readonly property string disabledReason: modelData.controllable
                ? "Unavailable while connection is stale"
                : (modelData.control_error || "")
              readonly property string coverUri: root.safeCoverUri(modelData.cover)
              readonly property string safeUrl: root.safeWebUrl(modelData.web_url)

              RowLayout {
                Layout.fillWidth: true
                spacing: Style.space(10)

                Image {
                  visible: coverUri !== ""
                  source: coverUri
                  Layout.alignment: Qt.AlignTop
                  Layout.preferredWidth: Style.space(64)
                  Layout.preferredHeight: Style.space(64)
                  sourceSize.width: Style.space(128)
                  sourceSize.height: Style.space(128)
                  fillMode: Image.PreserveAspectFit
                  smooth: true
                  asynchronous: true
                }

                ColumnLayout {
                  Layout.fillWidth: true
                  spacing: Style.space(2)

                  // Click the title to open the album in Navidrome. The URL is
                  // built by the backend against the PUBLIC address, so a click
                  // still works away from home where a LAN link would not load.
                  Text {
                    textFormat: Text.PlainText
                    Layout.fillWidth: true
                    text: modelData.title
                    color: titleMouse.containsMouse && safeUrl !== "" ? root.accent : root.foreground
                    font.family: root.fontFamily
                    font.bold: true
                    font.underline: titleMouse.containsMouse && safeUrl !== ""
                    elide: Text.ElideRight

                    MouseArea {
                      id: titleMouse
                      anchors.fill: parent
                      hoverEnabled: safeUrl !== ""
                      enabled: safeUrl !== ""
                      cursorShape: safeUrl !== "" ? Qt.PointingHandCursor : Qt.ArrowCursor
                      onClicked: {
                        if (safeUrl !== "") {
                          Qt.openUrlExternally(safeUrl)
                          root.close()   // opening a browser over the panel leaves it stranded
                        }
                      }
                    }
                  }
                  Text {
                    textFormat: Text.PlainText
                    Layout.fillWidth: true
                    visible: !!modelData.artist
                    text: modelData.artist + (modelData.album ? " · " + modelData.album : "")
                    color: root.dim
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.caption
                    elide: Text.ElideRight
                  }
                  Text {
                    textFormat: Text.PlainText
                    Layout.fillWidth: true
                    text: modelData.player + (modelData.paused ? " · paused" : "")
                    color: root.dim
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.caption
                    elide: Text.ElideRight
                  }
                }
              }

              // progress
              Rectangle {
                Layout.fillWidth: true
                Layout.preferredHeight: Style.space(4)
                radius: height / 2
                color: Qt.darker(root.foreground, 3.0)
                Rectangle {
                  height: parent.height
                  radius: parent.radius
                  // Dimmed when the position is extrapolated rather than measured:
                  // a bar that looks identical whether or not anyone checked is a
                  // bar that quietly overstates what is known.
                  color: modelData.paused ? root.dim
                         : (modelData.confirmed ? root.accent : Qt.darker(root.accent, 1.7))
                  width: modelData.duration_sec > 0
                         ? parent.width * Math.min(1, root.livePos(modelData) / modelData.duration_sec)
                         : 0
                  // Match the 1 Hz tick so the bar creeps instead of stepping.
                  Behavior on width { NumberAnimation { duration: Style.duration(900); easing.type: Easing.Linear } }
                }
              }

              RowLayout {
                Layout.fillWidth: true
                spacing: Style.space(6)

                Text {
                  textFormat: Text.PlainText
                  text: root.fmtTime(root.livePos(modelData)) + " / " + root.fmtTime(modelData.duration_sec)
                  color: root.dim
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.caption
                }

                Item { Layout.fillWidth: true }

                // Enabled even when the session cannot be controlled: starring
                // goes to the server, so a track playing on a phone can still be
                // favourited even though nothing can pause it.
                PanelActionButton {
                  iconText: modelData.starred ? "󰋑" : "󰋕"
                  tooltipText: modelData.starred ? "Remove from favourites" : "Add to favourites"
                  foreground: modelData.starred ? root.urgent : root.dim
                  hoverColor: root.urgent
                  enabled: !!modelData.song_id && nd.busyKey === ""
                  onClicked: nd.toggleStar(modelData.song_id, modelData.starred)
                }

                PanelActionButton {
                  iconText: "󰒮"
                  tooltipText: canControl ? "Previous" : disabledReason
                  foreground: canControl ? root.dim : Qt.darker(root.dim, 1.6)
                  hoverColor: root.accent
                  enabled: canControl && nd.busyKey === ""
                  onClicked: nd.control(modelData.player, "previous")
                }
                PanelActionButton {
                  iconText: modelData.paused ? "󰐊" : "󰏤"
                  tooltipText: canControl ? (modelData.paused ? "Play" : "Pause") : disabledReason
                  foreground: canControl ? root.foreground : Qt.darker(root.dim, 1.6)
                  hoverColor: root.accent
                  enabled: canControl && nd.busyKey === ""
                  onClicked: nd.control(modelData.player, "playpause")
                }
                PanelActionButton {
                  iconText: "󰒭"
                  tooltipText: canControl ? "Next" : disabledReason
                  foreground: canControl ? root.dim : Qt.darker(root.dim, 1.6)
                  hoverColor: root.accent
                  enabled: canControl && nd.busyKey === ""
                  onClicked: nd.control(modelData.player, "next")
                }
                PanelActionButton {
                  iconText: "󰓛"
                  tooltipText: canControl ? "Stop" : disabledReason
                  foreground: canControl ? root.dim : Qt.darker(root.dim, 1.6)
                  hoverColor: root.urgent
                  enabled: canControl && nd.busyKey === ""
                  onClicked: nd.control(modelData.player, "stop")
                }
              }

              // Why the buttons are dead, stated rather than left to be guessed.
              Text {
                textFormat: Text.PlainText
                Layout.fillWidth: true
                visible: !modelData.controllable
                text: modelData.control_error || ""
                color: root.dim
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption
                wrapMode: Text.WordWrap
              }

              Text {
                textFormat: Text.PlainText
                Layout.fillWidth: true
                visible: parent.busy
                text: "working…"
                color: root.dim
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption
              }
            }
          }
        }
      }
    }
  }
}

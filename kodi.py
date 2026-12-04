#!/usr/bin/env python3
"""Kodi JSON-RPC adapter.

The only client type with a remote API among the ones this plugin targets, and
therefore the only one that can be controlled *or* asked whether it is actually
playing.

That second job matters more than it sounds. Navidrome's getNowPlaying is a
registry of recently *reported* playback and it extrapolates position from the
last report plus elapsed time -- so a client that stopped still reads as
`state: playing` with a position that keeps climbing, until the entry ages out.
The server genuinely does not know playback ended. Only the client does.
"""

import base64
import json
import time
import urllib.error
import urllib.request

import subsonic

# Short on purpose: liveness is checked on every poll, and a sleeping Kodi must
# not stall the whole widget waiting to time out.
LIVENESS_TIMEOUT = 2.0
COMMAND_TIMEOUT = 8.0
# A JSON-RPC reply is a few hundred bytes; never read an unbounded one.
MAX_REPLY_BYTES = 1024 * 1024


_LOOPBACK_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    subsonic._LoopbackHTTPHandler,
    subsonic._DeadlineHTTPSHandler,
    subsonic._NoRedirects,
)

_PRIVATE_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    subsonic._PrivateHTTPHandler,
    subsonic._DeadlineHTTPSHandler,
    subsonic._NoRedirects,
)


def has_credentials(ctl):
    """True when the controller config supplies a non-empty user or password."""
    if not isinstance(ctl, dict):
        return False
    user = ctl.get("user")
    password = ctl.get("password")
    return (isinstance(user, str) and bool(user)) or (
        isinstance(password, str) and bool(password)
    )


def http_policy(ctl):
    """Require loopback-only for credentialed HTTP; private LAN only when unauthenticated."""
    return "loopback" if has_credentials(ctl) else "private"


def _compute_deadline(timeout, deadline):
    now = time.monotonic()
    if deadline is None:
        if timeout is None or timeout <= 0:
            raise TimeoutError("timed out")
        return now + timeout
    if timeout is not None:
        if timeout <= 0:
            raise TimeoutError("timed out")
        deadline = min(deadline, now + timeout)
    if deadline <= now:
        raise TimeoutError("timed out")
    return deadline


def rpc(ctl, method, params=None, timeout=COMMAND_TIMEOUT, deadline=None):
    if not isinstance(ctl, dict):
        raise ValueError("bad controller")
    eff_deadline = _compute_deadline(timeout, deadline)
    policy = http_policy(ctl)
    base = ctl.get("url")
    if not isinstance(base, str):
        raise subsonic.EndpointRefused(subsonic._http_policy_msg("controller url", policy))
    base = base.rstrip("/")
    subsonic.check_url(base, "controller url", allow_http=policy)
    opener = _LOOPBACK_OPENER if policy == "loopback" else _PRIVATE_OPENER
    url = base + "/jsonrpc"

    body = {"jsonrpc": "2.0", "id": 1, "method": method}
    if params is not None:
        body["params"] = params
    headers = {"Content-Type": "application/json"}
    user = ctl.get("user") if isinstance(ctl.get("user"), str) else ""
    password = ctl.get("password") if isinstance(ctl.get("password"), str) else ""
    if user or password:
        cred = "%s:%s" % (user, password)
        headers["Authorization"] = "Basic " + base64.b64encode(cred.encode()).decode()

    remaining = eff_deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("timed out")

    req = urllib.request.Request(
        url, data=json.dumps(body).encode("utf-8"), headers=headers
    )
    req._deadline = eff_deadline
    try:
        with opener.open(req, timeout=remaining) as r:
            if r.geturl() != url:
                raise subsonic.EndpointRefused("redirected")
            try:
                declared = int(r.headers.get("Content-Length") or 0)
            except ValueError:
                declared = 0
            if declared > MAX_REPLY_BYTES:
                raise subsonic.TooLarge(
                    "reply of %d bytes is over the %d byte cap" % (declared, MAX_REPLY_BYTES)
                )
            if time.monotonic() >= eff_deadline:
                raise TimeoutError("timed out")
            data = r.read(MAX_REPLY_BYTES + 1)
    except urllib.error.HTTPError as e:
        code = e.code
        e.close()
        if 300 <= code < 400:
            raise subsonic.EndpointRefused("redirected")
        raise
    except urllib.error.URLError as e:
        if isinstance(e.reason, TimeoutError):
            raise e.reason
        raise

    if len(data) > MAX_REPLY_BYTES:
        raise subsonic.TooLarge("reply is over the %d byte cap" % MAX_REPLY_BYTES)

    resp = json.loads(data)
    if not isinstance(resp, dict):
        raise RuntimeError("invalid kodi response")
    if "error" in resp and resp["error"] is not None:
        err = resp["error"]
        if isinstance(err, dict):
            msg = subsonic.clean_str(str(err.get("message") or "rpc error"), 120)
        else:
            msg = subsonic.clean_str(str(err), 120)
        raise RuntimeError(msg or "kodi error")
    if "result" not in resp:
        raise RuntimeError("invalid kodi response")
    return resp


def active_audio_player(ctl, timeout=COMMAND_TIMEOUT, deadline=None):
    """Return the active Kodi audio player, or None when no audio player is active.

    Non-audio players (such as video or picture) are ignored so stale music
    sessions are never confirmed by unrelated playback and transport controls
    never affect a Kodi video or slideshow.
    """
    res = rpc(ctl, "Player.GetActivePlayers", timeout=timeout, deadline=deadline).get("result")
    if not isinstance(res, list):
        raise RuntimeError("invalid kodi response")
    for p in res:
        if (
            isinstance(p, dict)
            and isinstance(p.get("playerid"), int)
            and not isinstance(p.get("playerid"), bool)
            and p.get("playerid") >= 0
            and p.get("type") == "audio"
        ):
            return p
    return None


def is_playing(ctl, timeout=LIVENESS_TIMEOUT, deadline=None):
    """True / False / None.

    None means "could not ask" -- a Kodi that is off or unreachable. The caller
    must not treat that as False, or a network blip would make a live session
    vanish from the bar.
    """
    if timeout is not None and timeout <= 0:
        return None
    if deadline is not None and deadline <= time.monotonic():
        return None
    try:
        return active_audio_player(ctl, timeout=timeout, deadline=deadline) is not None
    except Exception:
        return None


def control(ctl, action, timeout=COMMAND_TIMEOUT, deadline=None):
    """Send a transport command within one shared wall-clock deadline.

    Raises on failure or unexpected JSON-RPC result.
    """
    eff_deadline = _compute_deadline(timeout, deadline)
    player = active_audio_player(ctl, timeout=None, deadline=eff_deadline)
    if player is None:
        raise RuntimeError("no audio is playing on that client")
    pid = player["playerid"]

    if action == "playpause":
        resp = rpc(ctl, "Player.PlayPause", {"playerid": pid}, timeout=None, deadline=eff_deadline)
        result = resp.get("result")
        if not (isinstance(result, dict) or result == "OK"):
            raise RuntimeError("kodi rejected command")
    elif action == "next":
        resp = rpc(ctl, "Player.GoTo", {"playerid": pid, "to": "next"}, timeout=None, deadline=eff_deadline)
        result = resp.get("result")
        if not (result == "OK" or isinstance(result, dict)):
            raise RuntimeError("kodi rejected command")
    elif action == "previous":
        # Kodi's "previous" restarts the current track first, matching every other
        # music player; a second press within a couple of seconds is what steps
        # back. That is Kodi's behaviour, not something to paper over here.
        resp = rpc(ctl, "Player.GoTo", {"playerid": pid, "to": "previous"}, timeout=None, deadline=eff_deadline)
        result = resp.get("result")
        if not (result == "OK" or isinstance(result, dict)):
            raise RuntimeError("kodi rejected command")
    elif action == "stop":
        resp = rpc(ctl, "Player.Stop", {"playerid": pid}, timeout=None, deadline=eff_deadline)
        result = resp.get("result")
        if not (result == "OK" or isinstance(result, dict)):
            raise RuntimeError("kodi rejected command")
    else:
        raise ValueError("unknown action %r" % action)

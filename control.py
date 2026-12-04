#!/usr/bin/env python3
"""Send one transport command to the client that is playing.

Navidrome cannot do this. Subsonic has no pause endpoint, because the server
does not own playback -- so control talks to the *client*, and each client type
needs its own adapter.

    control.py <player-name> <playpause|next|previous|stop>
"""

import json
import sys
import time
import urllib.error

import kodi
import subsonic

ACTIONS = ("playpause", "next", "previous", "stop")
CONTROL_DEADLINE_SEC = 10.0


def out(ok, **kw):
    if "error" in kw and kw["error"] is not None:
        kw["error"] = subsonic.clean_str(str(kw["error"]), 160) or "error"
    print(json.dumps({"ok": ok, **kw}))
    sys.exit(0 if ok else 1)


def main():
    if len(sys.argv) != 3:
        out(False, error="usage: control.py <player> <%s>" % "|".join(ACTIONS))
    player = subsonic.clean_str(sys.argv[1], subsonic.MAX_STRING_LEN)
    action = sys.argv[2]
    if not player:
        out(False, error="missing player")
    if action not in ACTIONS:
        out(False, error="unknown action %r" % action)

    deadline = time.monotonic() + CONTROL_DEADLINE_SEC

    try:
        cfg = subsonic.load_config()
    except FileNotFoundError:
        out(False, error="not configured")
    except ValueError as e:
        out(False, error=str(e) or "bad config")

    controllers = cfg.get("controllers")
    if not isinstance(controllers, list):
        controllers = []

    ctl = next(
        (
            c for c in controllers
            if isinstance(c, dict)
            and subsonic.clean_str(c.get("player"), subsonic.MAX_STRING_LEN) == player
        ),
        None,
    )
    if not ctl:
        out(False, error="no controller configured for %s" % player)
    if ctl.get("type") != "kodi":
        out(False, error="unsupported controller type %r" % ctl.get("type"))

    try:
        subsonic.check_url(ctl.get("url"), "controller url", allow_http=kodi.http_policy(ctl))
    except subsonic.EndpointRefused as e:
        out(False, error=str(e))

    # Apply the same public-endpoint guard as poll.py before sending any
    # controller request or Basic credentials. For plain-HTTP or private-IP
    # controllers, refuse immediately if no LAN endpoint is configured or the
    # public endpoint is sticky, and otherwise verify live LAN reachability
    # right now so a stale row after a network change cannot leak credentials
    # to a reused private address.
    if subsonic.is_lan_only_controller(ctl):
        lan = cfg.get("url") if isinstance(cfg.get("url"), str) else ""
        on_public, _state, _order = subsonic.endpoint_order(cfg)
        if not lan or on_public:
            out(False, error="%s is LAN-only — not reachable from here" % player)
        try:
            which, _base, _timeout, _body = subsonic.pick_endpoint(
                cfg, probe="ping", deadline=deadline
            )
        except subsonic.AuthError:
            out(False, error="auth failed")
        except subsonic.EndpointRefused as e:
            out(False, error=str(e))
        except subsonic.TooLarge:
            out(False, error="response too large")
        except TimeoutError:
            out(False, error="timed out")
        except RuntimeError as e:
            out(False, error=str(e) or "rejected")
        except Exception:
            out(False, error="unreachable")
        if which != "lan":
            out(False, error="%s is LAN-only — not reachable from here" % player)

    try:
        kodi.control(ctl, action, deadline=deadline)
    except subsonic.EndpointRefused as e:
        out(False, error=str(e))
    except subsonic.TooLarge:
        out(False, error="response too large")
    except TimeoutError:
        out(False, error="timed out")
    except urllib.error.HTTPError as e:
        out(False, error="auth failed" if e.code in (401, 403) else "http %d" % e.code)
    except RuntimeError as e:
        out(False, error=str(e))
    except Exception:
        out(False, error="controller unreachable")

    out(True, player=player, action=action)


if __name__ == "__main__":
    main()

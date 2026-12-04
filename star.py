#!/usr/bin/env python3
"""Star or unstar one track on Navidrome.

    star.py <star|unstar> <songId>

This is the same heart Navidrome's own web UI shows, and the same flag
getStarred2 reports, so a track favourited here shows up everywhere else.

Unlike control.py, this talks to the *server* -- starring is library metadata,
not playback, so it works no matter which client is playing and works from
outside the house.
"""

import json
import os
import sys
import time
import urllib.parse

import subsonic

STARRED_FILE = os.path.join(subsonic.STATE_DIR, "starred.json")
STAR_DEADLINE_SEC = 12.0


def out(ok, **kw):
    if "error" in kw and kw["error"] is not None:
        kw["error"] = subsonic.clean_str(str(kw["error"]), 160) or "error"
    print(json.dumps({"ok": ok, **kw}))
    sys.exit(0 if ok else 1)


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("star", "unstar"):
        out(False, error="usage: star.py <star|unstar> <songId>")
    action = sys.argv[1]
    song_id = subsonic.clean_str(sys.argv[2], subsonic.MAX_STRING_LEN)
    if not song_id:
        out(False, error="missing song id")

    deadline = time.monotonic() + STAR_DEADLINE_SEC

    try:
        cfg = subsonic.load_config()
    except FileNotFoundError:
        out(False, error="not configured")
    except ValueError as e:
        out(False, error=str(e) or "bad config")

    try:
        which, base, timeout, _ = subsonic.pick_endpoint(
            cfg, probe="ping", deadline=deadline
        )
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("timed out")
        allow_http = "none" if which == "public" else "loopback"
        subsonic.call(
            base,
            cfg,
            action,
            "id=%s" % urllib.parse.quote(song_id, safe=""),
            timeout=min(timeout, rem),
            allow_http=allow_http,
            deadline=deadline,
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

    # Update the cache immediately so the heart flips on the next poll rather
    # than waiting out the staleness window we just invalidated.
    cache = subsonic.trim_starred_cache(
        subsonic.load_json(STARRED_FILE, {}), subsonic.STARRED_CACHE_MAX
    )
    cache[song_id] = {"starred": action == "star", "ts": time.time()}
    cache = subsonic.trim_starred_cache(cache, subsonic.STARRED_CACHE_MAX)
    subsonic.save_json(STARRED_FILE, cache)

    out(True, action=action, id=song_id)


if __name__ == "__main__":
    main()

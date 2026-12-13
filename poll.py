#!/usr/bin/env python3
"""Ask Navidrome what is playing anywhere; emit one JSON line.

Invoked only by backend.sh. Everything that talks to Navidrome lives here, in
star.py, cover.py, or subsonic.py -- never in QML -- so the whole network
surface can be read and run over SSH without launching the shell.

poll.py NEVER performs cover-art network I/O: it checks the sanitized local
cover cache via cover.cached_cover_uri() and emits both `cover` (file:/// URI
if cached, else "") and `cover_id` for the async cover worker.
"""

import json
import math
import os
import sys
import time
import urllib.parse

import cover
import kodi
import subsonic

COVER_DIR = cover.COVER_DIR
STARRED_FILE = os.path.join(subsonic.STATE_DIR, "starred.json")

POLL_DEADLINE_SEC = 12.0
MAX_SESSIONS = 20

# getNowPlaying does not report starred state, so it needs a second call per
# track. Re-checking at most this often keeps the heart honest when a track is
# starred elsewhere, without doubling the request rate of the whole widget.
STARRED_TTL_SEC = 30
STARRED_FAIL_TTL_SEC = 30
STARRED_CACHE_MAX = subsonic.STARRED_CACHE_MAX


def die(msg, *, permanent=False):
    clean = subsonic.clean_str(str(msg), 160) or "error"
    print(
        json.dumps({
            "ok": False,
            "error": clean,
            "permanent": bool(permanent),
            "sessions": [],
            "endpoint": None,
        })
    )
    sys.exit(1)


def _fresh_ts(val, now, ttl):
    if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
        return False
    age = now - val
    return 0 <= age < ttl


def starred_state(base, cfg, song_id, deadline, cache, *, allow_http="loopback"):
    """True when the track is starred.

    Subsonic omits the `starred` key entirely unless the item IS starred -- its
    presence is the flag, and its value is the timestamp. Verified against a
    known-starred track.

    Failures record a cooldown timestamp (`fail_ts`) so a broken or slow
    `getSong` endpoint does not hammer the server on every poll.
    """
    if not song_id:
        return False
    now = time.time()
    hit = cache.get(song_id)
    if isinstance(hit, dict):
        if _fresh_ts(hit.get("ts"), now, STARRED_TTL_SEC):
            return bool(hit.get("starred"))
        if _fresh_ts(hit.get("fail_ts"), now, STARRED_FAIL_TTL_SEC):
            return bool(hit.get("starred"))

    rem = deadline - time.monotonic()
    if rem <= 0:
        return bool(hit.get("starred")) if isinstance(hit, dict) else False

    try:
        resp = subsonic.call(
            base,
            cfg,
            "getSong",
            "id=%s" % urllib.parse.quote(song_id, safe=""),
            timeout=rem,
            allow_http=allow_http,
            deadline=deadline,
        )
        song = resp.get("song")
        if not isinstance(song, dict):
            raise RuntimeError("invalid song response")
        val = "starred" in song
    except Exception:
        # Unknown beats guessing: keep last known starred value and enter
        # failure cooldown so repeated polls do not re-hammer getSong.
        prev = bool(hit.get("starred")) if isinstance(hit, dict) else False
        prev_ts = hit.get("ts", 0) if isinstance(hit, dict) else 0
        cache[song_id] = {"starred": prev, "ts": prev_ts, "fail_ts": now}
        return prev

    cache[song_id] = {"starred": val, "ts": now}
    return val


def main():
    deadline = time.monotonic() + POLL_DEADLINE_SEC

    try:
        cfg = subsonic.load_config()
    except FileNotFoundError:
        die("not configured", permanent=True)
    except ValueError as e:
        die(str(e) or "bad config", permanent=True)

    try:
        which, base, _timeout, body = subsonic.pick_endpoint(cfg, deadline=deadline)
    except subsonic.AuthError:
        die("auth failed", permanent=True)
    except subsonic.EndpointRefused as e:
        die(str(e), permanent=True)
    except subsonic.TooLarge:
        die("response too large")
    except TimeoutError:
        die("timed out")
    except RuntimeError as e:
        die(str(e) or "rejected")
    except Exception:
        die("unreachable")

    now_playing = body.get("nowPlaying")
    raw_entries = now_playing.get("entry") if isinstance(now_playing, dict) else []
    entries = raw_entries if isinstance(raw_entries, list) else []

    controllers, duplicate_controllers = subsonic.controller_map(cfg)

    web = subsonic.link_base(cfg)
    cache = subsonic.trim_starred_cache(
        subsonic.load_json(STARRED_FILE, {}), STARRED_CACHE_MAX
    )
    allow_http = "none" if which == "public" else "loopback"

    sessions = []
    for e in entries[: MAX_SESSIONS * 2]:
        if len(sessions) >= MAX_SESSIONS:
            break
        if not isinstance(e, dict):
            continue

        raw_player = subsonic.clean_str(e.get("playerName"), subsonic.MAX_STRING_LEN)
        player = raw_player or "unknown"
        duplicate = raw_player in duplicate_controllers
        ctl = None if (not raw_player or duplicate) else controllers.get(raw_player)

        control_error = None
        if duplicate:
            control_error = (
                "Multiple controllers configured for %s — player names must be unique" % player
            )
        elif not ctl:
            control_error = (
                "No remote control for %s — its state comes from the "
                "client's last report, so a pause may still show as playing" % player
            )
        elif ctl.get("type") != "kodi":
            control_error = "Unsupported controller type %r for %s" % (ctl.get("type"), player)
        elif which == "public" and subsonic.is_lan_only_controller(ctl):
            # Never probe ANY plain-HTTP Kodi controller (IP or hostname) or
            # private-IP controller while on the public endpoint.
            control_error = "%s is LAN-only — not reachable from here" % player
        else:
            try:
                subsonic.check_url(ctl.get("url"), "controller url", allow_http=kodi.http_policy(ctl))
            except subsonic.EndpointRefused as exc:
                control_error = str(exc)

        raw_artist = e.get("artist") or e.get("displayArtist") or ""
        if isinstance(raw_artist, list):
            artist = subsonic.clean_str(
                ", ".join(a for a in raw_artist if isinstance(a, str)),
                subsonic.MAX_STRING_LEN,
            )
        else:
            artist = subsonic.clean_str(raw_artist, subsonic.MAX_STRING_LEN)

        duration = subsonic.safe_int(e.get("duration"), default=0, min_val=0, max_val=86400 * 7)
        position_ms = subsonic.safe_int(
            e.get("positionMs"), default=0, min_val=0, max_val=86400 * 7 * 1000
        )

        alive = None
        if ctl and ctl.get("type") == "kodi" and control_error is None:
            rem = deadline - time.monotonic()
            if rem > 0:
                alive = kodi.is_playing(
                    ctl,
                    timeout=min(kodi.LIVENESS_TIMEOUT, rem),
                    deadline=deadline,
                )
        if alive is False:
            continue
        if alive is None and duration > 0 and position_ms > (duration + 15) * 1000:
            continue

        minutes_ago = subsonic.safe_int(e.get("minutesAgo"), default=0, min_val=0, max_val=10080)
        confirmed = alive is True

        song_id = subsonic.clean_str(e.get("id"), subsonic.MAX_STRING_LEN)
        album_id = subsonic.clean_str(e.get("albumId"), subsonic.MAX_STRING_LEN)
        cover_id = subsonic.clean_str(e.get("coverArt"), subsonic.MAX_STRING_LEN)

        # Navidrome's web UI is react-admin behind hash routing. There is no
        # per-song page, so a click lands on the album that contains it.
        web_url = (
            "%s/app/#/album/%s/show" % (web, urllib.parse.quote(album_id, safe=""))
            if (web and album_id)
            else ""
        )

        state_str = e.get("state") if isinstance(e.get("state"), str) else "playing"

        sessions.append({
            "player": player,
            "user": subsonic.clean_str(e.get("username"), subsonic.MAX_STRING_LEN),
            "song_id": song_id,
            "title": subsonic.clean_str(e.get("title"), subsonic.MAX_STRING_LEN) or "Unknown",
            "artist": artist,
            "album": subsonic.clean_str(e.get("album"), subsonic.MAX_STRING_LEN),
            "duration_sec": duration,
            "position_ms": position_ms,
            "paused": state_str != "playing",
            "confirmed": confirmed,
            "minutes_ago": minutes_ago,
            "cover": cover.cached_cover_uri(cover_id),
            "cover_id": cover_id,
            "starred": starred_state(
                base, cfg, song_id, deadline, cache, allow_http=allow_http
            ),
            "web_url": web_url,
            "controllable": control_error is None,
            "control_error": subsonic.clean_str(control_error, subsonic.MAX_STRING_LEN)
            if control_error
            else None,
        })

    cache = subsonic.trim_starred_cache(cache, STARRED_CACHE_MAX)
    subsonic.save_json(STARRED_FILE, cache)

    # Most recently active first: with several devices going, the one you just
    # touched is the one you are most likely reaching for.
    sessions.sort(key=lambda s: (s["paused"], -s["position_ms"]))

    print(json.dumps({"ok": True, "endpoint": which, "sessions": sessions}))


if __name__ == "__main__":
    main()

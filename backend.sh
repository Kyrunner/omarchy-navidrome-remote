#!/usr/bin/env bash
# Navidrome "what is playing anywhere" -> one compact JSON line on stdout.
#
# The ONLY entry point into this plugin's network surface. Kept as scripts, not
# QML, so the whole thing can be run and diffed over SSH — the widget itself can
# only be checked by eye on the owner's screen.
#
#   backend.sh                          poll; print every active session
#   backend.sh control <player> <act>   playpause | next | previous | stop
#   backend.sh star|unstar <songId>     favourite / unfavourite a track
#   backend.sh cover <coverId>          fetch, sanitize, and cache cover art
#
#   {"ok":true,"endpoint":"lan","sessions":[{...}]}
#   {"ok":false,"error":"not configured","sessions":[],"endpoint":null}
#
# Config: ~/.config/omarchy-navidrome/config.json
#   {"url":"https://navidrome.lan:4533","public_url":"https://navidrome.example.com",
#    "user":"...","password":"...",
#    "controllers":[{"player":"KodiNavidrome","type":"kodi",
#                    "url":"https://kodi.lan:8443","user":"...","password":"..."}]}
# public_url must be https; url may be http only for a loopback address;
# credentialed Kodi controllers must be https unless loopback, and
# unauthenticated Kodi controllers may be http only for loopback or RFC 1918 / ULA.
set -uo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CFG="${OMARCHY_NAVIDROME_CONFIG:-$HOME/.config/omarchy-navidrome/config.json}"

[ -r "$CFG" ] || { printf '{"ok":false,"error":"not configured","permanent":true,"sessions":[],"endpoint":null}\n'; exit 1; }

# Credentials are passed to the helpers through the config file path rather than
# argv, so they never appear in `ps` for every other user on the box.
export OMARCHY_NAVIDROME_CONFIG="$CFG"

run_bounded() {
  local secs="$1" timeout_json="$2" empty_json="$3"
  shift 3
  local out rc
  out=$(timeout -k 2 "$secs" "$@" 2>/dev/null)
  rc=$?
  if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
    printf '%s\n' "$timeout_json"
    exit 1
  fi
  if [ -n "$out" ]; then
    printf '%s\n' "$out"
  else
    printf '%s\n' "$empty_json"
  fi
  exit "$rc"
}

case "${1:-poll}" in
  poll)
    run_bounded 15 \
      '{"ok":false,"error":"timed out","sessions":[],"endpoint":null}' \
      '{"ok":false,"error":"backend failed","sessions":[],"endpoint":null}' \
      python3 -B "$DIR/poll.py"
    ;;
  control)
    # Transport goes to the CLIENT: Subsonic has no pause endpoint.
    [ $# -eq 3 ] || { printf '{"ok":false,"error":"usage: control <player> <action>"}\n'; exit 1; }
    run_bounded 12 \
      '{"ok":false,"error":"timed out"}' \
      '{"ok":false,"error":"backend failed"}' \
      python3 -B "$DIR/control.py" "$2" "$3"
    ;;
  star|unstar)
    # Starring goes to the SERVER: it is library metadata, not playback, so it
    # works regardless of which client is playing and works from outside.
    [ $# -eq 2 ] || { printf '{"ok":false,"error":"usage: star|unstar <songId>"}\n'; exit 1; }
    run_bounded 15 \
      '{"ok":false,"error":"timed out"}' \
      '{"ok":false,"error":"backend failed"}' \
      python3 -B "$DIR/star.py" "$1" "$2"
    ;;
  cover)
    # Cover art downloads run asynchronously outside the poll hot path.
    [ $# -eq 2 ] || { printf '{"ok":false,"error":"usage: cover <coverId>","cover":""}\n'; exit 1; }
    run_bounded 12 \
      '{"ok":false,"error":"timed out","cover":""}' \
      '{"ok":false,"error":"backend failed","cover":""}' \
      python3 -B "$DIR/cover.py" "$2"
    ;;
  *)
    printf '{"ok":false,"error":"unknown command","sessions":[],"endpoint":null}\n'
    exit 1
    ;;
esac

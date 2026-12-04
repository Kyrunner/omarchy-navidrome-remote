# Navidrome Remote

Omarchy bar widget showing what is playing on your Navidrome server from **any**
device — Kodi, a phone, a tablet, cliamp — with a live progress bar, and
transport controls for clients that can actually be controlled.

Hidden while nothing is playing.

![Navidrome Remote in the Omarchy bar](preview.png)

## Install

```bash
omarchy plugin add https://github.com/Kyrunner/omarchy-navidrome-remote.git --enable
```

## Setup

Create `~/.config/omarchy-navidrome/config.json`:

```json
{
  "url": "https://navidrome.lan:4533",
  "public_url": "https://navidrome.example.com",
  "user": "you",
  "password": "...",
  "controllers": [
    {
      "player": "KodiNavidrome",
      "type": "kodi",
      "url": "https://kodi.lan:8443",
      "user": "kodi-web-user",
      "password": "kodi-web-password"
    }
  ]
}
```

`chmod 600` it.

| Key | Meaning |
|-----|---------|
| `url` | Primary/LAN address, polled all day. Must be `https://` for any non-loopback destination; plain `http://` is accepted here **only** for loopback (`127.0.0.0/8`, `::1`, enforced on the socket before credentials are sent). |
| `public_url` | Optional. Used only when `url` is unreachable, so the widget keeps working away from home. **Must be `https://`** — plain HTTP is always refused. |
| `user` / `password` | Navidrome login. Sent as Subsonic token auth (`md5(password + salt)`, fresh CSPRNG salt per request via `secrets`), never as the password itself. |
| `controllers` | Optional. One entry per client you want to control. Kodi controllers with `user`/`password` credentials require verified `https://` for any non-loopback address (plain `http://` is permitted only for loopback). Unauthenticated Kodi controllers permit plain `http://` only on loopback, RFC 1918, or IPv6 ULA (never link-local or CGNAT). Plain-HTTP and private-IP controllers are never probed or commanded while on the `public` endpoint, and `control.py` verifies live LAN reachability before sending credentials. |

### Controllers

`player` must match the player name Navidrome reports, which you can read
straight off the API:

```bash
./backend.sh | python3 -m json.tool | grep player
```

Each entry's normalized `player` name must be unique. If multiple controllers
normalize to the same `player` name, both `poll.py` and `control.py` fail
closed for that player (refusing to probe or send commands) so a transport
action can never hit a different device from the one shown.

Only `"type": "kodi"` is implemented. Kodi needs *Settings → Services → Control →
Allow remote control via HTTP* turned on, and the username/password you set
there go in `user`/`password`. Liveness checks and transport controls only
target an active Kodi `audio` player, so non-audio playback (such as video or
pictures) never confirms a stale music session and is never interrupted by
music controls.

### Clients that only report at track start

Some Subsonic clients — `play:Sub` on iOS is one — send a single now-playing
report when a track begins, and nothing afterwards. No pause, no resume, no stop.

Navidrome extrapolates position from that one report, caps it at the track
duration, and then deletes the entry. The practical consequences:

- The row disappears when the track *would* have ended, whether or not it did.
- **Resuming a paused track will not bring the row back.** The client never tells
  the server, so the server cannot tell this widget. Skipping to the next track
  does work, because a new track triggers that one report.
- While paused, the row keeps reading as playing with a moving progress bar,
  until it reaches the end.

None of this is fixable from the plugin — the information never leaves the
phone. A client that re-reports periodically behaves correctly, as does Kodi,
which is asked directly on every poll.

**Most Subsonic clients cannot be controlled at all.** Subsonic is a streaming
protocol with no transport endpoints — the server does not own playback, so
there is nothing to send a pause to. Phone and tablet apps generally expose no
remote API. For those sessions the widget shows everything and disables the
buttons with the reason.

## Using it

| | |
|---|---|
| Bar | Vinyl icon while something is playing, dimmed when paused, hidden when idle |
| Bar badge | Count, when more than one device is playing |
| Bar, red `!` | Dimmed icon and a red badge: something has been wrong for 45s straight, and the popup names it |
| Click | Show every active session |
| Click the title | Open that album in Navidrome in your browser |
| ♥ | Add to / remove from favourites. Works even for sessions you cannot control. |
| ⏮ ⏸ ⏭ ⏹ | Previous / play-pause / next / stop, for controllable sessions |
| `Space` in popup | Play-pause the first controllable session |
| Middle-click | Refresh now |
| `r` in popup | Refresh now |
| `Esc` | Close |

A failure is silent until it has lasted 45 seconds. Inside that window the poll
retries every 5s — or 20s on the public path, matching its backed-off interval —
and the widget keeps showing the last known session, unmarked; only the hover
tooltip flags it as stale. If it has nothing yet — the usual case at boot, since
the bar starts before WiFi associates — it shows nothing at all. Only 45s of
*continuous* failure earns the red `!`, marks the popup itself last-known, and
one good poll clears it.

## Security

- **Credentials and HTTPS.** Every Subsonic request carries your user name, a
  fresh CSPRNG salt (`secrets.token_hex`) and `md5(password + salt)` in its
  query string. Over plain HTTP those can be read in transit and guessed
  offline, so `public_url` and every non-loopback `url` must use verified
  `https://`. Plain `http://` for Subsonic `url` is restricted strictly to
  loopback (`127.0.0.0/8`, `::1`). Kodi controllers configured with `user` or
  `password` credentials likewise require verified `https://` for any
  non-loopback address (plain `http://` is restricted strictly to loopback so
  HTTP Basic credentials are never sent over cleartext LAN links); unauthenticated
  Kodi controllers restrict plain `http://` to loopback, RFC 1918, or IPv6 ULA
  (never link-local or CGNAT). Plain-HTTP and private-IP Kodi controllers are
  neither probed (`poll.py`) nor commanded (`control.py`) while on the `public`
  endpoint, and `control.py` verifies the active LAN Subsonic endpoint before
  issuing controller requests (so a stale UI row after a network change cannot
  reach a reused private address). DNS is resolved once under a wall-clock
  deadline, every resolved address and the connected peer must satisfy the
  boundary before any data is sent, ambient HTTP/HTTPS proxies are disabled
  and refused, and redirects are followed only on the exact same origin
  (scheme, host, and port).
- **Bounded reads, deadlines, and watchdogs.** API answers and Kodi JSON-RPC
  replies are capped at 1 MiB, cover art at 2 MiB, and sessions at 20 (with
  control characters stripped and strings capped at 200 chars). Intermediate
  redirect bodies are closed immediately without reading (capped at 5 hops).
  Each backend command shares a single end-to-end wall-clock deadline across
  DNS resolution, TCP connect, non-blocking TLS handshake, redirects, headers,
  and body reads, wrapped by `timeout -k 2` in `backend.sh` and process
  watchdogs in `NavidromeService.qml`.
- **Sanitized async cover art & safe state storage.** `poll.py` never does
  cover-art network I/O; missing covers are fetched asynchronously by
  `backend.sh cover <coverId>` (`cover.py`) with a 5-minute negative-cache
  cooldown. Images (PNG, JPEG, WebP, GIF) are structurally validated (≤ 2048 px
  per side, ≤ 4,194,304 pixels, non-animated, exact EOF, PNG CRC + bounded IDAT
  decompression), stripped of all ancillary/EXIF/XMP/ICC/comment metadata,
  stored under SHA-256 hashed `<hash>.<ext>` names inside `0o700` symlink-safe
  directories using `0o600` `O_CREAT|O_EXCL|O_NOFOLLOW` atomic writes, and
  re-validated on read. `Panel.qml` gates `Image.source` on strict local
  `file:///.../<32-hex>.<ext>` URIs, sets both `sourceSize.width` and
  `sourceSize.height`, and gates `Qt.openUrlExternally` on `https?://`.
- **Plain text only.** Titles, artists, albums, player names and error text come
  from a server or client, so every `Text` element sets
  `textFormat: Text.PlainText`; nothing is ever interpreted as markup.

Tests: `python3 network-safety.test.py`, `bash plain-text.test.sh`,
`node Readiness.test.js`.

## Two endpoints, and why the order matters

At a 5s poll this widget makes **17,280 requests a day**. Sent through a public
edge running a rate limiter or an IP-ban daemon, that is a steady drum on your
own defences, and tripping them bans you from your own server. So the LAN
address is always tried first, and `public_url` is a fallback rather than an
equal option. On the public path the poll backs off to 20s — and so does the
retry, so a failing public endpoint is retried every 20s rather than every 5s.
Answering a rate limit by quadrupling the request rate is how a temporary block
turns into a ban.

The choice is remembered in `~/.local/state/omarchy-navidrome/endpoint.json`,
because the backend runs as a fresh process on every poll and would otherwise
pay a LAN timeout on every single poll while you are away. After a fallback it
stays on the public endpoint for 10 minutes, then re-probes the LAN — so walking
back in the front door restores the fast path on its own.

Bad credentials are never failed over to the public endpoint. Retrying a wrong
password against your own public edge is a good way to get banned by it.

## Dependencies

| | |
|---|---|
| Navidrome | Developed against **0.63.2**. Needs `positionMs`/`state` in `getNowPlaying`, which Navidrome adds beyond stock Subsonic. |
| `bash`, `python3` | Standard library only — nothing to `pip install`. |
| Kodi | Optional, only for control. JSON-RPC tested against **13.10**. |

The bar icon is an SVG, needing `qt6-svg` — already a hard dependency of
`quickshell`.

## Removing it

```bash
omarchy plugin remove ky.navidrome-remote
rm -rf ~/.config/omarchy-navidrome ~/.local/state/omarchy-navidrome
```

The plugin only ever writes inside `~/.local/state/omarchy-navidrome/`. It reads
its config and never edits it.

## Debugging

`backend.sh` is the whole network surface, so it can be run over SSH:

```bash
./backend.sh                                  # every active session, as JSON
./backend.sh control KodiNavidrome playpause  # play/pause
./backend.sh control KodiNavidrome next
./backend.sh control KodiNavidrome previous
./backend.sh control KodiNavidrome stop
./backend.sh star <songId>                    # favourite a track
./backend.sh unstar <songId>
./backend.sh cover <coverId>                  # fetch & sanitize cover art
```

Failures are distinct on purpose — `not configured`, `unreachable`,
`auth failed`, `no controller configured for X`, `controller unreachable` —
because a dead server and a quiet one must never look the same.

State lives in `~/.local/state/omarchy-navidrome/`:

- `endpoint.json` — which endpoint last worked. Delete to force a LAN re-probe.
- `covers/` — cover art cache, capped at 100 files, oldest evicted first.
- `starred.json` — per-track favourite state, 30s TTL. Safe to delete; it refills.

## Design

See [DESIGN.md](DESIGN.md) for why display is universal but control is not, how
the endpoint fallback works, and how "no remote API" is told apart from
"unreachable from here".

## Icon

`navidrome.svg` is from [dashboard-icons](https://github.com/homarr-labs/dashboard-icons)
(Apache-2.0 — see `LICENSE-APACHE-2.0`). Plugin code is MIT — see `LICENSE`.

## Preview image

`preview.png` uses Hokusai's *The Great Wave off Kanagawa* (1831) as cover art
and Rimsky-Korsakov's *Scheherazade* Op. 35 (1888) as the track — both public
domain. No studio artwork is reproduced anywhere in this repository.

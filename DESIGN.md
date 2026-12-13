# ky.navidrome-remote — design

Shows active Navidrome **Sessions** from *any* **Player** — Kodi, a phone, a
tablet, cliamp — and controls playback where a **Controller** is configured.

Verified against Navidrome **0.63.2** and Kodi JSON-RPC **13.10** on 2026-08-11.

Canonical domain vocabulary lives in [GLOSSARY.md](./GLOSSARY.md). Hard-to-reverse
architectural trade-offs are recorded as ADRs:

- [ADR 0001 — Stateless Python backend and sanitized cover cache](./docs/adr/0001-stateless-python-backend-and-sanitized-cover-cache.md)
- [ADR 0002 — Universal Navidrome display vs direct Controller liveness and transport](./docs/adr/0002-direct-controller-liveness-and-transport-split.md)
- [ADR 0003 — LAN-first sticky failover and Controller network guard](./docs/adr/0003-lan-first-sticky-failover-and-controller-network-guard.md)

## The split that defines this plugin

**Display is universal. Control is not.**

Subsonic reports active **Sessions** across every **Player** but exposes no
transport endpoints, so playback control and liveness checks talk directly to a
configured **Controller** (currently Kodi JSON-RPC). Sessions without a
**Controller** still appear with live progress and server-side **Star** support,
with transport buttons disabled and an explicit reason shown (see
[ADR 0002](./docs/adr/0002-direct-controller-liveness-and-transport-split.md)).

## What Navidrome gives us

Navidrome's `getNowPlaying` carries fields beyond stock Subsonic:

```json
{"username":"you","playerName":"KodiNavidrome","title":"Scheherazade",
 "artist":"Rimsky-Korsakov","album":"Scheherazade","duration":727,
 "positionMs":76565,"state":"playing","coverArt":"mf-A2go1...","id":"A2go1..."}
```

`positionMs` advances in real time and `state` reports `playing`/`paused`, so a
live progress bar works for **every** **Player**, not just controllable ones.
`playerName` maps a **Session** to at most one **Controller**.

Auth is Subsonic token auth: a fresh random salt per request and
`md5(password + salt)`, so the password itself never crosses the wire.

## Endpoint routing and security boundaries

```json
{
  "url": "https://navidrome.lan:4533",
  "public_url": "https://navidrome.example.com",
  "user": "...",
  "password": "...",
  "controllers": [
    { "player": "KodiNavidrome", "type": "kodi",
      "url": "https://kodi.lan:8443", "user": "...", "password": "..." }
  ]
}
```

Polls always try the **LAN Endpoint** (`url`) first and fall back to the
**Public Endpoint** (`public_url`) only on failure, backing off both steady
polls and retries to 20s and holding a 10-minute **Public Sticky Window** in
`~/.local/state/omarchy-navidrome/endpoint.json` before re-probing LAN (see
[ADR 0001](./docs/adr/0001-stateless-python-backend-and-sanitized-cover-cache.md)
and [ADR 0003](./docs/adr/0003-lan-first-sticky-failover-and-controller-network-guard.md)
for the rationale).

- **Transport security:** `public_url`, non-loopback `url`, and non-loopback
  credentialed Kodi **Controllers** require verified HTTPS; plain HTTP is
  limited to loopback for credentials and to loopback / RFC 1918 / IPv6 ULA for
  unauthenticated Kodi **Controllers**.
- **LAN-only controller guard:** Plain-HTTP and private-IP **Controllers** are
  never probed or commanded while on the **Public Endpoint**, and `control.py`
  verifies live **LAN Endpoint** reachability via `ping` before issuing
  commands.
- **No auth failover:** Bad credentials never fail over to the **Public Endpoint**.

## Controllability, and telling apart two different failures

A **Session** is controllable only when its **Player** matches one unique
configured **Controller**. "No controller" and "controller unreachable" get
distinct messages:

| Situation | Buttons | Message |
|-----------|---------|---------|
| **Player** matches a unique **Controller**, **LAN Endpoint** in use | enabled | — |
| **Player** has no **Controller** (phone, tablet) | disabled | "No remote control for `<player>`" |
| **Player** has a LAN-only **Controller**, **Public Endpoint** in use | disabled | "`<player>` is LAN-only — not reachable from here" |
| Multiple **Controllers** share the normalized **Player** name | disabled | "Multiple controllers configured for `<player>` — player names must be unique" |

The third row is inferred from the active endpoint rather than probed. Both
`poll.py` and `control.py` resolve controllers through `subsonic.controller_map()`
/ `subsonic.find_controller()` and fail closed on duplicate normalized **Player**
names.

## Cover art

`poll.py` never performs cover-art network I/O. It checks only the local cache
(`~/.local/state/omarchy-navidrome/covers/`) and emits `cover` (a `file:///...`
URI if already cached) alongside `cover_id`. Missing covers are fetched
asynchronously by `backend.sh cover <coverId>` (`cover.py`) with a 15s watchdog
and a 5-minute negative-cache cooldown (see
[ADR 0001](./docs/adr/0001-stateless-python-backend-and-sanitized-cover-cache.md)).

Each downloaded cover is capped at 2 MiB, structurally validated (PNG, JPEG,
WebP, or GIF; ≤ 2048 px per dimension and ≤ 4,194,304 pixels; non-animated;
exact EOF; PNG CRCs and bounded IDAT decompression), stripped of all metadata
and ancillary chunks, and saved atomically under a SHA-256 `<hash>.<ext>` name
(0o600 files inside a 0o700 symlink-safe directory). Cached files are
re-validated on read, and the cache is pruned oldest-first at 100 files / 32 MiB.

## Bar states

| State | Bar shows |
|-------|-----------|
| Nothing playing anywhere | hidden |
| One session playing | vinyl icon |
| One session paused | vinyl icon, dimmed |
| More than one session | vinyl icon + count badge |
| Failing < 45s, nothing known yet | hidden — the boot case, before the first poll lands |
| Failing < 45s, **Sessions** known | unchanged: **Stale Snapshot**, unmarked — only the hover tooltip flags it as stale |
| Transient failure ≥ 45s (`unreachable`, `timed out`), or immediate **Fault** (`not configured`, `bad config`, policy error, `auth failed`) | dimmed icon + red `!` |

A **Fault** keeps its width instead of collapsing, so "broken" and "nothing playing"
never look the same. The **Grace Window** hides only when there is nothing to
show — once **Sessions** are known, the widget keeps showing its **Stale Snapshot**
rather than blinking out of the bar mid-song.

## The Grace Window

The bar starts about ten seconds before WiFi associates, so the first poll of
every boot fails. Rendering that is a lie with a red badge on it.

`Readiness.qml` (logic in `Readiness.js`, tested with `node Readiness.test.js`)
holds the rule, and it is uniform — there is no startup special case. **A
transient failure is silent until it has lasted 45 seconds of continuous
failing**, while non-transient errors (`not configured`, `bad config`,
security-policy refusals, and `auth failed`) set `permanent: true` in the
backend JSON and trigger an immediate **Fault**. Inside the **Grace Window**,
polls retry at 5s (20s on the **Public Endpoint**, as above), and one success
anywhere in that window resets the clock. So a boot is quiet, a blip is quiet,
and a genuinely dead server still speaks up within a minute or so.

That 45s is real elapsed time, accumulated one poll at a time with each interval
sanity-checked against the delay actually scheduled. It has to be:
`systemd-timesyncd` makes its first correction inside this very window, and a
suspend moves the clock by hours. A step in either direction is credited as one
scheduled interval, so it can neither manufacture a fault nor hide one.

## Popup

Every active session is listed — you may genuinely have Kodi and a phone going
at once — each with cover art, title/artist/album, a live progress bar, and its
own transport row.

Position comes from `positionMs` plus a 1 Hz local tick between polls, so the
bar creeps rather than jumping every 5s. The poll stays authoritative and resets
the tick, so drift cannot accumulate past one interval.

## Knowing when playback has actually stopped

`getNowPlaying` is a registry of recently **reported** playback, and Navidrome
**extrapolates** position from the last report plus elapsed time. Stop a
**Player** and the entry keeps reading `state: playing` with a position that
climbs on forever, until it ages out. Observed directly: Kodi returning
`Player.GetActivePlayers: []` while Navidrome still reported
`state='playing', minutesAgo=4` with `positionMs` advancing 265411 → 271421 over
six seconds.

The server does not know playback ended. Only the **Controller** does. So each
poll asks the **Controller** (see
[ADR 0002](./docs/adr/0002-direct-controller-liveness-and-transport-split.md)):

| **Controller** answer | **Session** |
|-----------------------|-------------|
| `Player.GetActivePlayers` includes an `audio` player | **Confirmed Session**, shown |
| no active `audio` player (empty, or only video/picture) | dropped — music playback has stopped |
| unreachable (Kodi off, network blip) | **Extrapolated Session**, see below |

Unreachable must not be read as "stopped", or a momentary blip would make a live
**Session** vanish from the bar. For unreachable **Controllers** — and for
**Players** with no **Controller** at all, like a phone — the fallback is the
one thing the server data can still prove: a position extrapolated more than 15s
past the end of the track is a leftover entry, not playback.

The liveness check costs one extra JSON-RPC per poll per controllable **Session**,
on a 2s timeout so a sleeping Kodi cannot stall the widget. Measured poll time
with the check in place: 0.23s.

### The uncontrollable case is weaker, and that is genuinely not fixable here

A phone has no API to ask. What Navidrome actually does, observed over a 5-minute
capture of a `play:Sub` **Session** on iOS:

```
 108s  state='playing'  minutesAgo=3  pos=189967  dur=192
 111s  state='playing'  minutesAgo=3  pos=192200  dur=192   <- capped at duration
 117s  (no entries)                                          <- server deletes it
 178s  state='playing'  minutesAgo=0  pos=2107    dur=248   <- next track: fresh report
```

Two behaviours combine badly:

1. **The Player reports once, at track start.** `minutesAgo` climbed 1 → 3 and
   never reset. Pause and resume were never reported at all — `state` stayed
   `playing` throughout.
2. **Navidrome caps the extrapolated position at the track duration, then
   removes the entry.** The disappearance is the server's doing, not this
   plugin's.

So **resuming a paused track cannot bring the widget back**: once the entry is
gone, the fact that playback resumed exists only on the phone. The **Player**
never tells the server, so the server cannot tell the widget. Skipping to the
next track works only because a new track triggers the **Player**'s one report.

The `position > duration + 15s` fallback therefore almost never fires against
Navidrome, which caps position at exactly the duration. It is retained as a
guard for servers that extrapolate without capping, not as the mechanism that
makes this work (see
[ADR 0002](./docs/adr/0002-direct-controller-liveness-and-transport-split.md)
for why rising `minutesAgo` is never treated as "stopped").

### What `minutesAgo` is not

It looks like the age of the last **Player** report. It is not — it is the age
of the *entry*, a plain minute counter from when Navidrome created it.

Measured over 81 samples across four minutes, it went `0 → 1 → 2 → 3 → 4`,
incrementing every 60s and never once resetting — including straight through a
resume where `positionMs` dropped from 84403 to 1900. Early on it appears to
track `floor(positionMs / 60000)`, but that is coincidence: these **Players**
report at track start, so entry age and playback position advance together until
something disturbs one of them.

There is no field in this API that separates an extrapolated position from a
measured one. So a **Confirmed Session** (`confirmed: true`) means one thing
only: its **Controller** was asked and confirmed an active audio player. Any
other session is an **Extrapolated Session**, and its row explains why the
displayed state may be stale rather than only why its buttons are disabled.

### Player behaviour differs, and it is worth knowing which you have

| | `play:Sub` (iOS) | Amperfy (iOS) | Kodi |
|---|---|---|---|
| Reports at track start | yes | yes | yes |
| Re-reports mid-track | no | no | n/a — asked directly |
| Reports on resume | **no** | **yes** | n/a |
| Pause visible to the server | no | no | yes |

The resume column is the one that bites: with `play:Sub`, once the entry is gone
it cannot come back until you skip to another track. Amperfy re-reports on
resume, though it does so with the position reset near zero, so the elapsed time
reads from the start of the track rather than from where you resumed.

## Opening the track in Navidrome

Clicking the title opens the album that contains it. Navidrome's web UI is
react-admin behind hash routing and has no per-song page, so the album view is
the closest thing to "show me this track":

```
<public_url or url>/app/#/album/<albumId>/show
```

The link is built against `public_url` when set, even while polling over the
LAN. A LAN link would simply fail to load from anywhere else, and a link is far
more likely than a poll to be followed from outside the house.

## Starring

The **Star** button toggles a track's **Star** via Subsonic `star`/`unstar` —
the same flag Navidrome's own web UI shows and `getStarred2` reports, so a
starred track appears everywhere else. It is deliberately *not* the "Favourites
playlist" approach used by the cliamp hook: two divergent notions of starred
tracks is worse than one.

**The Star button is enabled even for Sessions without a Controller.** A
**Star** is server-side library metadata, not playback, so a track playing on a
phone can be starred even though nothing can pause it.

### Knowing whether a track is already starred

`getNowPlaying` does not report starred state, so it takes a second call.
Subsonic omits the `starred` key entirely unless the item *is* starred — its
presence is the flag and its value is the timestamp, verified against a
known-starred track.

Calling `getSong` on every poll would double the widget's request rate for one
boolean, so results are cached per song id with a 30s TTL: fresh enough to
notice a track starred from the web UI, cheap enough to be a rounding error.
`star.py` writes the new value into that cache immediately, so the **Star**
button flips on the next poll rather than waiting out a staleness window it just
invalidated.

If the `getSong` lookup fails, the last known value is kept rather than
defaulting to unstarred — an unstarred button that silently unstars on click is
worse than one that briefly reads stale.

## Control actions

`backend.sh control <player> <action>` with `playpause`, `next`, `previous`, or
`stop`. Before touching a plain-HTTP or private-IP controller, `control.py`
enforces the same public-endpoint guard as `poll.py` and confirms live LAN
endpoint reachability via `ping` (while `Panel.qml` also disables transport
controls when the last poll is stale). For a Kodi controller that queries
`Player.GetActivePlayers` for an active `type: "audio"` player id (never falling
back to video or picture players), then sends the matching JSON-RPC call.

The row shows the action in flight and surfaces failures inline rather than
optimistically redrawing — the poll is what confirms the new state.

## Out of scope

- Browsing or queueing music. cliamp already does that, and does it better.
- Local MPRIS playback. That is `omarchy.media`.
- Library management and scans.

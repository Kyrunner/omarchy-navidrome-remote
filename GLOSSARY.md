# Navidrome Remote

Monitors active Navidrome **Sessions** from the Omarchy desktop bar across any **Player**, with transport controls where a **Controller** is configured.

## Language

### Playback & Control

**Session**:
An active now-playing entry reported by Navidrome for a specific **Player**, carrying track metadata, playback progress, and **Star** state.
_Avoid_: Stream, track row, entry

**Player**:
A named playback app reported by Navidrome (such as `KodiNavidrome` or `play:Sub`) that uniquely maps a **Session** to at most one **Controller**.
_Avoid_: Client, device, app

**Controller**:
A configured playback-control integration bound to a single unique **Player** (currently Kodi) that can verify live audio playback and execute transport commands.
_Avoid_: Remote, adapter, playback client, device

**Confirmed Session**:
A **Session** whose **Controller** directly verified an active audio player during the latest poll.
_Avoid_: Verified session, live session

**Extrapolated Session**:
A **Session** whose progress and play state rely solely on Navidrome's server-side timer because the **Player** has no **Controller** or its **Controller** could not be reached.
_Avoid_: Unconfirmed session, guessed session

**Star**:
A track's server-side Subsonic star flag shared across Navidrome interfaces, distinct from playlists and available even when a **Session** has no **Controller**.
_Avoid_: Favourite, heart, playlist favourite

### Routing & Connectivity

**LAN Endpoint**:
The primary local Navidrome server address tried first so routine polling stays off the public edge.
_Avoid_: Local URL, primary server

**Public Endpoint**:
The external HTTPS fallback Navidrome address used when the **LAN Endpoint** is unreachable, running at a reduced poll rate and disabling LAN-only **Controllers**.
_Avoid_: Remote endpoint, fallback URL

**Public Sticky Window**:
The temporary period after failing over during which polls stay on the **Public Endpoint** before re-probing the **LAN Endpoint**.
_Avoid_: Fallback cache, sticky timeout

### Health & Failures

**Grace Window**:
The consecutive-failure period during which transient poll failures stay silent so startup and brief network blips do not alarm the bar.
_Avoid_: Startup grace, retry delay

**Stale Snapshot**:
The last known set of **Sessions** kept visible during a failing poll while transport controls are disabled, preventing a transient blip from hiding active music.
_Avoid_: Cached sessions, stale mode

**Fault**:
A surfaced bar error state triggered after the **Grace Window** expires or immediately on a non-transient configuration, security policy, or credential error.
_Avoid_: Poll error, alert

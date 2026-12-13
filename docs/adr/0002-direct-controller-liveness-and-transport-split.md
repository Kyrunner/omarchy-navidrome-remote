# Split universal Navidrome display from direct Controller liveness and transport

Display is driven universally by Navidrome's `getNowPlaying` feed across every **Player**, while liveness confirmation and transport commands (`playpause`, `next`, `previous`, `stop`) talk directly to a configured **Controller** (currently Kodi JSON-RPC). Subsonic has no transport endpoints because the server does not own playback, and Navidrome extrapolates stale entries indefinitely without reporting when playback stopped, so only a direct **Controller** query can distinguish a **Confirmed Session** from an **Extrapolated Session**.

## Considered Options

- **Navidrome-only polling (no direct Controller queries):** Avoids per-**Player** **Controller** configuration and extra LAN requests, but leaves no way to control playback and allows stopped sessions to linger until Navidrome ages them out.
- **Infer "stopped" from rising `minutesAgo`:** Rejected because `minutesAgo` is entry age rather than report freshness (measured over multi-minute captures without resetting on resume), and track-start-only **Players** like `play:Sub` would falsely vanish while music is still playing.

## Consequences

- Each **Controller** must bind to a unique normalized **Player** name; duplicate names fail closed in both polling and control so a command can never target a different **Player** than the one displayed.
- Kodi liveness and transport checks target only an active `audio` player so non-audio playback (video or pictures) never confirms a stale music **Session** or gets interrupted by music buttons.
- When a **Controller** is temporarily unreachable during a poll, the **Session** stays visible as an **Extrapolated Session** rather than vanishing on a network blip; when a **Player** has no **Controller**, buttons are disabled with an explicit explanation while server-side **Star** actions remain enabled.

# Prefer the LAN Endpoint with sticky public failover and strict Controller network guards

Polls always try the **LAN Endpoint** first and fall back to the **Public Endpoint** only when LAN fails, staying in a 10-minute **Public Sticky Window** with a backed-off 20-second poll and retry cadence before re-probing LAN. At a 5-second interval (17,280 requests/day), polling a rate-limited public edge continuously — or retrying faster when it fails — risks triggering automatic IP bans; equally, credentialed or private-address **Controllers** must never be probed or commanded while away from home on an untrusted overlapping RFC 1918 network.

## Considered Options

- **Poll the Public Endpoint everywhere:** Removes endpoint failover and `endpoint.json` persistence completely, but hammers public reverse-proxy rate limits and CrowdSec/WAF rules all day and cannot distinguish home LAN presence for LAN-only **Controllers**.
- **Re-probe the LAN Endpoint on every poll without stickiness:** Restores the fast path the instant you arrive home, but pays a 2.5-second LAN timeout penalty on every single poll while away.

## Consequences

- Bad credentials (`AuthError`) never trigger failover to the **Public Endpoint**, preventing a misconfigured password from tripping public rate-limit bans.
- Non-loopback Subsonic endpoints and non-loopback credentialed Kodi **Controllers** require verified HTTPS; plain HTTP is restricted strictly to loopback for credentials and to loopback/RFC 1918/ULA for unauthenticated Kodi **Controllers**.
- Plain-HTTP and private-IP **Controllers** are never probed or commanded while on the **Public Endpoint** (whether on initial fallback, in a **Public Sticky Window**, or in a public-only configuration), and transport commands verify live **LAN Endpoint** reachability before sending requests so a **Stale Snapshot** after a network switch cannot leak credentials to a reused private IP.

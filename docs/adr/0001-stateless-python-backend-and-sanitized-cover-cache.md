# Use a stateless out-of-process Python backend and sanitized cover cache

All Subsonic requests, **Controller** calls, credential handling, and cover-art downloads run in short-lived standard-library Python scripts invoked through `backend.sh` rather than inside QML or a long-lived background daemon. Keeping networking out of QML prevents credentials from entering the shell process, avoids Qt Quick (`QQuickPixmapReader`) buffering unbounded HTTP image payloads in shell RAM, enforces strict per-command timeouts and image sanitization, and lets the entire network surface be tested over SSH without launching the bar.

## Considered Options

- **In-process QML networking (`XMLHttpRequest` + remote `Image.source`):** Eliminates process-spawn overhead and on-disk state files, but exposes Subsonic credentials to QML, buffers remote cover art directly in shell RAM, and cannot satisfy the marketplace security bar for DNS/TLS deadlines, redirect restrictions, or pure-Python image sanitization.
- **Long-lived local daemon:** Keeps endpoint selection and caches in memory without writing `endpoint.json` or `starred.json` to disk, but introduces daemon lifecycle, crash-recovery, and IPC supervision complexity for a simple bar widget.

## Consequences

- Cross-poll state (**Public Sticky Window** in `endpoint.json`, **Star** TTL cache in `starred.json`, and the LRU-capped `covers/` directory) must be persisted safely on disk inside `0o700` symlink-safe directories using `0o600` atomic writes.
- Cover art is fetched asynchronously outside the poll hot path and passed to QML strictly as validated local `file:///` cache URIs after stripping metadata and verifying dimensions and structure.
- Every backend invocation carries both an internal wall-clock deadline and an external `timeout` + QML watchdog cap so a stalled host can never wedge the bar.

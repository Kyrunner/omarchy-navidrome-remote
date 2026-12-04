#!/usr/bin/env python3
"""Shared Subsonic plumbing: config, endpoint selection, authenticated calls.

Imported by poll.py, star.py, cover.py, and control.py. control.py talks to a
media client over that client's own protocol, reusing the shared config,
endpoint-selection, URL, and socket hardening primitives from here.
"""

import hashlib
import http.client
import io
import ipaddress
import json
import math
import os
import secrets
import select
import socket
import ssl
import stat
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

CONFIG = os.environ.get("OMARCHY_NAVIDROME_CONFIG") or os.path.expanduser(
    "~/.config/omarchy-navidrome/config.json"
)
STATE_DIR = os.path.join(
    os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state"),
    "omarchy-navidrome",
)
ENDPOINT_FILE = os.path.join(STATE_DIR, "endpoint.json")

# Long enough that moving around the house does not thrash the endpoint choice,
# short enough that coming home restores the fast path without intervention.
PUBLIC_STICKY_SEC = 600
LAN_TIMEOUT = 2.5
PUBLIC_TIMEOUT = 10.0

# Hard ceilings on what is read from the network or disk. The server is not
# trusted to be honest about size: a response is read at most one byte past its
# cap and thrown away whole if it is larger, before anything is parsed or saved.
MAX_JSON_BYTES = 1024 * 1024        # a now-playing list or one song is a few KB
MAX_CONFIG_BYTES = 256 * 1024       # local config.json ceiling
MAX_COVER_BYTES = 2 * 1024 * 1024   # one 300 px cover is typically well under 200 KB
MAX_STRING_LEN = 200
STARRED_CACHE_MAX = 500


class TooLarge(Exception):
    """A response went past its byte cap."""


class AuthError(Exception):
    """Bad credentials. Deliberately never triggers endpoint failover: retrying a
    wrong password against a public edge is how you get banned by your own
    rate limiter."""


class EndpointRefused(ValueError):
    """The endpoint may not receive credentials (e.g. plain HTTP to a disallowed
    address, proxy attempt, or invalid URL). Inherits from ValueError so config
    validation callers catch it, and NOT from OSError so urllib's do_open does
    not wrap it as URLError."""


def clean_str(val, max_len=MAX_STRING_LEN):
    """Return a control-char-free, length-capped string."""
    if not isinstance(val, str):
        return ""
    cleaned = "".join(
        c for c in val if ord(c) >= 0x20 and not (0x7F <= ord(c) <= 0x9F)
    ).strip()
    return cleaned[:max_len]


def safe_int(val, default=0, min_val=0, max_val=86400 * 1000):
    """Parse an integer defensively, rejecting booleans and out-of-range values."""
    if isinstance(val, bool) or val is None:
        return default
    try:
        if isinstance(val, float) and not math.isfinite(val):
            return default
        n = int(val)
    except (TypeError, ValueError):
        return default
    if n < min_val:
        return min_val
    if n > max_val:
        return max_val
    return n


def _check_ancestors(path):
    """Verify ancestor directories above `path` are not unsafe writable dirs.

    Allows root-owned sticky directories (e.g. /tmp), root-owned read-only
    system directories, and user-owned directories (including Ubuntu UPG
    0o775 where group == user's primary GID). Rejects non-sticky world-writable
    directories and foreign-owned writable directories.
    """
    uid = os.getuid()
    gid = os.getgid()
    cur = os.path.dirname(os.path.abspath(path))
    seen = set()
    while cur and cur not in seen:
        seen.add(cur)
        try:
            st = os.lstat(cur)
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode):
            if st.st_uid == uid:
                return False
            # Resolve root-owned system symlinks once to inspect target dir;
            # managed leaves themselves are always checked with O_NOFOLLOW.
            try:
                st = os.stat(cur)
            except OSError:
                return False
        if not stat.S_ISDIR(st.st_mode):
            return False
        sticky = bool(st.st_mode & stat.S_ISVTX)
        world_w = bool(st.st_mode & stat.S_IWOTH)
        group_w = bool(st.st_mode & stat.S_IWGRP)
        if world_w and not sticky:
            return False
        if group_w and not sticky:
            if not (st.st_uid == uid and st.st_gid == gid):
                return False
        if st.st_uid not in (0, uid):
            return False
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return True


def verify_safe_dir(path, create=False, mode=0o700):
    """Open `path` as a verified, symlink-free, owner-only directory fd.

    Returns an open directory file descriptor (caller must close) or None.
    When `create` is True, missing directories are created with `mode` (0o700).
    """
    abs_path = os.path.abspath(path)
    if create:
        # Walk up to find the nearest existing ancestor, then create each
        # missing segment with 0o700.
        missing = []
        probe = abs_path
        while probe and not os.path.lexists(probe):
            missing.append(probe)
            parent = os.path.dirname(probe)
            if parent == probe:
                break
            probe = parent
        if not _check_ancestors(os.path.join(probe, "_") if probe else abs_path):
            return None
        for seg in reversed(missing):
            try:
                os.mkdir(seg, mode)
            except FileExistsError:
                pass
            except OSError:
                return None

    if not _check_ancestors(abs_path):
        return None

    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        dir_fd = os.open(abs_path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(dir_fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
            os.close(dir_fd)
            return None
        if st.st_mode & 0o077:
            if create:
                try:
                    os.fchmod(dir_fd, mode)
                    st = os.fstat(dir_fd)
                except OSError:
                    os.close(dir_fd)
                    return None
            if st.st_mode & 0o022:
                os.close(dir_fd)
                return None
        return dir_fd
    except OSError:
        os.close(dir_fd)
        return None


def ensure_safe_dir(path, mode=0o700):
    """Create (if needed) and verify `path` as a 0o700 symlink-free directory."""
    fd = verify_safe_dir(path, create=True, mode=mode)
    if fd is None:
        return False
    os.close(fd)
    return True


def read_safe_file(path, max_bytes=MAX_JSON_BYTES, follow_symlinks=False):
    """Read a regular file safely with O_NONBLOCK, S_ISREG, uid, and size cap.

    Raises FileNotFoundError if the file does not exist. Returns None on policy
    or size rejection.
    """
    abs_path = os.path.abspath(path)
    parent = os.path.dirname(abs_path)
    name = os.path.basename(abs_path)
    if not name or name in (".", "..") or "/" in name:
        return None

    open_flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    if not follow_symlinks:
        open_flags |= getattr(os, "O_NOFOLLOW", 0)

    dir_fd = None
    fd = None
    try:
        if not follow_symlinks:
            dir_fd = verify_safe_dir(parent, create=False)
            if dir_fd is None:
                if not os.path.lexists(abs_path):
                    raise FileNotFoundError(abs_path)
                return None
            fd = os.open(name, open_flags, dir_fd=dir_fd)
        else:
            fd = os.open(abs_path, open_flags)

        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if not follow_symlinks and st.st_uid != os.getuid():
            return None
        if st.st_size > max_bytes:
            return None

        chunks = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(fd, min(65536, (max_bytes + 1) - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            return None
        return b"".join(chunks)
    except FileNotFoundError:
        raise
    except OSError:
        return None
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if dir_fd is not None:
            try:
                os.close(dir_fd)
            except OSError:
                pass


def atomic_write_bytes(path, data):
    """Write `data` atomically via O_CREAT|O_EXCL|O_NOFOLLOW 0o600 temp file +
    fsync + dir_fd-anchored os.replace inside a verified 0o700 directory."""
    if not isinstance(data, (bytes, bytearray)):
        return False
    abs_path = os.path.abspath(path)
    parent = os.path.dirname(abs_path)
    name = os.path.basename(abs_path)
    if not name or name in (".", "..") or "/" in name:
        return False

    dir_fd = verify_safe_dir(parent, create=True, mode=0o700)
    if dir_fd is None:
        return False

    tmp_name = ".%s.%d.%s.tmp" % (name, os.getpid(), secrets.token_hex(6))
    fd = None
    created = False
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(tmp_name, flags, 0o600, dir_fd=dir_fd)
        created = True
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = None
        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        created = False
        try:
            os.fsync(dir_fd)
        except OSError:
            pass
        return True
    except OSError:
        return False
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if created:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        try:
            os.close(dir_fd)
        except OSError:
            pass


def load_json(path, default, max_bytes=MAX_JSON_BYTES, follow_symlinks=False):
    try:
        raw_bytes = read_safe_file(path, max_bytes=max_bytes, follow_symlinks=follow_symlinks)
        if raw_bytes is None:
            return default
        return json.loads(raw_bytes.decode("utf-8"))
    except Exception:
        return default


def save_json(path, data):
    try:
        payload = json.dumps(data, separators=(",", ":")).encode("utf-8")
        atomic_write_bytes(path, payload)
    except Exception:
        pass  # state is a convenience; losing it must never break a call


def trim_starred_cache(cache, max_entries=STARRED_CACHE_MAX):
    """Validate and cap the starred cache to at most `max_entries` valid entries."""
    if not isinstance(cache, dict):
        return {}
    cleaned = {}
    for k, v in cache.items():
        if not isinstance(k, str) or not k or not isinstance(v, dict):
            continue
        ts = v.get("ts", 0)
        if isinstance(ts, bool) or not isinstance(ts, (int, float)) or not math.isfinite(ts):
            ts = 0
        entry = {"starred": bool(v.get("starred")), "ts": float(ts)}
        fail_ts = v.get("fail_ts")
        if (
            fail_ts is not None
            and not isinstance(fail_ts, bool)
            and isinstance(fail_ts, (int, float))
            and math.isfinite(fail_ts)
        ):
            entry["fail_ts"] = float(fail_ts)
        cleaned[k[:MAX_STRING_LEN]] = entry
    if len(cleaned) > max_entries:
        newest = sorted(
            cleaned.items(),
            key=lambda kv: max(kv[1].get("ts", 0), kv[1].get("fail_ts", 0)),
            reverse=True,
        )
        cleaned = dict(newest[:max_entries])
    return cleaned


# Loopback only for plain-HTTP Subsonic credentials: never transmit tokens in
# clear over a LAN where overlapping RFC 1918 networks can intercept re-probes.
LOOPBACK_NETS = tuple(ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "::1/128",
))

# Loopback, RFC 1918, and IPv6 ULA for plain-HTTP Kodi LAN controllers only.
# Link-local (169.254.0.0/16, fe80::/10) and CGNAT (100.64.0.0/10) are excluded.
PRIVATE_NETS = tuple(ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "::1/128", "fc00::/7",
))

_HTTP_LOOPBACK_MSG = "url must be https unless it is a loopback address"
_HTTP_PRIVATE_MSG = "controller url must be https unless it is a private or loopback address"


def _parse_ip(addr):
    try:
        ip = ipaddress.ip_address(addr.split("%", 1)[0]) if isinstance(addr, str) else addr
    except ValueError:
        return None
    if getattr(ip, "ipv4_mapped", None) is not None:
        ip = ip.ipv4_mapped
    return ip


def is_loopback_ip(addr):
    """True when addr is a loopback IP (127.0.0.0/8, ::1, or ::ffff:127/104)."""
    ip = _parse_ip(addr)
    if ip is None:
        return False
    return any(ip.version == net.version and ip in net for net in LOOPBACK_NETS)


def is_private_ip(addr):
    """True when addr is loopback, RFC 1918, or IPv6 ULA (no link-local/CGNAT)."""
    ip = _parse_ip(addr)
    if ip is None:
        return False
    return any(ip.version == net.version and ip in net for net in PRIVATE_NETS)


def is_private_host(url):
    """True when the URL's host is a literal private or loopback IP address."""
    host = (urllib.parse.urlsplit(url if isinstance(url, str) else "").hostname or "").strip()
    if not host:
        return False
    return is_private_ip(host)


def is_http_url(url):
    """True when the URL uses the plain http:// scheme."""
    if not isinstance(url, str):
        return False
    return urllib.parse.urlsplit(url).scheme == "http"


def is_lan_only_controller(ctl):
    """True when a controller uses plain HTTP or a literal private/loopback IP.

    Such controllers must never receive probes or commands while on the public
    endpoint or without confirming that the LAN endpoint is currently active.
    """
    if not isinstance(ctl, dict):
        return True
    url = ctl.get("url", "")
    return is_http_url(url) or is_private_host(url)


def controller_map(cfg):
    """Index configured controllers by normalized player name.

    Returns (controllers, duplicates):
      - `controllers` maps each unique normalized player name to its config dict.
      - `duplicates` is the set of normalized player names that appear more
        than once in `cfg["controllers"]`.

    Duplicate normalized player names are excluded from `controllers` so
    `poll.py` and `control.py` fail closed identically instead of probing one
    device and commanding another.
    """
    raw = cfg.get("controllers") if isinstance(cfg, dict) else None
    controllers = {}
    duplicates = set()
    if isinstance(raw, list):
        for c in raw:
            if not isinstance(c, dict):
                continue
            pname = clean_str(c.get("player"), MAX_STRING_LEN)
            if not pname:
                continue
            if pname in duplicates:
                continue
            if pname in controllers:
                del controllers[pname]
                duplicates.add(pname)
            else:
                controllers[pname] = c
    return controllers, duplicates


def find_controller(cfg, player):
    """Resolve a single unambiguous controller for normalized `player`.

    Returns (controller_dict_or_None, error_message_or_None).
    """
    pname = clean_str(player, MAX_STRING_LEN)
    if not pname:
        return None, None
    controllers, duplicates = controller_map(cfg)
    if pname in duplicates:
        return (
            None,
            "multiple controllers configured for %s — player names must be unique" % pname,
        )
    return controllers.get(pname), None


def _default_port(scheme):
    return 443 if scheme == "https" else 80


def _effective_port(parts):
    port = parts.port
    if port is None:
        return _default_port(parts.scheme)
    if not (1 <= port <= 65535):
        raise ValueError("invalid port")
    return port


def check_url(url, key, lan_only=None, *, allow_http=None, allow_query=False):
    """Validate URL syntax, scheme, port, and plain-HTTP destination policy.

    allow_http:
      - "none":     strictly https:// only (public_url)
      - "loopback": https:// or plain http:// strictly to loopback (Subsonic url)
      - "private":  https:// or plain http:// to loopback / RFC 1918 / ULA (Kodi)

    Rejects control characters, whitespace, embedded userinfo, fragments,
    invalid ports, and (for base URLs) query strings. Hostnames on plain HTTP
    are never trusted by spelling: the socket connection enforces the IP
    boundary on every resolved address and on getpeername() before sending.
    """
    if allow_http is None:
        if lan_only is False:
            allow_http = "none"
        else:
            allow_http = "loopback"

    if not isinstance(url, str) or not url:
        raise EndpointRefused("%s must be https" % key if allow_http == "none"
                              else _http_policy_msg(key, allow_http))
    if any(ord(c) < 0x20 or ord(c) == 0x7F or c.isspace() for c in url):
        raise EndpointRefused("%s contains invalid characters" % key)

    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        raise EndpointRefused("%s is not a valid url" % key)

    if parts.username is not None or parts.password is not None:
        raise EndpointRefused("%s must not include credentials in the url" % key)
    if parts.fragment:
        raise EndpointRefused("%s must not include a fragment" % key)
    if not allow_query and parts.query:
        raise EndpointRefused("%s must not include a query string" % key)

    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise EndpointRefused(_http_policy_msg(key, allow_http))

    try:
        _effective_port(parts)
    except ValueError:
        raise EndpointRefused("%s has an invalid port" % key)

    if parts.scheme == "https":
        return

    if allow_http == "none":
        raise EndpointRefused("%s must be https" % key)

    ip = _parse_ip(parts.hostname)
    if allow_http == "loopback":
        if ip is None or is_loopback_ip(ip):
            return
        raise EndpointRefused(_http_policy_msg(key, allow_http))
    if allow_http == "private":
        if ip is None or is_private_ip(ip):
            return
        raise EndpointRefused(_http_policy_msg(key, allow_http))
    raise EndpointRefused(_http_policy_msg(key, allow_http))


def _http_policy_msg(key, allow_http):
    if allow_http == "none":
        return "%s must be https" % key
    if allow_http == "private":
        return "%s must be https unless it is a private or loopback address" % key
    return "%s must be https unless it is a loopback address" % key


def load_config():
    raw_bytes = read_safe_file(CONFIG, max_bytes=MAX_CONFIG_BYTES, follow_symlinks=True)
    if raw_bytes is None:
        raise ValueError("bad config")
    try:
        cfg = json.loads(raw_bytes.decode("utf-8"))
    except Exception:
        raise ValueError("bad config")
    if not isinstance(cfg, dict):
        raise ValueError("bad config")
    user = cfg.get("user")
    password = cfg.get("password")
    url = cfg.get("url")
    public_url = cfg.get("public_url")
    if not isinstance(user, str) or not user or not isinstance(password, str) or not password:
        raise ValueError("bad config")
    if url is not None and not isinstance(url, str):
        raise ValueError("bad config")
    if public_url is not None and not isinstance(public_url, str):
        raise ValueError("bad config")
    if not (url or public_url):
        raise ValueError("bad config")
    if url:
        check_url(url, "url", allow_http="loopback")
    if public_url:
        check_url(public_url, "public_url", allow_http="none")
    controllers = cfg.get("controllers")
    if controllers is not None and not isinstance(controllers, list):
        raise ValueError("bad config")
    return cfg


def build_url(base, user, password, endpoint, extra=""):
    """Subsonic token auth: fresh CSPRNG salt per request, md5(password + salt).

    The password never crosses the wire, and a captured token is bound to its
    salt rather than being a reusable credential.
    """
    salt = secrets.token_hex(8)
    token = hashlib.md5((password + salt).encode()).hexdigest()
    q = urllib.parse.urlencode(
        {"u": user, "t": token, "s": salt, "v": "1.16.1", "c": "omarchy-navidrome", "f": "json"}
    )
    return "%s/rest/%s?%s%s" % (base.rstrip("/"), endpoint, q, ("&" + extra) if extra else "")


def _resolve_with_deadline(host, port, deadline):
    """Resolve `host:port` without blocking past `deadline`.

    Literal IP addresses take the instant AI_NUMERICHOST fast-path on the
    calling thread; hostnames run in a daemon thread joined for at most the
    remaining wall-clock budget.
    """
    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("timed out")
    else:
        remaining = None

    if _parse_ip(host) is not None:
        return socket.getaddrinfo(
            host, port, 0, socket.SOCK_STREAM, 0, socket.AI_NUMERICHOST
        )

    if remaining is None:
        return socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)

    result = [None]
    error = [None]

    def _worker():
        try:
            result[0] = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
        except BaseException as exc:
            error[0] = exc

    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    t.join(timeout=remaining)
    if t.is_alive():
        raise TimeoutError("timed out")
    if error[0] is not None:
        raise error[0]
    if deadline - time.monotonic() <= 0:
        raise TimeoutError("timed out")
    return result[0] or []


class _DeadlineSocket:
    """Socket wrapper enforcing an end-to-end wall-clock deadline on every I/O
    operation (request writes, response status/headers, and body reads)."""

    def __init__(self, sock, deadline):
        self._sock = sock
        self._deadline = deadline
        self._io_refs = 0
        self._closed = False

    def _arm(self):
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("timed out")
        self._sock.settimeout(remaining)

    def recv(self, *args, **kwargs):
        self._arm()
        return self._sock.recv(*args, **kwargs)

    def recv_into(self, *args, **kwargs):
        self._arm()
        return self._sock.recv_into(*args, **kwargs)

    def send(self, *args, **kwargs):
        self._arm()
        return self._sock.send(*args, **kwargs)

    def sendall(self, data, *args, **kwargs):
        view = memoryview(data)
        total = len(view)
        sent = 0
        while sent < total:
            self._arm()
            n = self._sock.send(view[sent:], *args, **kwargs)
            if n == 0:
                raise ConnectionResetError("socket connection broken")
            sent += n

    def makefile(self, mode="r", buffering=None, *,
                 encoding=None, errors=None, newline=None):
        if not set(mode) <= {"r", "w", "b"}:
            raise ValueError("invalid mode %r (only r, w, b allowed)" % (mode,))
        writing = "w" in mode
        reading = "r" in mode or not writing
        binary = "b" in mode
        rawmode = ("r" if reading else "") + ("w" if writing else "")
        raw = socket.SocketIO(self, rawmode)
        self._io_refs += 1
        if buffering is None:
            buffering = -1
        if buffering < 0:
            buffering = io.DEFAULT_BUFFER_SIZE
        if buffering == 0:
            if not binary:
                raise ValueError("unbuffered streams must be binary")
            return raw
        if reading and writing:
            buf = io.BufferedRWPair(raw, raw, buffering)
        elif reading:
            buf = io.BufferedReader(raw, buffering)
        else:
            buf = io.BufferedWriter(raw, buffering)
        if binary:
            return buf
        return io.TextIOWrapper(buf, io.text_encoding(encoding), errors, newline)

    def _decref_socketios(self):
        if self._io_refs > 0:
            self._io_refs -= 1
        if self._closed and self._io_refs <= 0:
            self._sock.close()

    def close(self):
        self._closed = True
        if self._io_refs <= 0:
            self._sock.close()

    def __getattr__(self, name):
        return getattr(self._sock, name)


def _request_deadline(req):
    deadline = getattr(req, "_deadline", None)
    if deadline is not None:
        return deadline
    timeout = getattr(req, "timeout", None)
    if isinstance(timeout, (int, float)):
        return time.monotonic() + timeout
    return None


class _RestrictedHTTPConnection(http.client.HTTPConnection):
    """Plain HTTP connection restricted by IP predicate + wall-clock deadline.

    Resolves the host once under the wall-clock deadline, requires every
    returned IP to satisfy `_ip_allowed`, connects directly to that verified
    sockaddr (eliminating DNS-rebinding TOCTOU), confirms getpeername() before
    returning so authentication data is never written to a disallowed peer,
    and refuses any proxy tunnel.
    """

    _ip_allowed = staticmethod(is_loopback_ip)
    _refusal_msg = _HTTP_LOOPBACK_MSG

    def __init__(self, *args, deadline=None, **kwargs):
        super().__init__(*args, **kwargs)
        self._deadline = deadline

    def _remaining(self):
        if self._deadline is None:
            return self.timeout
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("timed out")
        return remaining

    def connect(self):
        if self._tunnel_host:
            raise EndpointRefused("proxy tunnel is not allowed")
        infos = _resolve_with_deadline(self.host, self.port, self._deadline)
        if not infos or not all(self._ip_allowed(info[4][0]) for info in infos):
            raise EndpointRefused(self._refusal_msg)
        last_err = None
        for af, socktype, proto, _canonname, sockaddr in infos:
            sock = None
            try:
                remaining = self._remaining()
                sock = socket.socket(af, socktype, proto)
                if remaining is not socket._GLOBAL_DEFAULT_TIMEOUT:
                    sock.settimeout(remaining)
                if self.source_address:
                    sock.bind(self.source_address)
                sock.connect(sockaddr)
                if not self._ip_allowed(sock.getpeername()[0]):
                    raise EndpointRefused(self._refusal_msg)
                try:
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass
                if self._deadline is not None:
                    self._remaining()
                    self.sock = _DeadlineSocket(sock, self._deadline)
                else:
                    self.sock = sock
                return
            except (EndpointRefused, TimeoutError):
                if sock is not None:
                    sock.close()
                raise
            except OSError as e:
                last_err = e
                if sock is not None:
                    sock.close()
        if last_err is not None:
            raise last_err
        raise EndpointRefused(self._refusal_msg)


class _LoopbackHTTPConnection(_RestrictedHTTPConnection):
    """Plain HTTP restricted strictly to loopback addresses (for Subsonic)."""

    _ip_allowed = staticmethod(is_loopback_ip)
    _refusal_msg = _HTTP_LOOPBACK_MSG


class _PrivateHTTPConnection(_RestrictedHTTPConnection):
    """Plain HTTP restricted to loopback / RFC 1918 / ULA (for Kodi LAN)."""

    _ip_allowed = staticmethod(is_private_ip)
    _refusal_msg = _HTTP_PRIVATE_MSG


class _DeadlineHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection enforcing an end-to-end wall-clock deadline across DNS
    resolution, TCP connect, non-blocking TLS handshake, response headers, and
    body reads. Refuses ambient proxy tunnels."""

    def __init__(self, *args, deadline=None, **kwargs):
        super().__init__(*args, **kwargs)
        self._deadline = deadline

    def _effective_deadline(self):
        if self._deadline is not None:
            return self._deadline
        if isinstance(self.timeout, (int, float)):
            return time.monotonic() + self.timeout
        return None

    def _remaining(self, deadline):
        if deadline is None:
            return self.timeout
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("timed out")
        return remaining

    def connect(self):
        if self._tunnel_host:
            raise EndpointRefused("proxy tunnel is not allowed")
        deadline = self._effective_deadline()
        infos = _resolve_with_deadline(self.host, self.port, deadline)
        if not infos:
            raise OSError("getaddrinfo returns an empty list")
        sock = None
        last_err = None
        for af, socktype, proto, _canonname, sockaddr in infos:
            cand = None
            try:
                remaining = self._remaining(deadline)
                cand = socket.socket(af, socktype, proto)
                if remaining is not socket._GLOBAL_DEFAULT_TIMEOUT:
                    cand.settimeout(remaining)
                if self.source_address:
                    cand.bind(self.source_address)
                cand.connect(sockaddr)
                sock = cand
                break
            except TimeoutError:
                if cand is not None:
                    cand.close()
                raise
            except OSError as e:
                last_err = e
                if cand is not None:
                    cand.close()
        if sock is None:
            raise last_err or OSError("could not connect")
        try:
            ssl_sock = self._context.wrap_socket(
                sock,
                server_hostname=self.host,
                do_handshake_on_connect=False,
            )
            sock = ssl_sock
            if deadline is not None:
                ssl_sock.setblocking(False)
                while True:
                    remaining = self._remaining(deadline)
                    try:
                        ssl_sock.do_handshake()
                        break
                    except ssl.SSLWantReadError:
                        remaining = self._remaining(deadline)
                        r, _, _ = select.select([ssl_sock], [], [], remaining)
                        if not r:
                            raise TimeoutError("timed out")
                    except ssl.SSLWantWriteError:
                        remaining = self._remaining(deadline)
                        _, w, _ = select.select([], [ssl_sock], [], remaining)
                        if not w:
                            raise TimeoutError("timed out")
                ssl_sock.settimeout(self._remaining(deadline))
                self.sock = _DeadlineSocket(ssl_sock, deadline)
            else:
                ssl_sock.do_handshake()
                self.sock = ssl_sock
        except BaseException:
            if self.sock is not None:
                self.sock.close()
                self.sock = None
            else:
                sock.close()
            raise


class _LoopbackHTTPHandler(urllib.request.HTTPHandler):
    """Enforce loopback-only plain HTTP, no proxies, and wall-clock deadline."""

    def http_open(self, req):
        if req.has_proxy() or getattr(req, "_tunnel_host", None):
            raise EndpointRefused("proxy is not allowed")
        return self.do_open(_LoopbackHTTPConnection, req, deadline=_request_deadline(req))


class _PrivateHTTPHandler(urllib.request.HTTPHandler):
    """Enforce private/loopback plain HTTP (Kodi LAN), no proxies, and deadline."""

    def http_open(self, req):
        if req.has_proxy() or getattr(req, "_tunnel_host", None):
            raise EndpointRefused("proxy is not allowed")
        return self.do_open(_PrivateHTTPConnection, req, deadline=_request_deadline(req))


class _DeadlineHTTPSHandler(urllib.request.HTTPSHandler):
    """Enforce no proxies and end-to-end wall-clock deadline on HTTPS."""

    def https_open(self, req):
        if req.has_proxy() or getattr(req, "_tunnel_host", None):
            raise EndpointRefused("proxy is not allowed")
        return self.do_open(
            _DeadlineHTTPSConnection,
            req,
            context=self._context,
            deadline=_request_deadline(req),
        )


MAX_REDIRECTS = 5


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """Disable urllib's built-in redirect handler, which drains intermediate
    3xx bodies with an unbounded fp.read() before raw() can cap reads."""

    def http_error_302(self, req, fp, code, msg, headers):
        return None

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def _is_safe_redirect(old_url, new_url):
    """A redirect re-sends credentials in the query string, so redirects must
    stay strictly on the exact same origin: equal (scheme, host, port)."""
    if not isinstance(old_url, str) or not isinstance(new_url, str):
        return False
    if any(ord(c) < 0x20 or ord(c) == 0x7F or c.isspace() for c in new_url):
        return False
    try:
        old, new = urllib.parse.urlsplit(old_url), urllib.parse.urlsplit(new_url)
    except ValueError:
        return False
    if old.scheme not in ("http", "https") or not old.hostname:
        return False
    if new.scheme not in ("http", "https") or not new.hostname:
        return False
    if new.username is not None or new.password is not None:
        return False
    try:
        old_port = _effective_port(old)
        new_port = _effective_port(new)
    except ValueError:
        return False
    return (new.scheme, new.hostname, new_port) == (old.scheme, old.hostname, old_port)


_opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    _LoopbackHTTPHandler,
    _DeadlineHTTPSHandler,
    _NoRedirects,
)


def raw(url, timeout, limit=MAX_JSON_BYTES, *, allow_http="loopback", deadline=None):
    """GET url and return at most `limit` bytes; anything larger raises TooLarge.

    Enforces an end-to-end wall-clock deadline across DNS, TCP connect, TLS
    handshake, redirect hops, response headers, and body reads. Only strictly
    same-origin redirects are followed (up to MAX_REDIRECTS hops), closing each
    intermediate 3xx response immediately without reading its body.
    """
    now = time.monotonic()
    if deadline is None:
        if timeout is None or timeout <= 0:
            raise TimeoutError("timed out")
        deadline = now + timeout
    else:
        if timeout is not None:
            if timeout <= 0:
                raise TimeoutError("timed out")
            deadline = min(deadline, now + timeout)
        if deadline <= now:
            raise TimeoutError("timed out")

    current = url
    for hop in range(MAX_REDIRECTS + 1):
        check_url(current, "url", allow_http=allow_http, allow_query=True)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("timed out")
        req = urllib.request.Request(current)
        req._deadline = deadline
        try:
            with _opener.open(req, timeout=remaining) as r:
                try:
                    declared = int(r.headers.get("Content-Length") or 0)
                except ValueError:
                    declared = 0
                if declared > limit:
                    raise TooLarge(
                        "response of %d bytes is over the %d byte cap" % (declared, limit)
                    )
                if time.monotonic() >= deadline:
                    raise TimeoutError("timed out")
                data = r.read(limit + 1)
            if len(data) > limit:
                raise TooLarge("response is over the %d byte cap" % limit)
            return data
        except urllib.error.HTTPError as e:
            code, headers = e.code, e.headers
            # Never drain an error or redirect body: close the socket at once.
            e.close()
            if code not in (301, 302, 303, 307, 308):
                raise
            location = (headers.get("Location") or "").strip() if headers else ""
            if not location:
                raise
            if any(ord(c) < 0x20 or ord(c) == 0x7F for c in location):
                raise urllib.error.HTTPError(
                    current, code, "refused unsafe redirect", headers, None
                )
            next_url = urllib.parse.urljoin(current, location.replace(" ", "%20"))
            next_url, _ = urllib.parse.urldefrag(next_url)
            if not _is_safe_redirect(current, next_url):
                raise urllib.error.HTTPError(
                    next_url, code, "refused unsafe redirect", headers, None
                )
            if hop >= MAX_REDIRECTS:
                raise urllib.error.HTTPError(
                    next_url, code, "too many redirects", headers, None
                )
            current = next_url
        except urllib.error.URLError as e:
            if isinstance(e.reason, TimeoutError):
                raise e.reason
            raise


def call(base, cfg, endpoint, extra="", timeout=10, *, allow_http="loopback", deadline=None):
    data = raw(
        build_url(base, cfg["user"], cfg["password"], endpoint, extra),
        timeout,
        MAX_JSON_BYTES,
        allow_http=allow_http,
        deadline=deadline,
    )
    parsed = json.loads(data)
    if not isinstance(parsed, dict) or not isinstance(parsed.get("subsonic-response"), dict):
        raise RuntimeError("invalid server response")
    body = parsed["subsonic-response"]
    if body.get("status") != "ok":
        err = body.get("error") if isinstance(body.get("error"), dict) else {}
        msg = clean_str(err.get("message") or "", 120)
        if err.get("code") in (40, 41, 42, 43, 44):
            raise AuthError(msg or "auth failed")
        raise RuntimeError(msg or "rejected")
    return body


def endpoint_order(cfg):
    """Return (on_public_sticky, state, ordered_unique_endpoints).

    Iterates each configured endpoint at most once — no recursion is ever used,
    even when endpoint.json is unwritable or corrupted.
    """
    lan = cfg.get("url") if isinstance(cfg.get("url"), str) else ""
    public = cfg.get("public_url") if isinstance(cfg.get("public_url"), str) else ""
    state = load_json(ENDPOINT_FILE, {})
    if not isinstance(state, dict):
        state = {}

    since = state.get("since")
    now = time.time()
    fresh = (
        isinstance(since, (int, float))
        and not isinstance(since, bool)
        and math.isfinite(since)
        and 0 <= (now - since) < PUBLIC_STICKY_SEC
    )
    on_public = state.get("which") == "public" and fresh and bool(public)

    candidates = []
    if on_public:
        candidates.append(("public", public, PUBLIC_TIMEOUT))
        if lan:
            candidates.append(("lan", lan, LAN_TIMEOUT))
    else:
        if lan:
            candidates.append(("lan", lan, LAN_TIMEOUT))
        if public:
            candidates.append(("public", public, PUBLIC_TIMEOUT))

    seen = set()
    order = []
    for item in candidates:
        key = (item[0], item[1])
        if key not in seen:
            seen.add(key)
            order.append(item)
    return on_public, state, order


def pick_endpoint(cfg, probe="getNowPlaying", deadline=None):
    """Choose LAN or public, honouring a sticky window without recursion.

    Returns (which, base, timeout, body-of-probe-call).
    """
    on_public, state, order = endpoint_order(cfg)
    if not order:
        raise RuntimeError("no endpoint configured")

    last = None
    for which, base, timeout in order:
        if deadline is not None:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise last or TimeoutError("timed out")
            eff_timeout = min(timeout, rem)
        else:
            eff_timeout = timeout
        allow_http = "none" if which == "public" else "loopback"
        try:
            check_url(base, "public_url" if which == "public" else "url", allow_http=allow_http)
            body = call(
                base,
                cfg,
                probe,
                timeout=eff_timeout,
                allow_http=allow_http,
                deadline=deadline,
            )
            if which != state.get("which") or which == "public":
                # Refresh while on public so the sticky window measures from last
                # confirmed use rather than from the first failure.
                save_json(ENDPOINT_FILE, {"which": which, "since": time.time()})
            return which, base, timeout, body
        except AuthError:
            raise
        except Exception as e:
            last = e
            if on_public and which == "public":
                # Sticky public choice failed; clear stickiness before trying LAN once.
                save_json(ENDPOINT_FILE, {})

    raise last or RuntimeError("no endpoint configured")


def link_base(cfg):
    """Base URL for links opened in a BROWSER.

    Prefers the public address so a click still works away from home, where a
    LAN address would simply fail to load.
    """
    base = (cfg.get("public_url") or cfg.get("url") or "").strip().rstrip("/")
    if not base:
        return ""
    try:
        parts = urllib.parse.urlsplit(base)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return ""
    except ValueError:
        return ""
    return base

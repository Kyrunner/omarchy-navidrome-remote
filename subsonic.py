#!/usr/bin/env python3
"""Shared Subsonic plumbing: config, endpoint selection, authenticated calls.

Imported by poll.py and star.py. control.py does NOT use this — it talks to a
media client over that client's own protocol, not to Navidrome.
"""

import hashlib
import http.client
import io
import ipaddress
import json
import os
import random
import socket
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
PUBLIC_TIMEOUT = 10

# Hard ceilings on what is read from the network. The server is not trusted to be
# honest about size: a response is read at most one byte past its cap and thrown
# away whole if it is larger, before anything is parsed or written to disk.
MAX_JSON_BYTES = 1024 * 1024        # a now-playing list or one song is a few KB
MAX_COVER_BYTES = 2 * 1024 * 1024   # one 300 px cover is typically well under 200 KB


class TooLarge(Exception):
    """A response went past its byte cap."""


class AuthError(Exception):
    """Bad credentials. Deliberately never triggers endpoint failover: retrying a
    wrong password against a public edge is how you get banned by your own
    rate limiter."""


class EndpointRefused(ValueError):
    """The endpoint may not receive credentials (e.g. plain HTTP to a non-private
    address). Inherits from ValueError so config validation callers catch it,
    and NOT from OSError so urllib's do_open does not wrap it as URLError."""


def load_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return default


def save_json(path, data):
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(data, f)
        os.replace(tmp, path)
    except Exception:
        pass  # state is a convenience; losing it must never break a call


# Loopback, RFC 1918, link-local, carrier-grade NAT (overlay VPNs) and IPv6 ULA.
# Spelled out rather than ipaddress.is_private, which also covers ranges that
# are not a home network (documentation, benchmarking, unspecified, reserved).
PRIVATE_NETS = tuple(ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
    "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10"))

_HTTP_PRIVATE_MSG = "url must be https unless it is a private or loopback address"


def is_private_ip(addr):
    """True when addr is a private, link-local, or loopback IP address."""
    try:
        ip = ipaddress.ip_address(addr.split("%", 1)[0]) if isinstance(addr, str) else addr
    except ValueError:
        return False
    if getattr(ip, "ipv4_mapped", None) is not None:
        ip = ip.ipv4_mapped
    return any(ip.version == net.version and ip in net for net in PRIVATE_NETS)


def is_private_host(url):
    """True when the URL's host is a literal private or loopback IP address."""
    host = (urllib.parse.urlsplit(url if isinstance(url, str) else "").hostname or "").strip()
    if not host:
        return False
    return is_private_ip(host)


def check_url(url, key, lan_only):
    """Validate URL scheme and fast-fail literal non-private IPs on plain HTTP.

    Every request carries the user name, a salt and md5(password + salt) in its
    query string. Over plain HTTP anyone on the path can read them and guess the
    password offline, and can change the answers. So `public_url` is always
    HTTPS, and `url` (the LAN-only setting) may use plain HTTP only when the
    actual connected IP address is private or loopback. Hostnames are never
    trusted by spelling: `_PrivateHTTPConnection` enforces the private-address
    boundary on the resolved and connected socket before any credentials are
    written to the wire.
    """
    parts = urllib.parse.urlsplit(url if isinstance(url, str) else "")
    if parts.scheme == "https" and parts.hostname:
        return
    if not lan_only:
        raise EndpointRefused("%s must be https" % key)
    if parts.scheme == "http" and parts.hostname:
        try:
            ip = ipaddress.ip_address(parts.hostname.split("%", 1)[0])
        except ValueError:
            ip = None
        if ip is None or is_private_ip(ip):
            return
    raise EndpointRefused("%s must be https unless it is a private or loopback address" % key)


def load_config():
    cfg = load_json(CONFIG, None)
    if cfg is None:
        raise FileNotFoundError("not configured")
    if not isinstance(cfg, dict):
        raise ValueError("bad config")
    if not cfg.get("user") or not cfg.get("password") or not (cfg.get("url") or cfg.get("public_url")):
        raise ValueError("bad config")
    if cfg.get("url"):
        check_url(cfg["url"], "url", lan_only=True)
    if cfg.get("public_url"):
        check_url(cfg["public_url"], "public_url", lan_only=False)
    return cfg


def build_url(base, user, password, endpoint, extra=""):
    """Subsonic token auth: fresh salt per request, md5(password + salt).

    The password never crosses the wire, and a captured token is bound to its
    salt rather than being a reusable credential.
    """
    salt = "%08x%08x" % (random.getrandbits(32), random.getrandbits(32))
    token = hashlib.md5((password + salt).encode()).hexdigest()
    q = urllib.parse.urlencode(
        {"u": user, "t": token, "s": salt, "v": "1.16.1", "c": "omarchy-navidrome", "f": "json"}
    )
    return "%s/rest/%s?%s%s" % (base.rstrip("/"), endpoint, q, ("&" + extra) if extra else "")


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


class _PrivateHTTPConnection(http.client.HTTPConnection):
    """Plain HTTP connection restricted to private or loopback IP addresses.

    Resolves the host once, requires every returned IP to be private/loopback,
    connects directly to that verified sockaddr (eliminating DNS-rebinding
    TOCTOU), confirms getpeername() before returning so authentication data is
    never written to a public peer, and enforces any wall-clock deadline on the
    socket.
    """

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
            raise EndpointRefused("http proxy tunnel is not allowed")
        infos = socket.getaddrinfo(self.host, self.port, 0, socket.SOCK_STREAM)
        if not infos or not all(is_private_ip(info[4][0]) for info in infos):
            raise EndpointRefused(_HTTP_PRIVATE_MSG)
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
                if not is_private_ip(sock.getpeername()[0]):
                    raise EndpointRefused(_HTTP_PRIVATE_MSG)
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
        raise EndpointRefused(_HTTP_PRIVATE_MSG)


class _DeadlineHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection enforcing an end-to-end wall-clock deadline across TCP
    connect, optional proxy tunnel, TLS handshake, response headers, and body."""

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
        if self._deadline is None:
            super().connect()
            return
        infos = socket.getaddrinfo(self.host, self.port, 0, socket.SOCK_STREAM)
        if not infos:
            raise OSError("getaddrinfo returns an empty list")
        sock = None
        last_err = None
        for af, socktype, proto, _canonname, sockaddr in infos:
            cand = None
            try:
                remaining = self._remaining()
                cand = socket.socket(af, socktype, proto)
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
            if self._tunnel_host:
                self.sock = _DeadlineSocket(sock, self._deadline)
                self._tunnel()
                # Unwrap raw socket for TLS; _tunnel() already closed its response.
                self.sock = None
                server_hostname = self._tunnel_host
            else:
                server_hostname = self.host
            sock.settimeout(self._remaining())
            ssl_sock = self._context.wrap_socket(sock, server_hostname=server_hostname)
            sock = ssl_sock
            self._remaining()
            self.sock = _DeadlineSocket(ssl_sock, self._deadline)
        except BaseException:
            if self.sock is not None:
                self.sock.close()
                self.sock = None
            else:
                sock.close()
            raise


class _PrivateHTTPHandler(urllib.request.HTTPHandler):
    """Enforce the private-address boundary and wall-clock deadline on plain HTTP."""

    def http_open(self, req):
        if req.has_proxy():
            raise EndpointRefused("http cannot use a proxy")
        return self.do_open(_PrivateHTTPConnection, req, deadline=_request_deadline(req))


class _DeadlineHTTPSHandler(urllib.request.HTTPSHandler):
    """Enforce the wall-clock deadline on HTTPS connections."""

    def https_open(self, req):
        return self.do_open(
            _DeadlineHTTPSConnection,
            req,
            context=self._context,
            deadline=_request_deadline(req),
        )


class _HttpsOnlyProxyHandler(urllib.request.ProxyHandler):
    """Never send plain-HTTP LAN traffic through an environment HTTP proxy."""

    def __init__(self):
        proxies = {
            k: v for k, v in urllib.request.getproxies().items()
            if k.lower() == "https"
        }
        super().__init__(proxies)


MAX_REDIRECTS = 5


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """Disable urllib's built-in redirect handler, which drains intermediate
    3xx bodies with an unbounded fp.read() before raw() can cap reads."""

    def http_error_302(self, req, fp, code, msg, headers):
        return None

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def _default_port(scheme):
    return 443 if scheme == "https" else 80


def _effective_port(parts):
    port = parts.port
    if port is None:
        return _default_port(parts.scheme)
    if not (1 <= port <= 65535):
        raise ValueError("invalid port")
    return port


def _is_safe_redirect(old_url, new_url):
    """A redirect re-sends credentials in the query string, so HTTPS redirects
    must stay strictly on the same origin (scheme, host, port). Plain HTTP
    redirects may stay on the same origin or upgrade from default HTTP (port 80)
    to default HTTPS (port 443) on the same host."""
    old, new = urllib.parse.urlsplit(old_url), urllib.parse.urlsplit(new_url)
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
    same_origin = (new.scheme, new.hostname, new_port) == (old.scheme, old.hostname, old_port)
    http_to_https_upgrade = (
        old.scheme == "http"
        and new.scheme == "https"
        and new.hostname == old.hostname
        and old_port == 80
        and new_port == 443
    )
    return same_origin or http_to_https_upgrade


_opener = urllib.request.build_opener(
    _HttpsOnlyProxyHandler, _PrivateHTTPHandler, _DeadlineHTTPSHandler, _NoRedirects
)


def raw(url, timeout, limit=MAX_JSON_BYTES):
    """GET url and return at most `limit` bytes; anything larger raises TooLarge.

    Enforces an end-to-end wall-clock deadline of `timeout` seconds across
    connect, TLS handshake, redirect hops, response headers, and body reads.
    Safe same-origin redirects and default-port HTTP-to-HTTPS upgrades are
    followed explicitly (up to MAX_REDIRECTS hops) while closing each
    intermediate 3xx response immediately without reading its body.
    """
    if timeout <= 0:
        raise TimeoutError("timed out")
    deadline = time.monotonic() + timeout
    current = url
    for hop in range(MAX_REDIRECTS + 1):
        check_url(current, "url", lan_only=True)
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
            location = (headers.get("Location") or "").strip()
            if not location:
                raise
            if any(ord(c) < 0x20 or ord(c) == 0x7f for c in location):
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


def call(base, cfg, endpoint, extra="", timeout=10):
    body = json.loads(raw(build_url(base, cfg["user"], cfg["password"], endpoint, extra), timeout, MAX_JSON_BYTES))
    body = body["subsonic-response"]
    if body.get("status") != "ok":
        err = body.get("error") or {}
        if err.get("code") in (40, 41, 42, 43, 44):
            raise AuthError(err.get("message", "auth failed"))
        raise RuntimeError(err.get("message", "rejected"))
    return body


def pick_endpoint(cfg, probe="getNowPlaying"):
    """Choose LAN or public, honouring a sticky window.

    Returns (which, base, timeout, body-of-probe-call).

    The stickiness matters because these scripts run as fresh processes per poll:
    with no memory, every poll away from home would pay the LAN timeout first.
    """
    lan, public = cfg.get("url"), cfg.get("public_url")
    state = load_json(ENDPOINT_FILE, {})
    on_public = state.get("which") == "public"
    fresh = (time.time() - float(state.get("since") or 0)) < PUBLIC_STICKY_SEC

    if on_public and fresh and public:
        order = [("public", public, PUBLIC_TIMEOUT)]
    else:
        order = ([("lan", lan, LAN_TIMEOUT)] if lan else []) + \
                ([("public", public, PUBLIC_TIMEOUT)] if public else [])

    last = None
    for which, base, timeout in order:
        try:
            check_url(base, "public_url" if which == "public" else "url", lan_only=(which == "lan"))
            body = call(base, cfg, probe, timeout=timeout)
            if which != state.get("which") or which == "public":
                # Refresh while on public so the sticky window measures from last
                # confirmed use rather than from the first failure.
                save_json(ENDPOINT_FILE, {"which": which, "since": time.time()})
            return which, base, timeout, body
        except AuthError:
            raise
        except Exception as e:
            last = e

    # A sticky public choice can go stale (came home, wifi changed). One retry of
    # the full order beats staying wedged on an endpoint that is gone.
    if on_public and fresh and lan:
        save_json(ENDPOINT_FILE, {})
        return pick_endpoint(cfg, probe)

    raise last or RuntimeError("no endpoint configured")


def link_base(cfg):
    """Base URL for links opened in a BROWSER.

    Prefers the public address so a click still works away from home, where a
    LAN address would simply fail to load.
    """
    return (cfg.get("public_url") or cfg.get("url") or "").rstrip("/")

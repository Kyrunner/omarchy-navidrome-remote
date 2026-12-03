#!/usr/bin/env python3
"""Shared Subsonic plumbing: config, endpoint selection, authenticated calls.

Imported by poll.py and star.py. control.py does NOT use this — it talks to a
media client over that client's own protocol, not to Navidrome.
"""

import hashlib
import http.client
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


class _PrivateHTTPConnection(http.client.HTTPConnection):
    """Plain HTTP connection restricted to private or loopback IP addresses.

    Resolves the host once, requires every returned IP to be private/loopback,
    connects directly to that verified sockaddr (eliminating DNS-rebinding
    TOCTOU), and confirms getpeername() before returning so authentication data
    is never written to a public peer.
    """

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
                sock = socket.socket(af, socktype, proto)
                if self.timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                    sock.settimeout(self.timeout)
                if self.source_address:
                    sock.bind(self.source_address)
                sock.connect(sockaddr)
                if not is_private_ip(sock.getpeername()[0]):
                    raise EndpointRefused(_HTTP_PRIVATE_MSG)
                try:
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass
                self.sock = sock
                return
            except EndpointRefused:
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


class _PrivateHTTPHandler(urllib.request.HTTPHandler):
    """Enforce the private-address boundary on every plain-HTTP connection."""

    def http_open(self, req):
        if req.has_proxy():
            raise EndpointRefused("http cannot use a proxy")
        return self.do_open(_PrivateHTTPConnection, req)


class _HttpsOnlyProxyHandler(urllib.request.ProxyHandler):
    """Never send plain-HTTP LAN traffic through an environment HTTP proxy."""

    def __init__(self):
        proxies = {
            k: v for k, v in urllib.request.getproxies().items()
            if k.lower() == "https"
        }
        super().__init__(proxies)


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect re-sends the credentials in the query string, so it may only
    stay on the same scheme and host, or upgrade to HTTPS on the same host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old, new = urllib.parse.urlsplit(req.full_url), urllib.parse.urlsplit(newurl)
        same_origin = (new.scheme, new.netloc) == (old.scheme, old.netloc)
        same_host_https = (
            new.scheme == "https" and bool(new.hostname) and new.hostname == old.hostname
        )
        if same_origin or same_host_https:
            return super().redirect_request(req, fp, code, msg, headers, newurl)
        raise urllib.error.HTTPError(newurl, code, "refused unsafe redirect", headers, fp)


_opener = urllib.request.build_opener(
    _HttpsOnlyProxyHandler, _PrivateHTTPHandler, _SafeRedirect
)


def raw(url, timeout, limit=MAX_JSON_BYTES):
    """GET url and return at most `limit` bytes; anything larger raises TooLarge."""
    check_url(url, "url", lan_only=True)
    with _opener.open(url, timeout=timeout) as r:
        try:
            declared = int(r.headers.get("Content-Length") or 0)
        except ValueError:
            declared = 0
        if declared > limit:
            raise TooLarge("response of %d bytes is over the %d byte cap" % (declared, limit))
        data = r.read(limit + 1)
    if len(data) > limit:
        raise TooLarge("response is over the %d byte cap" % limit)
    return data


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

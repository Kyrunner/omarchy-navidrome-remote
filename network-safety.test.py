#!/usr/bin/env python3
"""Network safety, image sanitization, deadline, and state-storage tests.

    python3 network-safety.test.py

Uses only throwaway servers on 127.0.0.1 and a temporary directory.
"""
import hashlib
import http.client
import http.server
import json
import os
import shutil
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
TMP = tempfile.TemporaryDirectory()
os.environ["XDG_STATE_HOME"] = TMP.name
os.environ["OMARCHY_NAVIDROME_CONFIG"] = os.path.join(TMP.name, "config.json")
import control   # noqa: E402
import cover     # noqa: E402
import kodi      # noqa: E402
import poll      # noqa: E402
import subsonic  # noqa: E402


# ---- minimal real image fixture builders (stdlib only) --------------------

def _png_chunk(ctype, payload, bad_crc=False):
    crc = zlib.crc32(ctype + payload) & 0xFFFFFFFF
    if bad_crc:
        crc ^= 0x12345678
    return struct.pack(">I", len(payload)) + ctype + payload + struct.pack(">I", crc)


def make_png(w=2, h=2, color_type=2, bit_depth=8, interlace=0,
             extra_before=(), extra_after=(), plte=None, trns=None,
             idat_override=None, split_idat=False, non_contig_idat=False,
             trailing=b"", bad_crc_chunk=False):
    ihdr = struct.pack(">IIBBBBB", w, h, bit_depth, color_type, 0, 0, interlace)
    parts = [b"\x89PNG\r\n\x1a\n", _png_chunk(b"IHDR", ihdr, bad_crc=bad_crc_chunk)]
    for ctype, payload in extra_before:
        parts.append(_png_chunk(ctype, payload))
    if plte is not None:
        parts.append(_png_chunk(b"PLTE", plte))
    if trns is not None:
        parts.append(_png_chunk(b"tRNS", trns))

    if idat_override is not None:
        zdata = idat_override
    else:
        exp = cover._png_expected_scanline_bytes(w, h, color_type, bit_depth, interlace)
        zdata = zlib.compress(b"\x00" * exp)

    if split_idat and len(zdata) > 2:
        parts.append(_png_chunk(b"IDAT", zdata[:2]))
        if non_contig_idat:
            parts.append(_png_chunk(b"tEXt", b"k\x00v"))
        parts.append(_png_chunk(b"IDAT", zdata[2:]))
    else:
        parts.append(_png_chunk(b"IDAT", zdata))

    for ctype, payload in extra_after:
        parts.append(_png_chunk(ctype, payload))
    parts.append(_png_chunk(b"IEND", b""))
    parts.append(trailing)
    return b"".join(parts)


def _jpeg_seg(marker, body):
    return bytes((0xFF, marker)) + struct.pack(">H", len(body) + 2) + body


def make_jpeg(w=4, h=4, sof=0xC0, precision=8, comps=3,
              extra_segments=(), ecs=b"\x12\xff\x00\x34\xff\xd0\x56",
              sos_count=1, duplicate_sof=False, add_dnl=False, trailing=b""):
    out = [b"\xff\xd8"]
    for m, body in extra_segments:
        out.append(_jpeg_seg(m, body))
    sof_body = struct.pack(">BHHB", precision, h, w, comps)
    for i in range(comps):
        sof_body += bytes((i + 1, 0x11, 0))
    out.append(_jpeg_seg(sof, sof_body))
    if duplicate_sof:
        out.append(_jpeg_seg(sof, sof_body))
    # Minimal DQT & DHT markers
    out.append(_jpeg_seg(0xDB, b"\x00" + b"\x10" * 64))
    out.append(_jpeg_seg(0xC4, b"\x00" + b"\x00" * 16))
    sos_body = bytes((comps,)) + b"".join(bytes((i + 1, 0x00)) for i in range(comps)) + b"\x00\x3f\x00"
    for _ in range(sos_count):
        out.append(_jpeg_seg(0xDA, sos_body))
        out.append(ecs)
    if add_dnl:
        out.append(_jpeg_seg(0xDC, struct.pack(">H", h)))
    out.append(b"\xff\xd9")
    out.append(trailing)
    return b"".join(out)


def _riff_chunk(fcc, payload):
    pad = b"\x00" if (len(payload) & 1) else b""
    return fcc + struct.pack("<I", len(payload)) + payload + pad


def make_webp_vp8(w=4, h=4, extra_chunks=(), vp8x_flags=None, alph=None, trailing=b""):
    vp8_payload = b"\x10\x00\x00" + b"\x9d\x01\x2a" + struct.pack("<HH", w, h) + b"\x00\x00"
    body = bytearray(b"WEBP")
    if vp8x_flags is not None:
        vp8x = (
            bytes((vp8x_flags, 0, 0, 0))
            + (w - 1).to_bytes(3, "little")
            + (h - 1).to_bytes(3, "little")
        )
        body += _riff_chunk(b"VP8X", vp8x)
    if alph is not None:
        body += _riff_chunk(b"ALPH", alph)
    body += _riff_chunk(b"VP8 ", vp8_payload)
    for fcc, payload in extra_chunks:
        body += _riff_chunk(fcc, payload)
    return b"RIFF" + struct.pack("<I", len(body)) + bytes(body) + trailing


def make_webp_vp8l(w=4, h=4, extra_chunks=(), vp8x_flags=None, trailing=b""):
    bits = ((w - 1) & 0x3FFF) | (((h - 1) & 0x3FFF) << 14)
    vp8l_payload = b"\x2f" + struct.pack("<I", bits) + b"\x00\x00"
    body = bytearray(b"WEBP")
    if vp8x_flags is not None:
        vp8x = (
            bytes((vp8x_flags, 0, 0, 0))
            + (w - 1).to_bytes(3, "little")
            + (h - 1).to_bytes(3, "little")
        )
        body += _riff_chunk(b"VP8X", vp8x)
    body += _riff_chunk(b"VP8L", vp8l_payload)
    for fcc, payload in extra_chunks:
        body += _riff_chunk(fcc, payload)
    return b"RIFF" + struct.pack("<I", len(body)) + bytes(body) + trailing


def make_gif(w=2, h=2, frames=1, gce=None, extra_ext=(), lzw_min=2, trailing=b""):
    out = [b"GIF89a"]
    # LSD with 2-color GCT (packed=0x80)
    out.append(struct.pack("<HHBBB", w, h, 0x80, 0, 0))
    out.append(b"\x00\x00\x00\xff\xff\xff")
    for label, subblocks in extra_ext:
        out.append(bytes((0x21, label)) + subblocks + b"\x00")
    if gce is not None:
        out.append(b"\x21\xf9\x04" + gce + b"\x00")
    for _ in range(frames):
        out.append(b"\x2c" + struct.pack("<HHHHB", 0, 0, w, h, 0))
        out.append(bytes((lzw_min, 2, 0x4C, 0x01, 0x00)))
    out.append(b"\x3b")
    out.append(trailing)
    return b"".join(out)


VALID_PNG = make_png(4, 4)


class Handler(http.server.BaseHTTPRequestHandler):
    routes = {}
    hits = {}

    def _serve(self):
        path = self.path.split("?")[0]
        Handler.hits[path] = Handler.hits.get(path, 0) + 1
        entry = self.routes[path]
        if callable(entry):
            status, headers, body = entry(self)
        else:
            status, headers, body = entry
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        self._serve()

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.post_body = self.rfile.read(length) if length > 0 else b""
        self._serve()

    def log_message(self, *a):
        pass


def setUpModule():
    global SERVER, BASE
    SERVER = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=SERVER.serve_forever, daemon=True).start()
    BASE = "http://127.0.0.1:%d" % SERVER.server_address[1]


def tearDownModule():
    SERVER.shutdown()
    SERVER.server_close()
    TMP.cleanup()


def write_config(**kw):
    cfg = {"user": "u", "password": "p"}
    cfg.update(kw)
    with open(subsonic.CONFIG, "w") as f:
        json.dump(cfg, f)


class HttpsRule(unittest.TestCase):
    def test_public_url_over_http_is_refused(self):
        for bad in ("http://music.example.com", "http://192.0.2.10:4533", "http://127.0.0.1:4533",
                    "ftp://music.example.com", "music.example.com", ""):
            write_config(url="https://music.example.com", public_url=bad or "x")
            with self.assertRaises(ValueError, msg=bad) as cm:
                subsonic.load_config()
            self.assertIn("public_url must be https", str(cm.exception))

    def test_public_url_over_https_is_accepted(self):
        write_config(public_url="https://music.example.com")
        self.assertEqual(subsonic.load_config()["public_url"], "https://music.example.com")

    def test_subsonic_url_is_loopback_only_for_plain_http(self):
        for ok in ("http://127.0.0.1:4533", "http://127.0.1.1:4533", "http://localhost:4533",
                   "http://[::1]:4533", "http://[::ffff:127.0.0.1]:4533",
                   "https://music.example.com", "https://192.168.50.2:4533"):
            write_config(url=ok)
            self.assertEqual(subsonic.load_config()["url"], ok)

        # RFC 1918, link-local, CGNAT, and public IPs MUST be rejected for plain-HTTP Subsonic.
        for bad in ("http://10.0.0.5:4533", "http://172.16.4.4", "http://192.168.50.2:4533",
                    "http://169.254.1.10:4533", "http://100.64.0.5:4533",
                    "http://203.0.113.9:4533", "http://8.8.8.8", "http://172.32.0.1",
                    "http://0.0.0.0:4533", "http://[::ffff:8.8.8.8]:4533",
                    "file:///etc/passwd", "musicbox:4533"):
            write_config(url=bad)
            with self.assertRaises(subsonic.EndpointRefused, msg=bad) as cm:
                subsonic.load_config()
            self.assertIn("url must be https unless it is a loopback address", str(cm.exception))

    def test_url_syntax_rejects_userinfo_query_fragment_ports_and_control_chars(self):
        for bad in (
            "https://user:pass@music.example.com",
            "https://music.example.com?a=1",
            "https://music.example.com#frag",
            "https://music.example.com:0",
            "https://music.example.com:99999",
            "https://music.example.com/a\nb",
            "http://127.0.0.1:4533\r\n",
            "http://127.0.0.1:4533/path?x=1",
        ):
            write_config(url=bad)
            with self.assertRaises(subsonic.EndpointRefused, msg=bad):
                subsonic.load_config()

    def test_connection_enforces_loopback_boundary_for_subsonic_hostnames(self):
        port = SERVER.server_address[1]
        orig = socket.getaddrinfo
        Handler.routes["/rest/ping"] = (200, {}, b'{"subsonic-response":{"status":"ok"}}')
        try:
            # LAN RFC 1918 and public resolutions MUST be refused BEFORE connecting.
            for ip in ("192.168.50.2", "10.0.0.5", "203.0.113.5", "::ffff:192.168.50.2"):
                socket.getaddrinfo = lambda h, p, *a, _ip=ip, **kw: [
                    (socket.AF_INET6 if ":" in _ip else socket.AF_INET,
                     socket.SOCK_STREAM, 6, "", (_ip, port, 0, 0) if ":" in _ip else (_ip, port))
                ]
                with self.assertRaises(subsonic.EndpointRefused, msg=ip):
                    subsonic.call("http://musicbox.local:%d" % port, {"user": "u", "password": "p"}, "ping", timeout=2)

            # Mixed loopback + LAN DNS answers must be refused.
            socket.getaddrinfo = lambda h, p, *a, **kw: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.50.2", port)),
            ]
            with self.assertRaises(subsonic.EndpointRefused):
                subsonic.call("http://musicbox.local:%d" % port, {"user": "u", "password": "p"}, "ping", timeout=2)

            # Solely loopback succeeds.
            socket.getaddrinfo = lambda h, p, *a, **kw: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
            ]
            body = subsonic.call("http://localhost:%d" % port, {"user": "u", "password": "p"}, "ping", timeout=2)
            self.assertEqual(body["status"], "ok")
        finally:
            socket.getaddrinfo = orig

    def test_ambient_proxies_are_disabled_and_refused(self):
        req = urllib.request.Request(BASE + "/rest/ping")
        req.set_proxy("127.0.0.1:9999", "http")
        with self.assertRaises(subsonic.EndpointRefused):
            subsonic._LoopbackHTTPHandler().http_open(req)

        req_https = urllib.request.Request("https://music.example.com/rest/ping")
        req_https.set_proxy("127.0.0.1:9999", "https")
        with self.assertRaises(subsonic.EndpointRefused):
            subsonic._DeadlineHTTPSHandler().https_open(req_https)

        req_kodi = urllib.request.Request(BASE + "/jsonrpc")
        req_kodi.set_proxy("127.0.0.1:9999", "http")
        with self.assertRaises(subsonic.EndpointRefused):
            subsonic._PrivateHTTPHandler().http_open(req_kodi)

    def test_redirect_must_be_strictly_same_origin(self):
        Handler.routes["/rest/hop"] = (302, {"Location": "http://localhost:%d/rest/ok" % SERVER.server_address[1]}, b"")
        Handler.routes["/rest/hop_https"] = (302, {"Location": "https://evil.example.com/rest/ok"}, b"")
        Handler.routes["/rest/hop_proto_rel"] = (302, {"Location": "//evil.example.com/rest/ok"}, b"")
        Handler.routes["/rest/hop_port"] = (302, {"Location": "http://127.0.0.1:%d/rest/ok" % (SERVER.server_address[1] + 1)}, b"")
        Handler.routes["/rest/hop_https_non80"] = (302, {"Location": "https://127.0.0.1/rest/ok"}, b"")
        Handler.routes["/rest/hop_userinfo"] = (302, {"Location": "http://user@127.0.0.1:%d/rest/ok" % SERVER.server_address[1]}, b"")
        Handler.routes["/rest/hop_file"] = (302, {"Location": "file:///etc/passwd"}, b"")
        Handler.routes["/rest/ok"] = (200, {}, b"{}")
        for path in ("/rest/hop", "/rest/hop_https", "/rest/hop_proto_rel",
                     "/rest/hop_port", "/rest/hop_https_non80", "/rest/hop_userinfo", "/rest/hop_file"):
            with self.assertRaises(urllib.error.HTTPError, msg=path):
                subsonic.raw(BASE + path, 5)

        # Strictly same-origin: even HTTP->HTTPS scheme change is refused.
        self.assertTrue(subsonic._is_safe_redirect("https://music.example.com/a", "https://music.example.com/b"))
        self.assertTrue(subsonic._is_safe_redirect("https://music.example.com/a", "https://music.example.com:443/b"))
        self.assertTrue(subsonic._is_safe_redirect("https://music.example.com:8443/a", "https://music.example.com:8443/b"))
        self.assertFalse(subsonic._is_safe_redirect("https://music.example.com/a", "https://music.example.com:8443/b"))
        self.assertFalse(subsonic._is_safe_redirect("https://music.example.com/a", "http://music.example.com/b"))
        self.assertFalse(subsonic._is_safe_redirect("http://127.0.0.1/a", "https://127.0.0.1/b"))
        self.assertFalse(subsonic._is_safe_redirect("http://127.0.0.1:80/a", "https://127.0.0.1:443/b"))
        self.assertFalse(subsonic._is_safe_redirect("http://127.0.0.1:4533/a", "http://127.0.0.1:99999/b"))

    def test_https_redirect_to_different_port_is_refused_end_to_end(self):
        cert, key = _make_test_cert(self)
        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.load_cert_chain(cert, key)
        cli_ctx = ssl.create_default_context(cafile=cert)

        tls_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        tls_srv.socket = srv_ctx.wrap_socket(tls_srv.socket, server_side=True)
        port = tls_srv.server_address[1]
        t = threading.Thread(target=tls_srv.serve_forever, daemon=True)
        t.start()

        Handler.routes["/tls/ok"] = (200, {}, b"{}")
        Handler.routes["/tls/hop_same"] = (302, {"Location": "https://127.0.0.1:%d/tls/ok" % port}, b"")
        Handler.routes["/tls/hop_port"] = (302, {"Location": "https://127.0.0.1:%d/tls/ok" % (port + 1)}, b"")
        Handler.routes["/tls/hop_443"] = (302, {"Location": "https://127.0.0.1/tls/ok"}, b"")

        orig_opener = subsonic._opener
        subsonic._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            subsonic._LoopbackHTTPHandler,
            subsonic._DeadlineHTTPSHandler(context=cli_ctx),
            subsonic._NoRedirects,
        )
        try:
            self.assertEqual(subsonic.raw("https://127.0.0.1:%d/tls/hop_same" % port, 5), b"{}")
            for path in ("/tls/hop_port", "/tls/hop_443"):
                with self.assertRaises(urllib.error.HTTPError, msg=path) as cm:
                    subsonic.raw("https://127.0.0.1:%d%s" % (port, path), 5)
                self.assertIn("refused unsafe redirect", str(cm.exception))
        finally:
            subsonic._opener = orig_opener
            tls_srv.shutdown()
            tls_srv.server_close()
            t.join(timeout=2)

    def test_redirect_on_the_same_host_still_works(self):
        Handler.routes["/rest/hop2"] = (302, {"Location": BASE + "/rest/ok"}, b"")
        Handler.routes["/rest/hop_rel"] = (301, {"Location": "/rest/ok"}, b"")
        Handler.routes["/rest/ok"] = (200, {}, b"{}")
        self.assertEqual(subsonic.raw(BASE + "/rest/hop2", 5), b"{}")
        self.assertEqual(subsonic.raw(BASE + "/rest/hop_rel", 5), b"{}")

    def test_redirect_loop_is_capped(self):
        Handler.routes["/rest/loop"] = (302, {"Location": "/rest/loop"}, b"")
        with self.assertRaises(urllib.error.HTTPError) as cm:
            subsonic.raw(BASE + "/rest/loop", 5)
        self.assertIn("too many redirects", str(cm.exception))

    def test_kodi_controller_enforces_rfc1918_and_validates_jsonrpc(self):
        # Link-local, CGNAT, and public IPs must be refused for Kodi plain HTTP.
        for bad in ("http://203.0.113.5:8080", "http://169.254.169.254:8080",
                    "http://100.64.0.5:8080", "http://[fe80::1]:8080"):
            with self.assertRaises(subsonic.EndpointRefused, msg=bad):
                kodi.rpc({"url": bad, "user": "u", "password": "p"}, "Player.GetActivePlayers", timeout=2)

        orig = socket.getaddrinfo
        try:
            for ip in ("203.0.113.5", "169.254.1.1", "100.64.0.1"):
                socket.getaddrinfo = lambda h, p, *a, _ip=ip, **kw: [
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", (_ip, 8080))
                ]
                with self.assertRaises(subsonic.EndpointRefused, msg=ip):
                    kodi.rpc({"url": "http://kodi.local:8080", "user": "u", "password": "p"},
                             "Player.GetActivePlayers", timeout=2)
        finally:
            socket.getaddrinfo = orig

        ctl = {"url": BASE, "user": "u", "password": "p"}
        # Redirect maps to EndpointRefused("redirected")
        Handler.routes["/jsonrpc"] = (302, {"Location": "/other"}, b"")
        with self.assertRaises(subsonic.EndpointRefused):
            kodi.rpc(ctl, "Player.GetActivePlayers", timeout=2)

        # Declared oversized Content-Length fast-fails with TooLarge
        Handler.routes["/jsonrpc"] = (200, {"Content-Length": str(kodi.MAX_REPLY_BYTES + 1)}, b"")
        with self.assertRaises(subsonic.TooLarge):
            kodi.rpc(ctl, "Player.GetActivePlayers", timeout=2)

        # Non-dict JSON rejected
        Handler.routes["/jsonrpc"] = (200, {}, b"[1,2,3]")
        with self.assertRaises(RuntimeError):
            kodi.rpc(ctl, "Player.GetActivePlayers", timeout=2)

        # JSON-RPC error rejected
        Handler.routes["/jsonrpc"] = (200, {}, b'{"jsonrpc":"2.0","id":1,"error":{"code":-32100,"message":"failed"}}')
        with self.assertRaises(RuntimeError) as cm:
            kodi.rpc(ctl, "Player.GetActivePlayers", timeout=2)
        self.assertIn("failed", str(cm.exception))

        # Missing result rejected
        Handler.routes["/jsonrpc"] = (200, {}, b'{"jsonrpc":"2.0","id":1}')
        with self.assertRaises(RuntimeError):
            kodi.rpc(ctl, "Player.GetActivePlayers", timeout=2)

        # control() verifies return result of transport command
        calls = [0]

        def kodi_handler(_req):
            calls[0] += 1
            if calls[0] == 1:
                return (200, {}, b'{"jsonrpc":"2.0","id":1,"result":[{"playerid":0,"type":"audio"}]}')
            return (200, {}, b'{"jsonrpc":"2.0","id":1,"result":"NOT_OK"}')

        Handler.routes["/jsonrpc"] = kodi_handler
        with self.assertRaises(RuntimeError):
            kodi.control(ctl, "stop", timeout=2)

        # Valid control() succeeds
        calls[0] = 0

        def kodi_ok(_req):
            calls[0] += 1
            if calls[0] == 1:
                return (200, {}, b'{"jsonrpc":"2.0","id":1,"result":[{"playerid":0,"type":"audio"}]}')
            return (200, {}, b'{"jsonrpc":"2.0","id":1,"result":"OK"}')

        Handler.routes["/jsonrpc"] = kodi_ok
        kodi.control(ctl, "stop", timeout=2)


class ReadCaps(unittest.TestCase):
    def test_declared_oversize_is_refused_before_reading(self):
        Handler.routes["/big"] = (200, {"Content-Length": str(subsonic.MAX_JSON_BYTES + 1)}, b"")
        with self.assertRaises(subsonic.TooLarge):
            subsonic.raw(BASE + "/big", 5)

    def test_undeclared_oversize_is_refused(self):
        Handler.routes["/stream"] = (200, {}, b"x" * 5000)
        with self.assertRaises(subsonic.TooLarge):
            subsonic.raw(BASE + "/stream", 5, limit=4096)

    def test_exactly_at_the_cap_is_accepted(self):
        Handler.routes["/fit"] = (200, {}, b"x" * 4096)
        self.assertEqual(len(subsonic.raw(BASE + "/fit", 5, limit=4096)), 4096)

    def test_api_call_drops_an_oversized_answer(self):
        pad = json.dumps({"subsonic-response": {"status": "ok", "pad": "x" * subsonic.MAX_JSON_BYTES}}).encode()
        Handler.routes["/rest/getNowPlaying"] = (200, {}, pad)
        with self.assertRaises(subsonic.TooLarge):
            subsonic.call(BASE, {"user": "u", "password": "p"}, "getNowPlaying", timeout=5)

    def test_api_call_still_works_under_the_cap(self):
        Handler.routes["/rest/ping"] = (200, {}, b'{"subsonic-response":{"status":"ok"}}')
        self.assertEqual(subsonic.call(BASE, {"user": "u", "password": "p"}, "ping", timeout=5)["status"], "ok")

    def test_redirect_intermediate_body_is_never_read(self):
        release = threading.Event()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(5)

        def handle(conn):
            with conn:
                try:
                    req = conn.recv(4096)
                    if b"GET /hop " in req:
                        conn.sendall(
                            b"HTTP/1.1 302 Found\r\n"
                            b"Location: /ok\r\n"
                            b"Content-Length: 104857600\r\n"
                            b"\r\n"
                        )
                        release.wait(5)
                    else:
                        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                except OSError:
                    pass

        def serve():
            try:
                for _ in range(2):
                    conn, _ = srv.accept()
                    threading.Thread(target=handle, args=(conn,), daemon=True).start()
            except OSError:
                pass

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        read_statuses = []
        orig_read = http.client.HTTPResponse.read

        def spy_read(resp, amt=None):
            read_statuses.append(resp.status)
            return orig_read(resp, amt)

        http.client.HTTPResponse.read = spy_read
        try:
            body = subsonic.raw("http://127.0.0.1:%d/hop" % port, timeout=2, limit=4096)
            self.assertEqual(body, b"{}")
            self.assertEqual(read_statuses, [200])
        finally:
            http.client.HTTPResponse.read = orig_read
            release.set()
            srv.close()
            t.join(timeout=2)

    def test_redirect_streaming_oversized_intermediate_body_is_not_drained(self):
        Handler.routes["/rest/hop_huge"] = (302, {"Location": "/rest/ok_after"}, b"x" * (4 * 1024 * 1024))
        Handler.routes["/rest/ok_after"] = (200, {}, b"{}")
        Handler.routes["/rest/hop_big_final"] = (302, {"Location": "/rest/big_final"}, b"x" * 100000)
        Handler.routes["/rest/big_final"] = (200, {}, b"x" * 5000)

        read_statuses = []
        orig_read = http.client.HTTPResponse.read

        def spy_read(resp, amt=None):
            read_statuses.append((resp.status, amt))
            return orig_read(resp, amt)

        http.client.HTTPResponse.read = spy_read
        try:
            self.assertEqual(subsonic.raw(BASE + "/rest/hop_huge", 5, limit=4096), b"{}")
            self.assertEqual(read_statuses, [(200, 4097)])
            read_statuses.clear()
            with self.assertRaises(subsonic.TooLarge):
                subsonic.raw(BASE + "/rest/hop_big_final", 5, limit=4096)
            self.assertEqual(read_statuses, [(200, 4097)])
        finally:
            http.client.HTTPResponse.read = orig_read


class ImageSanitizer(unittest.TestCase):
    def test_png_valid_adam7_indexed_and_metadata_stripping(self):
        # Basic RGB + zTXt/iCCP/tEXt bombs -> stripped cleanly and idempotent
        ztxt_bomb = b"Comment\x00\x00" + zlib.compress(b"A" * 5_000_000)
        iccp_bomb = b"ICC\x00\x00" + zlib.compress(b"B" * 5_000_000)
        raw_png = make_png(
            8, 8,
            extra_before=[(b"zTXt", ztxt_bomb), (b"iCCP", iccp_bomb)],
            extra_after=[(b"tEXt", b"Author\x00Secret")],
            split_idat=True,
        )
        res = cover.sanitize_image(raw_png)
        self.assertIsNotNone(res)
        ext, clean = res
        self.assertEqual(ext, "png")
        self.assertNotIn(b"zTXt", clean)
        self.assertNotIn(b"iCCP", clean)
        self.assertNotIn(b"tEXt", clean)
        self.assertEqual(cover.sanitize_image(clean), ("png", clean))

        # Adam7 interlaced
        adam7 = make_png(13, 11, color_type=6, bit_depth=8, interlace=1)
        self.assertEqual(cover.sanitize_image(adam7), ("png", adam7))

        # Indexed with PLTE + tRNS
        indexed = make_png(4, 4, color_type=3, bit_depth=2, plte=b"\x00\x00\x00\xff\xff\xff", trns=b"\x00\xff")
        self.assertEqual(cover.sanitize_image(indexed), ("png", indexed))

    def test_png_rejects_bombs_apng_bad_crc_non_contiguous_and_trailing(self):
        # Pixel bomb
        self.assertIsNone(cover.sanitize_image(make_png(2049, 10, idat_override=zlib.compress(b"\x00" * 10))))
        # IDAT decompression bomb (claims 4x4 RGB = 52 bytes, expands to 2 MiB)
        idat_bomb = zlib.compress(b"\x00" * (2 * 1024 * 1024))
        self.assertIsNone(cover.sanitize_image(make_png(4, 4, idat_override=idat_bomb)))
        # Truncated IDAT scanlines
        self.assertIsNone(cover.sanitize_image(make_png(4, 4, idat_override=zlib.compress(b"\x00" * 10))))
        # APNG
        self.assertIsNone(cover.sanitize_image(make_png(4, 4, extra_before=[(b"acTL", b"\x00\x00\x00\x02\x00\x00\x00\x00")])))
        # Bad CRC
        self.assertIsNone(cover.sanitize_image(make_png(4, 4, bad_crc_chunk=True)))
        # Non-contiguous IDAT
        self.assertIsNone(cover.sanitize_image(make_png(4, 4, split_idat=True, non_contig_idat=True)))
        # Trailing bytes after IEND
        self.assertIsNone(cover.sanitize_image(make_png(4, 4, trailing=b"junk")))
        # Invalid (color_type, bit_depth)
        self.assertIsNone(cover.sanitize_image(make_png(4, 4, color_type=2, bit_depth=4, idat_override=zlib.compress(b"\x00" * 4))))
        # PLTE on grayscale
        self.assertIsNone(cover.sanitize_image(make_png(4, 4, color_type=0, bit_depth=8, plte=b"\x00\x00\x00")))

    def test_jpeg_strips_app_and_com_and_rejects_bombs(self):
        raw_jpg = make_jpeg(
            16, 16,
            extra_segments=[(0xE0, b"JFIF\x00\x01\x01"), (0xE1, b"Exif\x00\x00secret"), (0xFE, b"comment")],
        )
        res = cover.sanitize_image(raw_jpg)
        self.assertIsNotNone(res)
        ext, clean = res
        self.assertEqual(ext, "jpg")
        self.assertNotIn(b"Exif", clean)
        self.assertNotIn(b"comment", clean)
        self.assertNotIn(b"JFIF", clean)
        self.assertEqual(cover.sanitize_image(clean), ("jpg", clean))

        # Pixel bomb
        self.assertIsNone(cover.sanitize_image(make_jpeg(3000, 100)))
        # DNL marker
        self.assertIsNone(cover.sanitize_image(make_jpeg(8, 8, add_dnl=True)))
        # Duplicate SOF
        self.assertIsNone(cover.sanitize_image(make_jpeg(8, 8, duplicate_sof=True)))
        # > 16 SOS scans
        self.assertIsNone(cover.sanitize_image(make_jpeg(8, 8, sos_count=17)))
        # 12-bit precision
        self.assertIsNone(cover.sanitize_image(make_jpeg(8, 8, precision=12)))
        # Trailing bytes after EOI
        self.assertIsNone(cover.sanitize_image(make_jpeg(8, 8, trailing=b"\x00")))

    def test_webp_strips_metadata_and_rejects_animated_and_bombs(self):
        # VP8 with EXIF/XMP/ICCP -> stripped & clean RIFF rebuilt
        raw_vp8 = make_webp_vp8(
            16, 16,
            vp8x_flags=0x2C,  # ICCP + EXIF + XMP
            extra_chunks=[(b"EXIF", b"secret-exif"), (b"XMP ", b"<xmp/>"), (b"ICCP", b"icc")],
        )
        res = cover.sanitize_image(raw_vp8)
        self.assertIsNotNone(res)
        ext, clean = res
        self.assertEqual(ext, "webp")
        self.assertNotIn(b"EXIF", clean)
        self.assertNotIn(b"XMP ", clean)
        self.assertNotIn(b"ICCP", clean)
        self.assertEqual(cover.sanitize_image(clean), ("webp", clean))

        # VP8L with metadata stripped
        raw_vp8l = make_webp_vp8l(16, 16, vp8x_flags=0x08, extra_chunks=[(b"EXIF", b"xyz")])
        res_l = cover.sanitize_image(raw_vp8l)
        self.assertIsNotNone(res_l)
        self.assertNotIn(b"EXIF", res_l[1])
        self.assertEqual(cover.sanitize_image(res_l[1]), res_l)

        # VP8X + ALPH + VP8 keeps ALPH and strips EXIF
        raw_alpha = make_webp_vp8(16, 16, vp8x_flags=0x18, alph=b"\x00\x01\x02", extra_chunks=[(b"EXIF", b"abc")])
        res_a = cover.sanitize_image(raw_alpha)
        self.assertIsNotNone(res_a)
        self.assertIn(b"ALPH", res_a[1])
        self.assertNotIn(b"EXIF", res_a[1])
        self.assertEqual(cover.sanitize_image(res_a[1]), res_a)

        # Animated WebP rejected (VP8X anim bit 0x02, ANIM, ANMF)
        self.assertIsNone(cover.sanitize_image(make_webp_vp8(16, 16, vp8x_flags=0x02)))
        self.assertIsNone(cover.sanitize_image(make_webp_vp8(16, 16, extra_chunks=[(b"ANIM", b"\x00" * 6)])))
        self.assertIsNone(cover.sanitize_image(make_webp_vp8(16, 16, extra_chunks=[(b"ANMF", b"\x00" * 16)])))
        # Pixel bomb and trailing bytes rejected
        self.assertIsNone(cover.sanitize_image(make_webp_vp8(2049, 10)))
        self.assertIsNone(cover.sanitize_image(make_webp_vp8l(10, 2049)))
        self.assertIsNone(cover.sanitize_image(make_webp_vp8(8, 8, trailing=b"x")))

    def test_gif_strips_extensions_and_rejects_multiframe_and_bombs(self):
        raw_gif = make_gif(
            4, 4,
            gce=b"\x00\x00\x00\x00",
            extra_ext=[(0xFE, b"\x06secret"), (0xFF, b"\x0bNETSCAPE2.0")],
        )
        res = cover.sanitize_image(raw_gif)
        self.assertIsNotNone(res)
        ext, clean = res
        self.assertEqual(ext, "gif")
        self.assertNotIn(b"secret", clean)
        self.assertNotIn(b"NETSCAPE", clean)
        self.assertIn(b"\x21\xf9\x04", clean)
        self.assertEqual(cover.sanitize_image(clean), ("gif", clean))

        # Multi-frame rejected
        self.assertIsNone(cover.sanitize_image(make_gif(4, 4, frames=2)))
        # Pixel bomb rejected
        self.assertIsNone(cover.sanitize_image(make_gif(2049, 4)))
        # Bad LZW min code size rejected
        self.assertIsNone(cover.sanitize_image(make_gif(4, 4, lzw_min=1)))
        self.assertIsNone(cover.sanitize_image(make_gif(4, 4, lzw_min=9)))
        # Trailing bytes rejected
        self.assertIsNone(cover.sanitize_image(make_gif(4, 4, trailing=b"x")))


class CoverCacheAndWorker(unittest.TestCase):
    cfg = {"user": "u", "password": "p"}

    def setUp(self):
        if os.path.isdir(cover.COVER_DIR):
            for f in os.listdir(cover.COVER_DIR):
                p = os.path.join(cover.COVER_DIR, f)
                if os.path.islink(p) or os.path.isfile(p):
                    os.unlink(p)

    def test_oversized_cover_is_not_written(self):
        Handler.routes["/rest/getCoverArt"] = (200, {}, VALID_PNG + b"x" * subsonic.MAX_COVER_BYTES)
        self.assertEqual(cover.fetch_and_cache(BASE, self.cfg, "big", 5), "")
        self.assertEqual(os.listdir(cover.COVER_DIR) if os.path.isdir(cover.COVER_DIR) else [], [])

    def test_redirected_cover_skips_intermediate_body_and_caps_final(self):
        Handler.routes["/rest/getCoverArt"] = (302, {"Location": "/rest/art_final"}, b"x" * (4 * 1024 * 1024))
        Handler.routes["/rest/art_final"] = (200, {}, VALID_PNG + b"x" * subsonic.MAX_COVER_BYTES)
        read_statuses = []
        orig_read = http.client.HTTPResponse.read

        def spy_read(resp, amt=None):
            read_statuses.append((resp.status, amt))
            return orig_read(resp, amt)

        http.client.HTTPResponse.read = spy_read
        try:
            self.assertEqual(cover.fetch_and_cache(BASE, self.cfg, "big-redir", 5), "")
            self.assertEqual(os.listdir(cover.COVER_DIR) if os.path.isdir(cover.COVER_DIR) else [], [])
            self.assertEqual(read_statuses, [(200, subsonic.MAX_COVER_BYTES + 1)])
        finally:
            http.client.HTTPResponse.read = orig_read

    def test_non_image_is_not_written(self):
        Handler.routes["/rest/getCoverArt"] = (200, {}, b"<html>not art</html>")
        self.assertEqual(cover.fetch_and_cache(BASE, self.cfg, "html", 5), "")
        self.assertEqual(os.listdir(cover.COVER_DIR) if os.path.isdir(cover.COVER_DIR) else [], [])

    def test_valid_cover_is_sanitized_hashed_and_revalidated_on_read(self):
        dirty_png = make_png(4, 4, extra_after=[(b"tEXt", b"k\x00secret")])
        Handler.routes["/rest/getCoverArt"] = (200, {}, dirty_png)
        uri = cover.fetch_and_cache(BASE, self.cfg, "al-1", 5)
        expected_hash = hashlib.sha256(b"al-1").hexdigest()[:32]
        self.assertTrue(uri.startswith("file:///"))
        self.assertTrue(uri.endswith("/%s.png" % expected_hash))
        stored = os.path.join(cover.COVER_DIR, expected_hash + ".png")
        st = os.lstat(stored)
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.lstat(cover.COVER_DIR).st_mode), 0o700)
        with open(stored, "rb") as f:
            self.assertNotIn(b"secret", f.read())

        # Tampering the cached file fails re-validation on read
        with open(stored, "ab") as f:
            f.write(b"tamper")
        self.assertEqual(cover.cached_cover_uri("al-1"), "")

        # Legacy .img files are never reused
        with open(os.path.join(cover.COVER_DIR, "al-1.img"), "wb") as f:
            f.write(VALID_PNG)
        self.assertEqual(cover.cached_cover_uri("al-1"), "")

    def test_cache_prune_caps_size_count_and_cleans_stale_tmp_and_legacy_img(self):
        subsonic.ensure_safe_dir(cover.COVER_DIR, 0o700)
        for i in range(6):
            p = os.path.join(cover.COVER_DIR, "%032x.png" % i)
            with open(p, "wb") as f:
                f.write(b"x" * 1000)
            os.utime(p, (1000 + i, 1000 + i))
        stale_tmp = os.path.join(cover.COVER_DIR, ".old.tmp")
        with open(stale_tmp, "wb") as f:
            f.write(b"tmp")
        os.utime(stale_tmp, (100, 100))
        legacy_img = os.path.join(cover.COVER_DIR, "legacy.img")
        with open(legacy_img, "wb") as f:
            f.write(b"img")

        cover.prune(cover.COVER_DIR, 100, 3500)
        self.assertEqual(
            sorted(os.listdir(cover.COVER_DIR)),
            ["%032x.png" % i for i in (3, 4, 5)],
        )
        cover.prune(cover.COVER_DIR, 2, 10 ** 9)
        self.assertEqual(
            sorted(os.listdir(cover.COVER_DIR)),
            ["%032x.png" % i for i in (4, 5)],
        )

    def test_poll_never_downloads_covers_and_worker_caches_asynchronously(self):
        write_config(url=BASE)
        if os.path.exists(subsonic.ENDPOINT_FILE):
            os.unlink(subsonic.ENDPOINT_FILE)
        Handler.hits.clear()
        Handler.routes["/rest/getNowPlaying"] = (
            200,
            {},
            json.dumps({
                "subsonic-response": {
                    "status": "ok",
                    "nowPlaying": {
                        "entry": [{
                            "id": "s-1",
                            "albumId": "alb/1?x=2",
                            "coverArt": "cov-async-1",
                            "playerName": "Phone",
                            "title": "Track\x00\nOne",
                            "artist": "Artist\x07",
                            "album": "Album",
                            "duration": 180,
                            "positionMs": 5000,
                            "state": "playing",
                        }]
                    },
                }
            }).encode(),
        )
        Handler.routes["/rest/getSong"] = (200, {}, b'{"subsonic-response":{"status":"ok","song":{"id":"s-1"}}}')
        Handler.routes["/rest/getCoverArt"] = (200, {}, VALID_PNG)

        env = os.environ.copy()
        p1 = subprocess.run(
            ["bash", os.path.join(HERE, "backend.sh")],
            env=env, capture_output=True, text=True, check=True,
        )
        d1 = json.loads(p1.stdout)
        self.assertTrue(d1["ok"])
        self.assertEqual(Handler.hits.get("/rest/getCoverArt", 0), 0)
        sess = d1["sessions"][0]
        self.assertEqual(sess["cover"], "")
        self.assertEqual(sess["cover_id"], "cov-async-1")
        self.assertEqual(sess["title"], "TrackOne")
        self.assertEqual(sess["artist"], "Artist")
        self.assertIn("/app/#/album/alb%2F1%3Fx%3D2/show", sess["web_url"])

        # Async cover worker downloads and caches it
        pc = subprocess.run(
            ["bash", os.path.join(HERE, "backend.sh"), "cover", "cov-async-1"],
            env=env, capture_output=True, text=True, check=True,
        )
        dc = json.loads(pc.stdout)
        self.assertTrue(dc["ok"])
        self.assertTrue(dc["cover"].startswith("file:///"))
        self.assertEqual(Handler.hits.get("/rest/getCoverArt", 0), 1)

        # Next poll sees the cached cover URI with zero cover network I/O
        p2 = subprocess.run(
            ["bash", os.path.join(HERE, "backend.sh")],
            env=env, capture_output=True, text=True, check=True,
        )
        d2 = json.loads(p2.stdout)
        self.assertEqual(d2["sessions"][0]["cover"], dc["cover"])
        self.assertEqual(Handler.hits.get("/rest/getCoverArt", 0), 1)


_TEST_CERT_PATHS = None


def _make_test_cert(testcase):
    global _TEST_CERT_PATHS
    if _TEST_CERT_PATHS is not None:
        return _TEST_CERT_PATHS
    if not shutil.which("openssl"):
        testcase.skipTest("openssl not installed")
    cert = os.path.join(TMP.name, "test-cert.pem")
    key = os.path.join(TMP.name, "test-key.pem")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", key, "-out", cert, "-days", "1",
            "-subj", "/CN=127.0.0.1",
            "-addext", "subjectAltName=IP:127.0.0.1",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    _TEST_CERT_PATHS = (cert, key)
    return _TEST_CERT_PATHS


def _start_raw_tcp_server(handler_fn, max_conns=4, ssl_ctx=None):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.listen(8)
    srv.settimeout(0.1)
    stop = threading.Event()

    def serve():
        count = 0
        while not stop.is_set() and count < max_conns:
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            conn.settimeout(None)
            count += 1

            def run(c=conn):
                try:
                    if ssl_ctx is not None:
                        c = ssl_ctx.wrap_socket(c, server_side=True)
                    with c:
                        handler_fn(c, stop)
                except OSError:
                    pass

            threading.Thread(target=run, daemon=True).start()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return srv, port, stop, thread


class WallClockDeadlines(unittest.TestCase):
    def test_zero_or_negative_timeout_fails_immediately(self):
        for t in (0, -1):
            with self.assertRaises(TimeoutError):
                subsonic.raw(BASE + "/rest/ok", t)

    def test_dns_resolution_enforces_wall_clock_deadline(self):
        orig = socket.getaddrinfo
        gate = threading.Event()

        def slow_dns(host, port, *a, **kw):
            gate.wait(5)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

        socket.getaddrinfo = slow_dns
        try:
            t0 = time.monotonic()
            with self.assertRaises(TimeoutError):
                subsonic._resolve_with_deadline("slow.example.invalid", 443, time.monotonic() + 0.25)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 0.8)
        finally:
            gate.set()
            socket.getaddrinfo = orig

    def test_tls_handshake_enforces_wall_clock_deadline(self):
        # Raw TCP server accepts connection and never completes TLS handshake.
        def hang_tls(conn, stop):
            stop.wait(5)

        srv, port, stop, thread = _start_raw_tcp_server(hang_tls, max_conns=2)
        try:
            t0 = time.monotonic()
            with self.assertRaises(TimeoutError):
                subsonic.raw("https://127.0.0.1:%d/fast" % port, timeout=0.35)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 1.0, "hung TLS handshake exceeded deadline: %.2fs" % elapsed)
        finally:
            stop.set()
            srv.close()
            thread.join(timeout=2)

    def test_slow_headers_enforce_wall_clock_deadline(self):
        def handle(conn, stop):
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 200 OK\r\n")
            for i in range(40):
                if stop.wait(0.08):
                    return
                conn.sendall(("X-Slow-%d: value\r\n" % i).encode())

        srv, port, stop, thread = _start_raw_tcp_server(handle)
        try:
            t0 = time.monotonic()
            with self.assertRaises(TimeoutError):
                subsonic.raw("http://127.0.0.1:%d/slow-hdr" % port, timeout=0.35)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 1.0)
        finally:
            stop.set()
            srv.close()
            thread.join(timeout=2)

    def test_slow_body_enforces_wall_clock_deadline(self):
        def handle(conn, stop):
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
            for _ in range(40):
                if stop.wait(0.08):
                    return
                conn.sendall(b"a")

        srv, port, stop, thread = _start_raw_tcp_server(handle)
        try:
            t0 = time.monotonic()
            with self.assertRaises(TimeoutError):
                subsonic.raw("http://127.0.0.1:%d/slow-body" % port, timeout=0.35)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 1.0)
        finally:
            stop.set()
            srv.close()
            thread.join(timeout=2)

    def test_slow_chunked_body_enforces_wall_clock_deadline(self):
        def handle(conn, stop):
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            for _ in range(40):
                if stop.wait(0.08):
                    return
                conn.sendall(b"1\r\nx\r\n")

        srv, port, stop, thread = _start_raw_tcp_server(handle)
        try:
            t0 = time.monotonic()
            with self.assertRaises(TimeoutError):
                subsonic.raw("http://127.0.0.1:%d/slow-chunked" % port, timeout=0.35)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 1.0)
        finally:
            stop.set()
            srv.close()
            thread.join(timeout=2)

    def test_slow_redirect_chain_shares_wall_clock_deadline(self):
        def handle(conn, stop):
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 302 Found\r\n")
            if stop.wait(0.15):
                return
            conn.sendall(b"Location: /hop\r\nContent-Length: 0\r\n\r\n")

        srv, port, stop, thread = _start_raw_tcp_server(handle, max_conns=8)
        try:
            t0 = time.monotonic()
            with self.assertRaises(TimeoutError):
                subsonic.raw("http://127.0.0.1:%d/hop" % port, timeout=0.35)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 0.9)
        finally:
            stop.set()
            srv.close()
            thread.join(timeout=2)

    def test_slow_https_headers_and_body_enforce_wall_clock_deadline(self):
        cert, key = _make_test_cert(self)
        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.load_cert_chain(cert, key)
        cli_ctx = ssl.create_default_context(cafile=cert)

        def handle(conn, stop):
            req = conn.recv(4096)
            if b"GET /fast " in req:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                return
            if b"GET /slow-hdr " in req:
                conn.sendall(b"HTTP/1.1 200 OK\r\n")
                for i in range(40):
                    if stop.wait(0.08):
                        return
                    conn.sendall(("X-Slow-%d: value\r\n" % i).encode())
                return
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
            for _ in range(40):
                if stop.wait(0.08):
                    return
                conn.sendall(b"a")

        srv, port, stop, thread = _start_raw_tcp_server(handle, max_conns=4, ssl_ctx=srv_ctx)
        orig_opener = subsonic._opener
        subsonic._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            subsonic._LoopbackHTTPHandler,
            subsonic._DeadlineHTTPSHandler(context=cli_ctx),
            subsonic._NoRedirects,
        )
        try:
            self.assertEqual(subsonic.raw("https://127.0.0.1:%d/fast" % port, timeout=2.0), b"{}")
            for path in ("/slow-hdr", "/slow-body"):
                t0 = time.monotonic()
                with self.assertRaises(TimeoutError, msg=path):
                    subsonic.raw("https://127.0.0.1:%d%s" % (port, path), timeout=0.35)
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 1.0)
        finally:
            subsonic._opener = orig_opener
            stop.set()
            srv.close()
            thread.join(timeout=2)

    def test_kodi_slow_body_enforces_wall_clock_deadline(self):
        def handle(conn, stop):
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n")
            for _ in range(40):
                if stop.wait(0.08):
                    return
                conn.sendall(b" ")

        srv, port, stop, thread = _start_raw_tcp_server(handle)
        try:
            t0 = time.monotonic()
            with self.assertRaises(TimeoutError):
                kodi.rpc(
                    {"url": "http://127.0.0.1:%d" % port, "user": "u", "password": "p"},
                    "Player.GetActivePlayers",
                    timeout=0.35,
                )
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 1.0)
        finally:
            stop.set()
            srv.close()
            thread.join(timeout=2)


class FailoverStateAndDataCaps(unittest.TestCase):
    def test_unwritable_endpoint_json_never_recurses(self):
        # Write a sticky public endpoint, then make STATE_DIR read-only (0o500).
        subsonic.save_json(subsonic.ENDPOINT_FILE, {"which": "public", "since": time.time()})
        os.chmod(subsonic.STATE_DIR, 0o500)
        calls = []
        orig_call = subsonic.call

        def fail_call(base, cfg, endpoint, **kw):
            calls.append(base)
            raise OSError("offline")

        subsonic.call = fail_call
        try:
            cfg = {"user": "u", "password": "p", "url": BASE, "public_url": "https://music.example.com"}
            with self.assertRaises(OSError):
                subsonic.pick_endpoint(cfg)
            # Each configured endpoint tried at most ONCE, zero recursion.
            self.assertEqual(calls, ["https://music.example.com", BASE])
        finally:
            subsonic.call = orig_call
            os.chmod(subsonic.STATE_DIR, 0o700)

    def test_future_endpoint_timestamp_is_ignored(self):
        subsonic.save_json(subsonic.ENDPOINT_FILE, {"which": "public", "since": time.time() + 99999})
        cfg = {"user": "u", "password": "p", "url": BASE, "public_url": "https://music.example.com"}
        on_public, _st, order = subsonic.endpoint_order(cfg)
        self.assertFalse(on_public)
        self.assertEqual([w for w, _, _ in order], ["lan", "public"])

    def test_symlink_safe_state_writes_and_reads(self):
        with tempfile.TemporaryDirectory() as d:
            victim = os.path.join(d, "victim.txt")
            with open(victim, "w") as f:
                f.write("untouched")

            # Symlinked target directory and symlinked ancestor directory are refused
            link_dir = os.path.join(d, "linkdir")
            os.symlink(d, link_dir)
            self.assertFalse(subsonic.atomic_write_bytes(os.path.join(link_dir, "state.json"), b"{}"))
            self.assertFalse(subsonic.atomic_write_bytes(os.path.join(link_dir, "sub", "state.json"), b"{}"))

            # World-writable non-sticky ancestor directory is refused
            ww_dir = os.path.join(d, "worldw")
            os.mkdir(ww_dir, 0o700)
            os.chmod(ww_dir, 0o777)
            try:
                self.assertFalse(subsonic.atomic_write_bytes(os.path.join(ww_dir, "sub", "state.json"), b"{}"))
            finally:
                os.chmod(ww_dir, 0o700)

            # Symlinked state file is replaced safely without following or clobbering victim
            safe_dir = os.path.join(d, "safe")
            os.mkdir(safe_dir, 0o700)
            link_file = os.path.join(safe_dir, "endpoint.json")
            os.symlink(victim, link_file)
            self.assertIsNone(subsonic.read_safe_file(link_file))
            self.assertTrue(subsonic.atomic_write_bytes(link_file, b'{"ok":true}'))
            self.assertFalse(os.path.islink(link_file))
            with open(victim) as f:
                self.assertEqual(f.read(), "untouched")

            # Non-regular file (FIFO) refused without blocking
            fifo = os.path.join(safe_dir, "pipe.json")
            os.mkfifo(fifo)
            self.assertIsNone(subsonic.read_safe_file(fifo))

    def test_public_endpoint_never_probes_plain_http_kodi_hostname(self):
        cert, key = _make_test_cert(self)
        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.load_cert_chain(cert, key)
        cli_ctx = ssl.create_default_context(cafile=cert)

        tls_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        tls_srv.socket = srv_ctx.wrap_socket(tls_srv.socket, server_side=True)
        port = tls_srv.server_address[1]
        t = threading.Thread(target=tls_srv.serve_forever, daemon=True)
        t.start()

        Handler.routes["/rest/getNowPlaying"] = (
            200, {},
            json.dumps({
                "subsonic-response": {
                    "status": "ok",
                    "nowPlaying": {
                        "entry": [{
                            "id": "s-pub",
                            "playerName": "KodiBox",
                            "title": "Song",
                            "duration": 200,
                            "positionMs": 1000,
                            "state": "playing",
                        }]
                    },
                }
            }).encode(),
        )
        Handler.routes["/rest/getSong"] = (200, {}, b'{"subsonic-response":{"status":"ok","song":{}}}')

        kodi_probed = [False]
        orig_kodi = kodi.is_playing
        orig_opener = subsonic._opener
        subsonic._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            subsonic._LoopbackHTTPHandler,
            subsonic._DeadlineHTTPSHandler(context=cli_ctx),
            subsonic._NoRedirects,
        )
        kodi.is_playing = lambda *a, **kw: (kodi_probed.__setitem__(0, True), True)[1]
        try:
            write_config(
                public_url="https://127.0.0.1:%d" % port,
                controllers=[{
                    "player": "KodiBox",
                    "type": "kodi",
                    "url": "http://kodi-hostname.local:8080",
                    "user": "k",
                    "password": "p",
                }],
            )
            if os.path.exists(subsonic.ENDPOINT_FILE):
                os.unlink(subsonic.ENDPOINT_FILE)

            import io
            buf = io.StringIO()
            old_stdout = sys.stdout
            sys.stdout = buf
            try:
                poll.main()
            finally:
                sys.stdout = old_stdout
            data = json.loads(buf.getvalue())
            self.assertTrue(data["ok"])
            self.assertEqual(data["endpoint"], "public")
            self.assertFalse(kodi_probed[0], "plain-HTTP Kodi hostname was probed while on public endpoint!")
            self.assertFalse(data["sessions"][0]["controllable"])
            self.assertIn("LAN-only", data["sessions"][0]["control_error"])
        finally:
            kodi.is_playing = orig_kodi
            subsonic._opener = orig_opener
            tls_srv.shutdown()
            tls_srv.server_close()
            t.join(timeout=2)

    def test_control_refuses_lan_only_kodi_when_public_sticky_or_public_only(self):
        Handler.hits.clear()
        Handler.routes["/rest/ping"] = (200, {}, b'{"subsonic-response":{"status":"ok"}}')
        Handler.routes["/jsonrpc"] = (200, {}, b'{"jsonrpc":"2.0","id":1,"result":"OK"}')

        # 1. Sticky public endpoint in endpoint.json refuses immediately with zero Kodi or Subsonic I/O.
        write_config(
            url=BASE,
            public_url="https://music.example.com",
            controllers=[{
                "player": "KodiBox",
                "type": "kodi",
                "url": BASE,
                "user": "k",
                "password": "secret",
            }],
        )
        subsonic.save_json(subsonic.ENDPOINT_FILE, {"which": "public", "since": time.time()})
        p = subprocess.run(
            ["bash", os.path.join(HERE, "backend.sh"), "control", "KodiBox", "playpause"],
            env=os.environ.copy(), capture_output=True, text=True,
        )
        self.assertNotEqual(p.returncode, 0)
        d = json.loads(p.stdout)
        self.assertFalse(d["ok"])
        self.assertIn("LAN-only", d["error"])
        self.assertEqual(Handler.hits.get("/jsonrpc", 0), 0)
        self.assertEqual(Handler.hits.get("/rest/ping", 0), 0)

        # 2. public_url-only config refuses plain-HTTP IP, plain-HTTP hostname, and private-IP HTTPS controllers.
        if os.path.exists(subsonic.ENDPOINT_FILE):
            os.unlink(subsonic.ENDPOINT_FILE)
        for ctl_url in (BASE, "http://kodi-hostname.local:8080", "https://192.168.50.20:8443"):
            write_config(
                public_url="https://music.example.com",
                controllers=[{
                    "player": "KodiBox",
                    "type": "kodi",
                    "url": ctl_url,
                    "user": "k",
                    "password": "secret",
                }],
            )
            p2 = subprocess.run(
                ["bash", os.path.join(HERE, "backend.sh"), "control", "KodiBox", "playpause"],
                env=os.environ.copy(), capture_output=True, text=True,
            )
            self.assertNotEqual(p2.returncode, 0, msg=ctl_url)
            d2 = json.loads(p2.stdout)
            self.assertFalse(d2["ok"], msg=ctl_url)
            self.assertIn("LAN-only", d2["error"], msg=ctl_url)
        self.assertEqual(Handler.hits.get("/jsonrpc", 0), 0)

    def test_control_blocks_stale_lan_row_after_network_change(self):
        cert, key = _make_test_cert(self)
        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.load_cert_chain(cert, key)
        cli_ctx = ssl.create_default_context(cafile=cert)

        tls_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        tls_srv.socket = srv_ctx.wrap_socket(tls_srv.socket, server_side=True)
        tls_port = tls_srv.server_address[1]
        t = threading.Thread(target=tls_srv.serve_forever, daemon=True)
        t.start()

        # Reserve and immediately close a local port to simulate an unreachable LAN server.
        dead = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        dead.bind(("127.0.0.1", 0))
        dead_port = dead.getsockname()[1]
        dead.close()

        Handler.hits.clear()
        Handler.routes["/rest/ping"] = (200, {}, b'{"subsonic-response":{"status":"ok"}}')
        Handler.routes["/jsonrpc"] = (200, {}, b'{"jsonrpc":"2.0","id":1,"result":"OK"}')

        orig_opener = subsonic._opener
        subsonic._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            subsonic._LoopbackHTTPHandler,
            subsonic._DeadlineHTTPSHandler(context=cli_ctx),
            subsonic._NoRedirects,
        )
        try:
            # Stale "lan" state right after a network change; Kodi URL points to a live
            # plain-HTTP listener (simulating a reused private address on the new network).
            write_config(
                url="https://127.0.0.1:%d" % dead_port,
                public_url="https://127.0.0.1:%d" % tls_port,
                controllers=[{
                    "player": "KodiBox",
                    "type": "kodi",
                    "url": BASE,
                    "user": "k",
                    "password": "secret",
                }],
            )
            subsonic.save_json(subsonic.ENDPOINT_FILE, {"which": "lan", "since": time.time()})

            import io
            buf = io.StringIO()
            old_stdout = sys.stdout
            old_argv = sys.argv
            sys.stdout = buf
            sys.argv = ["control.py", "KodiBox", "playpause"]
            try:
                with self.assertRaises(SystemExit) as cm:
                    control.main()
            finally:
                sys.stdout = old_stdout
                sys.argv = old_argv

            self.assertEqual(cm.exception.code, 1)
            data = json.loads(buf.getvalue())
            self.assertFalse(data["ok"])
            self.assertIn("LAN-only", data["error"])
            self.assertEqual(
                Handler.hits.get("/jsonrpc", 0), 0,
                "Kodi Basic credentials were sent over plain HTTP after network change!",
            )
            self.assertEqual(subsonic.load_json(subsonic.ENDPOINT_FILE, {}).get("which"), "public")

            # Also verify LAN-only config (no public_url) refuses when LAN is unreachable.
            write_config(
                url="https://127.0.0.1:%d" % dead_port,
                controllers=[{
                    "player": "KodiBox",
                    "type": "kodi",
                    "url": BASE,
                    "user": "k",
                    "password": "secret",
                }],
            )
            subsonic.save_json(subsonic.ENDPOINT_FILE, {"which": "lan", "since": time.time()})
            p = subprocess.run(
                ["bash", os.path.join(HERE, "backend.sh"), "control", "KodiBox", "playpause"],
                env=os.environ.copy(), capture_output=True, text=True,
            )
            self.assertNotEqual(p.returncode, 0)
            self.assertFalse(json.loads(p.stdout)["ok"])
            self.assertEqual(Handler.hits.get("/jsonrpc", 0), 0)
        finally:
            subsonic._opener = orig_opener
            tls_srv.shutdown()
            tls_srv.server_close()
            t.join(timeout=2)

    def test_control_succeeds_on_active_lan_and_allows_non_private_https_on_public(self):
        Handler.hits.clear()
        calls = [0]

        def kodi_ok(_req):
            calls[0] += 1
            if calls[0] == 1:
                return (200, {}, b'{"jsonrpc":"2.0","id":1,"result":[{"playerid":0,"type":"audio"}]}')
            return (200, {}, b'{"jsonrpc":"2.0","id":1,"result":"OK"}')

        Handler.routes["/rest/ping"] = (200, {}, b'{"subsonic-response":{"status":"ok"}}')
        Handler.routes["/jsonrpc"] = kodi_ok

        # Active LAN endpoint passes live ping check and dispatches Kodi command.
        write_config(
            url=BASE,
            public_url="https://music.example.com",
            controllers=[{
                "player": "KodiBox",
                "type": "kodi",
                "url": BASE,
                "user": "k",
                "password": "secret",
            }],
        )
        subsonic.save_json(subsonic.ENDPOINT_FILE, {"which": "lan", "since": time.time()})
        p = subprocess.run(
            ["bash", os.path.join(HERE, "backend.sh"), "control", "KodiBox", "playpause"],
            env=os.environ.copy(), capture_output=True, text=True, check=True,
        )
        d = json.loads(p.stdout)
        self.assertTrue(d["ok"])
        self.assertEqual(d["player"], "KodiBox")
        self.assertEqual(d["action"], "playpause")
        self.assertEqual(Handler.hits.get("/rest/ping", 0), 1)
        self.assertEqual(Handler.hits.get("/jsonrpc", 0), 2)

        # Non-private HTTPS controller is allowed even on public-only config.
        https_ctl = {
            "player": "RemoteKodi",
            "type": "kodi",
            "url": "https://kodi.example.com:8443",
            "user": "k",
            "password": "secret",
        }
        self.assertFalse(subsonic.is_lan_only_controller(https_ctl))
        write_config(public_url="https://music.example.com", controllers=[https_ctl])
        subsonic.save_json(subsonic.ENDPOINT_FILE, {"which": "public", "since": time.time()})

        called = []
        orig_kodi_control = kodi.control
        kodi.control = lambda ctl, act, **kw: called.append((ctl["url"], act))
        import io
        buf = io.StringIO()
        old_stdout = sys.stdout
        old_argv = sys.argv
        sys.stdout = buf
        sys.argv = ["control.py", "RemoteKodi", "stop"]
        try:
            with self.assertRaises(SystemExit) as cm:
                control.main()
        finally:
            kodi.control = orig_kodi_control
            sys.stdout = old_stdout
            sys.argv = old_argv

        self.assertEqual(cm.exception.code, 0)
        self.assertTrue(json.loads(buf.getvalue())["ok"])
        self.assertEqual(called, [("https://kodi.example.com:8443", "stop")])

    def test_poll_caps_sessions_strings_reports_subsonic_rejection_and_cools_down_getsong(self):
        write_config(url=BASE)
        if os.path.exists(subsonic.ENDPOINT_FILE):
            os.unlink(subsonic.ENDPOINT_FILE)
        if os.path.exists(poll.STARRED_FILE):
            os.unlink(poll.STARRED_FILE)

        # Subsonic RuntimeError reported cleanly instead of "unreachable"
        Handler.routes["/rest/getNowPlaying"] = (
            200, {},
            b'{"subsonic-response":{"status":"failed","error":{"code":70,"message":"item not found"}}}',
        )
        p_err = subprocess.run(
            ["bash", os.path.join(HERE, "backend.sh")],
            env=os.environ.copy(), capture_output=True, text=True,
        )
        self.assertNotEqual(p_err.returncode, 0)
        self.assertEqual(json.loads(p_err.stdout)["error"], "item not found")

        # 30 sessions capped at 20, long strings capped at 200, failing getSong enters cooldown
        entries = [
            {
                "id": "song-%d" % i,
                "albumId": "alb %d/x" % i,
                "playerName": "P" * 300,
                "title": "T" * 300,
                "artist": "A" * 300,
                "album": "B" * 300,
                "duration": 200,
                "positionMs": 1000 + i,
                "state": "playing",
            }
            for i in range(30)
        ]
        Handler.hits.clear()
        Handler.routes["/rest/getNowPlaying"] = (
            200, {},
            json.dumps({"subsonic-response": {"status": "ok", "nowPlaying": {"entry": entries}}}).encode(),
        )
        Handler.routes["/rest/getSong"] = (500, {}, b"err")

        p1 = subprocess.run(
            ["bash", os.path.join(HERE, "backend.sh")],
            env=os.environ.copy(), capture_output=True, text=True, check=True,
        )
        d1 = json.loads(p1.stdout)
        self.assertEqual(len(d1["sessions"]), poll.MAX_SESSIONS)
        s0 = d1["sessions"][0]
        self.assertEqual(len(s0["title"]), 200)
        self.assertEqual(len(s0["artist"]), 200)
        self.assertEqual(len(s0["player"]), 200)
        self.assertIn("%20", s0["web_url"])
        self.assertIn("%2F", s0["web_url"])
        hits_after_first = Handler.hits.get("/rest/getSong", 0)
        self.assertEqual(hits_after_first, poll.MAX_SESSIONS)

        # Second immediate poll skips getSong due to failure cooldown!
        subprocess.run(
            ["bash", os.path.join(HERE, "backend.sh")],
            env=os.environ.copy(), capture_output=True, text=True, check=True,
        )
        self.assertEqual(Handler.hits.get("/rest/getSong", 0), hits_after_first)

    def test_star_enforces_cache_cap_and_reports_rejection(self):
        write_config(url=BASE)
        if os.path.exists(subsonic.ENDPOINT_FILE):
            os.unlink(subsonic.ENDPOINT_FILE)

        # Pre-seed oversized starred.json (> STARRED_CACHE_MAX)
        big_cache = {
            "old-%d" % i: {"starred": True, "ts": 1000.0 + i}
            for i in range(subsonic.STARRED_CACHE_MAX + 50)
        }
        subsonic.save_json(poll.STARRED_FILE, big_cache)

        Handler.routes["/rest/ping"] = (200, {}, b'{"subsonic-response":{"status":"ok"}}')
        Handler.routes["/rest/star"] = (200, {}, b'{"subsonic-response":{"status":"ok"}}')
        p = subprocess.run(
            ["bash", os.path.join(HERE, "backend.sh"), "star", "new-song"],
            env=os.environ.copy(), capture_output=True, text=True, check=True,
        )
        self.assertTrue(json.loads(p.stdout)["ok"])
        after = subsonic.load_json(poll.STARRED_FILE, {})
        self.assertEqual(len(after), subsonic.STARRED_CACHE_MAX)
        self.assertTrue(after["new-song"]["starred"])

        # Subsonic rejection reported cleanly
        Handler.routes["/rest/star"] = (
            200, {},
            b'{"subsonic-response":{"status":"failed","error":{"code":70,"message":"song missing"}}}',
        )
        p2 = subprocess.run(
            ["bash", os.path.join(HERE, "backend.sh"), "star", "missing-song"],
            env=os.environ.copy(), capture_output=True, text=True,
        )
        self.assertNotEqual(p2.returncode, 0)
        self.assertEqual(json.loads(p2.stdout)["error"], "song missing")

    def test_credentialed_kodi_requires_https_for_non_loopback(self):
        Handler.hits.clear()
        Handler.routes["/rest/ping"] = (200, {}, b'{"subsonic-response":{"status":"ok"}}')
        Handler.routes["/rest/getNowPlaying"] = (
            200, {},
            json.dumps({
                "subsonic-response": {
                    "status": "ok",
                    "nowPlaying": {
                        "entry": [{
                            "id": "song-cred-1",
                            "playerName": "KodiBox",
                            "title": "Test Track",
                            "artist": "Test Artist",
                            "album": "Test Album",
                            "duration": 180,
                            "positionMs": 5000,
                            "state": "playing",
                        }]
                    },
                }
            }).encode(),
        )
        Handler.routes["/jsonrpc"] = (200, {}, b'{"jsonrpc":"2.0","id":1,"result":"OK"}')

        # 1. Literal RFC 1918 plain-HTTP with credentials must raise EndpointRefused in kodi.rpc,
        # fail closed in control.py (0 /jsonrpc hits), and emit control_error in poll.py without probing.
        for bad_lan in ("http://192.168.50.20:8080", "http://10.0.0.5:8080", "http://[fd00::1]:8080"):
            ctl = {"player": "KodiBox", "type": "kodi", "url": bad_lan, "user": "k", "password": "secret"}
            with self.assertRaises(subsonic.EndpointRefused, msg=bad_lan):
                kodi.rpc(ctl, "Player.GetActivePlayers", timeout=2)

            if os.path.exists(subsonic.ENDPOINT_FILE):
                os.unlink(subsonic.ENDPOINT_FILE)
            write_config(url=BASE, controllers=[ctl])

            p_ctl = subprocess.run(
                ["bash", os.path.join(HERE, "backend.sh"), "control", "KodiBox", "playpause"],
                env=os.environ.copy(), capture_output=True, text=True,
            )
            self.assertNotEqual(p_ctl.returncode, 0, msg=bad_lan)
            d_ctl = json.loads(p_ctl.stdout)
            self.assertFalse(d_ctl["ok"])
            self.assertIn("loopback", d_ctl["error"])

            p_poll = subprocess.run(
                ["bash", os.path.join(HERE, "backend.sh")],
                env=os.environ.copy(), capture_output=True, text=True, check=True,
            )
            d_poll = json.loads(p_poll.stdout)
            self.assertTrue(d_poll["ok"])
            self.assertFalse(d_poll["sessions"][0]["controllable"])
            self.assertIn("loopback", d_poll["sessions"][0]["control_error"])

        self.assertEqual(Handler.hits.get("/jsonrpc", 0), 0)

        # 2. Hostname resolving to RFC 1918 via DNS must be refused before socket connect/auth when credentialed.
        orig_gai = socket.getaddrinfo
        try:
            socket.getaddrinfo = lambda h, p, *a, **kw: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.50.20", 8080))
            ]
            with self.assertRaises(subsonic.EndpointRefused):
                kodi.rpc(
                    {"url": "http://kodi.local:8080", "user": "k", "password": "secret"},
                    "Player.GetActivePlayers",
                    timeout=2,
                )
        finally:
            socket.getaddrinfo = orig_gai

        # 3. Verify positive cases under their respective policies:
        #    - credentialed loopback HTTP (BASE) -> "loopback" allowed
        #    - credentialed HTTPS -> allowed
        #    - unauthenticated RFC 1918 HTTP -> "private" allowed
        cred_loopback = {"url": BASE, "user": "k", "password": "secret"}
        self.assertEqual(kodi.http_policy(cred_loopback), "loopback")
        subsonic.check_url(cred_loopback["url"], "controller url", allow_http=kodi.http_policy(cred_loopback))

        cred_https = {"url": "https://192.168.50.20:8443", "user": "k", "password": "secret"}
        self.assertEqual(kodi.http_policy(cred_https), "loopback")
        subsonic.check_url(cred_https["url"], "controller url", allow_http=kodi.http_policy(cred_https))

        anon_lan = {"url": "http://192.168.50.20:8080", "user": "", "password": ""}
        self.assertEqual(kodi.http_policy(anon_lan), "private")
        subsonic.check_url(anon_lan["url"], "controller url", allow_http=kodi.http_policy(anon_lan))

    def test_duplicate_controller_names_fail_closed_consistently(self):
        # 1. Shared controller_map / find_controller rejects exact, whitespace/control-char,
        #    3x, and 200-char truncation collisions while preserving unique controllers.
        long_prefix = "K" * subsonic.MAX_STRING_LEN
        cfg = {
            "controllers": [
                "not-a-dict",
                {"player": "   \x00\n", "type": "kodi", "url": BASE},
                {"player": "KodiUnique", "type": "kodi", "url": "https://kodi-u.example.com:8443"},
                {"player": "KodiDup", "type": "kodi", "url": "https://kodi-1.example.com:8443"},
                {"player": " KodiDup\n", "type": "kodi", "url": "https://kodi-2.example.com:8443"},
                {"player": "KodiDup\t", "type": "kodi", "url": "https://kodi-3.example.com:8443"},
                {"player": long_prefix + "-a", "type": "kodi", "url": "https://kodi-la.example.com:8443"},
                {"player": long_prefix + "-b", "type": "kodi", "url": "https://kodi-lb.example.com:8443"},
            ]
        }
        cmap, dups = subsonic.controller_map(cfg)
        self.assertEqual(set(cmap.keys()), {"KodiUnique"})
        self.assertEqual(dups, {"KodiDup", long_prefix})

        ctl_u, err_u = subsonic.find_controller(cfg, " KodiUnique ")
        self.assertIsNone(err_u)
        self.assertEqual(ctl_u["url"], "https://kodi-u.example.com:8443")

        ctl_d, err_d = subsonic.find_controller(cfg, "KodiDup")
        self.assertIsNone(ctl_d)
        self.assertIn("multiple controllers", err_d)

        ctl_l, err_l = subsonic.find_controller(cfg, long_prefix + "-z")
        self.assertIsNone(ctl_l)
        self.assertIn("multiple controllers", err_l)

        # 2. End-to-end: two live mock Kodi servers configured under the same normalized
        #    player name must NEVER be probed by poll.py or commanded by control.py, while
        #    a uniquely named Kodi controller in the same config works in both.
        kodi_hits = {"a": 0, "b": 0, "u": 0}

        def make_kodi_server(tag):
            class _KodiHandler(http.server.BaseHTTPRequestHandler):
                def log_message(self, *args):
                    pass

                def do_POST(self):
                    length = int(self.headers.get("Content-Length") or 0)
                    raw_body = self.rfile.read(length) if length else b"{}"
                    kodi_hits[tag] += 1
                    try:
                        method = json.loads(raw_body).get("method")
                    except Exception:
                        method = ""
                    if method == "Player.GetActivePlayers":
                        payload = b'{"jsonrpc":"2.0","id":1,"result":[{"playerid":0,"type":"audio"}]}'
                    else:
                        payload = b'{"jsonrpc":"2.0","id":1,"result":"OK"}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)

            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _KodiHandler)
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            return srv, th, "http://127.0.0.1:%d" % srv.server_address[1]

        srv_a, th_a, url_a = make_kodi_server("a")
        srv_b, th_b, url_b = make_kodi_server("b")
        srv_u, th_u, url_u = make_kodi_server("u")
        try:
            Handler.hits.clear()
            Handler.routes["/rest/ping"] = (200, {}, b'{"subsonic-response":{"status":"ok"}}')
            Handler.routes["/rest/getSong"] = (
                200, {}, b'{"subsonic-response":{"status":"ok","song":{"id":"s1"}}}'
            )
            Handler.routes["/rest/getNowPlaying"] = (
                200, {},
                json.dumps({
                    "subsonic-response": {
                        "status": "ok",
                        "nowPlaying": {
                            "entry": [
                                {
                                    "id": "dup-song",
                                    "playerName": "KodiDup",
                                    "title": "Dup Track",
                                    "artist": "Test Artist",
                                    "album": "Test Album",
                                    "duration": 200,
                                    "positionMs": 10000,
                                    "state": "playing",
                                },
                                {
                                    "id": "uniq-song",
                                    "playerName": "KodiUnique",
                                    "title": "Unique Track",
                                    "artist": "Test Artist",
                                    "album": "Test Album",
                                    "duration": 200,
                                    "positionMs": 5000,
                                    "state": "playing",
                                },
                                {
                                    "id": "other-song",
                                    "playerName": "UnsupportedPlayer",
                                    "title": "Other Track",
                                    "artist": "Test Artist",
                                    "album": "Test Album",
                                    "duration": 200,
                                    "positionMs": 3000,
                                    "state": "playing",
                                },
                                {
                                    "id": "unnamed-song",
                                    "playerName": "   ",
                                    "title": "Unnamed Track",
                                    "artist": "Test Artist",
                                    "album": "Test Album",
                                    "duration": 200,
                                    "positionMs": 1000,
                                    "state": "playing",
                                },
                            ]
                        },
                    }
                }).encode(),
            )

            if os.path.exists(subsonic.ENDPOINT_FILE):
                os.unlink(subsonic.ENDPOINT_FILE)
            write_config(
                url=BASE,
                controllers=[
                    {"player": "KodiDup", "type": "kodi", "url": url_a, "user": "k", "password": "secret"},
                    {"player": " KodiDup\n", "type": "kodi", "url": url_b, "user": "k", "password": "secret"},
                    {"player": "KodiUnique", "type": "kodi", "url": url_u, "user": "k", "password": "secret"},
                    {"player": "UnsupportedPlayer", "type": "other", "url": url_a},
                    {"player": "unknown", "type": "kodi", "url": url_a},
                ],
            )

            # poll.py: KodiDup fails closed (neither srv_a nor srv_b probed); KodiUnique probed;
            # UnsupportedPlayer and blank playerName are not controllable and do not probe srv_a.
            p_poll = subprocess.run(
                ["bash", os.path.join(HERE, "backend.sh")],
                env=os.environ.copy(), capture_output=True, text=True, check=True,
            )
            d_poll = json.loads(p_poll.stdout)
            self.assertTrue(d_poll["ok"])
            by_song = {s["song_id"]: s for s in d_poll["sessions"]}

            self.assertFalse(by_song["dup-song"]["controllable"])
            self.assertFalse(by_song["dup-song"]["confirmed"])
            self.assertIn("Multiple controllers", by_song["dup-song"]["control_error"])

            self.assertTrue(by_song["uniq-song"]["controllable"])
            self.assertTrue(by_song["uniq-song"]["confirmed"])
            self.assertIsNone(by_song["uniq-song"]["control_error"])

            self.assertFalse(by_song["other-song"]["controllable"])
            self.assertIn("Unsupported controller type", by_song["other-song"]["control_error"])

            self.assertFalse(by_song["unnamed-song"]["controllable"])
            self.assertEqual(by_song["unnamed-song"]["player"], "unknown")
            self.assertIn("No remote control", by_song["unnamed-song"]["control_error"])

            self.assertEqual(kodi_hits["a"], 0)
            self.assertEqual(kodi_hits["b"], 0)
            self.assertEqual(kodi_hits["u"], 1)

            # control.py: KodiDup fails closed with zero /rest/ping and zero Kodi RPC hits.
            Handler.hits.clear()
            p_dup = subprocess.run(
                ["bash", os.path.join(HERE, "backend.sh"), "control", "KodiDup", "playpause"],
                env=os.environ.copy(), capture_output=True, text=True,
            )
            self.assertNotEqual(p_dup.returncode, 0)
            d_dup = json.loads(p_dup.stdout)
            self.assertFalse(d_dup["ok"])
            self.assertIn("multiple controllers", d_dup["error"])
            self.assertEqual(Handler.hits.get("/rest/ping", 0), 0)
            self.assertEqual(kodi_hits["a"], 0)
            self.assertEqual(kodi_hits["b"], 0)

            # control.py: KodiUnique succeeds on the exact same controller srv_u.
            p_uniq = subprocess.run(
                ["bash", os.path.join(HERE, "backend.sh"), "control", "KodiUnique", "playpause"],
                env=os.environ.copy(), capture_output=True, text=True, check=True,
            )
            d_uniq = json.loads(p_uniq.stdout)
            self.assertTrue(d_uniq["ok"])
            self.assertEqual(d_uniq["player"], "KodiUnique")
            self.assertEqual(kodi_hits["a"], 0)
            self.assertEqual(kodi_hits["b"], 0)
            self.assertEqual(kodi_hits["u"], 3)  # 1 poll + GetActivePlayers + PlayPause
        finally:
            for srv, th in ((srv_a, th_a), (srv_b, th_b), (srv_u, th_u)):
                srv.shutdown()
                srv.server_close()
                th.join(timeout=2)

    def test_kodi_ignores_non_audio_players_for_liveness_and_control(self):
        # 1. Direct unit checks: active_audio_player(), is_playing(), and control()
        #    must NEVER fall back to video, picture, untyped, or invalid players.
        ctl = {"url": BASE, "user": "u", "password": "p"}
        non_audio_cases = (
            [{"playerid": 1, "type": "video"}],
            [{"playerid": 2, "type": "picture"}],
            [{"playerid": 1, "type": "video"}, {"playerid": 2, "type": "picture"}],
            [{"playerid": 0}],
            [{"playerid": 0, "type": ""}],
            [{"playerid": 0, "type": "Audio"}],
            [{"playerid": -1, "type": "audio"}],
            [{"playerid": True, "type": "audio"}],
            [],
        )
        for players in non_audio_cases:
            rpc_calls = []

            def make_handler(res_players):
                def _h(req):
                    body = json.loads(req.post_body or b"{}")
                    rpc_calls.append(body)
                    return (
                        200,
                        {},
                        json.dumps({"jsonrpc": "2.0", "id": 1, "result": res_players}).encode(),
                    )
                return _h

            Handler.routes["/jsonrpc"] = make_handler(players)
            self.assertIsNone(kodi.active_audio_player(ctl, timeout=2), msg=repr(players))
            self.assertFalse(kodi.is_playing(ctl, timeout=2), msg=repr(players))
            rpc_calls.clear()
            for action in ("playpause", "next", "previous", "stop"):
                with self.assertRaises(RuntimeError, msg=(players, action)) as cm:
                    kodi.control(ctl, action, timeout=2)
                self.assertIn("no audio", str(cm.exception))
            self.assertEqual(
                [c.get("method") for c in rpc_calls],
                ["Player.GetActivePlayers"] * 4,
                msg="non-audio players must never receive transport RPCs",
            )

        # 2. Mixed active players: must select ONLY the audio player, never the video/picture one.
        mixed_calls = []

        def mixed_handler(req):
            body = json.loads(req.post_body or b"{}")
            mixed_calls.append(body)
            if body.get("method") == "Player.GetActivePlayers":
                return (
                    200,
                    {},
                    json.dumps({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": [
                            {"playerid": 1, "type": "video"},
                            {"playerid": 2, "type": "picture"},
                            {"playerid": 0, "type": "audio"},
                        ],
                    }).encode(),
                )
            return (200, {}, b'{"jsonrpc":"2.0","id":1,"result":"OK"}')

        Handler.routes["/jsonrpc"] = mixed_handler
        self.assertEqual(kodi.active_audio_player(ctl, timeout=2), {"playerid": 0, "type": "audio"})
        self.assertTrue(kodi.is_playing(ctl, timeout=2))
        mixed_calls.clear()
        kodi.control(ctl, "stop", timeout=2)
        self.assertEqual([c.get("method") for c in mixed_calls], ["Player.GetActivePlayers", "Player.Stop"])
        self.assertEqual(mixed_calls[1].get("params"), {"playerid": 0})

        # 3. End-to-end via backend.sh (poll.py + control.py) against a live mock Kodi server:
        #    - When only video is active, poll.py drops the stale music row instead of confirming
        #      it, and control.py refuses all transport commands without touching the video player.
        #    - When picture + audio are both active, poll.py confirms the music row and control.py
        #      targets the audio playerid only.
        active_players = [{"playerid": 1, "type": "video"}]
        kodi_calls = []

        class _VideoKodiHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length) if length else b"{}")
                kodi_calls.append(body)
                if body.get("method") == "Player.GetActivePlayers":
                    payload = json.dumps({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": active_players,
                    }).encode()
                else:
                    payload = b'{"jsonrpc":"2.0","id":1,"result":"OK"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _VideoKodiHandler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        kodi_url = "http://127.0.0.1:%d" % srv.server_address[1]
        try:
            Handler.hits.clear()
            Handler.routes["/rest/ping"] = (200, {}, b'{"subsonic-response":{"status":"ok"}}')
            Handler.routes["/rest/getSong"] = (
                200, {}, b'{"subsonic-response":{"status":"ok","song":{"id":"stale-1"}}}'
            )
            Handler.routes["/rest/getNowPlaying"] = (
                200,
                {},
                json.dumps({
                    "subsonic-response": {
                        "status": "ok",
                        "nowPlaying": {
                            "entry": [
                                {
                                    "id": "stale-1",
                                    "playerName": "KodiLivingRoom",
                                    "title": "Test Track",
                                    "artist": "Test Artist",
                                    "album": "Test Album",
                                    "duration": 200,
                                    "positionMs": 45000,
                                    "state": "playing",
                                }
                            ]
                        },
                    }
                }).encode(),
            )

            if os.path.exists(subsonic.ENDPOINT_FILE):
                os.unlink(subsonic.ENDPOINT_FILE)
            write_config(
                url=BASE,
                controllers=[
                    {"player": "KodiLivingRoom", "type": "kodi", "url": kodi_url, "user": "k", "password": "secret"},
                ],
            )

            # Video-only active: poll.py must drop the stale music row (not confirm it).
            p_poll = subprocess.run(
                ["bash", os.path.join(HERE, "backend.sh")],
                env=os.environ.copy(), capture_output=True, text=True, check=True,
            )
            d_poll = json.loads(p_poll.stdout)
            self.assertTrue(d_poll["ok"])
            self.assertEqual(d_poll["sessions"], [])
            self.assertEqual([c.get("method") for c in kodi_calls], ["Player.GetActivePlayers"])

            # Video-only active: control.py must fail closed and never send transport RPCs.
            kodi_calls.clear()
            for action in ("playpause", "next", "previous", "stop"):
                p_ctl = subprocess.run(
                    ["bash", os.path.join(HERE, "backend.sh"), "control", "KodiLivingRoom", action],
                    env=os.environ.copy(), capture_output=True, text=True,
                )
                self.assertNotEqual(p_ctl.returncode, 0, msg=action)
                d_ctl = json.loads(p_ctl.stdout)
                self.assertFalse(d_ctl["ok"])
                self.assertIn("no audio", d_ctl["error"])
            self.assertEqual(
                [c.get("method") for c in kodi_calls],
                ["Player.GetActivePlayers"] * 4,
            )

            # Picture + audio active: poll.py confirms the session and control.py targets audio playerid 0.
            active_players[:] = [
                {"playerid": 2, "type": "picture"},
                {"playerid": 0, "type": "audio"},
            ]
            kodi_calls.clear()
            p_poll2 = subprocess.run(
                ["bash", os.path.join(HERE, "backend.sh")],
                env=os.environ.copy(), capture_output=True, text=True, check=True,
            )
            d_poll2 = json.loads(p_poll2.stdout)
            self.assertTrue(d_poll2["ok"])
            self.assertEqual(len(d_poll2["sessions"]), 1)
            self.assertTrue(d_poll2["sessions"][0]["confirmed"])
            self.assertTrue(d_poll2["sessions"][0]["controllable"])

            kodi_calls.clear()
            p_ctl2 = subprocess.run(
                ["bash", os.path.join(HERE, "backend.sh"), "control", "KodiLivingRoom", "playpause"],
                env=os.environ.copy(), capture_output=True, text=True, check=True,
            )
            d_ctl2 = json.loads(p_ctl2.stdout)
            self.assertTrue(d_ctl2["ok"])
            self.assertEqual(
                [c.get("method") for c in kodi_calls],
                ["Player.GetActivePlayers", "Player.PlayPause"],
            )
            self.assertEqual(kodi_calls[1].get("params"), {"playerid": 0})
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2)

    def test_poll_marks_permanent_vs_transient_faults(self):
        """Config, policy, and auth failures emit permanent=True; transient server/network failures emit permanent=False."""
        def run_poll(env=None):
            p = subprocess.run(
                ["bash", os.path.join(HERE, "backend.sh")],
                env=env or os.environ.copy(),
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p.returncode, 0)
            return json.loads(p.stdout)

        # 1. Missing config via backend.sh fast-fail
        env_missing = os.environ.copy()
        env_missing["OMARCHY_NAVIDROME_CONFIG"] = os.path.join(TMP.name, "missing-config.json")
        d = run_poll(env=env_missing)
        self.assertEqual(d["error"], "not configured")
        self.assertIs(d["permanent"], True)

        # 2. Corrupt JSON config
        with open(subsonic.CONFIG, "w") as f:
            f.write("{not json")
        d = run_poll()
        self.assertEqual(d["error"], "bad config")
        self.assertIs(d["permanent"], True)

        # 3. Malformed URL ("not a valid url") and disallowed plain HTTP URL
        write_config(url="http://[::1")
        d = run_poll()
        self.assertIn("not a valid url", d["error"])
        self.assertIs(d["permanent"], True)

        write_config(url="http://10.0.0.50:4533")
        d = run_poll()
        self.assertIn("must be https", d["error"])
        self.assertIs(d["permanent"], True)

        # 4. Subsonic auth failure (code 40)
        if os.path.exists(subsonic.ENDPOINT_FILE):
            os.unlink(subsonic.ENDPOINT_FILE)
        write_config(url=BASE)
        Handler.routes["/rest/getNowPlaying"] = (
            200,
            {"Content-Type": "application/json"},
            json.dumps({
                "subsonic-response": {
                    "status": "failed",
                    "error": {"code": 40, "message": "Wrong username or password"},
                }
            }).encode(),
        )
        d = run_poll()
        self.assertEqual(d["error"], "auth failed")
        self.assertIs(d["permanent"], True)

        # 5. Transient invalid server response (e.g. proxy/restart unexpected JSON shape)
        Handler.routes["/rest/getNowPlaying"] = (
            200,
            {"Content-Type": "application/json"},
            b"{}",
        )
        d = run_poll()
        self.assertEqual(d["error"], "invalid server response")
        self.assertIs(d["permanent"], False)

        # 6. Transient unreachable host (closed loopback port)
        dead = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        dead.bind(("127.0.0.1", 0))
        dead_port = dead.getsockname()[1]
        dead.close()
        if os.path.exists(subsonic.ENDPOINT_FILE):
            os.unlink(subsonic.ENDPOINT_FILE)
        write_config(url=f"http://127.0.0.1:{dead_port}")
        d = run_poll()
        self.assertEqual(d["error"], "unreachable")
        self.assertIs(d["permanent"], False)


if __name__ == "__main__":
    unittest.main(verbosity=2)

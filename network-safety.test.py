#!/usr/bin/env python3
"""Network safety rules for the Navidrome backend.

    python3 network-safety.test.py

1. Credentials never travel over plain HTTP outside a private network:
   `public_url` must be HTTPS; `url` may be HTTP only for a private/loopback host;
   a redirect may not move a request from HTTPS to HTTP or to another HTTP host.
2. Every network read is capped: an oversized API or cover-art answer is dropped
   before it is parsed or written, and the cover cache is capped per file, by
   file count and by total size.

Uses only a throwaway server on 127.0.0.1 and a temp directory.
"""
import http.client
import http.server
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
import urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
TMP = tempfile.TemporaryDirectory()
os.environ["XDG_STATE_HOME"] = TMP.name
os.environ["OMARCHY_NAVIDROME_CONFIG"] = os.path.join(TMP.name, "config.json")
import kodi      # noqa: E402
import poll      # noqa: E402
import subsonic  # noqa: E402

PNG = b"\x89PNG\r\n\x1a\n"


class Handler(http.server.BaseHTTPRequestHandler):
    routes = {}

    def do_GET(self):
        status, headers, body = self.routes[self.path.split("?")[0]]
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass  # the client hung up at its cap, which is the point

    def log_message(self, *a):
        pass


def setUpModule():
    global SERVER, BASE
    SERVER = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=SERVER.serve_forever, daemon=True).start()
    BASE = "http://127.0.0.1:%d" % SERVER.server_address[1]


def tearDownModule():
    SERVER.shutdown()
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

    def test_lan_url_literal_ips_and_schemes(self):
        for ok in ("http://127.0.0.1:4533", "http://localhost:4533", "http://10.0.0.5:4533",
                   "http://172.16.4.4", "http://192.168.50.2:4533", "http://musicbox:4533",
                   "http://musicbox.local:4533", "http://[::1]:4533", "https://music.example.com"):
            write_config(url=ok)
            self.assertEqual(subsonic.load_config()["url"], ok)
        for bad in ("http://203.0.113.9:4533", "http://8.8.8.8", "http://172.32.0.1",
                    "http://0.0.0.0:4533", "http://[::ffff:8.8.8.8]:4533",
                    "file:///etc/passwd", "musicbox:4533"):
            write_config(url=bad)
            with self.assertRaises(subsonic.EndpointRefused, msg=bad) as cm:
                subsonic.load_config()
            self.assertIn("url must be https unless it is a private or loopback address", str(cm.exception))

    def test_connection_enforces_private_boundary_regardless_of_hostname_spelling(self):
        port = SERVER.server_address[1]
        orig = socket.getaddrinfo
        Handler.routes["/rest/ping"] = (200, {}, b'{"subsonic-response":{"status":"ok"}}')
        try:
            # LAN-looking hostnames resolving to a public IP must be refused BEFORE connecting.
            for name in ("musicbox", "musicbox.local", "localhost", "music.example.com"):
                socket.getaddrinfo = lambda h, p, *a, **kw: [
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.5", port))
                ]
                with self.assertRaises(subsonic.EndpointRefused, msg=name):
                    subsonic.call("http://%s:%d" % (name, port), {"user": "u", "password": "p"}, "ping", timeout=2)

            # Mixed private + public DNS answers must be refused.
            socket.getaddrinfo = lambda h, p, *a, **kw: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.5", port)),
            ]
            with self.assertRaises(subsonic.EndpointRefused):
                subsonic.call("http://musicbox.local:%d" % port, {"user": "u", "password": "p"}, "ping", timeout=2)

            # IPv4-mapped IPv6 public address must be refused.
            socket.getaddrinfo = lambda h, p, *a, **kw: [
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:8.8.8.8", port, 0, 0)),
            ]
            with self.assertRaises(subsonic.EndpointRefused):
                subsonic.call("http://musicbox.local:%d" % port, {"user": "u", "password": "p"}, "ping", timeout=2)

            # A hostname resolving solely to loopback connects to the verified IP and succeeds.
            socket.getaddrinfo = lambda h, p, *a, **kw: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
            ]
            body = subsonic.call("http://musicbox.local:%d" % port, {"user": "u", "password": "p"}, "ping", timeout=2)
            self.assertEqual(body["status"], "ok")
        finally:
            socket.getaddrinfo = orig

    def test_redirect_to_another_host_is_refused(self):
        Handler.routes["/rest/hop"] = (302, {"Location": "http://localhost:%d/rest/ok" % SERVER.server_address[1]}, b"")
        Handler.routes["/rest/hop_https"] = (302, {"Location": "https://evil.example.com/rest/ok"}, b"")
        Handler.routes["/rest/hop_proto_rel"] = (302, {"Location": "//evil.example.com/rest/ok"}, b"")
        Handler.routes["/rest/hop_port"] = (302, {"Location": "http://127.0.0.1:%d/rest/ok" % (SERVER.server_address[1] + 1)}, b"")
        Handler.routes["/rest/hop_userinfo"] = (302, {"Location": "https://user@127.0.0.1/rest/ok"}, b"")
        Handler.routes["/rest/hop_file"] = (302, {"Location": "file:///etc/passwd"}, b"")
        Handler.routes["/rest/ok"] = (200, {}, b"{}")
        for path in ("/rest/hop", "/rest/hop_https", "/rest/hop_proto_rel",
                     "/rest/hop_port", "/rest/hop_userinfo", "/rest/hop_file"):
            with self.assertRaises(urllib.error.HTTPError, msg=path):
                subsonic.raw(BASE + path, 5)
        self.assertFalse(subsonic._is_safe_redirect("https://music.example.com/rest/ping", "http://music.example.com/rest/ping"))
        self.assertFalse(subsonic._is_safe_redirect("http://127.0.0.1:4533/a", "http://127.0.0.1:99999/b"))
        self.assertTrue(subsonic._is_safe_redirect("http://127.0.0.1:4533/a", "https://127.0.0.1/b"))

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

    def test_kodi_controller_enforces_private_boundary(self):
        with self.assertRaises(subsonic.EndpointRefused):
            kodi.rpc({"url": "http://203.0.113.5:8080", "user": "u", "password": "p"}, "Player.GetActivePlayers", timeout=2)
        orig = socket.getaddrinfo
        try:
            socket.getaddrinfo = lambda h, p, *a, **kw: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.5", 8080))
            ]
            with self.assertRaises(subsonic.EndpointRefused):
                kodi.rpc({"url": "http://kodi.local:8080", "user": "u", "password": "p"}, "Player.GetActivePlayers", timeout=2)
        finally:
            socket.getaddrinfo = orig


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
        # Raw server sends 302 headers claiming a 100 MiB body and withholds the
        # body until the test finishes. If the client tried to drain the 302
        # body (urllib's default HTTPRedirectHandler behaviour), it would hang
        # and time out instead of closing the hop immediately.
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
        # Undeclared (close-delimited) multi-MiB 302 body must never be read
        # before following the redirect, and the final cap still applies.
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


class CoverCache(unittest.TestCase):
    cfg = {"user": "u", "password": "p"}

    def setUp(self):
        for f in os.listdir(poll.COVER_DIR) if os.path.isdir(poll.COVER_DIR) else []:
            os.unlink(os.path.join(poll.COVER_DIR, f))

    def test_oversized_cover_is_not_written(self):
        Handler.routes["/rest/getCoverArt"] = (200, {}, PNG + b"x" * subsonic.MAX_COVER_BYTES)
        self.assertEqual(poll.cover_path(BASE, self.cfg, "big", 5), "")
        self.assertEqual(os.listdir(poll.COVER_DIR) if os.path.isdir(poll.COVER_DIR) else [], [])

    def test_redirected_cover_skips_intermediate_body_and_caps_final(self):
        Handler.routes["/rest/getCoverArt"] = (302, {"Location": "/rest/art_final"}, b"x" * (4 * 1024 * 1024))
        Handler.routes["/rest/art_final"] = (200, {}, PNG + b"x" * subsonic.MAX_COVER_BYTES)
        read_statuses = []
        orig_read = http.client.HTTPResponse.read

        def spy_read(resp, amt=None):
            read_statuses.append((resp.status, amt))
            return orig_read(resp, amt)

        http.client.HTTPResponse.read = spy_read
        try:
            self.assertEqual(poll.cover_path(BASE, self.cfg, "big-redir", 5), "")
            self.assertEqual(os.listdir(poll.COVER_DIR) if os.path.isdir(poll.COVER_DIR) else [], [])
            self.assertEqual(read_statuses, [(200, subsonic.MAX_COVER_BYTES + 1)])
        finally:
            http.client.HTTPResponse.read = orig_read

    def test_non_image_is_not_written(self):
        Handler.routes["/rest/getCoverArt"] = (200, {}, b"<html>not art</html>")
        self.assertEqual(poll.cover_path(BASE, self.cfg, "html", 5), "")
        self.assertEqual(os.listdir(poll.COVER_DIR) if os.path.isdir(poll.COVER_DIR) else [], [])

    def test_normal_cover_is_cached(self):
        Handler.routes["/rest/getCoverArt"] = (200, {}, PNG + b"x" * 1000)
        path = poll.cover_path(BASE, self.cfg, "al-1", 5)
        self.assertTrue(path.endswith("al-1.img"))
        self.assertEqual(os.path.getsize(path), 1008)

    def test_cache_is_capped_by_total_size_and_by_count(self):
        os.makedirs(poll.COVER_DIR, exist_ok=True)
        for i in range(6):
            p = os.path.join(poll.COVER_DIR, "c%d.img" % i)
            with open(p, "wb") as f:
                f.write(b"x" * 1000)
            os.utime(p, (1000 + i, 1000 + i))
        poll.prune(poll.COVER_DIR, ".img", 100, 3500)                 # size cap: 3 newest stay
        self.assertEqual(sorted(os.listdir(poll.COVER_DIR)), ["c3.img", "c4.img", "c5.img"])
        poll.prune(poll.COVER_DIR, ".img", 2, 10 ** 9)                # count cap: 2 newest stay
        self.assertEqual(sorted(os.listdir(poll.COVER_DIR)), ["c4.img", "c5.img"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

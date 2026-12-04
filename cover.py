#!/usr/bin/env python3
"""Sanitized cover art cache and async fetch worker.

    cover.py <coverId>

Downloaded cover art is parsed, dimension-checked, stripped of all metadata and
ancillary/extension chunks, and stored atomically as `<sha256[:32]>.<ext>`
inside `~/.local/state/omarchy-navidrome/covers/` (0o700 dir, 0o600 files).

poll.py imports cached_cover_uri() from here so polling NEVER performs cover
network I/O. NavidromeService.qml runs `backend.sh cover <coverId>` on a
dedicated background Process when a session has no locally cached cover yet.
"""

import hashlib
import json
import os
import pathlib
import stat
import struct
import sys
import time
import urllib.parse
import zlib

import subsonic

COVER_DIR = os.path.join(subsonic.STATE_DIR, "covers")
COVER_CACHE_MAX = 100
COVER_CACHE_MAX_BYTES = 32 * 1024 * 1024
COVER_DEADLINE_SEC = 10.0

MAX_DIM = 2048
MAX_PIXELS = 4_194_304
MAX_COVER_BYTES = subsonic.MAX_COVER_BYTES

VALID_EXTS = ("png", "jpg", "webp", "gif")
STALE_TMP_SEC = 300

_PNG_SIG = b"\x89PNG\r\n\x1a\n"
_PNG_ALLOWED_DEPTHS = {
    0: (1, 2, 4, 8, 16),
    2: (8, 16),
    3: (1, 2, 4, 8),
    4: (8, 16),
    6: (8, 16),
}
_PNG_CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
_ADAM7_PASSES = (
    (0, 0, 8, 8),
    (4, 0, 8, 8),
    (0, 4, 4, 8),
    (2, 0, 4, 4),
    (0, 2, 2, 4),
    (1, 0, 2, 2),
    (0, 1, 1, 2),
)


def _valid_dims(w, h):
    return 1 <= w <= MAX_DIM and 1 <= h <= MAX_DIM and (w * h) <= MAX_PIXELS


def _png_expected_scanline_bytes(width, height, color_type, bit_depth, interlace):
    bpp = _PNG_CHANNELS[color_type] * bit_depth

    def pass_bytes(pw, ph):
        if pw <= 0 or ph <= 0:
            return 0
        row_bytes = (pw * bpp + 7) // 8
        return ph * (1 + row_bytes)

    if interlace == 0:
        return pass_bytes(width, height)
    total = 0
    for x0, y0, dx, dy in _ADAM7_PASSES:
        pw = ((width - x0 + dx - 1) // dx) if width > x0 else 0
        ph = ((height - y0 + dy - 1) // dy) if height > y0 else 0
        total += pass_bytes(pw, ph)
    return total


def _sanitize_png(data):
    n = len(data)
    if n < 33 or data[:8] != _PNG_SIG:
        return None

    pos = 8
    ihdr_raw = None
    plte_raw = None
    plte_entries = 0
    trns_raw = None
    idat_chunks = []
    idat_payloads = []
    seen_idat = False
    idat_ended = False
    seen_iend = False
    iend_raw = None

    width = height = bit_depth = color_type = interlace = 0

    while pos < n:
        if pos + 12 > n:
            return None
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        if length > 0x7FFFFFFF or pos + 12 + length > n:
            return None
        ctype = data[pos + 4 : pos + 8]
        if not all((65 <= b <= 90) or (97 <= b <= 122) for b in ctype):
            return None
        payload_start = pos + 8
        payload_end = payload_start + length
        stored_crc = struct.unpack(">I", data[payload_end : payload_end + 4])[0]
        if (zlib.crc32(data[pos + 4 : payload_end]) & 0xFFFFFFFF) != stored_crc:
            return None

        raw_chunk = data[pos : payload_end + 4]
        payload = data[payload_start:payload_end]
        pos = payload_end + 4

        if ihdr_raw is None:
            if ctype != b"IHDR" or length != 13:
                return None
            width, height, bit_depth, color_type, comp, filt, interlace = struct.unpack(
                ">IIBBBBB", payload
            )
            if not _valid_dims(width, height):
                return None
            if comp != 0 or filt != 0 or interlace not in (0, 1):
                return None
            if color_type not in _PNG_ALLOWED_DEPTHS:
                return None
            if bit_depth not in _PNG_ALLOWED_DEPTHS[color_type]:
                return None
            ihdr_raw = raw_chunk
            continue

        if ctype == b"IHDR":
            return None
        if ctype in (b"acTL", b"fcTL", b"fdAT"):
            return None

        if ctype == b"PLTE":
            if seen_idat or plte_raw is not None:
                return None
            if color_type in (0, 4):
                return None
            if length == 0 or (length % 3) != 0:
                return None
            plte_entries = length // 3
            if plte_entries > 256:
                return None
            if color_type == 3 and plte_entries > (1 << bit_depth):
                return None
            plte_raw = raw_chunk
        elif ctype == b"tRNS":
            if seen_idat or trns_raw is not None:
                return None
            if color_type == 0:
                if length != 2:
                    return None
            elif color_type == 2:
                if length != 6:
                    return None
            elif color_type == 3:
                if plte_raw is None or not (1 <= length <= plte_entries):
                    return None
            else:
                return None
            trns_raw = raw_chunk
        elif ctype == b"IDAT":
            if idat_ended:
                return None
            if color_type == 3 and plte_raw is None:
                return None
            seen_idat = True
            idat_chunks.append(raw_chunk)
            idat_payloads.append(payload)
        elif ctype == b"IEND":
            if length != 0 or pos != n:
                return None
            seen_iend = True
            iend_raw = raw_chunk
            break
        else:
            # All ancillary chunks (zTXt, iCCP, tEXt, iTXt, eXIf, etc.) are
            # stripped after CRC validation; any chunk after IDAT terminates
            # the contiguous IDAT sequence.
            if seen_idat:
                idat_ended = True

    if not seen_iend or not seen_idat or pos != n:
        return None
    if color_type == 3 and plte_raw is None:
        return None

    expected = _png_expected_scanline_bytes(width, height, color_type, bit_depth, interlace)
    try:
        dec = zlib.decompressobj()
        total = 0
        for chunk in idat_payloads:
            if not chunk:
                continue
            if dec.eof:
                return None
            budget = (expected + 1) - total
            if budget <= 0:
                return None
            out = dec.decompress(chunk, budget)
            total += len(out)
            if total > expected or dec.unconsumed_tail:
                return None
        if not dec.eof or dec.unused_data:
            return None
        if dec.flush():
            return None
        if total != expected:
            return None
    except zlib.error:
        return None

    parts = [_PNG_SIG, ihdr_raw]
    if plte_raw is not None:
        parts.append(plte_raw)
    if trns_raw is not None:
        parts.append(trns_raw)
    parts.extend(idat_chunks)
    parts.append(iend_raw)
    clean = b"".join(parts)
    if len(clean) > MAX_COVER_BYTES:
        return None
    return clean


def _sanitize_jpeg(data):
    n = len(data)
    if n < 4 or data[:2] != b"\xff\xd8":
        return None

    out = [b"\xff\xd8"]
    pos = 2
    seen_sof = False
    num_comp = 0
    sos_count = 0
    seen_eoi = False

    while pos < n:
        if data[pos] != 0xFF:
            return None
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            return None
        marker = data[pos]
        pos += 1

        if marker == 0x00 or marker == 0xD8 or marker == 0xDC:
            return None
        if marker == 0x01 or (0xD0 <= marker <= 0xD7):
            return None
        if marker == 0xD9:
            if not seen_sof or sos_count < 1 or pos != n:
                return None
            out.append(b"\xff\xd9")
            seen_eoi = True
            break

        if pos + 2 > n:
            return None
        seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
        if seg_len < 2 or pos + seg_len > n:
            return None
        seg_body = data[pos + 2 : pos + seg_len]
        seg_raw = bytes((0xFF, marker)) + data[pos : pos + seg_len]
        pos += seg_len

        if marker in (0xC0, 0xC1, 0xC2):
            if seen_sof or len(seg_body) < 6:
                return None
            precision, height, width, comps = struct.unpack(">BHHB", seg_body[:6])
            if precision != 8 or comps not in (1, 3, 4):
                return None
            if len(seg_body) != 6 + 3 * comps:
                return None
            if not _valid_dims(width, height):
                return None
            for i in range(comps):
                hv = seg_body[6 + 3 * i + 1]
                h_samp, v_samp = hv >> 4, hv & 0x0F
                if not (1 <= h_samp <= 4 and 1 <= v_samp <= 4):
                    return None
            seen_sof = True
            num_comp = comps
            out.append(seg_raw)
        elif (0xE0 <= marker <= 0xEF) or marker == 0xFE:
            # Strip ALL APP0-APP15 and COM metadata segments.
            continue
        elif marker in (0xC4, 0xDB):
            out.append(seg_raw)
        elif marker == 0xDD:
            if seg_len != 4:
                return None
            out.append(seg_raw)
        elif marker == 0xDA:
            if not seen_sof:
                return None
            sos_count += 1
            if sos_count > 16:
                return None
            if len(seg_body) < 4:
                return None
            ns = seg_body[0]
            if not (1 <= ns <= num_comp) or len(seg_body) != 1 + 2 * ns + 3:
                return None
            out.append(seg_raw)

            ecs_start = pos
            found_marker = False
            while pos < n:
                idx = data.find(b"\xff", pos)
                if idx < 0 or idx + 1 >= n:
                    return None
                nxt = data[idx + 1]
                if nxt == 0x00 or (0xD0 <= nxt <= 0xD7):
                    pos = idx + 2
                    continue
                if nxt == 0xFF:
                    j = idx + 1
                    while j < n and data[j] == 0xFF:
                        j += 1
                    if j >= n or data[j] == 0x00:
                        return None
                    if 0xD0 <= data[j] <= 0xD7:
                        pos = j + 1
                        continue
                    out.append(data[ecs_start:idx])
                    pos = idx
                    found_marker = True
                    break
                out.append(data[ecs_start:idx])
                pos = idx
                found_marker = True
                break
            if not found_marker:
                return None
        else:
            # Reject arithmetic/lossless/hierarchical/reserved/unknown markers.
            return None

    if not seen_eoi or not seen_sof or sos_count < 1 or pos != n:
        return None
    clean = b"".join(out)
    if len(clean) > MAX_COVER_BYTES:
        return None
    return clean


def _riff_chunk(fcc, payload):
    pad = b"\x00" if (len(payload) & 1) else b""
    return fcc + struct.pack("<I", len(payload)) + payload + pad


def _sanitize_webp(data):
    n = len(data)
    if n < 12 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        return None
    riff_size = struct.unpack("<I", data[4:8])[0]
    if riff_size < 4 or riff_size + 8 != n:
        return None

    pos = 12
    vp8x = None
    alph_payload = None
    img_chunk = None  # (fcc, payload, w, h)

    while pos < n:
        if pos + 8 > n:
            return None
        fcc = data[pos : pos + 4]
        clen = struct.unpack("<I", data[pos + 4 : pos + 8])[0]
        pad = clen & 1
        end = pos + 8 + clen + pad
        if end > n:
            return None
        if pad and data[pos + 8 + clen] != 0:
            return None
        payload = data[pos + 8 : pos + 8 + clen]
        first_chunk = (pos == 12)
        pos = end

        if fcc in (b"ANIM", b"ANMF"):
            return None
        if fcc == b"VP8X":
            if not first_chunk or vp8x is not None or clen != 10:
                return None
            flags = payload[0]
            if flags & 0x02:
                return None  # animated WebP
            if flags & 0xC1:
                return None  # reserved flags must be zero
            cw = 1 + (payload[4] | (payload[5] << 8) | (payload[6] << 16))
            ch = 1 + (payload[7] | (payload[8] << 8) | (payload[9] << 16))
            if not _valid_dims(cw, ch):
                return None
            vp8x = (flags, cw, ch)
        elif fcc == b"ALPH":
            if vp8x is None or not (vp8x[0] & 0x10):
                return None
            if alph_payload is not None or img_chunk is not None or clen < 1:
                return None
            alph_payload = payload
        elif fcc == b"VP8 ":
            if img_chunk is not None or clen < 10:
                return None
            tag = payload[0] | (payload[1] << 8) | (payload[2] << 16)
            if (tag & 1) != 0:
                return None  # not a keyframe
            if payload[3:6] != b"\x9d\x01\x2a":
                return None
            raw_w, raw_h = struct.unpack("<HH", payload[6:10])
            w, h = raw_w & 0x3FFF, raw_h & 0x3FFF
            if not _valid_dims(w, h):
                return None
            if vp8x is not None and (w != vp8x[1] or h != vp8x[2]):
                return None
            img_chunk = (b"VP8 ", payload, w, h)
        elif fcc == b"VP8L":
            if img_chunk is not None or alph_payload is not None or clen < 5:
                return None
            if payload[0] != 0x2F:
                return None
            bits = struct.unpack("<I", payload[1:5])[0]
            version = (bits >> 29) & 0x7
            if version != 0:
                return None
            w = (bits & 0x3FFF) + 1
            h = ((bits >> 14) & 0x3FFF) + 1
            if not _valid_dims(w, h):
                return None
            if vp8x is not None and (w != vp8x[1] or h != vp8x[2]):
                return None
            img_chunk = (b"VP8L", payload, w, h)
        else:
            # Strip ICCP, EXIF, XMP , and any unknown chunks.
            continue

    if pos != n or img_chunk is None:
        return None

    fcc, payload, w, h = img_chunk
    if alph_payload is not None:
        vp8x_payload = (
            bytes((0x10, 0, 0, 0))
            + (w - 1).to_bytes(3, "little")
            + (h - 1).to_bytes(3, "little")
        )
        body = (
            b"WEBP"
            + _riff_chunk(b"VP8X", vp8x_payload)
            + _riff_chunk(b"ALPH", alph_payload)
            + _riff_chunk(fcc, payload)
        )
    else:
        body = b"WEBP" + _riff_chunk(fcc, payload)

    clean = b"RIFF" + struct.pack("<I", len(body)) + body
    if len(clean) > MAX_COVER_BYTES:
        return None
    return clean


def _skip_gif_subblocks(data, pos):
    n = len(data)
    start = pos
    while True:
        if pos >= n:
            return None
        sz = data[pos]
        pos += 1
        if sz == 0:
            return pos, pos - start
        if pos + sz > n:
            return None
        pos += sz


def _sanitize_gif(data):
    n = len(data)
    if n < 14 or data[:6] not in (b"GIF87a", b"GIF89a"):
        return None

    lsd_w, lsd_h, packed, _bg, _aspect = struct.unpack("<HHBBB", data[6:13])
    if not _valid_dims(lsd_w, lsd_h):
        return None

    has_gct = bool(packed & 0x80)
    gct_size = (3 * (1 << ((packed & 0x07) + 1))) if has_gct else 0
    pos = 13 + gct_size
    if pos >= n:
        return None
    header_and_gct = data[:pos]

    gce = None
    image_block = None
    seen_trailer = False

    while pos < n:
        intro = data[pos]
        if intro == 0x3B:
            if pos + 1 != n or image_block is None:
                return None
            seen_trailer = True
            break
        elif intro == 0x21:
            if pos + 2 > n:
                return None
            label = data[pos + 1]
            if label == 0xF9:
                if image_block is not None or gce is not None:
                    return None
                if pos + 8 > n or data[pos + 2] != 4 or data[pos + 7] != 0:
                    return None
                gce = data[pos : pos + 8]
                pos += 8
            elif label in (0xFE, 0xFF, 0x01):
                # Strip Comment, Application, and Plain Text extensions.
                res = _skip_gif_subblocks(data, pos + 2)
                if res is None:
                    return None
                pos = res[0]
            else:
                return None
        elif intro == 0x2C:
            if image_block is not None:
                return None  # reject multi-frame GIF
            if pos + 10 > n:
                return None
            desc_start = pos
            left, top, iw, ih, ipacked = struct.unpack("<HHHHB", data[pos + 1 : pos + 10])
            if not _valid_dims(iw, ih):
                return None
            if left + iw > lsd_w or top + ih > lsd_h:
                return None
            pos += 10
            has_lct = bool(ipacked & 0x80)
            if has_lct:
                lct_size = 3 * (1 << ((ipacked & 0x07) + 1))
                if pos + lct_size > n:
                    return None
                pos += lct_size
            if not (has_gct or has_lct):
                return None
            if pos >= n:
                return None
            lzw_min = data[pos]
            if not (2 <= lzw_min <= 8):
                return None
            pos += 1
            res = _skip_gif_subblocks(data, pos)
            if res is None:
                return None
            end_pos, sb_len = res
            if sb_len <= 1:
                return None  # empty image data
            image_block = data[desc_start:end_pos]
            pos = end_pos
        else:
            return None

    if not seen_trailer or image_block is None:
        return None
    clean = header_and_gct + (gce or b"") + image_block + b"\x3b"
    if len(clean) > MAX_COVER_BYTES:
        return None
    return clean


def sanitize_image(data):
    """Validate and strip metadata from PNG, JPEG, WebP, or GIF bytes.

    Returns (ext, clean_bytes) on success or None if the payload is malformed,
    oversized, animated, exceeds pixel caps, or has trailing garbage.
    """
    if not isinstance(data, (bytes, bytearray)):
        return None
    if not (0 < len(data) <= MAX_COVER_BYTES):
        return None
    buf = bytes(data)

    if buf[:8] == _PNG_SIG:
        clean = _sanitize_png(buf)
        return ("png", clean) if clean is not None else None
    if buf[:2] == b"\xff\xd8":
        clean = _sanitize_jpeg(buf)
        return ("jpg", clean) if clean is not None else None
    if buf[:4] == b"RIFF" and buf[8:12] == b"WEBP":
        clean = _sanitize_webp(buf)
        return ("webp", clean) if clean is not None else None
    if buf[:6] in (b"GIF87a", b"GIF89a"):
        clean = _sanitize_gif(buf)
        return ("gif", clean) if clean is not None else None
    return None


def cover_key(cover_id):
    """Return a 32-char lowercase hex hash for a valid cover_id, else ''."""
    cleaned = subsonic.clean_str(cover_id, subsonic.MAX_STRING_LEN)
    if not cleaned:
        return ""
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:32]


def _file_uri(path):
    return pathlib.Path(os.path.realpath(path)).as_uri()


def cached_cover_uri(cover_id):
    """Local-only cache lookup. Re-validates the cached file safely on read.

    Never touches the network, never follows symlinks, never reads legacy .img
    files, and confirms sanitize_image(data) matches the stored bytes verbatim.
    """
    key = cover_key(cover_id)
    if not key:
        return ""
    dir_fd = subsonic.verify_safe_dir(COVER_DIR, create=False)
    if dir_fd is None:
        return ""
    try:
        for ext in VALID_EXTS:
            name = "%s.%s" % (key, ext)
            fd = None
            try:
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                fd = os.open(name, flags, dir_fd=dir_fd)
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
                    continue
                if not (0 < st.st_size <= MAX_COVER_BYTES):
                    continue
                chunks = []
                total = 0
                while total <= MAX_COVER_BYTES:
                    chunk = os.read(fd, min(65536, (MAX_COVER_BYTES + 1) - total))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                if total > MAX_COVER_BYTES:
                    continue
                data = b"".join(chunks)
                res = sanitize_image(data)
                if res is not None and res[0] == ext and res[1] == data:
                    return _file_uri(os.path.join(COVER_DIR, name))
            except OSError:
                continue
            finally:
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
        return ""
    finally:
        try:
            os.close(dir_fd)
        except OSError:
            pass


def prune(directory=COVER_DIR, keep=COVER_CACHE_MAX, keep_bytes=COVER_CACHE_MAX_BYTES):
    """Evict oldest cached covers via lstat + dir_fd until count and byte
    quotas fit, and remove stale .tmp or legacy .img files."""
    dir_fd = subsonic.verify_safe_dir(directory, create=False)
    if dir_fd is None:
        return
    try:
        now = time.time()
        valid_suffixes = tuple("." + e for e in VALID_EXTS)
        entries = []
        for name in os.listdir(dir_fd):
            try:
                st = os.lstat(name, dir_fd=dir_fd)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if name.endswith(".tmp") and (now - st.st_mtime) > STALE_TMP_SEC:
                try:
                    os.unlink(name, dir_fd=dir_fd)
                except OSError:
                    pass
                continue
            if name.endswith(".img"):
                # Clean up legacy unvalidated .img cache files.
                try:
                    os.unlink(name, dir_fd=dir_fd)
                except OSError:
                    pass
                continue
            if name.endswith(valid_suffixes):
                entries.append((st.st_mtime, st.st_size, name))

        entries.sort(key=lambda item: item[0])
        total = sum(item[1] for item in entries)
        while entries and (len(entries) > keep or (keep_bytes is not None and total > keep_bytes)):
            _mtime, size, name = entries.pop(0)
            try:
                os.unlink(name, dir_fd=dir_fd)
            except OSError:
                pass
            total -= size
    except OSError:
        pass
    finally:
        try:
            os.close(dir_fd)
        except OSError:
            pass


def fetch_and_cache(base, cfg, cover_id, timeout, *, allow_http="loopback", deadline=None):
    """Download, sanitize, and atomically cache a cover art image.

    Returns a local file:/// URI on success or "" on rejection/failure.
    """
    key = cover_key(cover_id)
    if not key:
        return ""
    cached = cached_cover_uri(cover_id)
    if cached:
        return cached
    cleaned_id = subsonic.clean_str(cover_id, subsonic.MAX_STRING_LEN)
    try:
        data = subsonic.raw(
            subsonic.build_url(
                base,
                cfg["user"],
                cfg["password"],
                "getCoverArt",
                "id=%s&size=300" % urllib.parse.quote(cleaned_id, safe=""),
            ),
            timeout,
            MAX_COVER_BYTES,
            allow_http=allow_http,
            deadline=deadline,
        )
    except Exception:
        return ""

    res = sanitize_image(data)
    if res is None:
        return ""
    ext, clean_bytes = res

    path = os.path.join(COVER_DIR, "%s.%s" % (key, ext))
    if not subsonic.atomic_write_bytes(path, clean_bytes):
        return ""
    prune(COVER_DIR, COVER_CACHE_MAX, COVER_CACHE_MAX_BYTES)
    return cached_cover_uri(cleaned_id)


def _out(ok, cover_id="", cover="", error=None):
    payload = {"ok": ok, "cover_id": cover_id, "cover": cover}
    if error is not None:
        payload["error"] = error
    print(json.dumps(payload))
    sys.exit(0 if ok else 1)


def main():
    if len(sys.argv) != 2:
        _out(False, error="usage: cover.py <coverId>")
    cover_id = subsonic.clean_str(sys.argv[1], subsonic.MAX_STRING_LEN)
    if not cover_id:
        _out(False, error="missing cover id")

    # Fast-path: valid cached cover needs zero network I/O.
    existing = cached_cover_uri(cover_id)
    if existing:
        _out(True, cover_id=cover_id, cover=existing)

    try:
        cfg = subsonic.load_config()
    except FileNotFoundError:
        _out(False, cover_id=cover_id, error="not configured")
    except ValueError as e:
        _out(False, cover_id=cover_id, error=subsonic.clean_str(str(e), 120) or "bad config")

    deadline = time.monotonic() + COVER_DEADLINE_SEC
    on_public, state, order = subsonic.endpoint_order(cfg)
    if not order:
        _out(False, cover_id=cover_id, error="no endpoint configured")

    last_err = "unavailable"
    for which, base, ep_timeout in order:
        rem = deadline - time.monotonic()
        if rem <= 0:
            _out(False, cover_id=cover_id, error="timed out")
        allow_http = "none" if which == "public" else "loopback"
        try:
            subsonic.check_url(
                base,
                "public_url" if which == "public" else "url",
                allow_http=allow_http,
            )
            data = subsonic.raw(
                subsonic.build_url(
                    base,
                    cfg["user"],
                    cfg["password"],
                    "getCoverArt",
                    "id=%s&size=300" % urllib.parse.quote(cover_id, safe=""),
                ),
                min(ep_timeout, rem),
                MAX_COVER_BYTES,
                allow_http=allow_http,
                deadline=deadline,
            )
        except subsonic.TooLarge:
            _out(False, cover_id=cover_id, error="cover too large")
        except subsonic.EndpointRefused as e:
            last_err = subsonic.clean_str(str(e), 120) or "endpoint refused"
            continue
        except TimeoutError:
            last_err = "timed out"
            continue
        except Exception:
            last_err = "unreachable"
            continue

        if which != state.get("which") or which == "public":
            subsonic.save_json(subsonic.ENDPOINT_FILE, {"which": which, "since": time.time()})

        res = sanitize_image(data)
        if res is None:
            _out(False, cover_id=cover_id, error="invalid image")
        ext, clean_bytes = res
        key = cover_key(cover_id)
        path = os.path.join(COVER_DIR, "%s.%s" % (key, ext))
        if not subsonic.atomic_write_bytes(path, clean_bytes):
            _out(False, cover_id=cover_id, error="cache write failed")
        prune(COVER_DIR, COVER_CACHE_MAX, COVER_CACHE_MAX_BYTES)
        uri = cached_cover_uri(cover_id)
        if not uri:
            _out(False, cover_id=cover_id, error="cache validation failed")
        _out(True, cover_id=cover_id, cover=uri)

    _out(False, cover_id=cover_id, error=last_err)


if __name__ == "__main__":
    main()

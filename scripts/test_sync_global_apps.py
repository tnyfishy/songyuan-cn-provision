#!/usr/bin/env python3
"""Comprehensive unit tests for official-Xiaomi-server sync_global_apps.py."""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import io
import json
import lzma
import struct
import sys
import tempfile
import unittest
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from pathlib import Path
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import sync_global_apps as sga  # noqa: E402


class FakeHttpResponse:
    def __init__(
        self,
        body: bytes,
        url: str,
        status: int = 200,
        headers: dict[str, str] | None = None,
        *,
        chunk_sizes: list[int] | None = None,
    ) -> None:
        self._buf = io.BytesIO(body)
        self._url = url
        self.status = status
        self.headers = headers or {}
        self._chunk_sizes = list(chunk_sizes) if chunk_sizes else None

    def read(self, amt: int = -1) -> bytes:
        if self._chunk_sizes is not None and amt > 0:
            if not self._chunk_sizes:
                return self._buf.read(amt)
            take = min(amt, self._chunk_sizes.pop(0))
            return self._buf.read(take)
        return self._buf.read(amt)

    def geturl(self) -> str:
        return self._url

    def __enter__(self) -> "FakeHttpResponse":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None


class FakeOpener:
    def __init__(self, handler) -> None:
        self._handler = handler
        self.calls: list[tuple[str, bytes | None]] = []

    def open(self, req, timeout: int = 30):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        data = req.data if hasattr(req, "data") else None
        self.calls.append((url, data))
        return self._handler(req, url, data)


# --- Synthetic Binary Builders (AXML, EROFS, Payload, ZIP) ---

def _build_axml(
    pkg: str,
    vc_lo: int,
    vn: str | None,
    *,
    vc_hi: int = 0,
    utf8: bool = True,
    vn_res_id: int | None = None,
) -> bytes:
    strs = ["manifest", "package", "versionCode", "versionName", "versionCodeMajor", pkg]
    vn_idx = 0xFFFFFFFF
    if vn is not None:
        vn_idx = len(strs)
        strs.append(vn)

    str_blob = bytearray()
    offs: list[int] = []
    for s in strs:
        offs.append(len(str_blob))
        if utf8:
            b = s.encode("utf-8")
            str_blob.append(len(s))
            str_blob.append(len(b))
            str_blob.extend(b)
            str_blob.append(0)
        else:
            b = s.encode("utf-16le")
            str_blob.extend(struct.pack("<H", len(s)))
            str_blob.extend(b)
            str_blob.extend(b"\x00\x00")
    while len(str_blob) % 4:
        str_blob.append(0)

    sp_hdr_sz = 28
    sp_str_start = sp_hdr_sz + len(strs) * 4
    sp_size = sp_str_start + len(str_blob)
    sp_flags = (1 << 8) if utf8 else 0
    sp = struct.pack("<HHIIIIII", 0x0001, 28, sp_size, len(strs), 0, sp_flags, sp_str_start, 0)
    sp += struct.pack(f"<{len(strs)}I", *offs) + bytes(str_blob)

    rids = [0, 0, 0x0101021B, 0x0101021C, 0x01010576] + [0] * (len(strs) - 5)
    rmap = struct.pack("<HHI", 0x0180, 8, 8 + len(rids) * 4) + struct.pack(f"<{len(rids)}I", *rids)

    attr_list = [
        struct.pack("<IIIHBBI", 0xFFFFFFFF, 1, 5, 8, 0, 3, 5),              # package
        struct.pack("<IIIHBBI", 0xFFFFFFFF, 2, 0xFFFFFFFF, 8, 0, 16, vc_lo),  # versionCode
        struct.pack("<IIIHBBI", 0xFFFFFFFF, 4, 0xFFFFFFFF, 8, 0, 16, vc_hi),  # versionCodeMajor
    ]
    if vn is not None:
        attr_list.append(struct.pack("<IIIHBBI", 0xFFFFFFFF, 3, vn_idx, 8, 0, 3, vn_idx))
    elif vn_res_id is not None:
        attr_list.append(struct.pack("<IIIHBBI", 0xFFFFFFFF, 3, 0xFFFFFFFF, 8, 0, 1, vn_res_id))

    attrs = b"".join(attr_list)
    se_ext = struct.pack("<IIHHHHHH", 0xFFFFFFFF, 0, 20, 20, len(attr_list), 0, 0, 0)
    se = struct.pack("<HHIII", 0x0102, 16, 16 + len(se_ext) + len(attrs), 1, 0xFFFFFFFF) + se_ext + attrs
    return struct.pack("<HHI", 0x0003, 8, 8 + len(sp) + len(rmap) + len(se)) + sp + rmap + se


def _build_synthetic_apk(
    pkg: str,
    vc: int,
    vn: str | None,
    *,
    compress_manifest: bool = True,
    zip_comment: bytes = b"",
    utf8: bool = True,
    vn_res_id: int | None = None,
    extra_entries: dict[str, bytes] | None = None,
) -> bytes:
    axml = _build_axml(pkg, vc & 0xFFFFFFFF, vn, vc_hi=(vc >> 32) & 0xFFFFFFFF, utf8=utf8, vn_res_id=vn_res_id)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "AndroidManifest.xml",
            axml,
            compress_type=zipfile.ZIP_DEFLATED if compress_manifest else zipfile.ZIP_STORED,
        )
        zf.writestr("classes.dex", b"dex\n039\x00" + b"\x00" * 64, compress_type=zipfile.ZIP_STORED)
        if extra_entries:
            for ename, edata in extra_entries.items():
                zf.writestr(ename, edata, compress_type=zipfile.ZIP_STORED)
        if zip_comment:
            zf.comment = zip_comment
    return buf.getvalue()


def _lz4_literal_only_block(data: bytes, *, zero_pad: int = 0) -> bytes:
    """Valid LZ4 block encoding raw literals (with optional EROFS ZERO_PADDING prefix)."""
    out = bytearray(b"\x00" * zero_pad)
    n = len(data)
    if n < 15:
        out.append(n << 4)
    else:
        out.append(0xF0)
        rem = n - 15
        while rem >= 255:
            out.append(255)
            rem -= 255
        out.append(rem)
    out.extend(data)
    return bytes(out)


def _pb_varint(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _pb_field_varint(fno: int, val: int) -> bytes:
    return _pb_varint((fno << 3) | 0) + _pb_varint(val)


def _pb_field_bytes(fno: int, raw: bytes) -> bytes:
    return _pb_varint((fno << 3) | 2) + _pb_varint(len(raw)) + raw


def _build_synthetic_erofs_partition(
    files: dict[str, tuple[bytes, str]],
    *,
    odd_xattr: bool = False,
) -> bytes:
    """Build a minimal valid 4KB-block EROFS image containing root -> subdir -> files.

    mode per file: 'flat_plain' | 'flat_inline' | 'compacted_4b' | 'compacted_2b' | 'full_indexes'.
    """
    blksz = 4096
    img = bytearray(blksz * 16)

    # Block 0: superblock at offset 1024; meta_blkaddr = 1 (offset 4096), root_nid = 0
    struct.pack_into("<I", img, 1024, 0xE0F5E1E2)
    img[1024 + 12] = 12  # blkszbits = 12 (4096)
    struct.pack_into("<H", img, 1024 + 14, 0)  # root_nid = 0
    struct.pack_into("<I", img, 1024 + 40, 1)  # meta_blkaddr = 1

    # Reserve meta space at block 1..3 (offsets 4096..16384), data blocks starting at block 4
    next_data_blk = 4
    meta_cursor = 1 * blksz + 512  # leave NID 0 (offset 4096..4608) for root dir inode + inline dir data

    def alloc_nid_bytes(nbytes: int) -> tuple[int, int]:
        nonlocal meta_cursor
        aligned = (meta_cursor + 31) & ~31
        nid = (aligned - blksz) // 32
        meta_cursor = aligned + nbytes
        return nid, aligned

    # Build a flat directory structure under /priv-app/AppDir/App.apk (or arbitrary paths)
    # Collect tree of dirs -> children
    tree: dict[str, dict[str, tuple[int, int]]] = {"": {}}

    # First place all regular files and record their NIDs
    file_nids: dict[str, int] = {}
    for path, (content, mode) in files.items():
        xcnt = 1 if odd_xattr else 2  # xcnt=1 -> xattr_size=12 (unaligned %8==4!), xcnt=2 -> 16
        xsz = (xcnt - 1) * 4 + 12
        if mode == "flat_plain":
            nblks = (len(content) + blksz - 1) // blksz
            start_blk = next_data_blk
            next_data_blk += max(1, nblks)
            if next_data_blk * blksz > len(img):
                img.extend(bytearray(next_data_blk * blksz - len(img)))
            img[start_blk * blksz:start_blk * blksz + len(content)] = content
            nid, off = alloc_nid_bytes(32 + xsz)
            fmt = (0 << 1) | 0  # v1 compact, FLAT_PLAIN
            struct.pack_into("<HHH", img, off, fmt, xcnt, 0o100644)
            struct.pack_into("<I", img, off + 8, len(content))
            struct.pack_into("<I", img, off + 16, start_blk)
            file_nids[path] = nid
        elif mode == "flat_inline":
            full, tail = divmod(len(content), blksz)
            start_blk = next_data_blk
            next_data_blk += full
            if next_data_blk * blksz > len(img):
                img.extend(bytearray(next_data_blk * blksz - len(img)))
            if full:
                img[start_blk * blksz:start_blk * blksz + full * blksz] = content[:full * blksz]
            nid, off = alloc_nid_bytes(32 + xsz + tail)
            fmt = (2 << 1) | 0  # v1 compact, FLAT_INLINE
            struct.pack_into("<HHH", img, off, fmt, xcnt, 0o100644)
            struct.pack_into("<I", img, off + 8, len(content))
            struct.pack_into("<I", img, off + 16, start_blk)
            if tail:
                img[off + 32 + xsz:off + 32 + xsz + tail] = content[full * blksz:]
            file_nids[path] = nid
        elif mode in ("compacted_4b", "compacted_2b", "full_indexes"):
            # Split content into 4096-byte lclusters (each stored as 1 LZ4 pcluster block)
            chunks = [content[i:i + blksz] for i in range(0, len(content), blksz)] or [b""]
            total_lcn = len(chunks)
            pblks: list[int] = []
            for ch in chunks:
                pblk = next_data_blk
                next_data_blk += 1
                if next_data_blk * blksz > len(img):
                    img.extend(bytearray(next_data_blk * blksz - len(img)))
                # Compress as valid LZ4 with ZERO_PADDING prefix
                lz4_blk = _lz4_literal_only_block(ch, zero_pad=4)
                if len(lz4_blk) <= blksz:
                    img[pblk * blksz:pblk * blksz + len(lz4_blk)] = lz4_blk
                    pblks.append((1, pblk))  # HEAD1 LZ4
                else:
                    # Exceeds 4KB with LZ4 literal overhead -> store PLAIN lcluster (type 0)
                    img[pblk * blksz:pblk * blksz + len(ch)] = ch
                    pblks.append((0, pblk))  # PLAIN

            # Reserve generous space for inode + xattr + 8B align + map_header + index packs
            nid, off = alloc_nid_bytes(32 + xsz + 8 + 8 + total_lcn * 8 + 64)
            lay = 1 if mode == "full_indexes" else 3
            fmt = (lay << 1) | 0  # v1 compact
            struct.pack_into("<HHH", img, off, fmt, xcnt, 0o100644)
            struct.pack_into("<I", img, off + 8, len(content))
            mh_pos = (off + 32 + xsz + 7) & ~7
            advise = 1 if mode == "compacted_2b" else 0
            struct.pack_into("<IHBB", img, mh_pos, 0, advise, 0, 0)
            if mode == "full_indexes":
                mbase = (mh_pos + 8 + 7) & ~7
                for i, (lt, pb) in enumerate(pblks):
                    struct.pack_into("<HHI", img, mbase + i * 8, lt, 0, pb)
            else:
                mbase = (mh_pos + 8 + 3) & ~3
                compacted_2b = (advise & 1) != 0
                c4_init = ((32 - (mbase % 32)) // 4) if compacted_2b and (mbase % 32) else (0 if compacted_2b else total_lcn)
                c4_init = min(c4_init, total_lcn)
                rem = max(0, total_lcn - c4_init)
                c2_cnt = (rem // 16) * 16 if compacted_2b else 0
                c4_end = rem - c2_cnt

                def encode_pack(items: list[tuple[int, int]], count: int, bits: int) -> bytes:
                    # 1-based: first head gets baddr + 1 == items[0][1]
                    baddr = (items[0][1] - 1) if items else 0
                    val = 0
                    for j, (lt, _) in enumerate(items):
                        val |= ((lt << 12) | 0) << (j * bits)
                    nbytes_lo = 4 if count == 2 else 28
                    return val.to_bytes(nbytes_lo, "little") + struct.pack("<I", baddr)

                cur_i = 0
                p = mbase
                # c4_init packs (2 entries each)
                for _ in range((c4_init + 1) // 2):
                    sl = pblks[cur_i:min(cur_i + 2, c4_init)]
                    pk = encode_pack(sl, 2, 16)
                    img[p:p + 8] = pk
                    p += 8
                    cur_i += len(sl)
                # c2 packs (16 entries each)
                for _ in range(c2_cnt // 16):
                    sl = pblks[cur_i:cur_i + 16]
                    pk = encode_pack(sl, 16, 14)
                    img[p:p + 32] = pk
                    p += 32
                    cur_i += 16
                # c4_end packs
                for _ in range((c4_end + 1) // 2):
                    sl = pblks[cur_i:cur_i + 2]
                    pk = encode_pack(sl, 2, 16)
                    img[p:p + 8] = pk
                    p += 8
                    cur_i += len(sl)
            file_nids[path] = nid
        else:
            raise ValueError(mode)

    # Build directory hierarchy bottom-up
    dir_paths = {""}
    for path in files:
        parts = [p for p in path.strip("/").split("/") if p]
        for depth in range(1, len(parts)):
            dir_paths.add("/".join(parts[:depth]))

    dir_nids: dict[str, int] = {"": 0}
    for d in sorted(dir_paths - {""}, key=lambda s: -s.count("/")):
        tree[d] = {}
    for path, nid in file_nids.items():
        parts = [p for p in path.strip("/").split("/") if p]
        parent = "/".join(parts[:-1])
        tree[parent][parts[-1]] = (nid, 1)  # ftype=1 regular file

    def pack_dir_block(entries: dict[str, tuple[int, int]]) -> bytes:
        names = sorted(entries.keys())
        header_sz = len(names) * 12
        out = bytearray(header_sz)
        for i, name in enumerate(names):
            enid, ftype = entries[name]
            noff = len(out)
            struct.pack_into("<QHBB", out, i * 12, enid, noff, ftype, 0)
            out.extend(name.encode("utf-8"))
        return bytes(out)

    for d in sorted(dir_paths - {""}, key=lambda s: -s.count("/")):
        dbytes = pack_dir_block(tree[d])
        dnid, doff = alloc_nid_bytes(32 + len(dbytes))
        struct.pack_into("<HHH", img, doff, (2 << 1) | 0, 0, 0o040755)  # FLAT_INLINE dir
        struct.pack_into("<I", img, doff + 8, len(dbytes))
        img[doff + 32:doff + 32 + len(dbytes)] = dbytes
        dir_nids[d] = dnid
        parent = "/".join(d.split("/")[:-1])
        tree[parent][d.split("/")[-1]] = (dnid, 2)  # ftype=2 dir

    # Write root directory at NID 0 (offset = blksz)
    rbytes = pack_dir_block(tree[""])
    struct.pack_into("<HHH", img, blksz, (2 << 1) | 0, 0, 0o040755)
    struct.pack_into("<I", img, blksz + 8, len(rbytes))
    img[blksz + 32:blksz + 32 + len(rbytes)] = rbytes
    return bytes(img)


def _build_synthetic_ota_zip(
    partitions: dict[str, bytes],
    *,
    use_data_descriptor_before_payload: bool = False,
    include_unwanted_multi_extent: bool = False,
) -> bytes:
    """Build a valid Recovery OTA ZIP containing a CrAU v2 payload.bin."""
    bs = 4096
    blobs = bytearray()
    part_msgs: list[bytes] = []

    if include_unwanted_multi_extent:
        # Unwanted 'system' partition with a multi-extent REPLACE op (must NOT crash product/mi_ext!)
        ext1 = _pb_field_varint(1, 0) + _pb_field_varint(2, 1)
        ext2 = _pb_field_varint(1, 2) + _pb_field_varint(2, 1)
        raw2 = b"\x00" * (2 * bs)
        off0 = len(blobs)
        blobs.extend(raw2)
        op_m = (
            _pb_field_varint(1, 0)
            + _pb_field_varint(2, off0)
            + _pb_field_varint(3, len(raw2))
            + _pb_field_bytes(6, ext1)
            + _pb_field_bytes(6, ext2)
        )
        pinfo = _pb_field_varint(1, 4 * bs)
        part_msgs.append(_pb_field_bytes(1, b"system") + _pb_field_bytes(7, pinfo) + _pb_field_bytes(8, op_m))

    for pname, raw_img in partitions.items():
        if len(raw_img) % bs:
            raw_img = raw_img + bytes(bs - (len(raw_img) % bs))
        nblks = len(raw_img) // bs
        # Split into 2 ops: first half XZ compressed, second half REPLACE (or ZERO if all zeros)
        mid = max(1, nblks // 2)
        ops_raw: list[bytes] = []
        spans = [(0, mid, 8), (mid, nblks - mid, 0)]
        for sb, nb, ot in spans:
            if nb <= 0:
                continue
            chunk = raw_img[sb * bs:(sb + nb) * bs]
            if chunk == bytes(len(chunk)):
                ext = _pb_field_varint(1, sb) + _pb_field_varint(2, nb)
                ops_raw.append(_pb_field_varint(1, 6) + _pb_field_bytes(6, ext))  # ZERO
            else:
                comp = lzma.compress(chunk) if ot == 8 else chunk
                d_off = len(blobs)
                blobs.extend(comp)
                ext = _pb_field_varint(1, sb) + _pb_field_varint(2, nb)
                ops_raw.append(
                    _pb_field_varint(1, ot)
                    + _pb_field_varint(2, d_off)
                    + _pb_field_varint(3, len(comp))
                    + _pb_field_bytes(6, ext)
                )
        pinfo = _pb_field_varint(1, len(raw_img))
        pmsg = _pb_field_bytes(1, pname.encode("utf-8")) + _pb_field_bytes(7, pinfo) + b"".join(
            _pb_field_bytes(8, o) for o in ops_raw
        )
        part_msgs.append(pmsg)

    manifest = _pb_field_varint(3, bs) + b"".join(_pb_field_bytes(13, pm) for pm in part_msgs)
    payload_bin = b"CrAU" + struct.pack(">QQI", 2, len(manifest), 0) + manifest + bytes(blobs)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        if use_data_descriptor_before_payload:
            # Streaming write via open() sets gp_flag bit 3 (Data Descriptor, local comp_sz == 0)!
            with zf.open("META-INF/com/android/metadata", "w") as f:
                f.write(b"post-build=songyuan_global\n")
        zf.writestr("payload.bin", payload_bin, compress_type=zipfile.ZIP_STORED)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Test Suites
# ---------------------------------------------------------------------------

class TestCryptoAndHostGuards(unittest.TestCase):
    def test_aes128_fips197_block_and_cbc_roundtrip(self) -> None:
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        pt_blk = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
        want_ct = bytes.fromhex("3925841d02dc09fbdc118597196a0b32")
        rk = sga._aes128_expand_key(key)
        self.assertEqual(sga._aes128_encrypt_block(pt_blk, rk), want_ct)
        self.assertEqual(sga._aes128_decrypt_block(want_ct, rk), pt_blk)

        for msg in (b"", b"0123456789abcdef", b'{"d":"songyuan_global","b":"F","v":"OS4.0.2.0.XGNMIXM"}'):
            ct = sga.aes128_cbc_encrypt(msg, sga.MIOTA_AES_KEY, sga.MIOTA_AES_IV)
            self.assertEqual(len(ct) % 16, 0)
            self.assertEqual(sga.aes128_cbc_decrypt(ct, sga.MIOTA_AES_KEY, sga.MIOTA_AES_IV), msg)

        bad_ct = bytearray(sga.aes128_cbc_encrypt(b"hello", sga.MIOTA_AES_KEY, sga.MIOTA_AES_IV))
        bad_ct[-1] ^= 0xFF
        with self.assertRaises(ValueError):
            sga.aes128_cbc_decrypt(bytes(bad_ct), sga.MIOTA_AES_KEY, sga.MIOTA_AES_IV)

    def test_official_host_allowlists_reject_third_party_ports_and_userinfo(self) -> None:
        self.assertTrue(sga.is_allowed_market_cdn_url("https://h3.market.xiaomi.com/appstorev/abc"))
        self.assertTrue(sga.is_allowed_market_cdn_url("https://i3.market.xiaomi.com:443/appstorev/abc"))
        self.assertTrue(sga.is_allowed_market_cdn_url("https://cdn.cnbj1.fds.api.mi-img.com/x.apk"))
        self.assertFalse(sga.is_allowed_market_cdn_url("http://h3.market.xiaomi.com/insecure"))
        self.assertFalse(sga.is_allowed_market_cdn_url("https://h3.market.xiaomi.com:8443/alt-port"))
        self.assertFalse(sga.is_allowed_market_cdn_url("https://user@h3.market.xiaomi.com/userinfo"))
        self.assertFalse(sga.is_allowed_market_cdn_url("https://.market.xiaomi.com/bare"))
        self.assertFalse(sga.is_allowed_market_cdn_url("https://mobileosupdates.com/app.apk"))
        self.assertFalse(sga.is_allowed_market_cdn_url("https://evil-market.xiaomi.com.attacker.tld/a"))

        self.assertTrue(sga.is_allowed_ota_cdn_url("https://ultimateota.d.miui.com/OS4.0.4.0/a.zip"))
        self.assertTrue(sga.is_allowed_ota_cdn_url("https://cdnorg.d.miui.com/OS4.0.4.0/a.zip"))
        self.assertTrue(sga.is_allowed_ota_cdn_url("https://bkt-sgp-miui-ota-update-alisgp.oss-ap-southeast-1.aliyuncs.com/x.zip"))
        self.assertFalse(sga.is_allowed_ota_cdn_url("http://cdnorg.d.miui.com/x.zip"))
        self.assertFalse(sga.is_allowed_ota_cdn_url("https://cdnorg.d.miui.com:8080/x.zip"))
        self.assertFalse(sga.is_allowed_ota_cdn_url("https://download.memeosupdates.com/x.apk"))
        self.assertFalse(sga.is_allowed_ota_cdn_url("https://evil.d.miui.com.bad.com/x.zip"))

    def test_strict_redirect_handler_blocks_evil_host_and_supports_308(self) -> None:
        handler = sga.StrictHostRedirectHandler(sga.is_allowed_market_cdn_url)
        self.assertTrue(hasattr(handler, "http_error_308"))
        req = urllib.request.Request("https://h3.market.xiaomi.com/a")
        closed = {"flag": False}

        class DummyFp:
            def close(self):
                closed["flag"] = True

        with self.assertRaises(sga.BlockedHostError):
            handler.redirect_request(req, DummyFp(), 302, "Found", {}, "https://evil.example.com/a.apk")
        self.assertTrue(closed["flag"])

        # Same-allowlist redirect passes
        next_req = handler.redirect_request(req, None, 302, "Found", {}, "https://i3.market.xiaomi.com/b")
        self.assertEqual(next_req.full_url, "https://i3.market.xiaomi.com/b")

    def test_version_marker_filter_rejects_empty_and_cn_variants(self) -> None:
        self.assertTrue(sga.matches_version_marker("5.4.3.12-1116-global", "-global"))
        self.assertTrue(sga.matches_version_marker("4.2.16_bbd2969_261028_exp", "_exp"))
        self.assertTrue(sga.matches_version_marker("26.07.01.106", "^26."))
        self.assertFalse(sga.matches_version_marker("26.07.01.106", ""))
        self.assertFalse(sga.matches_version_marker("26.07.01.106", None))
        self.assertFalse(sga.matches_version_marker("126.07.02.800006", "^26."))
        self.assertFalse(sga.matches_version_marker("5.4.3.12-1116-cn", "-global"))
        self.assertFalse(sga.matches_version_marker("4.2.17_7dc5946_261029_cn", "_exp"))
        self.assertFalse(sga.matches_version_marker("4.2.17_cn_exp", "_exp"))
        self.assertFalse(sga.matches_version_marker("cn-5.4.3.12-global", "-global"))
        self.assertFalse(sga.matches_version_marker("5.4.3.12-global.cn", "-global"))


class TestXiaomiMarketSource(unittest.TestCase):
    def test_hmac_signing_exact_all_four_algorithms_and_excludes_meta_keys(self) -> None:
        algs = (hashlib.md5, hashlib.sha256, hashlib.sha1, hashlib.sha384)
        for mod in range(4):
            ts = 1700000000000 + mod
            nonce = f"{ts}_123456"
            signed = sga.sign_xiaomi_market_params(
                "/apm/intl/updateinfo/v2",
                {"b": "xyz", "a": "123", "_s": "old", "_n": "old"},
                now_ms=ts,
                nonce=nonce,
            )
            self.assertEqual(signed["_p"], "a;b")
            self.assertEqual(signed["_n"], nonce)
            expected_payload = b"/apm/intl/updateinfo/v2\na&321\nb&zyx"
            expected_sig = base64.urlsafe_b64encode(
                hmac.new(("good luck!" + nonce).encode(), expected_payload, algs[mod]).digest()
            ).decode("ascii").rstrip("=")
            self.assertEqual(signed["_s"], expected_sig)

    def test_batch_query_injects_miui_core_and_derives_os5_profile(self) -> None:
        resp_json = {
            "host": "https://fgb0.market.xiaomi.com/download/",
            "miuiApp": [
                {"id": 852562, "packageName": "com.miui.gallery", "versionCode": 5040312, "versionName": "5.4.3.12-1116-global"},
                {"id": None, "packageName": "com.xiaomi.scanner", "versionCode": 13220400, "versionName": "13.2204.40"},
            ],
            "listApp": [],
        }

        def handler(req, url, data):
            qs = urllib.parse.parse_qs(data.decode("utf-8"))
            self.assertIn("com.miui.core", qs["packageName"][0].split(","))
            self.assertEqual(qs["miuiBigVersionName"][0], "OS5.0")
            self.assertEqual(qs["miuiBigVersionCode"][0], "5")
            self.assertEqual(qs["sdk"][0], "38")
            return FakeHttpResponse(json.dumps(resp_json).encode("utf-8"), url)

        opener = FakeOpener(handler)
        found = sga.query_xiaomi_market_batch(
            ["com.miui.gallery", "com.xiaomi.scanner"],
            os_incremental="OS5.0.1.0.YGNMIXM",
            sdk_int=38,
            android_ver="18",
            opener=opener,
        )
        self.assertEqual(list(found.keys()), ["com.miui.gallery"])

    def test_resolve_download_upgrades_http_and_rejects_split_and_bad_appid(self) -> None:
        good_resp = {
            "host": "http://h3.market.xiaomi.com/",
            "hosts": ["http://h3.market.xiaomi.com/", "https://evil.example.com/"],
            "apkSize": 500000,
            "apks": [{
                "module": "main",
                "type": "standalone",
                "url": "appstorev/deadbeef",
                "hash": "d22f5d2a0825f66ee74473e257b8b814",
                "size": 500000,
            }],
        }
        opener = FakeOpener(lambda r, u, d: FakeHttpResponse(json.dumps(good_resp).encode(), u))
        urls, md5_hex, size = sga.resolve_xiaomi_market_download("852562", opener=opener)
        self.assertEqual(urls[0], "https://h3.market.xiaomi.com/appstorev/deadbeef")
        self.assertTrue(all("evil.example.com" not in u for u in urls))
        self.assertEqual(md5_hex, "d22f5d2a0825f66ee74473e257b8b814")
        self.assertEqual(size, 500000)

        with self.assertRaises(sga.ApkVerificationError):
            sga.resolve_xiaomi_market_download("../evil", opener=opener)

        split_resp = dict(good_resp, apks=[good_resp["apks"][0], {"module": "split_arm64", "type": "split", "url": "x", "hash": "0" * 32}])
        opener2 = FakeOpener(lambda r, u, d: FakeHttpResponse(json.dumps(split_resp).encode(), u))
        with self.assertRaises(sga.ApkVerificationError):
            sga.resolve_xiaomi_market_download("852562", opener=opener2)

    def test_download_market_apk_short_chunk_magic_and_mirror_failover(self) -> None:
        apk_bytes = b"PK\x03\x04" + b"\xAB" * (sga.MIN_APK_SIZE_BYTES + 2048)
        good_md5 = hashlib.md5(apk_bytes).hexdigest()

        with tempfile.TemporaryDirectory() as td:
            # First mirror returns HTML error page -> must fail over to mirror 2 returning 2-byte short initial chunks!
            def handler(req, url, data):
                if "h3.market.xiaomi.com" in url:
                    return FakeHttpResponse(b"<html>502</html>" + b" " * sga.MIN_APK_SIZE_BYTES, url)
                return FakeHttpResponse(apk_bytes, url, chunk_sizes=[2, 2, 65536])

            dst = Path(td) / "ok.apk"
            opener = FakeOpener(handler)
            sga.download_market_apk(
                ["https://h3.market.xiaomi.com/appstorev/ok", "https://i3.market.xiaomi.com/appstorev/ok"],
                dst,
                expected_md5=good_md5,
                expected_size=len(apk_bytes),
                opener=opener,
            )
            self.assertEqual(dst.read_bytes(), apk_bytes)
            self.assertEqual(len(opener.calls), 2)

            # Size mismatch across all mirrors fails closed and cleans up file
            dst_bad = Path(td) / "bad_sz.apk"
            opener_bad = FakeOpener(lambda r, u, d: FakeHttpResponse(apk_bytes, u))
            with self.assertRaises(sga.ApkVerificationError):
                sga.download_market_apk(
                    ["https://h3.market.xiaomi.com/appstorev/ok"],
                    dst_bad,
                    expected_md5=good_md5,
                    expected_size=len(apk_bytes) + 1,
                    opener=opener_bad,
                )
            self.assertFalse(dst_bad.exists())

            # Non-Xiaomi host blocked immediately
            with self.assertRaises(sga.BlockedHostError):
                sga.download_market_apk(
                    ["https://mobileosupdates.com/fake.apk"],
                    dst_bad,
                    expected_md5=good_md5,
                    opener=opener_bad,
                )


class TestXiaomiOtaAndErofs(unittest.TestCase):
    def test_query_xiaomi_ota_latest_multi_hop_codebase_and_currentrom_fallback(self) -> None:
        responses = {
            "OS4.0.2.0.XGNMIXM": {
                "LatestRom": {
                    "version": "OS5.0.1.0.YGNMIXM",
                    "codebase": "18.0",
                    "filename": "songyuan_global-ota_full-OS5.0.1.0.YGNMIXM-user-18.0-aaaa111111.zip?t=1&s=sig",
                    "md5": "aaaa1111116ebb5a49dc4e8d09c844db",
                    "filesize": "8.9G",
                },
                "MirrorList": ["https://ultimateota.d.miui.com", "http://superota.d.miui.com", "https://evil.tld"],
            },
            # Already at latest: LatestRom empty, CurrentRom populated
            "OS5.0.1.0.YGNMIXM": {
                "LatestRom": {},
                "CurrentRom": {
                    "version": "OS5.0.1.0.YGNMIXM",
                    "codebase": "18.0",
                    "filename": "songyuan_global-ota_full-OS5.0.1.0.YGNMIXM-user-18.0-aaaa111111.zip?t=2&s=sig2",
                    "md5": "aaaa1111116ebb5a49dc4e8d09c844db",
                    "filesize": "8.9G",
                },
                "MirrorList": ["https://ultimateota.d.miui.com"],
            },
        }
        seen_c: list[str] = []

        def handler(req, url, data):
            qs = urllib.parse.parse_qs(data.decode("utf-8"))
            pt = sga.aes128_cbc_decrypt(base64.b64decode(qs["q"][0]), sga.MIOTA_AES_KEY, sga.MIOTA_AES_IV)
            j = json.loads(pt.decode("utf-8"))
            seen_c.append(j["c"])
            out_pt = json.dumps(responses[j["v"]]).encode("utf-8")
            out_b64 = base64.b64encode(sga.aes128_cbc_encrypt(out_pt, sga.MIOTA_AES_KEY, sga.MIOTA_AES_IV))
            return FakeHttpResponse(out_b64, url)

        opener = FakeOpener(handler)
        rom = sga.query_xiaomi_ota_latest("OS4.0.2.0.XGNMIXM", opener=opener)
        self.assertEqual(rom.version, "OS5.0.1.0.YGNMIXM")
        self.assertEqual(rom.android_ver, "18")
        self.assertEqual(seen_c, ["17", "18"])  # Android codebase progressed on hop 2!
        self.assertTrue(rom.urls[0].startswith("https://ultimateota.d.miui.com/OS5.0.1.0.YGNMIXM/"))
        self.assertTrue(any(u.startswith("https://cdnorg.d.miui.com/OS5.0.1.0.YGNMIXM/") for u in rom.urls))
        self.assertTrue(all("evil.tld" not in u for u in rom.urls))

    def test_http_range_reader_validates_content_range_206_and_fails_over_403(self) -> None:
        blob = bytes(range(256)) * 16

        def handler(req, url, data):
            rng = req.get_header("Range")
            start, end = [int(x) for x in rng.replace("bytes=", "").split("-")]
            if "ultimateota.d.miui.com" in url:
                raise urllib.error.HTTPError(url, 403, "Expired token", {}, None)
            if "bad-range.d.miui.com" in url:
                # Wrong offset in Content-Range despite identical byte length!
                return FakeHttpResponse(
                    blob[0:end - start + 1],
                    url,
                    status=206,
                    headers={"Content-Range": f"bytes 0-{end - start}/{len(blob)}"},
                )
            if "200-only.d.miui.com" in url:
                return FakeHttpResponse(blob, url, status=200)
            return FakeHttpResponse(
                blob[start:end + 1],
                url,
                status=206,
                headers={"Content-Range": f"bytes {start}-{end}/{len(blob)}", "Content-Length": str(end - start + 1)},
            )

        opener = FakeOpener(handler)
        reader = sga.HttpRangeReader(
            (
                "https://ultimateota.d.miui.com/v/a.zip",
                "https://bad-range.d.miui.com/v/a.zip",
                "https://200-only.d.miui.com/v/a.zip",
                "https://cdnorg.d.miui.com/v/a.zip",
            ),
            opener=opener,
        )
        chunk = reader.read_range(100, 64)
        self.assertEqual(chunk, blob[100:164])
        self.assertEqual(reader.total_size(), len(blob))
        self.assertIn(0, reader._dead_mirrors)  # 403 mirror permanently deprioritized

    def test_erofs_lz4_decompress_zero_padding_overlap_and_dos_clamp(self) -> None:
        lz4_stream = b"\x00\x00\x00" + bytes([0x42]) + b"ABCD" + struct.pack("<H", 2)
        self.assertEqual(sga.erofs_lz4_decompress(lz4_stream, 10), b"ABCDCDCDCD")

        # Huge match length (0xFF * 100) must clamp to out_len instead of amplifying memory
        huge_ml = bytes([0x1F]) + b"A" + struct.pack("<H", 1) + (b"\xFF" * 100) + b"\x00"
        self.assertEqual(sga.erofs_lz4_decompress(huge_ml, 12), b"A" * 12)

        # Truncated 0xFF continuation must fail closed
        trunc = bytes([0xF0]) + b"\xFF\xFF"
        with self.assertRaises(sga.XiaomiSourceError):
            sga.erofs_lz4_decompress(trunc, 10)

        # Invalid offset=0 must fail closed
        bad = bytes([0x10]) + b"A" + struct.pack("<H", 0)
        with self.assertRaises(sga.XiaomiSourceError):
            sga.erofs_lz4_decompress(bad, 5)

    def test_parse_axml_utf8_utf16le_version_code_major_and_res_ref(self) -> None:
        # Non-zero versionCodeMajor (2 << 32 | 402016) in UTF-8
        axml_u8 = _build_axml("com.xiaomi.aiservice", 402016, "4.2.16_bbd2969_261028_exp", vc_hi=2, utf8=True)
        self.assertEqual(
            sga.parse_axml_manifest_meta(axml_u8),
            ("com.xiaomi.aiservice", (2 << 32) | 402016, "4.2.16_bbd2969_261028_exp"),
        )
        # UTF-16LE string pool
        axml_u16 = _build_axml("com.miui.gallery", 5040312, "5.4.3.12-global", vc_hi=0, utf8=False)
        self.assertEqual(
            sga.parse_axml_manifest_meta(axml_u16),
            ("com.miui.gallery", 5040312, "5.4.3.12-global"),
        )
        # @string/ resource-ref versionName preserved as @res:0x...
        axml_ref = _build_axml("com.miui.weather2", 180002000, None, vn_res_id=0x7F110042)
        self.assertEqual(
            sga.parse_axml_manifest_meta(axml_ref),
            ("com.miui.weather2", 180002000, "@res:0x7f110042"),
        )

    def test_end_to_end_synthetic_ota_erofs_all_layouts_odd_xattr_and_dynamic_fallback(self) -> None:
        # 5 APKs across FLAT_PLAIN, FLAT_INLINE, COMPACTED_4B, COMPACTED_2B, FULL_INDEXES
        # + odd xattr_icount=1 (tests 8-byte z_erofs_map_header alignment!)
        # + Data Descriptor before payload.bin (tests ZIP EOCD fallback!)
        # + unwanted multi-extent 'system' partition (must NOT fail!)
        # + renamed folder for com.miui.extraphoto (tests dynamic directory fallback!)
        apk_gal_big = _build_synthetic_apk(
            "com.miui.gallery",
            5040399,
            "5.4.3.99-global",
            zip_comment=b"fake PK\x05\x06 comment",
            extra_entries={"assets/pad.bin": bytes(range(256)) * 300},
        )
        apk_wth = _build_synthetic_apk("com.miui.weather2", 180002000, "G-18.0.2.0-R", compress_manifest=False)
        apk_cal = _build_synthetic_apk("com.xiaomi.calendar", 180010000, "G-18.1.0")
        apk_ai = _build_synthetic_apk("com.xiaomi.aiservice", 402099, "4.2.99_exp")
        apk_ep = _build_synthetic_apk("com.miui.extraphoto", 202000900, "2.2.0.9.0-global")

        prod_img = _build_synthetic_erofs_partition(
            {
                "/priv-app/MIUIGalleryGlobal/MIUIGalleryGlobal.apk": (apk_gal_big, "compacted_2b"),
                "/data-app/MIUIWeatherGlobal/MIUIWeatherGlobal.apk": (apk_wth, "flat_plain"),
                "/priv-app/AIService/AIService.apk": (apk_ai, "compacted_4b"),
                # Renamed directory -> NOT in OTA_APK_PATHS -> triggers dynamic fallback!
                "/app/ExtraPhotoRenamedV2/ExtraPhotoRenamedV2.apk": (apk_ep, "full_indexes"),
            },
            odd_xattr=True,
        )
        mi_ext_img = _build_synthetic_erofs_partition(
            {
                "/product/data-app/MiuiCalendarGlobal/MiuiCalendarGlobal.apk": (apk_cal, "flat_inline"),
            },
            odd_xattr=True,
        )
        ota_zip_bytes = _build_synthetic_ota_zip(
            {"product": prod_img, "mi_ext": mi_ext_img},
            use_data_descriptor_before_payload=True,
            include_unwanted_multi_extent=True,
        )

        with tempfile.TemporaryDirectory() as td:
            zp = Path(td) / "songyuan_global-ota_full-OS4.0.9.0.XGNMIXM.zip"
            zp.write_bytes(ota_zip_bytes)
            sess = sga.XiaomiOtaSession("OS4.0.9.0.XGNMIXM", sga.LocalFileRangeReader(zp))
            try:
                probed = sess.probe_packages([
                    "com.miui.gallery",
                    "com.miui.weather2",
                    "com.xiaomi.calendar",
                    "com.xiaomi.aiservice",
                    "com.miui.extraphoto",
                ])
                self.assertEqual(len(probed), 5)
                self.assertEqual(probed["com.miui.gallery"].version_code, 5040399)
                self.assertEqual(probed["com.miui.weather2"].version_code, 180002000)
                self.assertEqual(probed["com.xiaomi.calendar"].version_code, 180010000)
                self.assertEqual(probed["com.xiaomi.aiservice"].version_code, 402099)
                self.assertEqual(probed["com.miui.extraphoto"].version_code, 202000900)
                self.assertIn("ExtraPhotoRenamedV2", probed["com.miui.extraphoto"].ota_path or "")

                # Extract all 5 and confirm exact bit-for-bit SHA-256!
                expected_map = {
                    "com.miui.gallery": apk_gal_big,
                    "com.miui.weather2": apk_wth,
                    "com.xiaomi.calendar": apk_cal,
                    "com.xiaomi.aiservice": apk_ai,
                    "com.miui.extraphoto": apk_ep,
                }
                for pkg, want_bytes in expected_map.items():
                    cand = probed[pkg]
                    out_p = Path(td) / f"{pkg}.apk"
                    sess.extract_apk(cand.ota_partition or "", cand.ota_path or "", out_p)
                    self.assertEqual(out_p.read_bytes(), want_bytes, f"Mismatch on {pkg}")
            finally:
                sess.close()


class TestVerificationAndDualSourceMerge(unittest.TestCase):
    def test_parse_aapt2_badging_min_sdk_modern_legacy_alt_abi_and_preview_reject(self) -> None:
        modern_out = (
            "package: name='com.miui.gallery' versionCode='5040312' versionName='5.4.3.12-1116-global'\n"
            "minSdkVersion:'35'\n"
            "targetSdkVersion:'36'\n"
            "native-code: 'armeabi-v7a'\n"
            "alt-native-code: 'arm64-v8a'\n"
        )
        b = sga.parse_aapt2_badging(modern_out)
        self.assertEqual(b.min_sdk, 35)
        self.assertEqual(b.native_abis, ("armeabi-v7a", "arm64-v8a"))

        legacy_out = (
            "package: name='com.android.providers.downloads.ui' versionCode='260701106' versionName='26.07.01.106'\n"
            "sdkVersion:'34'\n"
            "targetSdkVersion:'36'\n"
        )
        b2 = sga.parse_aapt2_badging(legacy_out)
        self.assertEqual(b2.min_sdk, 34)
        self.assertEqual(b2.native_abis, ())

        # Non-numeric preview minSdkVersion must fail closed
        preview_out = "package: name='com.miui.gallery' versionCode='5040399' versionName='5.4.3.99-global'\nminSdkVersion:'CinnamonBun'\n"
        with self.assertRaises(sga.ApkVerificationError):
            sga.parse_aapt2_badging(preview_out)

        # Missing minSdkVersion/sdkVersion must fail closed
        no_sdk_out = "package: name='com.miui.gallery' versionCode='5040399' versionName='5.4.3.99-global'\ntargetSdkVersion:'36'\n"
        with self.assertRaises(sga.ApkVerificationError):
            sga.parse_aapt2_badging(no_sdk_out)

    def test_verify_apk_5_layers_enforces_min_sdk_abi_pure_java_and_certs(self) -> None:
        self.assertEqual(len(sga.TRUSTED_SIGNER_CERTS), 10)
        self.assertEqual(len(sga.OTA_APK_PATHS), 10)
        self.assertEqual(len(sga.PACKAGE_FILE_PREFIX), 10)

        app_entry = {
            "package": "com.miui.gallery",
            "label": "Thư viện",
            "url": "https://github.com/tnyfishy/songyuan-cn-provision/releases/download/v1/MIUIGalleryGlobal_5.4.3.6.apk",
            "min_version_code": 5040306,
            "version_marker": "-global",
        }
        good_cert = next(iter(sga.TRUSTED_SIGNER_CERTS["com.miui.gallery"]))
        with tempfile.TemporaryDirectory() as td:
            apk = Path(td) / "gal.apk"
            apk.write_bytes(b"PK\x03\x04" + b"\x11" * (sga.MIN_APK_SIZE_BYTES + 100))

            # Dual ABI passes
            with mock.patch.object(
                sga, "run_aapt2_badging",
                return_value=sga.ApkBadging("com.miui.gallery", 5040312, "5.4.3.12-1116-global", 35, ("armeabi-v7a", "arm64-v8a")),
            ), mock.patch.object(sga, "extract_signer_certs", return_value=(good_cert,)):
                v = sga.verify_apk_5_layers(apk, app_entry)
                self.assertEqual(v.asset_name, "MIUIGalleryGlobal_5.4.3.12.apk")
                self.assertEqual(v.min_sdk, 35)

            # Pure-Java APK (native_abis=()) passes
            with mock.patch.object(
                sga, "run_aapt2_badging",
                return_value=sga.ApkBadging("com.miui.gallery", 5040312, "5.4.3.12-1116-global", 35, ()),
            ), mock.patch.object(sga, "extract_signer_certs", return_value=(good_cert,)):
                self.assertEqual(sga.verify_apk_5_layers(apk, app_entry).version_code, 5040312)

            # minSdk > 37 must be rejected!
            with mock.patch.object(
                sga, "run_aapt2_badging",
                return_value=sga.ApkBadging("com.miui.gallery", 5040312, "5.4.3.12-1116-global", 38, ("arm64-v8a",)),
            ), mock.patch.object(sga, "extract_signer_certs", return_value=(good_cert,)):
                with self.assertRaises(sga.ApkVerificationError):
                    sga.verify_apk_5_layers(apk, app_entry)

            # 32-bit-only APK must be rejected
            with mock.patch.object(
                sga, "run_aapt2_badging",
                return_value=sga.ApkBadging("com.miui.gallery", 5040312, "5.4.3.12-1116-global", 35, ("armeabi-v7a",)),
            ), mock.patch.object(sga, "extract_signer_certs", return_value=(good_cert,)):
                with self.assertRaises(sga.ApkVerificationError):
                    sga.verify_apk_5_layers(apk, app_entry)

            # Untrusted cert must be rejected
            with mock.patch.object(
                sga, "run_aapt2_badging",
                return_value=sga.ApkBadging("com.miui.gallery", 5040312, "5.4.3.12-1116-global", 35, ("arm64-v8a",)),
            ), mock.patch.object(sga, "extract_signer_certs", return_value=("A" * 64,)):
                with self.assertRaises(sga.ApkVerificationError):
                    sga.verify_apk_5_layers(apk, app_entry)

    def test_source_stamp_digest_ignored_and_signer1_format_parsed(self) -> None:
        out = (
            "Verifies\n"
            "Signer #1 certificate SHA-256 digest: c9009d01ebf9f5d0302bc71b2fe9aa9a47a432bba17308a3111b75d7b2149025\n"
            "Source Stamp Signer certificate SHA-256 digest: 1111111111111111111111111111111111111111111111111111111111111111\n"
        )
        self.assertEqual(
            sga.parse_apksigner_certs(out),
            ("C9009D01EBF9F5D0302BC71B2FE9AA9A47A432BBA17308A3111B75D7B2149025",),
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "a.apk"
            p.write_bytes(b"PK\x03\x04")
            with mock.patch.object(sga, "find_sdk_tool", return_value=None):
                with self.assertRaises(sga.ApkVerificationError):
                    sga.extract_signer_certs(p)

    def test_dual_source_tie_break_marker_skip_and_fallback(self) -> None:
        app_entry = {
            "package": "com.miui.gallery",
            "label": "Thư viện",
            "url": "https://github.com/tnyfishy/songyuan-cn-provision/releases/download/v1/MIUIGalleryGlobal_5.4.3.6.apk",
            "min_version_code": 5040306,
            "version_marker": "-global",
        }
        # Tie-break on equal vc prefers xiaomi_ota
        mkt_eq = sga.AppCandidate("xiaomi_market", "com.miui.gallery", 5040310, "5.4.3.10-global", "mkt", app_id="1")
        ota_eq = sga.AppCandidate("xiaomi_ota", "com.miui.gallery", 5040310, "5.4.3.10-global", "ota", ota_partition="product", ota_path="/x.apk")
        ranked_eq, _ = sga.rank_candidates_for_app(app_entry, mkt_eq, ota_eq)
        self.assertEqual([c.source for c in ranked_eq], ["xiaomi_ota", "xiaomi_market"])

        # Newer candidate rejected by version_marker reports SKIP (not UP-TO-DATE!)
        scanner_entry = {"package": "com.xiaomi.scanner", "label": "Máy quét", "min_version_code": 13220300, "version_marker": "13.2204."}
        newer_series = sga.AppCandidate("xiaomi_ota", "com.xiaomi.scanner", 13220500, "13.2205.10", "ota")
        with tempfile.TemporaryDirectory() as td:
            res_skip, patch_skip = sga.sync_single_app(
                scanner_entry,
                market_cand=None,
                ota_cand=newer_series,
                ota_session=None,
                os_incremental="OS4.0.4.0.XGNMIXM",
                work_dir=Path(td),
                dry_run=True,
                upload_release=False,
                repo="tnyfishy/songyuan-cn-provision",
                release_tag="v1",
            )
            self.assertEqual(res_skip.status, "SKIP")
            self.assertIsNone(patch_skip)

        # Market reject falls back cleanly to OTA
        mkt = sga.AppCandidate("xiaomi_market", "com.miui.gallery", 5040312, "5.4.3.12-1116-global", "mkt", app_id="852562")
        ota = sga.AppCandidate("xiaomi_ota", "com.miui.gallery", 5040308, "5.4.3.8-global", "ota", ota_partition="product", ota_path="/x.apk")
        good_cert = next(iter(sga.TRUSTED_SIGNER_CERTS["com.miui.gallery"]))
        fake_apk = b"PK\x03\x04" + b"\x22" * (sga.MIN_APK_SIZE_BYTES + 100)

        class FakeOtaSess:
            def extract_apk(self, part, path, dst: Path) -> Path:
                dst.write_bytes(fake_apk)
                return dst

        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(
                sga, "resolve_xiaomi_market_download",
                side_effect=sga.ApkVerificationError("split APK rejected"),
            ), mock.patch.object(
                sga, "run_aapt2_badging",
                return_value=sga.ApkBadging("com.miui.gallery", 5040308, "5.4.3.8-global", 35, ("arm64-v8a",)),
            ), mock.patch.object(sga, "extract_signer_certs", return_value=(good_cert,)):
                res, patch = sga.sync_single_app(
                    app_entry,
                    market_cand=mkt,
                    ota_cand=ota,
                    ota_session=FakeOtaSess(),  # type: ignore[arg-type]
                    os_incremental="OS4.0.4.0.XGNMIXM",
                    work_dir=Path(td),
                    dry_run=False,
                    upload_release=False,
                    repo="tnyfishy/songyuan-cn-provision",
                    release_tag="v1",
                )
                self.assertEqual(res.status, "VERIFIED")
                self.assertEqual(res.source, "xiaomi_ota")
                self.assertIsNone(patch)

    def test_main_cli_errors_total_outage_and_manifest_preservation(self) -> None:
        base_manifest = {
            "revision": 5,
            "wifi_only": True,
            "apps": [{"package": "com.google.android.apps.bard", "added_in_rev": 5}],
            "global_apps": [
                {
                    "package": "com.miui.gallery",
                    "label": "Thư viện",
                    "url": "https://github.com/tnyfishy/songyuan-cn-provision/releases/download/v1/MIUIGalleryGlobal_5.4.3.6.apk",
                    "sha256": "0" * 64,
                    "min_version_code": 5040306,
                    "version_marker": "-global",
                    "clean_replace": True,
                }
            ],
            "settings": {"global": {"og_fps_unlock": "1"}},
        }

        with tempfile.TemporaryDirectory() as td:
            mp = Path(td) / "manifest.json"
            sga.save_manifest_atomic(mp, base_manifest)

            # Typo in --packages returns exit 2
            self.assertEqual(sga.main(["--manifest", str(mp), "--packages", "com.miui.galery", "--dry-run"]), 2)
            # Missing --ota-zip returns exit 2
            self.assertEqual(sga.main(["--manifest", str(mp), "--ota-zip", str(Path(td) / "missing.zip"), "--dry-run"]), 2)

            # Both sources failing in --source auto MUST return exit 1 (never silent green 0!)
            with mock.patch.object(sga, "query_xiaomi_ota_latest", side_effect=sga.XiaomiSourceError("down")), \
                 mock.patch.object(sga, "query_xiaomi_market_batch", side_effect=sga.XiaomiSourceError("down")):
                self.assertEqual(sga.main(["--manifest", str(mp), "--source", "auto", "--dry-run"]), 1)

            # End-to-end --upload-release preserves every unrelated field + Vietnamese UTF-8
            good_cert = next(iter(sga.TRUSTED_SIGNER_CERTS["com.miui.gallery"]))
            fake_apk = b"PK\x03\x04" + b"\x33" * (sga.MIN_APK_SIZE_BYTES + 128)
            want_sha = hashlib.sha256(fake_apk).hexdigest().upper()
            want_md5 = hashlib.md5(fake_apk).hexdigest()

            def fake_dl(urls, dst, **kw):
                dst.write_bytes(fake_apk)
                return dst

            with mock.patch.object(
                sga, "query_xiaomi_market_batch",
                return_value={
                    "com.miui.gallery": sga.AppCandidate(
                        "xiaomi_market", "com.miui.gallery", 5040312, "5.4.3.12-1116-global", "mkt", app_id="852562"
                    )
                },
            ), mock.patch.object(
                sga, "resolve_xiaomi_market_download",
                return_value=(["https://h3.market.xiaomi.com/x"], want_md5, len(fake_apk)),
            ), mock.patch.object(
                sga, "download_market_apk", side_effect=fake_dl,
            ), mock.patch.object(
                sga, "run_aapt2_badging",
                return_value=sga.ApkBadging("com.miui.gallery", 5040312, "5.4.3.12-1116-global", 35, ("arm64-v8a",)),
            ), mock.patch.object(
                sga, "extract_signer_certs", return_value=(good_cert,),
            ), mock.patch.object(
                sga, "upload_release_asset",
                return_value="https://github.com/tnyfishy/songyuan-cn-provision/releases/download/v1/MIUIGalleryGlobal_5.4.3.12.apk",
            ):
                rc = sga.main(["--manifest", str(mp), "--source", "market", "--upload-release"])
                self.assertEqual(rc, 0)

            updated = sga.load_manifest(mp)
            self.assertEqual(updated["revision"], 5)
            self.assertEqual(updated["apps"], base_manifest["apps"])
            self.assertEqual(updated["settings"], base_manifest["settings"])
            g0 = updated["global_apps"][0]
            self.assertEqual(g0["label"], "Thư viện")
            self.assertTrue(g0["clean_replace"])
            self.assertEqual(g0["min_version_code"], 5040312)
            self.assertEqual(g0["sha256"], want_sha)
            self.assertTrue(g0["url"].endswith("/MIUIGalleryGlobal_5.4.3.12.apk"))

    def test_build_clean_filename_and_release_tag_validation(self) -> None:
        self.assertEqual(
            sga.build_clean_filename("com.xiaomi.aiservice", "4.2.18_abc_exp", 402018),
            "AIServiceGlobal_4.2.18_exp.apk",
        )
        self.assertEqual(
            sga.build_clean_filename(
                "com.miui.gallery", "5.4.3.6-global", 5040307,
                existing_url="https://github.com/a/b/releases/download/v1/MIUIGalleryGlobal_5.4.3.6.apk",
            ),
            "MIUIGalleryGlobal_5.4.3.6_5040307.apk",
        )
        with self.assertRaises(ValueError):
            sga.validate_release_tag("--delete-all")
        with self.assertRaises(ValueError):
            sga.validate_release_tag("v1/../evil")
        with self.assertRaises(ValueError):
            sga.validate_repo("../bad")


if __name__ == "__main__":
    unittest.main(verbosity=2)

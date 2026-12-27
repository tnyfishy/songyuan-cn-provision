#!/usr/bin/env python3
"""Synchronize Global Xiaomi system APKs directly from OFFICIAL Xiaomi servers.

Zero third-party websites, zero pip dependencies (Python 3.10+ standard library only).
Combines two official Xiaomi sources for every package in manifest.json -> global_apps:
  1. Xiaomi Global System App Updater API (https://global.market.xiaomi.com/apm/intl/):
     delivers hot weekly Global system app updates straight from *.market.xiaomi.com CDNs.
  2. Xiaomi Official Global Recovery OTA (https://update.intl.miui.com/updates/miotaV3.php):
     discovers the latest official songyuan_global ROM and extracts updated APKs via HTTP
     206 Partial Content Range requests directly from payload.bin (EROFS + LZ4) on official
     Xiaomi CDNs (*.d.miui.com / official OSS origin), peeking AndroidManifest.xml first so
     unchanged APKs cost ~0 MB bandwidth.

For each package, selects the highest valid Global versionCode across both official sources
and enforces strict 5-layer verification (ZIP/size/MD5, aapt2 pkg/vc/marker/minSdk/arm64-v8a,
apksigner Xiaomi release certificate pinning, SHA-256, safe filename) before GitHub upload.
"""

from __future__ import annotations

import argparse
import base64
import bz2
import hashlib
import hmac
import http.client
import json
import lzma
import os
import re
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urljoin, urlparse

# ---------------------------------------------------------------------------
# Constants & Official Xiaomi Server Allowlists
# ---------------------------------------------------------------------------

DEFAULT_REPO = "tnyfishy/songyuan-cn-provision"
DEFAULT_RELEASE_TAG = "v1"

# Target device profile: Redmi K100 Pro Max / POCO F9 Ultra (songyuan, HyperOS 4 Global, A17)
XIAOMI_DEVICE = "songyuan"
XIAOMI_OTA_DEVICE = "songyuan_global"
XIAOMI_MODEL = "26077PC53G"
XIAOMI_ANDROID_VER = "17"
XIAOMI_SDK_INT = 37
XIAOMI_ROM_SKU = "global"
XIAOMI_REGION = "VN"
XIAOMI_MARKET_VERSION = "2000880"
DEFAULT_OTA_SEED_VERSION = "OS4.0.2.0.XGNMIXM"
DEFAULT_OS_INCREMENTAL = "OS4.0.4.0.XGNMIXM"

MARKET_API_BASE = "https://global.market.xiaomi.com/apm/intl"
MIOTA_ENDPOINT = "https://update.intl.miui.com/updates/miotaV3.php"
MIOTA_AES_KEY = b"miuiotavalided11"
MIOTA_AES_IV = b"0102030405060708"
MIOTA_FALLBACK_MIRRORS = (
    "https://cdnorg.d.miui.com",
    "https://bn.d.miui.com",
    "https://bkt-sgp-miui-ota-update-alisgp.oss-ap-southeast-1.aliyuncs.com",
)

ALLOWED_MARKET_API_HOSTS = frozenset({
    "global.market.xiaomi.com",
    "sg.global.market.xiaomi.com",
    "eu.global.market.xiaomi.com",
    "in.global.market.xiaomi.com",
    "ru.global.market.xiaomi.com",
})
ALLOWED_OTA_API_HOSTS = frozenset({
    "update.intl.miui.com",
})
ALLOWED_OTA_CDN_SUFFIXES = (".d.miui.com",)
ALLOWED_OTA_CDN_EXACT = frozenset({
    "bkt-sgp-miui-ota-update-alisgp.oss-ap-southeast-1.aliyuncs.com",
})
ALLOWED_MARKET_CDN_SUFFIXES = (".market.xiaomi.com", ".mi-img.com")

MAX_SUPPORTED_MIN_SDK = 37
MIN_APK_SIZE_BYTES = 100 * 1024
MAX_APK_SIZE_BYTES = 512 * 1024 * 1024
MAX_API_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_AXML_COMP_BYTES = 16 * 1024 * 1024
HTTP_TIMEOUT_SECONDS = 30
DOWNLOAD_TIMEOUT_SECONDS = 300
RANGE_CHUNK_TIMEOUT_SECONDS = 60
AAPT2_TIMEOUT_SECONDS = 60
APKSIGNER_TIMEOUT_SECONDS = 120
GH_CMD_TIMEOUT_SECONDS = 60
GH_UPLOAD_TIMEOUT_SECONDS = 300
TRANSIENT_HTTP_CODES = frozenset({408, 429, 500, 502, 503, 504})
PERMANENT_MIRROR_FAIL_CODES = frozenset({401, 403, 404, 410, 451})

USER_AGENT_OTA = "Dalvik/2.1.0 (Linux; U; Android 17; 26077PC53G Build/CP2A.260605.016)"

_RELEASE_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_SAFE_APP_ID_RE = re.compile(r"^(?:sys-)?[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SAFE_OTA_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_CONTENT_RANGE_RE = re.compile(r"^bytes\s+(\d+)-(\d+)/(\d+|\*)$", re.IGNORECASE)

# Match only real APK signer SHA-256 digests from apksigner verify --print-certs:
# explicitly excludes "Source Stamp Signer certificate SHA-256 digest: ...".
_APKSIGNER_CERT_SHA256_RE = re.compile(
    r"^(?:Signer #\d+|V\d+(?:\.\d+)?\s+Signer(?:\s+#\d+)?)(?:\s*\([^)]*\))?:?\s+"
    r"certificate\s+SHA-256\s+digest:\s*([0-9a-fA-F]{64})\b",
    re.IGNORECASE | re.MULTILINE,
)

# Pinned Xiaomi official release signing certificate SHA-256 fingerprints
# extracted directly from verified stock Global OS4.0.4.0.XGNMIXM APKs.
TRUSTED_SIGNER_CERTS: dict[str, frozenset[str]] = {
    "com.miui.gallery": frozenset({
        "C9009D01EBF9F5D0302BC71B2FE9AA9A47A432BBA17308A3111B75D7B2149025",
    }),
    "com.miui.weather2": frozenset({
        "D45F076FE23A1A5B7F486E3FF41547A2023DBFE1FE73353B1E48EBDFED72CC6F",
    }),
    "com.xiaomi.calendar": frozenset({
        "D45F076FE23A1A5B7F486E3FF41547A2023DBFE1FE73353B1E48EBDFED72CC6F",
    }),
    "com.xiaomi.scanner": frozenset({
        "C9009D01EBF9F5D0302BC71B2FE9AA9A47A432BBA17308A3111B75D7B2149025",
    }),
    "com.hyper.gallery.plugin": frozenset({
        "D45F076FE23A1A5B7F486E3FF41547A2023DBFE1FE73353B1E48EBDFED72CC6F",
    }),
    "com.miui.mediaeditor": frozenset({
        "C9009D01EBF9F5D0302BC71B2FE9AA9A47A432BBA17308A3111B75D7B2149025",
    }),
    "com.android.providers.downloads.ui": frozenset({
        "5E1299153A37CD822E51FC39E7DC8571AD844199A4B5A481DDBCC1A74C05E657",
    }),
    "com.xiaomi.aiservice": frozenset({
        "D45F076FE23A1A5B7F486E3FF41547A2023DBFE1FE73353B1E48EBDFED72CC6F",
    }),
    "com.xiaomi.aiasst.vision": frozenset({
        "C9009D01EBF9F5D0302BC71B2FE9AA9A47A432BBA17308A3111B75D7B2149025",
    }),
    "com.miui.extraphoto": frozenset({
        "C9009D01EBF9F5D0302BC71B2FE9AA9A47A432BBA17308A3111B75D7B2149025",
    }),
}

PACKAGE_FILE_PREFIX: dict[str, str] = {
    "com.miui.gallery": "MIUIGalleryGlobal",
    "com.miui.weather2": "MIUIWeatherGlobal",
    "com.xiaomi.calendar": "MIUICalendarGlobal",
    "com.xiaomi.scanner": "MiuiScannerGlobal",
    "com.hyper.gallery.plugin": "HyperGalleryPluginGlobal",
    "com.miui.mediaeditor": "MIMediaEditorGlobal",
    "com.android.providers.downloads.ui": "DownloadProviderUiGlobal",
    "com.xiaomi.aiservice": "AIServiceGlobal",
    "com.xiaomi.aiasst.vision": "AiAsstVisionGlobal",
    "com.miui.extraphoto": "ExtraPhotoGlobal",
}

# Fast-path EROFS locations inside official Xiaomi Global OTA payload.bin (partition, path).
# If a future HyperOS release renames or relocates an APK, XiaomiOtaSession automatically falls
# back to scanning OTA_DYNAMIC_SCAN_DIRS across product / mi_ext / system_ext.
OTA_APK_PATHS: dict[str, tuple[tuple[str, str], ...]] = {
    "com.miui.gallery": (
        ("product", "/priv-app/MIUIGalleryGlobal/MIUIGalleryGlobal.apk"),
        ("mi_ext", "/product/priv-app/MIUIGalleryGlobal/MIUIGalleryGlobal.apk"),
    ),
    "com.miui.weather2": (
        ("product", "/data-app/MIUIWeatherGlobal/MIUIWeatherGlobal.apk"),
        ("mi_ext", "/product/data-app/MIUIWeatherGlobal/MIUIWeatherGlobal.apk"),
    ),
    "com.xiaomi.calendar": (
        ("mi_ext", "/product/data-app/MiuiCalendarGlobal/MiuiCalendarGlobal.apk"),
        ("product", "/data-app/MiuiCalendarGlobal/MiuiCalendarGlobal.apk"),
    ),
    "com.xiaomi.scanner": (
        ("mi_ext", "/product/data-app/MiuiScanner/MiuiScanner.apk"),
        ("product", "/data-app/MiuiScanner/MiuiScanner.apk"),
    ),
    "com.hyper.gallery.plugin": (
        ("product", "/app/HyperGalleryPluginGlobal/HyperGalleryPluginGlobal.apk"),
        ("mi_ext", "/product/app/HyperGalleryPluginGlobal/HyperGalleryPluginGlobal.apk"),
    ),
    "com.miui.mediaeditor": (
        ("product", "/data-app/MIMediaEditorGlobal/MIMediaEditorGlobal.apk"),
        ("mi_ext", "/product/data-app/MIMediaEditorGlobal/MIMediaEditorGlobal.apk"),
    ),
    "com.android.providers.downloads.ui": (
        ("product", "/priv-app/DownloadProviderUi/DownloadProviderUi.apk"),
        ("mi_ext", "/product/priv-app/DownloadProviderUi/DownloadProviderUi.apk"),
    ),
    "com.xiaomi.aiservice": (
        ("product", "/priv-app/AIService/AIService.apk"),
        ("mi_ext", "/product/priv-app/AIService/AIService.apk"),
    ),
    "com.xiaomi.aiasst.vision": (
        ("product", "/app/AiAsstVision/AiAsstVision.apk"),
        ("mi_ext", "/product/app/AiAsstVision/AiAsstVision.apk"),
    ),
    "com.miui.extraphoto": (
        ("product", "/priv-app/ExtraPhotoGlobal/ExtraPhotoGlobal.apk"),
        ("mi_ext", "/product/priv-app/ExtraPhotoGlobal/ExtraPhotoGlobal.apk"),
    ),
}

OTA_DYNAMIC_SCAN_DIRS: tuple[tuple[str, str], ...] = (
    ("product", "/priv-app"),
    ("product", "/app"),
    ("product", "/data-app"),
    ("mi_ext", "/product/priv-app"),
    ("mi_ext", "/product/app"),
    ("mi_ext", "/product/data-app"),
    ("mi_ext", "/system/priv-app"),
    ("mi_ext", "/system/app"),
    ("system_ext", "/priv-app"),
    ("system_ext", "/app"),
)


# ---------------------------------------------------------------------------
# Exceptions & Data Models
# ---------------------------------------------------------------------------

class ApkVerificationError(RuntimeError):
    """Raised when a downloaded or extracted APK fails any verification layer."""


class XiaomiSourceError(RuntimeError):
    """Raised when an official Xiaomi server/OTA source fails cleanly."""


class BlockedHostError(ApkVerificationError):
    """Raised when a URL or redirect attempts to leave the official Xiaomi host allowlist."""


@dataclass(frozen=True)
class ApkBadging:
    package_name: str
    version_code: int
    version_name: str
    min_sdk: int
    native_abis: tuple[str, ...] = ()


@dataclass(frozen=True)
class VerifiedApk:
    package_name: str
    version_code: int
    version_name: str
    min_sdk: int
    signer_certs: tuple[str, ...]
    sha256: str
    file_path: Path
    asset_name: str


@dataclass(frozen=True)
class AppCandidate:
    source: str  # "xiaomi_market" | "xiaomi_ota"
    package: str
    version_code: int
    version_name: str
    detail: str
    app_id: str | None = None
    ota_partition: str | None = None
    ota_path: str | None = None
    ota_version: str | None = None


@dataclass(frozen=True)
class OtaRomInfo:
    version: str
    filename: str
    md5: str
    filesize: str
    urls: tuple[str, ...]
    android_ver: str = XIAOMI_ANDROID_VER


@dataclass(frozen=True)
class SyncResult:
    package: str
    label: str
    current_vc: int
    status: str  # UP-TO-DATE | CANDIDATE | VERIFIED | UPDATED | SKIP | REJECTED | ERROR
    source: str = "-"
    new_vc: int | None = None
    new_version_name: str | None = None
    sha256: str | None = None
    asset_name: str | None = None
    note: str = ""


# ---------------------------------------------------------------------------
# Validation & Official Host Guards
# ---------------------------------------------------------------------------

def validate_release_tag(tag: str) -> str:
    if not tag or ".." in tag or not _RELEASE_TAG_RE.match(tag):
        raise ValueError(
            f"Invalid release tag {tag!r}: must match {_RELEASE_TAG_RE.pattern} without '..'"
        )
    return tag


def validate_repo(repo: str) -> str:
    if not repo or ".." in repo or not _REPO_RE.match(repo):
        raise ValueError(
            f"Invalid GitHub repo {repo!r}: must match owner/repo format without '..'"
        )
    return repo


def _parse_strict_https_host(url: str) -> str | None:
    try:
        p = urlparse(url)
        port = p.port
    except ValueError:
        return None
    if p.scheme != "https" or p.username is not None or p.password is not None:
        return None
    if port not in (None, 443):
        return None
    host = (p.hostname or "").lower()
    if not host or host.startswith(".") or host.endswith(".") or ".." in host:
        return None
    return host


def is_allowed_market_api_url(url: str) -> bool:
    host = _parse_strict_https_host(url)
    return host is not None and host in ALLOWED_MARKET_API_HOSTS


def is_allowed_ota_api_url(url: str) -> bool:
    host = _parse_strict_https_host(url)
    return host is not None and host in ALLOWED_OTA_API_HOSTS


def is_allowed_market_cdn_url(url: str) -> bool:
    host = _parse_strict_https_host(url)
    if host is None:
        return False
    return any(len(host) > len(suf) and host.endswith(suf) for suf in ALLOWED_MARKET_CDN_SUFFIXES)


def is_allowed_ota_cdn_url(url: str) -> bool:
    host = _parse_strict_https_host(url)
    if host is None:
        return False
    if host in ALLOWED_OTA_CDN_EXACT:
        return True
    return any(len(host) > len(suf) and host.endswith(suf) for suf in ALLOWED_OTA_CDN_SUFFIXES)


class StrictHostRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Only follows HTTPS redirects (301/302/303/307/308) within the approved official host predicate."""

    def __init__(self, allow_fn: Callable[[str], bool]) -> None:
        super().__init__()
        self._allow_fn = allow_fn

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urljoin(req.full_url, newurl)
        if not self._allow_fn(resolved):
            if fp is not None:
                try:
                    fp.close()
                except Exception:
                    pass
            raise BlockedHostError(f"Blocked redirect to non-official host: {resolved}")
        return super().redirect_request(req, fp, code, msg, headers, resolved)

    # Python 3.10 lacks http_error_308 on HTTPRedirectHandler (added in Python 3.11).
    http_error_308 = urllib.request.HTTPRedirectHandler.http_error_302


def build_opener(allow_fn: Callable[[str], bool]) -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(StrictHostRedirectHandler(allow_fn))


def _read_bounded_api_response(
    client: urllib.request.OpenerDirector,
    req: urllib.request.Request,
    *,
    allow_fn: Callable[[str], bool],
    timeout: int = HTTP_TIMEOUT_SECONDS,
    max_attempts: int = 3,
) -> bytes:
    """Open an official Xiaomi API URL with bounded size, host re-check, and transient retry."""
    last_exc: Exception | None = None
    for attempt in range(max_attempts):
        try:
            with client.open(req, timeout=timeout) as resp:
                final_url = resp.geturl()
                if not allow_fn(final_url):
                    raise BlockedHostError(f"Response redirected outside official host: {final_url}")
                data = resp.read(MAX_API_RESPONSE_BYTES + 1)
                if len(data) > MAX_API_RESPONSE_BYTES:
                    raise XiaomiSourceError(f"API response exceeded {MAX_API_RESPONSE_BYTES} bytes")
                return data
        except BlockedHostError:
            raise
        except urllib.error.HTTPError as exc:
            last_exc = exc
            if exc.code not in TRANSIENT_HTTP_CODES or attempt + 1 >= max_attempts:
                raise
        except (urllib.error.URLError, TimeoutError, http.client.HTTPException, OSError) as exc:
            last_exc = exc
            if attempt + 1 >= max_attempts:
                raise
        time.sleep(0.5 * (2 ** attempt))
    raise XiaomiSourceError(f"Official Xiaomi API request failed: {last_exc}")


def matches_version_marker(version_name: str, marker: str | None) -> bool:
    """Mirror CnProvisionPolicy.isGlobalBuild() strictly and reject CN builds."""
    if not version_name or not marker:
        return False
    lower = version_name.lower()
    if (
        lower.endswith("-cn")
        or "-cn-" in lower
        or lower.endswith("_cn")
        or "_cn_" in lower
        or lower.startswith("cn-")
        or lower.endswith(".cn")
    ):
        return False
    if marker.startswith("^"):
        prefix = marker[1:]
        return bool(prefix) and version_name.startswith(prefix)
    return marker in version_name


def _derive_hyperos_profile(os_incremental: str, android_ver: str = XIAOMI_ANDROID_VER) -> tuple[str, str, str]:
    """Derive (miuiBigVersionName, miuiBigVersionCode, discover_user_agent) from os_incremental."""
    m = re.match(r"^OS(\d+)\.(\d+)", os_incremental.strip())
    if m:
        major, minor = m.group(1), m.group(2)
        big_name = f"OS{major}.{minor}"
        big_code = major
    else:
        big_name = "OS4.0"
        big_code = "4"
    ua = (
        f"4.10.0 (Linux; U; Android {android_ver}; {XIAOMI_MODEL} "
        f"MIUI/{os_incremental}) (discover; {XIAOMI_MARKET_VERSION})"
    )
    return big_name, big_code, ua


# ---------------------------------------------------------------------------
# Pure-Python FIPS-197 AES-128-CBC (Zero External Dependencies)
# Used exclusively for official Xiaomi miotaV3.php s=1 request/response.
# ---------------------------------------------------------------------------

_AES_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_AES_INV_SBOX = tuple(_AES_SBOX.index(i) for i in range(256))
_AES_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        a = _xtime(a)
        b >>= 1
    return p


def _aes128_expand_key(key: bytes) -> list[list[int]]:
    if len(key) != 16:
        raise ValueError("AES-128 key must be 16 bytes")
    w = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = list(w[i - 1])
        if i % 4 == 0:
            temp = [_AES_SBOX[temp[(j + 1) % 4]] for j in range(4)]
            temp[0] ^= _AES_RCON[i // 4 - 1]
        w.append([w[i - 4][j] ^ temp[j] for j in range(4)])
    return [[w[r * 4 + c][row] for c in range(4) for row in range(4)] for r in range(11)]


def _aes128_encrypt_block(block: bytes, rk: list[list[int]]) -> bytes:
    s = [block[i] ^ rk[0][i] for i in range(16)]
    for r in range(1, 11):
        s = [_AES_SBOX[b] for b in s]
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        if r < 10:
            out = [0] * 16
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
                t = a0 ^ a1 ^ a2 ^ a3
                out[c] = a0 ^ t ^ _xtime(a0 ^ a1)
                out[c + 1] = a1 ^ t ^ _xtime(a1 ^ a2)
                out[c + 2] = a2 ^ t ^ _xtime(a2 ^ a3)
                out[c + 3] = a3 ^ t ^ _xtime(a3 ^ a0)
            s = out
        k = rk[r]
        s = [s[i] ^ k[i] for i in range(16)]
    return bytes(s)


def _aes128_decrypt_block(block: bytes, rk: list[list[int]]) -> bytes:
    s = [block[i] ^ rk[10][i] for i in range(16)]
    for r in range(9, -1, -1):
        s = [
            s[0], s[13], s[10], s[7],
            s[4], s[1], s[14], s[11],
            s[8], s[5], s[2], s[15],
            s[12], s[9], s[6], s[3],
        ]
        s = [_AES_INV_SBOX[b] for b in s]
        k = rk[r]
        s = [s[i] ^ k[i] for i in range(16)]
        if r > 0:
            out = [0] * 16
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
                out[c] = _gmul(a0, 14) ^ _gmul(a1, 11) ^ _gmul(a2, 13) ^ _gmul(a3, 9)
                out[c + 1] = _gmul(a0, 9) ^ _gmul(a1, 14) ^ _gmul(a2, 11) ^ _gmul(a3, 13)
                out[c + 2] = _gmul(a0, 13) ^ _gmul(a1, 9) ^ _gmul(a2, 14) ^ _gmul(a3, 11)
                out[c + 3] = _gmul(a0, 11) ^ _gmul(a1, 13) ^ _gmul(a2, 9) ^ _gmul(a3, 14)
            s = out
    return bytes(s)


def aes128_cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    if len(iv) != 16:
        raise ValueError("AES-128 IV must be 16 bytes")
    rk = _aes128_expand_key(key)
    pad_len = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad_len]) * pad_len
    out = bytearray()
    prev = iv
    for i in range(0, len(padded), 16):
        xored = bytes(padded[i + j] ^ prev[j] for j in range(16))
        ct = _aes128_encrypt_block(xored, rk)
        out.extend(ct)
        prev = ct
    return bytes(out)


def aes128_cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    if len(iv) != 16 or len(ciphertext) == 0 or (len(ciphertext) % 16) != 0:
        raise ValueError("Invalid AES-128-CBC ciphertext length")
    rk = _aes128_expand_key(key)
    out = bytearray()
    prev = iv
    for i in range(0, len(ciphertext), 16):
        blk = ciphertext[i:i + 16]
        pt = _aes128_decrypt_block(blk, rk)
        out.extend(pt[j] ^ prev[j] for j in range(16))
        prev = blk
    pad_len = out[-1]
    if pad_len < 1 or pad_len > 16 or any(b != pad_len for b in out[-pad_len:]):
        raise ValueError("Invalid PKCS#7 padding")
    return bytes(out[:-pad_len])


# ---------------------------------------------------------------------------
# Source 1: Xiaomi Official Global System App Updater (global.market.xiaomi.com)
# ---------------------------------------------------------------------------

def sign_xiaomi_market_params(
    path: str,
    params: dict[str, str],
    *,
    now_ms: int | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    """Attach official Xiaomi Discover/GetApps HMAC signature (_n, _p, _s) per com.xiaomi.market.data.b0."""
    ts = int(now_ms if now_ms is not None else time.time() * 1000)
    nonce_val = nonce if nonce is not None else f"{ts}_{secrets.randbelow(900000) + 100000}"
    signed = {k: str(v) for k, v in params.items() if k not in ("_n", "_p", "_s")}
    keys = sorted(signed.keys())
    signed["_n"] = nonce_val
    signed["_p"] = ";".join(keys)
    lines = [path] + [f"{k}&{signed[k][::-1]}" for k in keys]
    payload = ("\n".join(lines)).encode("utf-8")
    secret = ("good luck!" + nonce_val).encode("utf-8")
    alg = (hashlib.md5, hashlib.sha256, hashlib.sha1, hashlib.sha384)[ts % 4]
    digest = hmac.new(secret, payload, alg).digest()
    signed["_s"] = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return signed


def _market_base_params(
    os_incremental: str,
    *,
    sdk_int: int = XIAOMI_SDK_INT,
    android_ver: str = XIAOMI_ANDROID_VER,
) -> tuple[dict[str, str], str]:
    big_name, big_code, ua = _derive_hyperos_profile(os_incremental, android_ver)
    params = {
        "sdk": str(sdk_int),
        "os": os_incremental,
        "miuiBigVersionName": big_name,
        "miuiBigVersionCode": big_code,
        "device": XIAOMI_DEVICE,
        "model": XIAOMI_MODEL,
        "romSku": XIAOMI_ROM_SKU,
        "cpuArchitecture": "arm64-v8a",
        "la": "en",
        "co": XIAOMI_REGION,
        "marketVersion": XIAOMI_MARKET_VERSION,
        "fromApk": "com.xiaomi.discover",
        "international": "1",
        "network": "wifi",
        "deviceType": "0",
        "systemType": "0",
        "filterGA": "false",
    }
    return params, ua


def query_xiaomi_market_batch(
    packages: list[str],
    *,
    os_incremental: str = DEFAULT_OS_INCREMENTAL,
    sdk_int: int = XIAOMI_SDK_INT,
    android_ver: str = XIAOMI_ANDROID_VER,
    opener: urllib.request.OpenerDirector | None = None,
    timeout: int = HTTP_TIMEOUT_SECONDS,
) -> dict[str, AppCandidate]:
    """Query official Xiaomi Global System App Updater batch endpoint for newer standalone builds."""
    if not packages:
        return {}
    # Critical quirk verified from com.xiaomi.discover: com.miui.core MUST be present or miuiApp is omitted.
    req_pkgs = list(packages)
    if "com.miui.core" not in req_pkgs:
        req_pkgs.append("com.miui.core")

    params, ua = _market_base_params(os_incremental, sdk_int=sdk_int, android_ver=android_ver)
    params["packageName"] = ",".join(req_pkgs)
    params["versionCode"] = ",".join("1" for _ in req_pkgs)
    signed = sign_xiaomi_market_params("/apm/intl/updateinfo/v2", params)

    url = f"{MARKET_API_BASE}/updateinfo/v2?lo={XIAOMI_REGION}"
    body = urllib.parse.urlencode(signed).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "User-Agent": ua,
            "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8",
            "Accept": "application/json",
        },
        method="POST",
    )
    client = opener or build_opener(is_allowed_market_api_url)
    raw = _read_bounded_api_response(client, req, allow_fn=is_allowed_market_api_url, timeout=timeout)
    data = json.loads(raw.decode("utf-8", errors="replace"))
    if not isinstance(data, dict):
        raise XiaomiSourceError("Xiaomi Market updateinfo/v2 returned non-object JSON")

    wanted = set(packages)
    found: dict[str, AppCandidate] = {}
    for bucket in ("miuiApp", "listApp"):
        items = data.get(bucket)
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            pkg = str(item.get("packageName") or "").strip()
            if pkg not in wanted:
                continue
            app_id = str(item.get("id") or "").strip()
            try:
                vc = int(item.get("versionCode") or 0)
            except (TypeError, ValueError):
                continue
            vn = str(item.get("versionName") or "").strip()
            if not app_id or app_id == "0" or not _SAFE_APP_ID_RE.fullmatch(app_id) or vc <= 0 or not vn:
                continue
            prev = found.get(pkg)
            if prev is None or vc > prev.version_code:
                found[pkg] = AppCandidate(
                    source="xiaomi_market",
                    package=pkg,
                    version_code=vc,
                    version_name=vn,
                    detail=f"global.market.xiaomi.com appId={app_id}",
                    app_id=app_id,
                )
    return found


def resolve_xiaomi_market_download(
    app_id: str,
    *,
    os_incremental: str = DEFAULT_OS_INCREMENTAL,
    sdk_int: int = XIAOMI_SDK_INT,
    android_ver: str = XIAOMI_ANDROID_VER,
    opener: urllib.request.OpenerDirector | None = None,
    timeout: int = HTTP_TIMEOUT_SECONDS,
) -> tuple[list[str], str, int]:
    """Fetch official Xiaomi CDN download URLs, expected lowercase MD5, and byte size for standalone APK."""
    app_id = str(app_id or "").strip()
    if not _SAFE_APP_ID_RE.fullmatch(app_id) or ".." in app_id:
        raise ApkVerificationError(f"Invalid Xiaomi Market appId: {app_id!r}")
    if app_id.startswith("sys-"):
        endpoint_path = f"/apm/intl/systemapp/download/{app_id[4:]}"
    else:
        endpoint_path = f"/apm/intl/download/{app_id}"

    params, ua = _market_base_params(os_incremental, sdk_int=sdk_int, android_ver=android_ver)
    params["lo"] = XIAOMI_REGION
    signed = sign_xiaomi_market_params(endpoint_path, params)
    url = f"https://global.market.xiaomi.com{endpoint_path}?{urllib.parse.urlencode(signed)}"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": ua, "Accept": "application/json"},
    )
    client = opener or build_opener(is_allowed_market_api_url)
    raw = _read_bounded_api_response(client, req, allow_fn=is_allowed_market_api_url, timeout=timeout)
    data = json.loads(raw.decode("utf-8", errors="replace"))
    if not isinstance(data, dict):
        raise ApkVerificationError(f"Xiaomi Market appId={app_id} returned non-object JSON")

    apks = data.get("apks")
    if not isinstance(apks, list) or len(apks) != 1 or not isinstance(apks[0], dict):
        raise ApkVerificationError(
            f"Xiaomi Market appId={app_id} is not a single standalone APK (apks count={len(apks) if isinstance(apks, list) else 0})"
        )
    apk0 = apks[0]
    apk_type = str(apk0.get("type") or "").strip().lower()
    if apk_type and apk_type != "standalone":
        raise ApkVerificationError(
            f"Xiaomi Market appId={app_id} returned unsupported split/type={apk_type!r}"
        )
    rel_path = str(apk0.get("url") or "").strip().lstrip("/")
    md5_hex = str(apk0.get("hash") or "").strip().lower()
    try:
        expected_size = int(apk0.get("size") or data.get("apkSize") or 0)
    except (TypeError, ValueError):
        expected_size = 0
    if not rel_path or not re.fullmatch(r"[0-9a-f]{32}", md5_hex):
        raise ApkVerificationError(f"Xiaomi Market appId={app_id} missing valid url/md5 metadata")

    hosts: list[str] = []
    raw_hosts = data.get("hosts")
    if isinstance(raw_hosts, list):
        for h in raw_hosts:
            if isinstance(h, str) and h.strip():
                hosts.append(h.strip())
    primary_host = str(data.get("host") or "").strip()
    if primary_host and primary_host not in hosts:
        hosts.insert(0, primary_host)
    hosts.extend([
        "https://fgb0.market.xiaomi.com/download/",
        "https://file.market.xiaomi.com/mfc/download/",
    ])

    urls: list[str] = []
    for h in hosts:
        base = h
        if base.startswith("http://"):
            base = "https://" + base[7:]
        full = urljoin(base if base.endswith("/") else base + "/", rel_path)
        if is_allowed_market_cdn_url(full) and full not in urls:
            urls.append(full)
    if not urls:
        raise ApkVerificationError(f"Xiaomi Market appId={app_id} returned no allowed Xiaomi CDN host")
    return urls, md5_hex, expected_size


def download_market_apk(
    urls: list[str],
    dest_path: Path,
    *,
    expected_md5: str,
    expected_size: int = 0,
    os_incremental: str = DEFAULT_OS_INCREMENTAL,
    timeout: int = DOWNLOAD_TIMEOUT_SECONDS,
    opener: urllib.request.OpenerDirector | None = None,
) -> Path:
    """Download standalone APK from official Xiaomi Market CDN with host, size, magic & MD5 failover."""
    if not urls:
        raise ApkVerificationError("No Xiaomi Market CDN URLs provided")
    for u in urls:
        if not is_allowed_market_cdn_url(u):
            raise BlockedHostError(f"Disallowed Market CDN URL: {u}")

    _, _, ua = _derive_hyperos_profile(os_incremental)
    client = opener or build_opener(is_allowed_market_cdn_url)
    last_exc: Exception | None = None
    dest_path.parent.mkdir(parents=True, exist_ok=True)

    for apk_url in urls:
        try:
            req = urllib.request.Request(apk_url, headers={"User-Agent": ua})
            total = 0
            first_chunk = bytearray()
            md5 = hashlib.md5()
            with client.open(req, timeout=timeout) as resp:
                if not is_allowed_market_cdn_url(resp.geturl()):
                    raise BlockedHostError(f"Redirected outside Xiaomi Market CDN: {resp.geturl()}")
                cl = resp.headers.get("Content-Length")
                if cl and cl.isdigit() and int(cl) > MAX_APK_SIZE_BYTES:
                    raise ApkVerificationError(f"Declared APK size {cl} exceeds limit")
                with dest_path.open("wb") as out:
                    while True:
                        chunk = resp.read(128 * 1024)
                        if not chunk:
                            break
                        if len(first_chunk) < 4:
                            first_chunk.extend(chunk[:4 - len(first_chunk)])
                        total += len(chunk)
                        if total > MAX_APK_SIZE_BYTES:
                            raise ApkVerificationError(f"Downloaded APK exceeded {MAX_APK_SIZE_BYTES} bytes")
                        md5.update(chunk)
                        out.write(chunk)

            if total <= MIN_APK_SIZE_BYTES:
                raise ApkVerificationError(f"Downloaded APK too small ({total} bytes)")
            if bytes(first_chunk) != b"PK\x03\x04":
                raise ApkVerificationError(f"Invalid APK ZIP magic: {bytes(first_chunk)!r}")
            if expected_size > 0 and total != expected_size:
                raise ApkVerificationError(f"APK size mismatch: got {total}, expected {expected_size}")
            actual_md5 = md5.hexdigest().lower()
            if expected_md5 and actual_md5 != expected_md5.lower():
                raise ApkVerificationError(f"MD5 mismatch: got {actual_md5}, expected {expected_md5}")
            return dest_path
        except BlockedHostError:
            dest_path.unlink(missing_ok=True)
            raise
        except Exception as exc:
            dest_path.unlink(missing_ok=True)
            last_exc = exc
            continue

    if isinstance(last_exc, ApkVerificationError):
        raise last_exc
    raise XiaomiSourceError(f"All Xiaomi Market CDN mirrors failed: {last_exc}")


# ---------------------------------------------------------------------------
# Source 2: Xiaomi Official Global Recovery OTA (miotaV3.php + HTTP 206 EROFS)
# ---------------------------------------------------------------------------

def _is_full_recovery_ota_filename(filename: str) -> bool:
    low = filename.lower()
    if not low.endswith(".zip"):
        return False
    if "blockota" in low or "ota_inc" in low or "-inc-" in low:
        return False
    return True


def _extract_major_android_ver(codebase: Any, fallback: str) -> str:
    raw = str(codebase or "").strip()
    m = re.match(r"^(\d+)", raw)
    return m.group(1) if m else fallback


def query_xiaomi_ota_latest(
    seed_version: str = DEFAULT_OTA_SEED_VERSION,
    *,
    device: str = XIAOMI_OTA_DEVICE,
    android_ver: str = XIAOMI_ANDROID_VER,
    region: str = "GL",
    opener: urllib.request.OpenerDirector | None = None,
    timeout: int = HTTP_TIMEOUT_SECONDS,
    max_hops: int = 10,
) -> OtaRomInfo:
    """Query official Xiaomi update.intl.miui.com/updates/miotaV3.php (s=1, b=F) and walk to latest stable ROM."""
    client = opener or build_opener(is_allowed_ota_api_url)
    cur_ver = seed_version
    cur_android = android_ver
    visited: set[str] = set()
    best: OtaRomInfo | None = None

    for hop in range(max_hops):
        if cur_ver in visited:
            break
        visited.add(cur_ver)
        payload_obj = {
            "id": "",
            "c": cur_android,
            "d": device,
            "f": "1",
            "ov": cur_ver,
            "l": "en_US",
            "r": region,
            "v": cur_ver,
            "b": "F",
        }
        pt = json.dumps(payload_obj, separators=(",", ":")).encode("utf-8")
        q_val = base64.b64encode(aes128_cbc_encrypt(pt, MIOTA_AES_KEY, MIOTA_AES_IV)).decode("ascii")
        form = urllib.parse.urlencode({"q": q_val, "t": "", "s": "1"}).encode("utf-8")
        req = urllib.request.Request(
            MIOTA_ENDPOINT,
            data=form,
            headers={
                "User-Agent": USER_AGENT_OTA,
                "Content-Type": "application/x-www-form-urlencoded",
            },
            method="POST",
        )
        try:
            raw_b64 = _read_bounded_api_response(
                client, req, allow_fn=is_allowed_ota_api_url, timeout=timeout,
            ).strip()
            if not raw_b64:
                break
            dec = aes128_cbc_decrypt(base64.b64decode(raw_b64), MIOTA_AES_KEY, MIOTA_AES_IV)
            obj = json.loads(dec.decode("utf-8", errors="replace"))
        except BlockedHostError:
            raise
        except Exception as exc:
            if best is not None:
                print(f"[WARN] miotaV3 hop {hop + 1} failed ({exc}); keeping {best.version}")
                break
            raise XiaomiSourceError(f"miotaV3 query failed on hop {hop + 1}: {exc}") from exc

        if not isinstance(obj, dict):
            break

        # Prefer LatestRom; if empty (seed is already latest), safely fall back to full CurrentRom.
        rom_dict = None
        for key in ("LatestRom", "CurrentRom"):
            cand = obj.get(key)
            if not isinstance(cand, dict):
                continue
            cand_ver = str(cand.get("version") or "").strip()
            cand_fn = str(cand.get("filename") or "").strip()
            cand_unsigned = cand_fn.split("?", 1)[0].lstrip("/")
            if cand_ver and cand_unsigned and _is_full_recovery_ota_filename(cand_unsigned):
                rom_dict = cand
                break
        if rom_dict is None:
            break

        ver = str(rom_dict["version"]).strip()
        signed_fn = str(rom_dict["filename"]).strip().lstrip("/")
        unsigned_fn = signed_fn.split("?", 1)[0]
        if (
            not _SAFE_OTA_TOKEN_RE.fullmatch(ver)
            or ".." in ver
            or not _SAFE_OTA_TOKEN_RE.fullmatch(unsigned_fn)
            or ".." in unsigned_fn
        ):
            raise XiaomiSourceError(f"miotaV3 returned unsafe version/filename: {ver!r} / {unsigned_fn!r}")

        md5 = str(rom_dict.get("md5") or "").strip().lower()
        filesize = str(rom_dict.get("filesize") or "").strip()
        next_android = _extract_major_android_ver(rom_dict.get("codebase"), cur_android)

        urls: list[str] = []
        mirrors = obj.get("MirrorList")
        if isinstance(mirrors, list):
            for m in mirrors:
                if not isinstance(m, str):
                    continue
                base = m.strip().rstrip("/")
                if base.startswith("http://"):
                    base = "https://" + base[7:]
                cand_url = f"{base}/{ver}/{signed_fn}"
                if is_allowed_ota_cdn_url(cand_url) and cand_url not in urls:
                    urls.append(cand_url)
        for fb in MIOTA_FALLBACK_MIRRORS:
            cand_url = f"{fb}/{ver}/{unsigned_fn}"
            if is_allowed_ota_cdn_url(cand_url) and cand_url not in urls:
                urls.append(cand_url)

        if not urls:
            raise XiaomiSourceError(f"miotaV3 returned no allowed official CDN mirror for {ver}")

        best = OtaRomInfo(
            version=ver,
            filename=unsigned_fn,
            md5=md5,
            filesize=filesize,
            urls=tuple(urls),
            android_ver=next_android,
        )
        if ver == cur_ver:
            break
        cur_ver = ver
        cur_android = next_android

    if best is None:
        raise XiaomiSourceError(f"miotaV3 returned no full recovery ROM for device={device} seed={seed_version}")
    return best


class ByteRangeReader:
    """Abstract random-access reader supporting both local OTA ZIP files and HTTP 206 Xiaomi CDNs."""

    def read_range(self, offset: int, length: int) -> bytes:
        raise NotImplementedError

    def total_size(self) -> int:
        raise NotImplementedError

    def close(self) -> None:
        pass


class LocalFileRangeReader(ByteRangeReader):
    def __init__(self, path: Path) -> None:
        self._size = path.stat().st_size
        self._fp = path.open("rb")

    def read_range(self, offset: int, length: int) -> bytes:
        if length <= 0:
            return b""
        self._fp.seek(offset)
        data = self._fp.read(length)
        if len(data) != length:
            raise XiaomiSourceError(f"Short local read at {offset}: got {len(data)}/{length}")
        return data

    def total_size(self) -> int:
        return self._size

    def close(self) -> None:
        self._fp.close()


class HttpRangeReader(ByteRangeReader):
    """Official Xiaomi CDN HTTP 206 Partial Content reader with RFC 9110 Content-Range checks & failover."""

    def __init__(self, urls: tuple[str, ...], *, opener: urllib.request.OpenerDirector | None = None) -> None:
        self._urls = [u for u in urls if is_allowed_ota_cdn_url(u)]
        if not self._urls:
            raise XiaomiSourceError("No allowed official Xiaomi OTA CDN URLs")
        self._opener = opener or build_opener(is_allowed_ota_cdn_url)
        self._active_idx = 0
        self._dead_mirrors: set[int] = set()
        self._total_size: int | None = None
        self.total_bytes_fetched = 0

    def _ordered_mirror_indices(self) -> list[int]:
        n = len(self._urls)
        live = [(self._active_idx + i) % n for i in range(n) if ((self._active_idx + i) % n) not in self._dead_mirrors]
        if live:
            return live
        # All mirrors were marked dead at some point; allow a final retry sweep.
        return [(self._active_idx + i) % n for i in range(n)]

    def read_range(self, offset: int, length: int) -> bytes:
        if length <= 0:
            return b""
        if offset < 0:
            raise XiaomiSourceError(f"Negative HTTP Range offset: {offset}")
        end = offset + length - 1
        last_exc: Exception | None = None

        for round_no in range(2):
            for idx in self._ordered_mirror_indices():
                url = self._urls[idx]
                req = urllib.request.Request(
                    url,
                    headers={
                        "User-Agent": USER_AGENT_OTA,
                        "Range": f"bytes={offset}-{end}",
                    },
                )
                try:
                    with self._opener.open(req, timeout=RANGE_CHUNK_TIMEOUT_SECONDS) as resp:
                        status = getattr(resp, "status", 200)
                        if status != 206:
                            raise XiaomiSourceError(f"Expected HTTP 206 from {url}, got {status}")
                        if not is_allowed_ota_cdn_url(resp.geturl()):
                            raise BlockedHostError(f"Redirected outside official OTA CDN: {resp.geturl()}")

                        cr_raw = (resp.headers.get("Content-Range") or "").strip()
                        cr_m = _CONTENT_RANGE_RE.match(cr_raw)
                        if not cr_m:
                            raise XiaomiSourceError(f"Missing or malformed Content-Range header: {cr_raw!r}")
                        cr_start, cr_end = int(cr_m.group(1)), int(cr_m.group(2))
                        if cr_start != offset or cr_end != end:
                            raise XiaomiSourceError(
                                f"Content-Range mismatch: expected {offset}-{end}, got {cr_start}-{cr_end}"
                            )
                        if cr_m.group(3).isdigit():
                            self._total_size = int(cr_m.group(3))

                        cl = (resp.headers.get("Content-Length") or "").strip()
                        if cl and cl.isdigit() and int(cl) != length:
                            raise XiaomiSourceError(f"Content-Length mismatch: got {cl}, expected {length}")

                        data = resp.read(length + 1)
                        if len(data) != length:
                            raise XiaomiSourceError(f"HTTP 206 length mismatch: got {len(data)}, expected {length}")
                        self._active_idx = idx
                        self.total_bytes_fetched += len(data)
                        return data
                except BlockedHostError:
                    raise
                except urllib.error.HTTPError as exc:
                    last_exc = exc
                    if exc.code in PERMANENT_MIRROR_FAIL_CODES:
                        self._dead_mirrors.add(idx)
                    continue
                except Exception as exc:
                    last_exc = exc
                    continue
            if round_no == 0:
                time.sleep(0.5)
        raise XiaomiSourceError(f"HTTP Range {offset}..{end} failed across all Xiaomi mirrors: {last_exc}")

    def total_size(self) -> int:
        if self._total_size is None:
            self.read_range(0, 1)
        if self._total_size is None:
            raise XiaomiSourceError("Server did not report total file size in Content-Range")
        return self._total_size


# --- Minimal Protobuf Decoder for Android OTA payload.bin DeltaArchiveManifest ---

def _pb_read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    n = len(buf)
    while pos < n:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
        if shift > 70:
            raise XiaomiSourceError("Malformed protobuf varint")
    raise XiaomiSourceError("Truncated protobuf varint")


def _pb_iter_fields(buf: bytes):
    pos = 0
    n = len(buf)
    while pos < n:
        tag, pos = _pb_read_varint(buf, pos)
        field_no = tag >> 3
        wire = tag & 7
        if wire == 0:
            val, pos = _pb_read_varint(buf, pos)
            yield field_no, wire, val
        elif wire == 1:
            if pos + 8 > n:
                raise XiaomiSourceError("Truncated protobuf fixed64")
            yield field_no, wire, buf[pos:pos + 8]
            pos += 8
        elif wire == 2:
            ln, pos = _pb_read_varint(buf, pos)
            if ln < 0 or pos + ln > n:
                raise XiaomiSourceError("Truncated protobuf length-delimited field")
            yield field_no, wire, buf[pos:pos + ln]
            pos += ln
        elif wire == 5:
            if pos + 4 > n:
                raise XiaomiSourceError("Truncated protobuf fixed32")
            yield field_no, wire, buf[pos:pos + 4]
            pos += 4
        else:
            raise XiaomiSourceError(f"Unsupported protobuf wire type {wire}")


def _zstd_decompress(raw_blob: bytes) -> bytes:
    """Decompress ZSTD payload op (Android 17/18 OTA) using stdlib 3.14, zstandard, or zstd CLI."""
    try:
        from compression import zstd as _stdlib_zstd  # type: ignore[import-not-found]
        return _stdlib_zstd.decompress(raw_blob)
    except Exception:
        pass
    try:
        import zstandard  # type: ignore[import-not-found]
        return zstandard.ZstdDecompressor().decompress(raw_blob)
    except Exception:
        pass
    zstd_bin = shutil.which("zstd")
    if zstd_bin:
        proc = subprocess.run(
            [zstd_bin, "-dc", "--no-progress"],
            input=raw_blob,
            capture_output=True,
            timeout=AAPT2_TIMEOUT_SECONDS,
            check=False,
        )
        if proc.returncode == 0:
            return proc.stdout
        raise XiaomiSourceError(f"zstd -dc failed (rc={proc.returncode}): {proc.stderr.decode('utf-8', 'replace').strip()}")
    raise XiaomiSourceError("OTA payload uses ZSTD (op=14) but no zstd decoder/CLI is available")


@dataclass(frozen=True)
class PayloadOp:
    op_type: int  # 0=REPLACE, 1=REPLACE_BZ, 6=ZERO, 8=REPLACE_XZ, 10=DISCARD, 14=ZSTD
    data_offset: int
    data_length: int
    dst_start_block: int
    dst_num_blocks: int
    # For multi-extent compressed ops: slice offset & total decompressed blocks of the parent op
    extent_byte_offset: int = 0
    total_op_blocks: int = 0


@dataclass(frozen=True)
class PayloadPartition:
    name: str
    new_size: int
    block_size: int
    blob_base: int
    ops: tuple[PayloadOp, ...]


def _find_valid_eocd(tail: bytes) -> int:
    """Locate a valid ZIP End of Central Directory signature verifying comment length."""
    search_end = len(tail)
    while True:
        idx = tail.rfind(b"PK\x05\x06", 0, search_end)
        if idx < 0:
            return -1
        if idx + 22 <= len(tail):
            comment_len = struct.unpack_from("<H", tail, idx + 20)[0]
            if idx + 22 + comment_len == len(tail):
                return idx
        search_end = idx


def _locate_payload_via_eocd(reader: ByteRangeReader) -> int:
    """Fallback ZIP / ZIP64 Central Directory lookup for payload.bin inside >4 GiB OTA ZIPs."""
    total_sz = reader.total_size()
    tail_len = min(total_sz, 65557 + 128)
    tail_base = total_sz - tail_len
    tail = reader.read_range(tail_base, tail_len)
    eocd = _find_valid_eocd(tail)
    if eocd < 0:
        raise XiaomiSourceError("ZIP EOCD not found in OTA archive")

    cd_size, cd_off = struct.unpack_from("<II", tail, eocd + 12)
    if cd_size == 0xFFFFFFFF or cd_off == 0xFFFFFFFF:
        # ZIP64 End of Central Directory Locator immediately precedes EOCD (20 bytes)
        loc_off = eocd - 20
        if loc_off < 0 or tail[loc_off:loc_off + 4] != b"PK\x06\x07":
            raise XiaomiSourceError("ZIP64 EOCD locator missing in >4 GiB OTA ZIP")
        z64_eocd_off = struct.unpack_from("<Q", tail, loc_off + 8)[0]
        if z64_eocd_off >= tail_base and z64_eocd_off + 56 <= total_sz:
            z64 = tail[z64_eocd_off - tail_base:z64_eocd_off - tail_base + 56]
        else:
            z64 = reader.read_range(z64_eocd_off, 56)
        if len(z64) < 56 or z64[:4] != b"PK\x06\x06":
            raise XiaomiSourceError("Invalid ZIP64 EOCD record in OTA ZIP")
        cd_size, cd_off = struct.unpack_from("<QQ", z64, 40)

    if cd_size == 0 or cd_size > 16 * 1024 * 1024 or cd_off + cd_size > total_sz:
        raise XiaomiSourceError(f"Invalid OTA ZIP Central Directory bounds: off={cd_off} size={cd_size}")

    cd = reader.read_range(cd_off, cd_size)
    pos = 0
    while pos + 46 <= len(cd) and cd[pos:pos + 4] == b"PK\x01\x02":
        comp_method = struct.unpack_from("<H", cd, pos + 10)[0]
        comp_sz, uncomp_sz = struct.unpack_from("<II", cd, pos + 20)
        nlen, elen, clen = struct.unpack_from("<HHH", cd, pos + 28)
        lh_off = struct.unpack_from("<I", cd, pos + 42)[0]
        if pos + 46 + nlen + elen + clen > len(cd):
            break
        name = cd[pos + 46:pos + 46 + nlen].decode("utf-8", "replace")
        extra = cd[pos + 46 + nlen:pos + 46 + nlen + elen]
        pos += 46 + nlen + elen + clen
        if name != "payload.bin":
            continue
        if comp_method != 0:
            raise XiaomiSourceError(f"payload.bin is compressed (method={comp_method}), cannot HTTP Range")
        if lh_off == 0xFFFFFFFF:
            ep = 0
            while ep + 4 <= len(extra):
                hid, hsz = struct.unpack_from("<HH", extra, ep)
                ep += 4
                if hid == 0x0001 and ep + hsz <= len(extra):
                    zp = ep
                    if uncomp_sz == 0xFFFFFFFF:
                        zp += 8
                    if comp_sz == 0xFFFFFFFF:
                        zp += 8
                    if zp + 8 <= ep + hsz:
                        lh_off = struct.unpack_from("<Q", extra, zp)[0]
                    break
                ep += hsz
        if lh_off == 0xFFFFFFFF:
            raise XiaomiSourceError("Failed to resolve ZIP64 local header offset for payload.bin")
        lh = reader.read_range(lh_off, 30)
        if len(lh) < 30 or lh[:4] != b"PK\x03\x04":
            raise XiaomiSourceError("Invalid local header for payload.bin")
        ln, le = struct.unpack_from("<HH", lh, 26)
        return lh_off + 30 + ln + le
    raise XiaomiSourceError("payload.bin not found in OTA ZIP Central Directory")


def parse_ota_payload_partitions(
    reader: ByteRangeReader,
    wanted_partitions: tuple[str, ...] = ("product", "mi_ext", "system_ext"),
) -> dict[str, PayloadPartition]:
    """Read ZIP entry + CrAU header + DeltaArchiveManifest in 1-2 HTTP Range requests (with ZIP64 fallback)."""
    probe_len = 384 * 1024
    try:
        probe = reader.read_range(0, probe_len)
    except XiaomiSourceError:
        sz = reader.total_size()
        probe = reader.read_range(0, min(probe_len, sz))

    # Fast path: scan Local File Headers near offset 0 (always hits on standard Xiaomi Recovery OTAs)
    pos = 0
    payload_offset = -1
    while pos + 30 <= len(probe) and probe[pos:pos + 4] == b"PK\x03\x04":
        gp_flags, comp_method = struct.unpack_from("<HH", probe, pos + 6)
        comp_sz = struct.unpack_from("<I", probe, pos + 18)[0]
        name_len, extra_len = struct.unpack_from("<HH", probe, pos + 26)
        name_start = pos + 30
        if name_start + name_len > len(probe):
            break
        name = probe[name_start:name_start + name_len].decode("utf-8", "replace")
        data_start = name_start + name_len + extra_len
        if name == "payload.bin":
            if comp_method != 0:
                raise XiaomiSourceError(f"payload.bin is compressed (method={comp_method}), cannot HTTP Range")
            payload_offset = data_start
            break
        if (gp_flags & 0x08) != 0 or comp_sz == 0xFFFFFFFF:
            break  # Fall back to ZIP/ZIP64 Central Directory
        pos = data_start + comp_sz

    if payload_offset < 0:
        payload_offset = _locate_payload_via_eocd(reader)

    if payload_offset + 24 <= len(probe):
        hdr = probe[payload_offset:payload_offset + 24]
    else:
        hdr = reader.read_range(payload_offset, 24)
    if hdr[:4] != b"CrAU":
        raise XiaomiSourceError(f"Bad payload.bin magic: {hdr[:4]!r}")
    fmt_ver, manifest_sz, meta_sig_sz = struct.unpack_from(">QQI", hdr, 4)
    if fmt_ver != 2 or manifest_sz == 0 or manifest_sz > 32 * 1024 * 1024:
        raise XiaomiSourceError(f"Unsupported payload format: ver={fmt_ver} manifest={manifest_sz}")

    manifest_start = payload_offset + 24
    manifest_end = manifest_start + manifest_sz
    if manifest_end <= len(probe):
        manifest_bytes = probe[manifest_start:manifest_end]
    else:
        manifest_bytes = reader.read_range(manifest_start, manifest_sz)
    blob_base = manifest_end + meta_sig_sz

    block_size = 4096
    raw_parts: list[bytes] = []
    for fno, wire, val in _pb_iter_fields(manifest_bytes):
        if fno == 3 and wire == 0:
            block_size = int(val)
        elif fno == 13 and wire == 2:
            raw_parts.append(val)

    if block_size < 512 or (block_size & (block_size - 1)) != 0:
        raise XiaomiSourceError(f"Invalid payload block_size={block_size}")

    wanted = set(wanted_partitions)
    out: dict[str, PayloadPartition] = {}
    for pbuf in raw_parts:
        # First pass: extract partition_name only, skip unwanted partitions before parsing ops
        pname = ""
        for fno, wire, val in _pb_iter_fields(pbuf):
            if fno == 1 and wire == 2:
                pname = val.decode("utf-8", "replace")
                break
        if pname not in wanted:
            continue

        new_size = 0
        ops: list[PayloadOp] = []
        for fno, wire, val in _pb_iter_fields(pbuf):
            if fno == 7 and wire == 2:
                for sfno, swire, sval in _pb_iter_fields(val):
                    if sfno == 1 and swire == 0:
                        new_size = int(sval)
            elif fno == 8 and wire == 2:
                op_type = 0
                d_off = 0
                d_len = 0
                extents: list[tuple[int, int]] = []
                for ofno, owire, oval in _pb_iter_fields(val):
                    if ofno == 1 and owire == 0:
                        op_type = int(oval)
                    elif ofno == 2 and owire == 0:
                        d_off = int(oval)
                    elif ofno == 3 and owire == 0:
                        d_len = int(oval)
                    elif ofno == 6 and owire == 2:
                        es = 0
                        en = 0
                        for efno, ewire, eval_ in _pb_iter_fields(oval):
                            if efno == 1 and ewire == 0:
                                es = int(eval_)
                            elif efno == 2 and ewire == 0:
                                en = int(eval_)
                        if en > 0:
                            extents.append((es, en))
                if not extents:
                    continue
                total_blks = sum(en for _, en in extents)
                if op_type in (6, 10):  # ZERO / DISCARD
                    for es, en in extents:
                        ops.append(PayloadOp(op_type, 0, 0, es, en, 0, en))
                else:
                    byte_off = 0
                    for es, en in extents:
                        ops.append(PayloadOp(op_type, d_off, d_len, es, en, byte_off, total_blks))
                        byte_off += en * block_size

        ops.sort(key=lambda o: o.dst_start_block)
        out[pname] = PayloadPartition(pname, new_size, block_size, blob_base, tuple(ops))
    return out


class SparsePayloadPartitionReader:
    """On-demand block reader over a single payload.bin partition with true LRU op cache."""

    def __init__(self, reader: ByteRangeReader, part: PayloadPartition, max_cached_ops: int = 64) -> None:
        self._reader = reader
        self._part = part
        self._max_cached = max(8, max_cached_ops)
        self._cache: OrderedDict[int, bytes] = OrderedDict()
        self._starts = [op.dst_start_block for op in part.ops]

    def _find_op_idx(self, block_idx: int) -> int:
        lo, hi = 0, len(self._starts) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            op = self._part.ops[mid]
            if block_idx < op.dst_start_block:
                hi = mid - 1
            elif block_idx >= op.dst_start_block + op.dst_num_blocks:
                lo = mid + 1
            else:
                return mid
        raise XiaomiSourceError(f"Block {block_idx} not mapped in partition {self._part.name}")

    def _decode_op(self, op: PayloadOp, raw_blob: bytes) -> bytes:
        bs = self._part.block_size
        total_blocks = op.total_op_blocks or op.dst_num_blocks
        total_expected = total_blocks * bs
        ext_len = op.dst_num_blocks * bs
        if op.op_type in (6, 10):  # ZERO / DISCARD
            return bytes(ext_len)
        if op.op_type == 0:  # REPLACE
            dec = raw_blob
        elif op.op_type == 1:  # REPLACE_BZ
            dec = bz2.decompress(raw_blob)
        elif op.op_type == 8:  # REPLACE_XZ
            dec = lzma.decompress(raw_blob)
        elif op.op_type == 14:  # ZSTD
            dec = _zstd_decompress(raw_blob)
        else:
            raise XiaomiSourceError(f"Unsupported payload op type {op.op_type} in {self._part.name}")
        if len(dec) < total_expected:
            dec = dec + bytes(total_expected - len(dec))
        return dec[op.extent_byte_offset:op.extent_byte_offset + ext_len]

    def _store_cache(self, oi: int, dec: bytes) -> None:
        if oi in self._cache:
            self._cache.move_to_end(oi)
            return
        while len(self._cache) >= self._max_cached:
            self._cache.popitem(last=False)
        self._cache[oi] = dec

    def prefetch_block_span(self, start_blk: int, end_blk_excl: int) -> None:
        """Coalesce contiguous payload ops into batched HTTP Range fetches without thrashing LRU."""
        if end_blk_excl <= start_blk:
            return
        idx0 = self._find_op_idx(start_blk)
        idx1 = self._find_op_idx(end_blk_excl - 1)
        needed = [i for i in range(idx0, idx1 + 1) if i not in self._cache]
        if not needed:
            return
        # Never prefetch more ops than fit in cache simultaneously
        if len(needed) > self._max_cached - 4:
            needed = needed[:self._max_cached - 4]

        batch: list[int] = []
        b_start = 0
        b_end = 0
        max_batch_bytes = 16 * 1024 * 1024

        def flush_batch() -> None:
            if not batch:
                return
            blob = self._reader.read_range(self._part.blob_base + b_start, b_end - b_start)
            for oi in batch:
                op = self._part.ops[oi]
                rel = op.data_offset - b_start
                dec = self._decode_op(op, blob[rel:rel + op.data_length])
                self._store_cache(oi, dec)

        for oi in needed:
            op = self._part.ops[oi]
            if op.op_type in (6, 10):
                self._store_cache(oi, bytes(op.dst_num_blocks * self._part.block_size))
                continue
            if op.data_length == 0:
                raise XiaomiSourceError(
                    f"Unsupported zero-length non-ZERO payload op type={op.op_type} in {self._part.name}"
                )
            if not batch:
                batch = [oi]
                b_start = op.data_offset
                b_end = op.data_offset + op.data_length
            elif (
                op.data_offset >= b_end
                and (op.data_offset - b_end) <= 64 * 1024
                and (op.data_offset + op.data_length - b_start) <= max_batch_bytes
            ):
                batch.append(oi)
                b_end = op.data_offset + op.data_length
            else:
                flush_batch()
                batch = [oi]
                b_start = op.data_offset
                b_end = op.data_offset + op.data_length
        flush_batch()

    def read_at(self, offset: int, length: int) -> bytes:
        if length <= 0:
            return b""
        if offset < 0:
            raise XiaomiSourceError(f"Negative partition read offset: {offset}")
        bs = self._part.block_size
        out = bytearray()
        rem = length
        pos = offset
        while rem > 0:
            blk = pos // bs
            in_blk = pos % bs
            oi = self._find_op_idx(blk)
            op = self._part.ops[oi]
            buf = self._cache.get(oi)
            if buf is not None:
                self._cache.move_to_end(oi)
            else:
                if op.op_type in (6, 10):
                    buf = bytes(op.dst_num_blocks * bs)
                else:
                    if op.data_length == 0:
                        raise XiaomiSourceError(
                            f"Unsupported zero-length payload op type={op.op_type} in {self._part.name}"
                        )
                    raw = self._reader.read_range(self._part.blob_base + op.data_offset, op.data_length)
                    buf = self._decode_op(op, raw)
                self._store_cache(oi, buf)
            op_off = (blk - op.dst_start_block) * bs + in_blk
            take = min(rem, len(buf) - op_off)
            if take <= 0:
                raise XiaomiSourceError(f"Zero-progress partition read at offset {pos}")
            out.extend(buf[op_off:op_off + take])
            pos += take
            rem -= take
        return bytes(out)


# --- Pure-Python EROFS (FLAT_PLAIN/INLINE/COMPRESSION + COMPACTED_2B/4B/FULL + LZ4) ---

def erofs_lz4_decompress(src: bytes, out_len: int) -> bytes:
    """Decompress a single EROFS LZ4 pcluster (skipping ZERO_PADDING leading NUL bytes)."""
    if out_len < 0:
        raise XiaomiSourceError(f"Invalid LZ4 out_len={out_len}")
    if out_len == 0:
        return b""
    p = 0
    n = len(src)
    while p < n and src[p] == 0:
        p += 1
    out = bytearray()
    while p < n and len(out) < out_len:
        tok = src[p]
        p += 1
        ll = tok >> 4
        if ll == 15:
            while True:
                if p >= n:
                    raise XiaomiSourceError("Truncated LZ4 literal-length extension in EROFS block")
                b = src[p]
                p += 1
                ll += b
                if b != 255:
                    break
        if ll:
            if p + ll > n:
                raise XiaomiSourceError("Truncated LZ4 literal run in EROFS block")
            take = min(ll, out_len - len(out))
            out.extend(src[p:p + take])
            p += ll
        if len(out) >= out_len or p >= n:
            break
        if p + 2 > n:
            raise XiaomiSourceError("Truncated LZ4 match offset in EROFS block")
        off = src[p] | (src[p + 1] << 8)
        p += 2
        if off == 0 or off > len(out):
            raise XiaomiSourceError(f"Invalid LZ4 match offset {off} (out={len(out)})")
        ml = (tok & 0x0F) + 4
        if ml == 19:
            while True:
                if p >= n:
                    raise XiaomiSourceError("Truncated LZ4 match-length extension in EROFS block")
                b = src[p]
                p += 1
                ml += b
                if b != 255:
                    break
        # Clamp match length to remaining output budget to prevent corrupt-block amplification.
        ml = min(ml, out_len - len(out))
        start = len(out) - off
        if off >= ml:
            out.extend(out[start:start + ml])
        else:
            while ml > 0:
                chunk = out[start:start + min(off, ml)]
                out.extend(chunk)
                ml -= len(chunk)
    if len(out) < out_len:
        raise XiaomiSourceError(f"Short LZ4 output: {len(out)} < {out_len}")
    return bytes(out[:out_len])


@dataclass(frozen=True)
class ErofsInode:
    nid: int
    offset: int
    inode_size: int
    xattr_size: int
    datalayout: int
    mode: int
    size: int
    raw_blkaddr: int


class ErofsReader:
    """Sparse pure-Python EROFS filesystem reader backed by SparsePayloadPartitionReader."""

    def __init__(self, part_reader: SparsePayloadPartitionReader) -> None:
        self._r = part_reader
        sb = self._r.read_at(1024, 128)
        magic = struct.unpack_from("<I", sb, 0)[0]
        if magic != 0xE0F5E1E2:
            raise XiaomiSourceError(f"Invalid EROFS superblock magic: {hex(magic)}")
        self.blkszbits = sb[12]
        if not (9 <= self.blkszbits <= 16):
            raise XiaomiSourceError(f"Unsupported EROFS blkszbits={self.blkszbits}")
        self.blksz = 1 << self.blkszbits
        self.root_nid = struct.unpack_from("<H", sb, 14)[0]
        self.meta_blkaddr = struct.unpack_from("<I", sb, 40)[0]
        self.feature_incompat = struct.unpack_from("<I", sb, 80)[0]
        if self.feature_incompat & 0x80:  # EROFS_FEATURE_INCOMPAT_48BIT
            raise XiaomiSourceError("Unsupported EROFS 48-bit addressing feature")

    def read_inode(self, nid: int) -> ErofsInode:
        off = self.meta_blkaddr * self.blksz + nid * 32
        raw32 = self._r.read_at(off, 32)
        fmt, xcnt, mode = struct.unpack_from("<HHH", raw32, 0)
        ver = fmt & 1
        lay = (fmt >> 1) & 7
        if ver == 0:
            size = struct.unpack_from("<I", raw32, 8)[0]
            raw_blk = struct.unpack_from("<I", raw32, 16)[0]
            isz = 32
        else:
            size, raw_blk = struct.unpack_from("<QI", raw32, 8)
            isz = 64
        xsz = 0 if xcnt == 0 else (xcnt - 1) * 4 + 12
        return ErofsInode(nid, off, isz, xsz, lay, mode, size, raw_blk)

    def list_dir(self, nid: int) -> dict[str, tuple[int, int]]:
        ino = self.read_inode(nid)
        if ino.datalayout not in (0, 2):
            raise XiaomiSourceError(f"Unsupported EROFS directory datalayout={ino.datalayout}")
        data = bytearray()
        full, tail = divmod(ino.size, self.blksz)
        if full:
            data.extend(self._r.read_at(ino.raw_blkaddr * self.blksz, full * self.blksz))
        if tail:
            if ino.datalayout == 2:  # FLAT_INLINE
                data.extend(self._r.read_at(ino.offset + ino.inode_size + ino.xattr_size, tail))
            else:
                data.extend(self._r.read_at((ino.raw_blkaddr + full) * self.blksz, tail))
        entries: dict[str, tuple[int, int]] = {}
        for bo in range(0, len(data), self.blksz):
            blk = data[bo:min(len(data), bo + self.blksz)]
            if len(blk) < 12:
                break
            first_nameoff = struct.unpack_from("<H", blk, 8)[0]
            if first_nameoff < 12 or (first_nameoff % 12) != 0 or first_nameoff > len(blk):
                break
            count = first_nameoff // 12
            raw_ents = [struct.unpack_from("<QHBB", blk, i * 12) for i in range(count)]
            for i, (enid, noff, ftype, _) in enumerate(raw_ents):
                end = raw_ents[i + 1][1] if i + 1 < count else len(blk)
                if noff < first_nameoff or noff > end or end > len(blk):
                    continue
                name = blk[noff:end].split(b"\x00", 1)[0].decode("utf-8", "replace")
                if name and name not in (".", ".."):
                    entries[name] = (enid, ftype)
        return entries

    def resolve_path(self, path: str) -> ErofsInode | None:
        parts = [p for p in path.strip("/").split("/") if p]
        cur_nid = self.root_nid
        for idx, part in enumerate(parts):
            ents = self.list_dir(cur_nid)
            hit = ents.get(part)
            if hit is None:
                return None
            enid, ftype = hit
            if idx + 1 < len(parts) and ftype not in (0, 2):  # 2=EROFS_FT_DIR, 0=UNKNOWN
                return None
            cur_nid = enid
        return self.read_inode(cur_nid)

    def _build_zmap_extents(self, ino: ErofsInode) -> list[tuple[int, int, int, int]]:
        """Decode z_erofs extents -> [(lstart, lend, ltype, pblk), ...] (ltype: 0=PLAIN, 1/3=LZ4)."""
        # Per Linux fs/erofs/zmap.c: z_erofs_map_header ALWAYS starts 8-byte aligned after inode + xattrs.
        pos = (ino.offset + ino.inode_size + ino.xattr_size + 7) & ~7
        mh = self._r.read_at(pos, 8)
        _, advise, alg, cbits = struct.unpack("<IHBB", mh)
        if (alg & 0x0F) != 0 or ((alg >> 4) & 0x0F) != 0:
            raise XiaomiSourceError(f"Unsupported EROFS compression alg={hex(alg)} (expected LZ4)")
        # Fail closed on BIG_PCLUSTER (0x02/0x04), ZTAILPACKING (0x08), INTERLACED (0x10), FRAGMENTS (0x20)
        if (advise & ~0x01) != 0:
            raise XiaomiSourceError(f"Unsupported EROFS zmap advise flags={hex(advise)}")
        lcl = self.blksz << (cbits & 7)
        if self.blksz != 4096 or lcl != 4096:
            raise XiaomiSourceError(f"Unsupported EROFS compressed block/lcluster size: blksz={self.blksz}, lcl={lcl}")
        total_lcn = (ino.size + lcl - 1) // lcl

        lclusters: list[tuple[int, int, int]] = []
        if ino.datalayout == 1:
            # Legacy FULL_INDEXES: 8 bytes per lcluster
            mbase = (pos + 8 + 7) & ~7
            raw = self._r.read_at(mbase, total_lcn * 8)
            for i in range(total_lcn):
                di_adv, di_ofs, di_u = struct.unpack_from("<HHI", raw, i * 8)
                t = di_adv & 3
                lclusters.append((t, di_ofs & 0xFFF, 0 if t == 2 else di_u))
        elif ino.datalayout == 3:
            mbase = (pos + 8 + 3) & ~3
            compacted_2b = (advise & 1) != 0
            c4_init = ((32 - (mbase % 32)) // 4) if compacted_2b and (mbase % 32) else (0 if compacted_2b else total_lcn)
            if c4_init > total_lcn:
                c4_init = total_lcn
            rem = max(0, total_lcn - c4_init)
            c2_cnt = (rem // 16) * 16 if compacted_2b else 0
            c4_end = rem - c2_cnt
            n_c4_init_packs = (c4_init + 1) // 2
            n_c2_packs = c2_cnt // 16
            n_c4_end_packs = (c4_end + 1) // 2
            idx_bytes = n_c4_init_packs * 8 + n_c2_packs * 32 + n_c4_end_packs * 8
            raw = self._r.read_at(mbase, idx_bytes)
            p = 0

            def decode_pack(pack: bytes, count: int, bits: int) -> None:
                baddr = struct.unpack_from("<I", pack, len(pack) - 4)[0]
                val = int.from_bytes(pack[:-4], "little")
                mask = (1 << bits) - 1
                nb = 0
                for j in range(count):
                    v = (val >> (j * bits)) & mask
                    t = (v >> 12) & 3
                    o = v & 0xFFF
                    if t == 2:  # Z_EROFS_LCLUSTER_TYPE_NONHEAD
                        lclusters.append((t, o, 0))
                    else:
                        nb += 1
                        lclusters.append((t, o, baddr + nb))

            for _ in range(n_c4_init_packs):
                decode_pack(raw[p:p + 8], 2, 16)
                p += 8
            for _ in range(n_c2_packs):
                decode_pack(raw[p:p + 32], 16, 14)
                p += 32
            for _ in range(n_c4_end_packs):
                decode_pack(raw[p:p + 8], 2, 16)
                p += 8
            lclusters = lclusters[:total_lcn]
        else:
            raise XiaomiSourceError(f"Unsupported EROFS datalayout={ino.datalayout}")

        heads = [(h, t, o, pb) for h, (t, o, pb) in enumerate(lclusters) if t != 2]
        extents: list[tuple[int, int, int, int]] = []
        for idx_h, (h, t, o, pb) in enumerate(heads):
            lstart = h * lcl + o
            lend = min(ino.size, (heads[idx_h + 1][0] * lcl + heads[idx_h + 1][2]) if idx_h + 1 < len(heads) else ino.size)
            if lend > lstart:
                extents.append((lstart, lend, t, pb))
        return extents

    def open_file(self, ino: ErofsInode) -> "ErofsFileReader":
        if ino.datalayout in (0, 2):
            return ErofsFileReader(self, ino, None)
        extents = self._build_zmap_extents(ino)
        return ErofsFileReader(self, ino, extents)


class ErofsFileReader:
    """Random-access reader over a single EROFS file (supports fast AXML peek + full extraction)."""

    def __init__(
        self,
        fs: ErofsReader,
        ino: ErofsInode,
        extents: list[tuple[int, int, int, int]] | None,
    ) -> None:
        self._fs = fs
        self._ino = ino
        self._extents = extents
        self._starts = [e[0] for e in extents] if extents is not None else []
        self.size = ino.size

    def read_range(self, offset: int, length: int) -> bytes:
        if offset < 0 or offset >= self.size or length <= 0:
            return b""
        end = min(self.size, offset + length)
        want_len = end - offset
        if self._extents is None:
            # FLAT_PLAIN or FLAT_INLINE
            blksz = self._fs.blksz
            full_bytes = (self.size // blksz) * blksz
            out = bytearray()
            if offset < full_bytes:
                take = min(end, full_bytes) - offset
                start_blk = self._ino.raw_blkaddr + (offset // blksz)
                end_blk = self._ino.raw_blkaddr + ((offset + take + blksz - 1) // blksz)
                if (end_blk - start_blk) <= 2048:
                    self._fs._r.prefetch_block_span(start_blk, end_blk)
                out.extend(self._fs._r.read_at(self._ino.raw_blkaddr * blksz + offset, take))
            if end > full_bytes:
                tail_off = max(0, offset - full_bytes)
                tail_len = end - max(offset, full_bytes)
                base = (
                    self._ino.offset + self._ino.inode_size + self._ino.xattr_size
                    if self._ino.datalayout == 2
                    else self._ino.raw_blkaddr * blksz + full_bytes
                )
                out.extend(self._fs._r.read_at(base + tail_off, tail_len))
            return bytes(out)

        # Binary search first extent covering offset
        lo, hi = 0, len(self._starts) - 1
        first = 0
        while lo <= hi:
            mid = (lo + hi) // 2
            if self._extents[mid][1] <= offset:
                lo = mid + 1
            elif self._extents[mid][0] > offset:
                hi = mid - 1
            else:
                first = mid
                break
        else:
            first = lo

        slice_exts: list[tuple[int, int, int, int]] = []
        for i in range(first, len(self._extents)):
            ext = self._extents[i]
            if ext[0] >= end:
                break
            slice_exts.append(ext)
        if slice_exts:
            min_pb = min(e[3] for e in slice_exts)
            max_pb = max(e[3] for e in slice_exts) + 1
            if (max_pb - min_pb) <= 2048:
                self._fs._r.prefetch_block_span(min_pb, max_pb)

        out = bytearray(want_len)
        blksz = self._fs.blksz
        for lstart, lend, ltype, pb in slice_exts:
            elen = lend - lstart
            raw_blk = self._fs._r.read_at(pb * blksz, blksz)
            dec = raw_blk[:elen] if ltype == 0 else erofs_lz4_decompress(raw_blk, elen)
            c0 = max(offset, lstart)
            c1 = min(end, lend)
            out[c0 - offset:c1 - offset] = dec[c0 - lstart:c1 - lstart]
        return bytes(out)

    def extract_to(self, dest_path: Path) -> Path:
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            if self._extents is not None:
                blksz = self._fs.blksz
                chunk_exts = 1024  # ~4-8 MiB logical batch, stays well inside 64-op LRU cache
                written = 0
                with dest_path.open("wb") as out_f:
                    idx = 0
                    total_e = len(self._extents)
                    while idx < total_e:
                        batch_end = min(total_e, idx + chunk_exts)
                        b_min = min(self._extents[k][3] for k in range(idx, batch_end))
                        b_max = max(self._extents[k][3] for k in range(idx, batch_end)) + 1
                        if (b_max - b_min) <= 2048:
                            self._fs._r.prefetch_block_span(b_min, b_max)
                        for k in range(idx, batch_end):
                            lstart, lend, ltype, pb = self._extents[k]
                            if lstart != written:
                                raise XiaomiSourceError(
                                    f"Non-contiguous EROFS extent: lstart={lstart} != written={written}"
                                )
                            elen = lend - lstart
                            raw_blk = self._fs._r.read_at(pb * blksz, blksz)
                            dec = raw_blk[:elen] if ltype == 0 else erofs_lz4_decompress(raw_blk, elen)
                            out_f.write(dec)
                            written += len(dec)
                        idx = batch_end
                if written != self.size:
                    raise XiaomiSourceError(f"Extracted EROFS size mismatch: {written} != {self.size}")
            else:
                with dest_path.open("wb") as out_f:
                    pos = 0
                    while pos < self.size:
                        take = min(4 * 1024 * 1024, self.size - pos)
                        out_f.write(self.read_range(pos, take))
                        pos += take
        except Exception:
            dest_path.unlink(missing_ok=True)
            raise
        return dest_path


# --- Lightweight Android Binary XML (AXML) Manifest Peek Over Sparse APK ---

def parse_axml_manifest_meta(axml: bytes) -> tuple[str, int, str] | None:
    """Extract (packageName, longVersionCode, versionName) from Android binary AndroidManifest.xml."""
    if len(axml) < 16 or struct.unpack_from("<H", axml, 0)[0] != 0x0003:
        return None
    total_sz = struct.unpack_from("<I", axml, 4)[0]
    pos = struct.unpack_from("<H", axml, 2)[0]
    limit = min(len(axml), total_sz)
    strings: list[str] = []
    res_ids: list[int] = []

    def decode_str_pool(chunk: bytes) -> list[str]:
        if len(chunk) < 28:
            return []
        hdr_sz = struct.unpack_from("<H", chunk, 2)[0]
        str_cnt, _, flags, str_start = struct.unpack_from("<IIII", chunk, 8)
        if hdr_sz + str_cnt * 4 > len(chunk) or str_start > len(chunk):
            return []
        is_utf8 = (flags & (1 << 8)) != 0
        offs = struct.unpack_from(f"<{str_cnt}I", chunk, hdr_sz)
        res: list[str] = []
        clen = len(chunk)
        for o in offs:
            p = str_start + o
            if p >= clen:
                res.append("")
                continue
            if is_utf8:
                b0 = chunk[p]
                p += 2 if (b0 & 0x80) else 1
                if p >= clen:
                    res.append("")
                    continue
                b1 = chunk[p]
                if b1 & 0x80:
                    if p + 1 >= clen:
                        res.append("")
                        continue
                    blen = ((b1 & 0x7F) << 8) | chunk[p + 1]
                    p += 2
                else:
                    blen = b1
                    p += 1
                res.append(chunk[p:min(clen, p + blen)].decode("utf-8", "replace"))
            else:
                if p + 2 > clen:
                    res.append("")
                    continue
                u0 = struct.unpack_from("<H", chunk, p)[0]
                if u0 & 0x8000:
                    if p + 4 > clen:
                        res.append("")
                        continue
                    ulen = ((u0 & 0x7FFF) << 16) | struct.unpack_from("<H", chunk, p + 2)[0]
                    p += 4
                else:
                    ulen = u0
                    p += 2
                res.append(chunk[p:min(clen, p + ulen * 2)].decode("utf-16le", "replace"))
        return res

    while pos + 8 <= limit:
        ctype, chdr, csz = struct.unpack_from("<HHI", axml, pos)
        if csz < 8 or pos + csz > limit:
            break
        chunk = axml[pos:pos + csz]
        if ctype == 0x0001:  # RES_STRING_POOL_TYPE
            strings = decode_str_pool(chunk)
        elif ctype == 0x0180:  # RES_XML_RESOURCE_MAP_TYPE
            if csz >= chdr:
                cnt = (csz - chdr) // 4
                res_ids = list(struct.unpack_from(f"<{cnt}I", chunk, chdr))
        elif ctype == 0x0102:  # RES_XML_START_ELEMENT_TYPE
            if chdr + 14 > len(chunk):
                break
            ns_idx, name_idx = struct.unpack_from("<II", chunk, chdr)
            tag = strings[name_idx] if name_idx < len(strings) else ""
            if tag == "manifest" and ns_idx == 0xFFFFFFFF:
                attr_start, attr_sz, attr_cnt = struct.unpack_from("<HHH", chunk, chdr + 8)
                if attr_sz < 20:
                    return None
                pkg = ""
                vc_lo = 0
                vc_hi = 0
                vn = ""
                base = chdr + attr_start
                for i in range(attr_cnt):
                    ao = base + i * attr_sz
                    if ao + 20 > len(chunk):
                        break
                    _, aname_idx, raw_str_idx = struct.unpack_from("<III", chunk, ao)
                    val_type = chunk[ao + 15]
                    val_data = struct.unpack_from("<I", chunk, ao + 16)[0]
                    aname = strings[aname_idx] if aname_idx < len(strings) else ""
                    rid = res_ids[aname_idx] if aname_idx < len(res_ids) else 0
                    if aname == "package":
                        idx = raw_str_idx if raw_str_idx != 0xFFFFFFFF else (val_data if val_type == 3 else 0xFFFFFFFF)
                        if idx < len(strings):
                            pkg = strings[idx]
                    elif rid == 0x0101021B or aname == "versionCode":
                        vc_lo = val_data
                    elif rid == 0x01010576 or aname == "versionCodeMajor":
                        vc_hi = val_data
                    elif rid == 0x0101021C or aname == "versionName":
                        idx = raw_str_idx if raw_str_idx != 0xFFFFFFFF else (val_data if val_type == 3 else 0xFFFFFFFF)
                        if idx < len(strings):
                            vn = strings[idx]
                        elif val_type == 0x01 and val_data != 0:
                            # @string/... resource reference; defer exact versionName check to aapt2
                            vn = f"@res:0x{val_data:08x}"
                long_vc = ((vc_hi & 0xFFFFFFFF) << 32) | (vc_lo & 0xFFFFFFFF)
                if pkg and long_vc > 0:
                    return pkg, long_vc, vn
                return None
        pos += csz
    return None


def peek_erofs_apk_manifest(ef: ErofsFileReader) -> tuple[str, int, str] | None:
    """Read ONLY AndroidManifest.xml from an EROFS APK via sparse ZIP Central Directory lookup."""
    if ef.size < 22:
        return None
    tail_len = min(ef.size, 65557)
    tail = ef.read_range(ef.size - tail_len, tail_len)
    eocd = _find_valid_eocd(tail)
    if eocd < 0:
        return None
    cd_size, cd_off = struct.unpack_from("<II", tail, eocd + 12)
    if cd_off + cd_size > ef.size or cd_size > 16 * 1024 * 1024:
        return None
    cd = ef.read_range(cd_off, cd_size)
    pos = 0
    while pos + 46 <= len(cd) and cd[pos:pos + 4] == b"PK\x01\x02":
        comp_method = struct.unpack_from("<H", cd, pos + 10)[0]
        comp_sz = struct.unpack_from("<I", cd, pos + 20)[0]
        nlen, elen, clen = struct.unpack_from("<HHH", cd, pos + 28)
        lh_off = struct.unpack_from("<I", cd, pos + 42)[0]
        if pos + 46 + nlen + elen + clen > len(cd):
            break
        name = cd[pos + 46:pos + 46 + nlen].decode("utf-8", "replace")
        pos += 46 + nlen + elen + clen
        if name == "AndroidManifest.xml":
            if comp_method not in (0, 8) or comp_sz == 0 or comp_sz > MAX_AXML_COMP_BYTES:
                return None
            lh = ef.read_range(lh_off, 30)
            if len(lh) < 30 or lh[:4] != b"PK\x03\x04":
                return None
            ln, le = struct.unpack_from("<HH", lh, 26)
            raw = ef.read_range(lh_off + 30 + ln + le, comp_sz)
            if len(raw) != comp_sz:
                return None
            axml = raw if comp_method == 0 else zlib.decompress(raw, -zlib.MAX_WBITS)
            return parse_axml_manifest_meta(axml)
    return None


class XiaomiOtaSession:
    """Manages an official Xiaomi OTA payload.bin session (HTTP 206 or local ZIP) with lazy EROFS readers."""

    def __init__(self, ota_version: str, reader: ByteRangeReader) -> None:
        self.ota_version = ota_version
        self._reader = reader
        self._parts = parse_ota_payload_partitions(reader, ("product", "mi_ext", "system_ext"))
        self._fs: dict[str, ErofsReader] = {}
        self._file_cache: dict[tuple[str, str], ErofsFileReader] = {}
        self._dynamic_apk_index: list[tuple[str, str]] | None = None

    def _get_fs(self, part_name: str) -> ErofsReader | None:
        if part_name in self._fs:
            return self._fs[part_name]
        part = self._parts.get(part_name)
        if part is None:
            return None
        fs = ErofsReader(SparsePayloadPartitionReader(self._reader, part))
        self._fs[part_name] = fs
        return fs

    def _open_apk(self, part_name: str, apk_path: str) -> ErofsFileReader | None:
        key = (part_name, apk_path)
        if key in self._file_cache:
            return self._file_cache[key]
        fs = self._get_fs(part_name)
        if fs is None:
            return None
        ino = fs.resolve_path(apk_path)
        if ino is None:
            return None
        ef = fs.open_file(ino)
        self._file_cache[key] = ef
        return ef

    def _build_dynamic_apk_index(self) -> list[tuple[str, str]]:
        """Lazily enumerate APK paths across standard app dirs when a known path is renamed/moved."""
        if self._dynamic_apk_index is not None:
            return self._dynamic_apk_index
        found: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for part_name, base_dir in OTA_DYNAMIC_SCAN_DIRS:
            fs = self._get_fs(part_name)
            if fs is None:
                continue
            try:
                base_ino = fs.resolve_path(base_dir)
                if base_ino is None:
                    continue
                top_ents = fs.list_dir(base_ino.nid)
            except Exception:
                continue
            for name, (enid, ftype) in top_ents.items():
                if name.endswith(".apk") and ftype != 2:
                    key = (part_name, f"{base_dir}/{name}")
                    if key not in seen:
                        seen.add(key)
                        found.append(key)
                elif ftype in (0, 2):
                    try:
                        sub_ents = fs.list_dir(enid)
                    except Exception:
                        continue
                    for sname, (_, sftype) in sub_ents.items():
                        if sname.endswith(".apk") and sftype != 2:
                            key = (part_name, f"{base_dir}/{name}/{sname}")
                            if key not in seen:
                                seen.add(key)
                                found.append(key)
        self._dynamic_apk_index = found
        return found

    def _try_peek_path(self, part_name: str, apk_path: str) -> tuple[str, int, str] | None:
        ef = self._open_apk(part_name, apk_path)
        if ef is None:
            return None
        return peek_erofs_apk_manifest(ef)

    def probe_packages(self, packages: list[str]) -> dict[str, AppCandidate]:
        """Peek AndroidManifest.xml of each requested package inside the official Xiaomi OTA."""
        out: dict[str, AppCandidate] = {}
        checked_paths: set[tuple[str, str]] = set()

        # Pass 1: fast-path exact EROFS paths (zero wasted directory scans)
        for pkg in packages:
            for part_name, apk_path in OTA_APK_PATHS.get(pkg, ()):
                checked_paths.add((part_name, apk_path))
                try:
                    meta = self._try_peek_path(part_name, apk_path)
                    if meta is None:
                        continue
                    found_pkg, vc, vn = meta
                    if found_pkg != pkg:
                        continue
                    out[pkg] = AppCandidate(
                        source="xiaomi_ota",
                        package=pkg,
                        version_code=vc,
                        version_name=vn,
                        detail=f"{self.ota_version} ({part_name}:{apk_path})",
                        ota_partition=part_name,
                        ota_path=apk_path,
                        ota_version=self.ota_version,
                    )
                    break
                except Exception as exc:
                    print(f"[WARN] OTA peek {pkg} ({part_name}:{apk_path}) failed: {exc}")

        # Pass 2: dynamic directory fallback ONLY for packages missing after Pass 1
        missing = {pkg for pkg in packages if pkg not in out}
        if missing:
            tokens = {
                tok
                for pkg in missing
                for tok in re.split(r"[._-]+", pkg.lower())
                if len(tok) >= 4 and tok not in ("xiaomi", "miui", "android", "providers", "hyper", "global")
            }
            dyn_paths = [p for p in self._build_dynamic_apk_index() if p not in checked_paths]
            # Prioritize paths whose folder/filename shares a keyword with any missing package
            dyn_paths.sort(key=lambda item: (0 if any(t in item[1].lower() for t in tokens) else 1, item[0], item[1]))
            for part_name, apk_path in dyn_paths:
                if not missing:
                    break
                try:
                    meta = self._try_peek_path(part_name, apk_path)
                    if meta is None:
                        continue
                    found_pkg, vc, vn = meta
                    if found_pkg in missing:
                        out[found_pkg] = AppCandidate(
                            source="xiaomi_ota",
                            package=found_pkg,
                            version_code=vc,
                            version_name=vn,
                            detail=f"{self.ota_version} ({part_name}:{apk_path})",
                            ota_partition=part_name,
                            ota_path=apk_path,
                            ota_version=self.ota_version,
                        )
                        missing.discard(found_pkg)
                except Exception:
                    continue
        return out

    def extract_apk(self, part_name: str, apk_path: str, dest_path: Path) -> Path:
        ef = self._open_apk(part_name, apk_path)
        if ef is None:
            raise XiaomiSourceError(f"APK vanished in OTA EROFS: {part_name}:{apk_path}")
        return ef.extract_to(dest_path)

    def close(self) -> None:
        self._reader.close()


# ---------------------------------------------------------------------------
# 5-Layer Security & Compatibility Verification (aapt2 + apksigner + ABI + SHA-256)
# ---------------------------------------------------------------------------

def _version_sort_key(path: Path) -> tuple[int, ...]:
    nums = re.findall(r"\d+", path.parent.name)
    return tuple(int(n) for n in nums) if nums else (0,)


def find_sdk_tool(tool_name: str) -> str | None:
    if os.name == "nt":
        candidates = ["apksigner.bat", "apksigner.exe", "apksigner"] if tool_name == "apksigner" else [f"{tool_name}.exe", tool_name]
    else:
        candidates = [tool_name]

    for cand in candidates:
        found = shutil.which(cand)
        if found:
            return found

    search_roots: list[Path] = []
    for env_var in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        val = os.environ.get(env_var)
        if val:
            search_roots.append(Path(val) / "build-tools")
    if os.name == "nt":
        search_roots.append(Path(r"F:\ROM-BUILDER\tools\build-tools"))

    matches: list[Path] = []
    for root in search_roots:
        if not root.exists():
            continue
        for cand in candidates:
            direct = root / cand
            if direct.is_file():
                matches.append(direct)
            for sub in root.glob(f"*/{cand}"):
                if sub.is_file():
                    matches.append(sub)
    if matches:
        matches.sort(key=_version_sort_key, reverse=True)
        return str(matches[0])
    return None


def parse_aapt2_badging(output: str) -> ApkBadging:
    pkg_m = re.search(
        r"^package:\s+name='([^']+)'\s+versionCode='(\d+)'\s+versionName='([^']*)'",
        output,
        re.MULTILINE,
    )
    if not pkg_m:
        raise ApkVerificationError("Failed to parse package/versionCode/versionName from aapt2 output")
    sdk_m = re.search(r"^(?:minSdkVersion|sdkVersion):'([^']+)'", output, re.MULTILINE)
    if not sdk_m:
        raise ApkVerificationError("Failed to parse minSdkVersion/sdkVersion from aapt2 output")
    raw_sdk = sdk_m.group(1).strip()
    if not raw_sdk.isdigit():
        raise ApkVerificationError(f"Unsupported non-numeric/preview minSdkVersion: {raw_sdk!r}")
    min_sdk = int(raw_sdk)

    abis: list[str] = []
    for line in output.splitlines():
        if line.startswith(("native-code:", "alt-native-code:")):
            abis.extend(re.findall(r"'([^']+)'", line))
    return ApkBadging(
        package_name=pkg_m.group(1),
        version_code=int(pkg_m.group(2)),
        version_name=pkg_m.group(3),
        min_sdk=min_sdk,
        native_abis=tuple(dict.fromkeys(abis)),
    )


def run_aapt2_badging(apk_path: Path, aapt2_bin: str | None = None) -> ApkBadging:
    tool = aapt2_bin or find_sdk_tool("aapt2")
    if not tool:
        raise ApkVerificationError("aapt2 binary not found in PATH or ANDROID_HOME")
    try:
        proc = subprocess.run(
            [tool, "dump", "badging", str(apk_path)],
            capture_output=True,
            text=True,
            timeout=AAPT2_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ApkVerificationError(f"aapt2 timed out after {AAPT2_TIMEOUT_SECONDS}s") from exc
    if proc.returncode != 0:
        raise ApkVerificationError(f"aapt2 dump badging failed (rc={proc.returncode}): {proc.stderr.strip()}")
    return parse_aapt2_badging(proc.stdout)


def parse_apksigner_certs(output: str) -> tuple[str, ...]:
    certs = [m.group(1).upper() for m in _APKSIGNER_CERT_SHA256_RE.finditer(output)]
    return tuple(dict.fromkeys(certs))


def extract_signer_certs(apk_path: Path, apksigner_bin: str | None = None) -> tuple[str, ...]:
    tool = apksigner_bin or find_sdk_tool("apksigner")
    if not tool:
        raise ApkVerificationError("apksigner binary not found in PATH or ANDROID_HOME (fail-closed)")
    try:
        proc = subprocess.run(
            [tool, "verify", "--print-certs", str(apk_path)],
            capture_output=True,
            text=True,
            timeout=APKSIGNER_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ApkVerificationError(f"apksigner timed out after {APKSIGNER_TIMEOUT_SECONDS}s") from exc
    if proc.returncode != 0:
        raise ApkVerificationError(
            f"apksigner verification failed (rc={proc.returncode}): {(proc.stderr or proc.stdout).strip()}"
        )
    # Parse stdout only so stderr warnings can never match the signer digest pattern
    certs = parse_apksigner_certs(proc.stdout)
    if not certs:
        raise ApkVerificationError("apksigner verified APK but no signer SHA-256 digest was parsed")
    return certs


def compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().upper()


def build_clean_filename(
    pkg: str,
    version_name: str,
    version_code: int,
    existing_url: str = "",
) -> str:
    prefix = PACKAGE_FILE_PREFIX.get(pkg)
    if not prefix and existing_url:
        old_name = Path(urlparse(existing_url).path).name
        if "_" in old_name:
            prefix = old_name.split("_", 1)[0]
    if not prefix:
        prefix = pkg.replace(".", "_")
    prefix = re.sub(r"[^A-Za-z0-9._-]+", "", prefix).strip(".")
    if not prefix or ".." in prefix:
        prefix = re.sub(r"[^A-Za-z0-9_-]+", "_", pkg)

    m = re.search(r"(\d+(?:\.\d+)+)", version_name)
    ver_clean = m.group(1) if m else str(version_code)
    if "_exp" in version_name and not ver_clean.endswith("_exp"):
        ver_clean += "_exp"
    ver_clean = re.sub(r"[^A-Za-z0-9._-]+", "", ver_clean).strip(".")
    if not ver_clean or ".." in ver_clean:
        ver_clean = str(version_code)
    candidate = f"{prefix}_{ver_clean}.apk"

    old_name = Path(urlparse(existing_url).path).name if existing_url else ""
    if candidate == old_name:
        candidate = f"{prefix}_{ver_clean}_{version_code}.apk"
    return candidate


def verify_apk_5_layers(
    apk_path: Path,
    app_entry: dict[str, Any],
    *,
    trusted_certs: dict[str, frozenset[str]] = TRUSTED_SIGNER_CERTS,
    max_min_sdk: int = MAX_SUPPORTED_MIN_SDK,
    aapt2_bin: str | None = None,
    apksigner_bin: str | None = None,
) -> VerifiedApk:
    """Enforce mandatory 5-layer security & compatibility verification on any official Xiaomi APK."""
    expected_pkg = str(app_entry["package"])
    current_min_vc = int(app_entry["min_version_code"])
    marker = app_entry.get("version_marker")

    # Layer 1: File existence, size bounds, ZIP magic
    if not apk_path.is_file():
        raise ApkVerificationError(f"APK file missing: {apk_path}")
    size = apk_path.stat().st_size
    if size <= MIN_APK_SIZE_BYTES:
        raise ApkVerificationError(f"APK size too small: {size} bytes")
    if size > MAX_APK_SIZE_BYTES:
        raise ApkVerificationError(f"APK size exceeds cap: {size} > {MAX_APK_SIZE_BYTES}")
    with apk_path.open("rb") as f:
        magic = f.read(4)
    if magic != b"PK\x03\x04":
        raise ApkVerificationError(f"Invalid APK ZIP magic: {magic!r}")

    # Layer 2: aapt2 metadata + Global marker + minSdk + arm64-v8a ABI guard
    badging = run_aapt2_badging(apk_path, aapt2_bin=aapt2_bin)
    if badging.package_name != expected_pkg:
        raise ApkVerificationError(f"Package mismatch: expected {expected_pkg}, got {badging.package_name}")
    if badging.version_code <= current_min_vc:
        raise ApkVerificationError(f"versionCode not newer: {badging.version_code} <= {current_min_vc}")
    if not matches_version_marker(badging.version_name, marker):
        raise ApkVerificationError(f"versionName '{badging.version_name}' failed marker '{marker}' or CN guard")
    if badging.min_sdk > max_min_sdk:
        raise ApkVerificationError(f"minSdkVersion {badging.min_sdk} exceeds max supported SDK {max_min_sdk}")
    if badging.native_abis and "arm64-v8a" not in badging.native_abis:
        raise ApkVerificationError(f"Missing arm64-v8a native ABI (got {badging.native_abis})")

    # Layer 3: Official Xiaomi signing certificate pinning (apksigner only, fail-closed)
    allowed_certs = trusted_certs.get(expected_pkg)
    if not allowed_certs:
        raise ApkVerificationError(f"No trusted signer cert pinned for {expected_pkg}")
    certs = extract_signer_certs(apk_path, apksigner_bin=apksigner_bin)
    if len(certs) < 1:
        raise ApkVerificationError(f"SECURITY REJECT: No signer certificate found for {expected_pkg}")
    untrusted = [c for c in certs if c not in allowed_certs]
    if untrusted:
        raise ApkVerificationError(f"SECURITY REJECT: Untrusted signer cert(s) for {expected_pkg}: {untrusted}")

    # Layer 4: Full file SHA-256
    digest = compute_sha256(apk_path)

    # Layer 5: Clean safe filename matching manifest.json conventions
    asset_name = build_clean_filename(
        expected_pkg,
        badging.version_name,
        badging.version_code,
        existing_url=str(app_entry.get("url", "")),
    )

    return VerifiedApk(
        package_name=badging.package_name,
        version_code=badging.version_code,
        version_name=badging.version_name,
        min_sdk=badging.min_sdk,
        signer_certs=certs,
        sha256=digest,
        file_path=apk_path,
        asset_name=asset_name,
    )


# Backwards-compatible alias for any external caller/test
verify_apk_4_layers = verify_apk_5_layers


# ---------------------------------------------------------------------------
# GitHub Release Upload & Atomic Manifest I/O
# ---------------------------------------------------------------------------

def ensure_github_release(gh_bin: str, repo: str, release_tag: str) -> None:
    view_proc = subprocess.run(
        [gh_bin, "release", "view", release_tag, "--repo", repo],
        capture_output=True,
        text=True,
        timeout=GH_CMD_TIMEOUT_SECONDS,
        check=False,
    )
    if view_proc.returncode == 0:
        return
    err_low = (view_proc.stderr or view_proc.stdout or "").lower()
    if "release not found" not in err_low and "not found" not in err_low and "404" not in err_low:
        raise RuntimeError(
            f"gh release view failed (rc={view_proc.returncode}): {(view_proc.stderr or view_proc.stdout).strip()}"
        )
    create_proc = subprocess.run(
        [gh_bin, "release", "create", release_tag, "--repo", repo,
         "--title", release_tag, "--notes", "Global system APKs"],
        capture_output=True,
        text=True,
        timeout=GH_CMD_TIMEOUT_SECONDS,
        check=False,
    )
    if create_proc.returncode != 0:
        raise RuntimeError(f"gh release create failed (rc={create_proc.returncode}): {create_proc.stderr.strip()}")


def upload_release_asset(repo: str, release_tag: str, apk_path: Path, *, max_attempts: int = 3) -> str:
    validate_repo(repo)
    validate_release_tag(release_tag)
    gh_bin = shutil.which("gh")
    if not gh_bin:
        raise RuntimeError("gh CLI not found in PATH")
    ensure_github_release(gh_bin, repo, release_tag)
    last_err = ""
    for attempt in range(max_attempts):
        try:
            proc = subprocess.run(
                [gh_bin, "release", "upload", release_tag, str(apk_path), "--repo", repo, "--clobber"],
                capture_output=True,
                text=True,
                timeout=GH_UPLOAD_TIMEOUT_SECONDS,
                check=False,
            )
            if proc.returncode == 0:
                return f"https://github.com/{repo}/releases/download/{release_tag}/{apk_path.name}"
            last_err = f"rc={proc.returncode}: {(proc.stderr or proc.stdout).strip()}"
        except subprocess.TimeoutExpired:
            last_err = f"timed out after {GH_UPLOAD_TIMEOUT_SECONDS}s"
        if attempt + 1 < max_attempts:
            time.sleep(2 ** (attempt + 1))
    raise RuntimeError(f"gh release upload failed after {max_attempts} attempts ({last_err})")


def load_manifest(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def save_manifest_atomic(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    try:
        with tmp_path.open("w", encoding="utf-8", newline="\n") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Dual Official-Xiaomi Sync Orchestration
# ---------------------------------------------------------------------------

def rank_candidates_for_app(
    app_entry: dict[str, Any],
    market_cand: AppCandidate | None,
    ota_cand: AppCandidate | None,
) -> tuple[list[AppCandidate], list[AppCandidate]]:
    """Return (valid_ranked, marker_rejected_newer) candidates ordered highest vc first."""
    current_vc = int(app_entry["min_version_code"])
    marker = app_entry.get("version_marker")
    valid: list[AppCandidate] = []
    marker_rejected: list[AppCandidate] = []
    for c in (market_cand, ota_cand):
        if c is None or c.version_code <= current_vc:
            continue
        # OTA AXML @res:0x... versionName cannot be resolved without resources.arsc -> defer to aapt2
        if c.source == "xiaomi_ota" and c.version_name.startswith("@res:"):
            valid.append(c)
        elif matches_version_marker(c.version_name, marker):
            valid.append(c)
        else:
            marker_rejected.append(c)
    # Highest versionCode first; tie-break prefers xiaomi_ota (ROM-bundled exact match)
    key_fn = lambda c: (c.version_code, 1 if c.source == "xiaomi_ota" else 0)
    valid.sort(key=key_fn, reverse=True)
    marker_rejected.sort(key=key_fn, reverse=True)
    return valid, marker_rejected


def sync_single_app(
    app_entry: dict[str, Any],
    *,
    market_cand: AppCandidate | None,
    ota_cand: AppCandidate | None,
    ota_session: XiaomiOtaSession | None,
    os_incremental: str,
    work_dir: Path,
    dry_run: bool,
    upload_release: bool,
    repo: str,
    release_tag: str,
    sdk_int: int = XIAOMI_SDK_INT,
    max_min_sdk: int = MAX_SUPPORTED_MIN_SDK,
    android_ver: str = XIAOMI_ANDROID_VER,
    market_opener: urllib.request.OpenerDirector | None = None,
) -> tuple[SyncResult, dict[str, Any] | None]:
    pkg = str(app_entry["package"])
    label = str(app_entry.get("label", pkg))
    current_vc = int(app_entry["min_version_code"])
    marker = app_entry.get("version_marker")

    ranked, marker_rejected = rank_candidates_for_app(app_entry, market_cand, ota_cand)
    if not ranked:
        if marker_rejected:
            top_rej = marker_rejected[0]
            note = (
                f"Newer build {top_rej.version_name}({top_rej.version_code}) [{top_rej.source}] "
                f"rejected by version_marker {marker!r}"
            )
            print(f"[SKIP] {pkg}: {note}")
            return (
                SyncResult(
                    package=pkg,
                    label=label,
                    current_vc=current_vc,
                    status="SKIP",
                    source=top_rej.source,
                    new_vc=top_rej.version_code,
                    new_version_name=top_rej.version_name,
                    note=note,
                ),
                None,
            )
        seen_bits = []
        if market_cand:
            seen_bits.append(f"market={market_cand.version_name}({market_cand.version_code})")
        if ota_cand:
            seen_bits.append(f"ota={ota_cand.version_name}({ota_cand.version_code})")
        note = "Already latest (" + ", ".join(seen_bits) + ")" if seen_bits else "No newer official build"
        print(f"[UP-TO-DATE] {pkg}: {note}")
        return SyncResult(package=pkg, label=label, current_vc=current_vc, status="UP-TO-DATE", note=note), None

    if dry_run:
        best = ranked[0]
        print(
            f"[CANDIDATE] {pkg} [{best.source}]: {best.version_name} vc={best.version_code} "
            f"(current={current_vc}) — {best.detail}"
        )
        return (
            SyncResult(
                package=pkg,
                label=label,
                current_vc=current_vc,
                status="CANDIDATE",
                source=best.source,
                new_vc=best.version_code,
                new_version_name=best.version_name,
                note=best.detail,
            ),
            None,
        )

    last_reject = ""
    for cand in ranked:
        raw_apk = work_dir / f"{pkg}_{cand.source}_{cand.version_code}.download.apk"
        try:
            if cand.source == "xiaomi_market":
                if not cand.app_id:
                    raise XiaomiSourceError("Missing Xiaomi Market appId on candidate")
                urls, expected_md5, expected_size = resolve_xiaomi_market_download(
                    cand.app_id,
                    os_incremental=os_incremental,
                    sdk_int=sdk_int,
                    android_ver=android_ver,
                    opener=market_opener,
                )
                download_market_apk(
                    urls,
                    raw_apk,
                    expected_md5=expected_md5,
                    expected_size=expected_size,
                    os_incremental=os_incremental,
                    opener=market_opener,
                )
            elif cand.source == "xiaomi_ota":
                if ota_session is None or not cand.ota_partition or not cand.ota_path:
                    raise XiaomiSourceError("OTA session unavailable for extraction")
                ota_session.extract_apk(cand.ota_partition, cand.ota_path, raw_apk)
            else:
                raise XiaomiSourceError(f"Unknown source {cand.source}")

            verified = verify_apk_5_layers(raw_apk, app_entry, max_min_sdk=max_min_sdk)
            final_apk = work_dir / verified.asset_name
            if final_apk.resolve().parent != work_dir.resolve():
                raise ApkVerificationError(f"Path traversal blocked: {verified.asset_name!r}")
            os.replace(raw_apk, final_apk)
        except (
            ApkVerificationError,
            XiaomiSourceError,
            urllib.error.URLError,
            http.client.HTTPException,
            TimeoutError,
            OSError,
            ValueError,
            json.JSONDecodeError,
            zlib.error,
            struct.error,
            lzma.LZMAError,
            EOFError,
        ) as exc:
            raw_apk.unlink(missing_ok=True)
            last_reject = f"[{cand.source}] {exc}"
            print(f"[REJECTED] {pkg}/{cand.version_code}: {last_reject}")
            continue

        if upload_release:
            try:
                new_url = upload_release_asset(repo, release_tag, final_apk)
            except (RuntimeError, ValueError) as exc:
                print(f"[ERROR] {pkg}: release upload failed: {exc}")
                return (
                    SyncResult(
                        package=pkg,
                        label=label,
                        current_vc=current_vc,
                        status="ERROR",
                        source=cand.source,
                        new_vc=verified.version_code,
                        new_version_name=verified.version_name,
                        sha256=verified.sha256,
                        asset_name=verified.asset_name,
                        note=str(exc),
                    ),
                    None,
                )
            patch = {
                "url": new_url,
                "sha256": verified.sha256,
                "min_version_code": verified.version_code,
            }
            print(
                f"[UPDATED] {pkg} [{cand.source}]: {verified.asset_name} "
                f"vc={verified.version_code} sha256={verified.sha256[:16]}"
            )
            return (
                SyncResult(
                    package=pkg,
                    label=label,
                    current_vc=current_vc,
                    status="UPDATED",
                    source=cand.source,
                    new_vc=verified.version_code,
                    new_version_name=verified.version_name,
                    sha256=verified.sha256,
                    asset_name=verified.asset_name,
                    note=f"Uploaded to {release_tag} ({cand.detail})",
                ),
                patch,
            )

        print(
            f"[VERIFIED] {pkg} [{cand.source}]: {verified.asset_name} "
            f"vc={verified.version_code} sha256={verified.sha256[:16]} (upload skipped)"
        )
        return (
            SyncResult(
                package=pkg,
                label=label,
                current_vc=current_vc,
                status="VERIFIED",
                source=cand.source,
                new_vc=verified.version_code,
                new_version_name=verified.version_name,
                sha256=verified.sha256,
                asset_name=verified.asset_name,
                note=f"Passed 5 layers ({cand.detail})",
            ),
            None,
        )

    return (
        SyncResult(
            package=pkg,
            label=label,
            current_vc=current_vc,
            status="REJECTED",
            note=last_reject or "All candidates rejected",
        ),
        None,
    )


def format_markdown_summary(
    results: list[SyncResult],
    *,
    dry_run: bool,
    release_tag: str,
    repo: str,
    ota_version: str = "",
) -> str:
    mode = "Dry-run" if dry_run else f"Sync (`{repo}` @ `{release_tag}`)"
    ota_tag = f" · Official OTA `{ota_version}`" if ota_version else ""
    lines = [
        f"## Global System Apps Sync (Official Xiaomi Servers{ota_tag}) — {mode}",
        "",
        "| Package | App | Current VC | Status | Source | New Version | New VC | SHA-256 (16) | Note |",
        "|---|---|---:|---|---|---|---:|---|---|",
    ]
    for r in results:
        new_ver = r.new_version_name or "-"
        new_vc = str(r.new_vc) if r.new_vc is not None else "-"
        sha16 = r.sha256[:16] if r.sha256 else "-"
        note = r.note.replace("|", "/")
        lines.append(
            f"| `{r.package}` | {r.label} | `{r.current_vc}` | **{r.status}** | `{r.source}` | "
            f"`{new_ver}` | `{new_vc}` | `{sha16}` | {note} |"
        )
    lines.append("")
    return "\n".join(lines)


def write_step_summary(markdown: str) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    with Path(summary_path).open("a", encoding="utf-8", newline="\n") as f:
        f.write(markdown)
        f.write("\n")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Sync Global Xiaomi system APKs directly from official Xiaomi servers into manifest.json",
    )
    parser.add_argument("--manifest", default="manifest.json", help="Path to manifest.json")
    parser.add_argument("--dry-run", action="store_true", help="Check official Xiaomi servers without downloading/uploading")
    parser.add_argument("--upload-release", action="store_true", help="Upload verified APKs to GitHub Release and update manifest.json")
    parser.add_argument("--release-tag", default=DEFAULT_RELEASE_TAG, help=f"GitHub Release tag (default: {DEFAULT_RELEASE_TAG})")
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY") or DEFAULT_REPO, help="GitHub owner/repo")
    parser.add_argument("--packages", default="", help="Optional comma-separated package filter")
    parser.add_argument("--source", choices=("auto", "market", "ota"), default="auto",
                        help="Official Xiaomi source: auto (Market + OTA), market only, or ota only")
    parser.add_argument("--ota-seed-version", default=DEFAULT_OTA_SEED_VERSION,
                        help=f"Seed songyuan_global version for miotaV3.php discovery (default: {DEFAULT_OTA_SEED_VERSION})")
    parser.add_argument("--ota-zip", default="",
                        help="Optional local official Xiaomi Recovery OTA .zip path (offline extraction)")
    parser.add_argument("--sdk-int", type=int, default=XIAOMI_SDK_INT,
                        help=f"Device SDK int reported to Xiaomi Market API (default: {XIAOMI_SDK_INT})")
    parser.add_argument("--max-min-sdk", type=int, default=MAX_SUPPORTED_MIN_SDK,
                        help=f"Maximum allowed APK minSdkVersion (default: {MAX_SUPPORTED_MIN_SDK})")
    parser.add_argument("--work-dir", default="", help="Optional temporary download directory")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        validate_release_tag(args.release_tag)
        validate_repo(args.repo)
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    manifest_path = Path(args.manifest).resolve()
    if not manifest_path.is_file():
        print(f"[ERROR] manifest not found: {manifest_path}", file=sys.stderr)
        return 2

    ota_zip_path: Path | None = None
    if args.ota_zip:
        ota_zip_path = Path(args.ota_zip).resolve()
        if not ota_zip_path.is_file():
            print(f"[ERROR] --ota-zip file not found: {ota_zip_path}", file=sys.stderr)
            return 2

    manifest = load_manifest(manifest_path)
    global_apps = manifest.get("global_apps", [])
    if not isinstance(global_apps, list):
        print("[ERROR] manifest.json missing 'global_apps' array", file=sys.stderr)
        return 2

    known_pkgs = {str(e.get("package", "")) for e in global_apps}
    pkg_filter = {p.strip() for p in args.packages.split(",") if p.strip()} if args.packages else set()
    unknown_pkgs = sorted(pkg_filter - known_pkgs)
    if unknown_pkgs:
        print(
            f"[ERROR] Unknown package(s) not in manifest.json global_apps: {', '.join(unknown_pkgs)}",
            file=sys.stderr,
        )
        return 2

    target_entries = [e for e in global_apps if not pkg_filter or str(e.get("package", "")) in pkg_filter]
    target_pkgs = [str(e.get("package", "")) for e in target_entries]

    if args.work_dir:
        work_root = Path(args.work_dir).resolve()
        work_root.mkdir(parents=True, exist_ok=True)
        temp_run_dir = Path(tempfile.mkdtemp(prefix="sync_global_apps_", dir=str(work_root)))
    else:
        temp_run_dir = Path(tempfile.mkdtemp(prefix="sync_global_apps_"))

    ota_session: XiaomiOtaSession | None = None
    ota_version = ""
    ota_android_ver = XIAOMI_ANDROID_VER
    ota_cands: dict[str, AppCandidate] = {}
    market_cands: dict[str, AppCandidate] = {}
    results: list[SyncResult] = []
    has_fatal_error = False
    ota_failed = False
    market_failed = False

    try:
        # 1. Official Xiaomi Recovery OTA discovery & sparse AXML peek (also gives exact latest os_incremental)
        if args.source in ("auto", "ota"):
            try:
                if ota_zip_path is not None:
                    m_ver = re.search(r"(OS\d+\.\d+\.\d+\.\d+\.[A-Z]+)", ota_zip_path.name)
                    ota_version = m_ver.group(1) if m_ver else ota_zip_path.name
                    print(f"[OTA] Using local official OTA zip: {ota_zip_path.name} ({ota_version})")
                    ota_session = XiaomiOtaSession(ota_version, LocalFileRangeReader(ota_zip_path))
                else:
                    rom = query_xiaomi_ota_latest(args.ota_seed_version)
                    ota_version = rom.version
                    ota_android_ver = rom.android_ver
                    print(f"[OTA] Official Xiaomi miotaV3 latest: {rom.version} ({rom.filename}, {rom.filesize})")
                    ota_session = XiaomiOtaSession(rom.version, HttpRangeReader(rom.urls))
                ota_cands = ota_session.probe_packages(target_pkgs)
                print(f"[OTA] Peeked {len(ota_cands)}/{len(target_pkgs)} package manifests from {ota_version}")
            except Exception as exc:
                ota_failed = True
                print(f"[WARN] Official Xiaomi OTA source unavailable: {exc}")
                if args.source == "ota":
                    has_fatal_error = True

        os_inc = ota_version if ota_version.startswith("OS") else DEFAULT_OS_INCREMENTAL

        # 2. Official Xiaomi Global System App Updater batch check (global.market.xiaomi.com)
        if args.source in ("auto", "market"):
            try:
                market_cands = query_xiaomi_market_batch(
                    target_pkgs,
                    os_incremental=os_inc,
                    sdk_int=args.sdk_int,
                    android_ver=ota_android_ver,
                )
                print(
                    f"[MARKET] global.market.xiaomi.com returned {len(market_cands)}/{len(target_pkgs)} "
                    f"active updates for {XIAOMI_DEVICE}/{os_inc}"
                )
            except Exception as exc:
                market_failed = True
                print(f"[WARN] Official Xiaomi Market API unavailable: {exc}")
                if args.source == "market":
                    has_fatal_error = True

        if args.source == "auto" and ota_failed and market_failed:
            print("[ERROR] Both official Xiaomi sources (OTA and Market) failed — aborting with non-zero status", file=sys.stderr)
            has_fatal_error = True

        # 3. Evaluate, verify, and upload highest official build per package
        if not (args.source == "auto" and ota_failed and market_failed):
            for app_entry in target_entries:
                pkg = str(app_entry.get("package", ""))
                res, patch = sync_single_app(
                    app_entry,
                    market_cand=market_cands.get(pkg),
                    ota_cand=ota_cands.get(pkg),
                    ota_session=ota_session,
                    os_incremental=os_inc,
                    work_dir=temp_run_dir,
                    dry_run=args.dry_run,
                    upload_release=args.upload_release and not args.dry_run,
                    repo=args.repo,
                    release_tag=args.release_tag,
                    sdk_int=args.sdk_int,
                    max_min_sdk=args.max_min_sdk,
                    android_ver=ota_android_ver,
                )
                results.append(res)
                if res.status == "ERROR":
                    has_fatal_error = True
                if patch and not args.dry_run and args.upload_release:
                    app_entry["url"] = patch["url"]
                    app_entry["sha256"] = patch["sha256"]
                    app_entry["min_version_code"] = patch["min_version_code"]
                    # Persist atomically after each upload so a later failure never orphans uploaded assets
                    save_manifest_atomic(manifest_path, manifest)
                    print(f"[MANIFEST] Saved {manifest_path} ({pkg})")
    finally:
        if ota_session is not None:
            ota_session.close()
        shutil.rmtree(temp_run_dir, ignore_errors=True)

    summary_md = format_markdown_summary(
        results,
        dry_run=args.dry_run,
        release_tag=args.release_tag,
        repo=args.repo,
        ota_version=ota_version,
    )
    print("\n" + summary_md)
    write_step_summary(summary_md)
    return 1 if has_fatal_error else 0


if __name__ == "__main__":
    raise SystemExit(main())

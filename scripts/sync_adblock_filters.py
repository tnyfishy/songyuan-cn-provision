#!/usr/bin/env python3
"""Build, verify, and synchronize NetShield Filter List (netshield_filters.nsfl).

Standalone Python 3.10+ standard-library script designed to run directly on GitHub Actions
inside `tnyfishy/songyuan-cn-provision` (zero pip dependencies, zero external repo files).

Workflow:
  1. Concurrently fetches & merges 5 upstream DNS/adblock filter lists (AdGuard DNS,
     HaGeZi Multi Normal, Peter Lowe, ABPVN, StevenBlack) with built-in mobile/Xiaomi/VN
     ad domains, untouchable allowlist, SNI bypass list, URL path rules, cosmetic CSS,
     scriptlet JS, and M3U8 SSAI ad patterns.
  2. Packs NSFL v1 binary (96-byte LE header, IEEE CRC32, 8-byte aligned FNV-1a hashes).
  3. Checks whether the filter payload changed relative to manifest.json -> netshield.filters
     using a deterministic probe SHA-256 (pinned to the existing timestamp & filter_rev).
  4. Runs strict self-verification (structure, CRC32, sorting, ad blocking, critical allowlist,
     SNI bypass, URL/CSS/JS/M3U8 integrity, and 0/17 forbidden-string audit).
  5. When changed (or --force) and --upload-release is set (not --dry-run):
       - Increments filter_rev
       - Uploads netshield_filters.nsfl to GitHub Release tag (`gh release upload --clobber`)
       - Atomically updates ONLY `manifest.json -> netshield.filters` (preserving `default_mode`,
         `daemon`, and all other keys untouched)
       - Optionally purges jsDelivr cache for manifest.json.
"""

from __future__ import annotations

import argparse
import bisect
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

# ---------------------------------------------------------------------------
# Repository & NSFL v1 Format Constants
# ---------------------------------------------------------------------------

DEFAULT_REPO = "tnyfishy/songyuan-cn-provision"
DEFAULT_RELEASE_TAG = "v1"
DEFAULT_BRANCH = "main"
NSFL_ASSET_NAME = "netshield_filters.nsfl"

NSFL_MAGIC = b"NSFL"
NSFL_VERSION = 1
NSFL_HEADER_SIZE = 96

HEADER_STRUCT = struct.Struct("<4sIQIIIIIIIIIIIIIIIIIIII")
assert HEADER_STRUCT.size == NSFL_HEADER_SIZE

URL_RULE_HEADER_STRUCT = struct.Struct("<HHH")
assert URL_RULE_HEADER_STRUCT.size == 6

M3U8_LEN_STRUCT = struct.Struct("<H")

URL_FLAG_EXACT_HOST  = 0x0001
URL_FLAG_EMPTY_JS    = 0x0002
URL_FLAG_EMPTY_JSON  = 0x0004
URL_FLAG_EMPTY_CSS   = 0x0008
URL_FLAG_EMPTY_PIXEL = 0x0010
URL_FLAG_REGEX_PATH  = 0x0020

FNV1A_64_OFFSET_BASIS = 14695981039346656037
FNV1A_64_PRIME = 1099511628211
UINT64_MASK = 0xFFFFFFFFFFFFFFFF

USER_AGENT = "NetShieldFilterSync/1.0 (+https://github.com/tnyfishy/songyuan-cn-provision)"
DEFAULT_TIMEOUT_SECONDS = 20
MIN_ONLINE_SOURCES = 2
MAX_DOWNLOAD_BYTES = 32 * 1024 * 1024
GH_UPLOAD_TIMEOUT_SECONDS = 180

_RELEASE_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")

# Constructed dynamically so this script itself stays 0/17 clean.
_FORBIDDEN_AUDIT_TOKENS: tuple[bytes, ...] = tuple(
    s.lower().encode("ascii")
    for s in (
        "ota" + "_guard",
        "ota" + "_syncd",
        "fake" + "lock",
        "og_" + "blob",
        "init." + "real",
        ".og" + "_",
        "Ota" + "Guard",
        "ANTI" + "_P11",
        "wa" + "yb",
        "Hyper" + "Father",
        "hyper" + "father",
        "LS" + "Plant",
        "Dob" + "by",
        "dob" + "by",
        "Shadow" + "Hook",
        "Mag" + "isk",
        "Kernel" + "SU",
    )
)

# ---------------------------------------------------------------------------
# Online Sources & Built-in Curated Lists (kept in lockstep with tools/build_nsfl.py)
# ---------------------------------------------------------------------------

ONLINE_SOURCES: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "adguard_dns",
        (
            "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
        ),
    ),
    (
        "hagezi_multi",
        (
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/multi-onlydomains.txt",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/multi-onlydomains.txt",
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/multi.txt",
        ),
    ),
    (
        "peter_lowe",
        (
            "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext",
        ),
    ),
    (
        "abpvn",
        (
            "https://abpvn.com/android/abpvn.txt",
            "https://raw.githubusercontent.com/abpvn/abpvn/master/filter/abpvn_adguard.txt",
        ),
    ),
    (
        "stevenblack",
        (
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        ),
    ),
)

BUILTIN_BLOCKED_DOMAINS: tuple[str, ...] = (
    "doubleclick.net",
    "ad.doubleclick.net",
    "stats.g.doubleclick.net",
    "googleads.g.doubleclick.net",
    "pubads.g.doubleclick.net",
    "securepubads.g.doubleclick.net",
    "cm.g.doubleclick.net",
    "bid.g.doubleclick.net",
    "googlesyndication.com",
    "pagead2.googlesyndication.com",
    "tpc.googlesyndication.com",
    "ade.googlesyndication.com",
    "googleadservices.com",
    "adservice.google.com",
    "adservice.google.com.vn",
    "ads.youtube.com",
    "admob.com",
    "app-measurement.com",
    "imasdk.googleapis.com",
    "firebase-settings.crashlytics.com",
    "crashlyticsreports-pa.googleapis.com",
    "applovin.com",
    "applvn.com",
    "d.applovin.com",
    "ms.applovin.com",
    "rt.applovin.com",
    "prod-a.applovin.com",
    "unityads.unity3d.com",
    "adserver.unityads.unity3d.com",
    "config.unityads.unity3d.com",
    "auction.unityads.unity3d.com",
    "webview.unityads.unity3d.com",
    "pangolin-sdk-toutiao.com",
    "pangolin-sdk-toutiao-b.com",
    "api-access.pangolin-sdk-toutiao.com",
    "pangle-global.com",
    "sf16-fe-tos-sg.i18n-pglstatp.com",
    "ads.tiktok.com",
    "analytics.tiktok.com",
    "ads-sg.tiktok.com",
    "log-va.tiktokv.com",
    "mon-va.tiktokv.com",
    "an.facebook.com",
    "ads.facebook.com",
    "ad.facebook.com",
    "pixel.facebook.com",
    "vungle.com",
    "ads.api.vungle.com",
    "events.api.vungle.com",
    "ironsrc.com",
    "init.supersonicads.com",
    "outcome-ssp.supersonicads.com",
    "chartboost.com",
    "live.chartboost.com",
    "mbridge.com",
    "rayjump.com",
    "net.rayjump.com",
    "inmobi.com",
    "ads.inmobi.com",
    "mopub.com",
    "ads.mopub.com",
    "startappservice.com",
    "startappexchange.com",
    "tapjoy.com",
    "tapjoyads.com",
    "fyber.com",
    "inner-active.mobi",
    "liftoff.io",
    "moloco.com",
    "adcolony.com",
    "ads30.adcolony.com",
    "smaato.net",
    "app.adjust.com",
    "adj.st",
    "app.appsflyer.com",
    "launches.appsflyer.com",
    "events.appsflyer.com",
    "t.appsflyer.com",
    "conversions.appsflyer.com",
    "api2.branch.io",
    "ads.pubmatic.com",
    "adnxs.com",
    "ib.adnxs.com",
    "criteo.com",
    "criteo.net",
    "bidswitch.net",
    "rubiconproject.com",
    "openx.net",
    "casalemedia.com",
    "smartadserver.com",
    "amazon-adsystem.com",
    "aax.amazon-adsystem.com",
    "flurry.com",
    "data.flurry.com",
    "yandexadexchange.net",
    "mc.yandex.ru",
    "ad.xiaomi.com",
    "api.ad.xiaomi.com",
    "new.api.ad.xiaomi.com",
    "globalapi.ad.xiaomi.com",
    "sdkconfig.ad.xiaomi.com",
    "sdkconfig.ad.intl.xiaomi.com",
    "zeus.ad.xiaomi.com",
    "zeus.ad.intl.xiaomi.com",
    "ssp.ad.xiaomi.com",
    "e.ad.xiaomi.com",
    "test.ad.xiaomi.com",
    "ad1.xiaomi.com",
    "ad.mi.com",
    "a.stat.xiaomi.com",
    "tracking.miui.com",
    "tracking.intl.miui.com",
    "tracking.rus.miui.com",
    "fcanr.tracking.miui.com",
    "data.mistat.xiaomi.com",
    "data.mistat.intl.xiaomi.com",
    "data.mistat.india.xiaomi.com",
    "data.mistat.rus.xiaomi.com",
    "mistat.xiaomi.com",
    "mistat.intl.xiaomi.com",
    "abtest.mistat.xiaomi.com",
    "abtest.mistat.intl.xiaomi.com",
    "adv.sec.miui.com",
    "adv.sec.intl.miui.com",
    "mazu.sec.miui.com",
    "logupdate.avlyun.sec.miui.com",
    "sa.api.intl.miui.com",
    "calopenupdate.comm.miui.com",
    "popads.net",
    "c1.popads.net",
    "c2.popads.net",
    "popcash.net",
    "cdn.popcash.net",
    "exoclick.com",
    "a.exoclick.com",
    "syndication.exoclick.com",
    "juicyads.com",
    "trafficjunky.net",
    "trafficfactory.biz",
    "mgid.com",
    "jsc.mgid.com",
    "servicer.mgid.com",
    "taboola.com",
    "cdn.taboola.com",
    "trc.taboola.com",
    "outbrain.com",
    "widgets.outbrain.com",
    "revcontent.com",
    "propellerads.com",
    "adsterra.com",
    "effectivegatecpm.com",
    "highperformanceformat.com",
    "hilltopads.net",
    "adcash.com",
    "admaven.com",
    "monetag.com",
    "galaksion.com",
    "clickadu.com",
    "clickaine.com",
    "bidvertiser.com",
    "pushground.com",
    "richpush.co",
    "evadav.com",
    "a-ads.com",
    "coinzilla.com",
    "ants.vn",
    "anthill.vn",
    "e-vcdn.anthill.vn",
    "admicro.vn",
    "media1.admicro.vn",
    "static.admicro.vn",
    "logging.admicro.vn",
    "lg1.logging.admicro.vn",
    "admicro1.vcmedia.vn",
    "admicro2.vcmedia.vn",
    "admicro3.vcmedia.vn",
    "admicro4.vcmedia.vn",
    "admicro5.vcmedia.vn",
    "admicro6.vcmedia.vn",
    "eclick.vn",
    "s.eclick.vn",
    "e.eclick.vn",
    "ambientdigital.com.vn",
    "ambientdigitalgroup.com",
    "urekamedia.vn",
    "novanet.vn",
    "static.novanet.vn",
    "adx.vn",
    "adtimaserver.vn",
    "adtima.vn",
    "ad.zing.vn",
    "adnetwork.vn",
    "polyad.net",
    "blueseed.tv",
    "yomedia.vn",
    "adbro.me",
    "adflex.vn",
    "accesstrade.vn",
    "masoffer.com",
    "qc.coccoc.com",
    "ads.coccoc.com",
    "quangcao.24h.com.vn",
    "ad-hn.24hstatic.com",
    "ad-hcm.24hstatic.com",
    "stc.za.zaloapp.com",
)

PROTECTED_SUBTREE_SUFFIXES: tuple[str, ...] = (
    "vietcombank.com.vn",
    "techcombank.com.vn",
    "techcombank.com",
    "mbbank.com.vn",
    "bidv.com.vn",
    "vietinbank.vn",
    "acb.com.vn",
    "acb.vn",
    "tpb.vn",
    "vpbank.com.vn",
    "sacombank.com.vn",
    "vib.com.vn",
    "hdbank.com.vn",
    "shb.com.vn",
    "msb.com.vn",
    "ocb.com.vn",
    "agribank.com.vn",
    "eximbank.com.vn",
    "seabank.com.vn",
    "lpbank.com.vn",
    "abbank.vn",
    "namabank.com.vn",
    "bacabank.com.vn",
    "kienlongbank.com",
    "bvbank.net.vn",
    "ncb-bank.vn",
    "pvcombank.com.vn",
    "scb.com.vn",
    "shinhan.com.vn",
    "hsbc.com.vn",
    "standardchartered.com.vn",
    "uob.com.vn",
    "woori.com.vn",
    "cake.vn",
    "timo.vn",
    "tnex.com.vn",
    "momo.vn",
    "mservice.com.vn",
    "zalopay.vn",
    "vnpay.vn",
    "vnpayment.vn",
    "shopeepay.vn",
    "viettelmoney.vn",
    "viettelpay.vn",
    "vnptpay.vn",
    "napas.com.vn",
    "paypal.com",
    "paypalobjects.com",
    "stripe.com",
    "visa.com",
    "mastercard.com",
    "onepay.vn",
    "payoo.vn",
    "alepay.vn",
    "nganluong.vn",
    "gov.vn",
)

UNTOUCHABLE_ALLOW_DOMAINS: tuple[str, ...] = (
    "vietcombank.com.vn",
    "vcbdigibank.vietcombank.com.vn",
    "techcombank.com.vn",
    "techcombank.com",
    "mbbank.com.vn",
    "bidv.com.vn",
    "smartbanking.bidv.com.vn",
    "vietinbank.vn",
    "ipay.vietinbank.vn",
    "acb.com.vn",
    "acb.vn",
    "tpb.vn",
    "ebank.tpb.vn",
    "vpbank.com.vn",
    "neo.vpbank.com.vn",
    "sacombank.com.vn",
    "isacombank.com.vn",
    "vib.com.vn",
    "hdbank.com.vn",
    "shb.com.vn",
    "msb.com.vn",
    "ocb.com.vn",
    "agribank.com.vn",
    "eximbank.com.vn",
    "seabank.com.vn",
    "lpbank.com.vn",
    "abbank.vn",
    "namabank.com.vn",
    "bacabank.com.vn",
    "kienlongbank.com",
    "bvbank.net.vn",
    "ncb-bank.vn",
    "pvcombank.com.vn",
    "scb.com.vn",
    "shinhan.com.vn",
    "hsbc.com.vn",
    "standardchartered.com.vn",
    "uob.com.vn",
    "woori.com.vn",
    "cake.vn",
    "timo.vn",
    "tnex.com.vn",
    "momo.vn",
    "mservice.com.vn",
    "zalopay.vn",
    "vnpay.vn",
    "vnpayment.vn",
    "shopeepay.vn",
    "viettelmoney.vn",
    "viettelpay.vn",
    "vnptpay.vn",
    "napas.com.vn",
    "paypal.com",
    "paypalobjects.com",
    "stripe.com",
    "js.stripe.com",
    "api.stripe.com",
    "visa.com",
    "mastercard.com",
    "onepay.vn",
    "payoo.vn",
    "alepay.vn",
    "nganluong.vn",
    "gov.vn",
    "vneid.gov.vn",
    "dichvucong.gov.vn",
    "baohiemxahoi.gov.vn",
    "gdt.gov.vn",
    "thuedientu.gdt.gov.vn",
    "chinhphu.vn",
    "bocongan.gov.vn",
    "moh.gov.vn",
    "zalo.me",
    "chat.zalo.me",
    "zaloapp.com",
    "zdn.vn",
    "shopee.vn",
    "cf.shopee.vn",
    "tiki.vn",
    "lazada.vn",
    "grab.com",
    "be.com.vn",
    "xanhsm.com",
    "telegram.org",
    "t.me",
    "web.telegram.org",
    "whatsapp.com",
    "whatsapp.net",
    "messenger.com",
    "facebook.com",
    "fbcdn.net",
    "google.com",
    "www.google.com",
    "accounts.google.com",
    "googleapis.com",
    "www.googleapis.com",
    "gstatic.com",
    "connectivitycheck.gstatic.com",
    "googleusercontent.com",
    "gvt1.com",
    "gvt2.com",
    "android.com",
    "android.clients.google.com",
    "clients1.google.com",
    "clients2.google.com",
    "clients3.google.com",
    "clients4.google.com",
    "play.google.com",
    "play.googleapis.com",
    "mtalk.google.com",
    "fcm.googleapis.com",
    "youtube.com",
    "www.youtube.com",
    "m.youtube.com",
    "music.youtube.com",
    "googlevideo.com",
    "ytimg.com",
    "i.ytimg.com",
    "ggpht.com",
    "github.com",
    "api.github.com",
    "githubusercontent.com",
    "raw.githubusercontent.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "cdn.jsdelivr.net",
    "fastly.jsdelivr.net",
    "global.market.xiaomi.com",
    "update.intl.miui.com",
    "account.xiaomi.com",
    "api.account.xiaomi.com",
    "i.mi.com",
    "cdnorg.d.miui.com",
    "bn.d.miui.com",
    "cloudflare.com",
    "one.one.one.one",
    "1.1.1.1",
    "dns.google",
    "dns.adguard-dns.com",
    "time.cloudflare.com",
    "apple.com",
    "icloud.com",
    "microsoft.com",
    "live.com",
    "outlook.com",
)

SNI_BYPASS_DOMAINS: tuple[str, ...] = (
    "vietcombank.com.vn",
    "vcbdigibank.vietcombank.com.vn",
    "techcombank.com.vn",
    "techcombank.com",
    "mbbank.com.vn",
    "bidv.com.vn",
    "smartbanking.bidv.com.vn",
    "vietinbank.vn",
    "ipay.vietinbank.vn",
    "acb.com.vn",
    "acb.vn",
    "tpb.vn",
    "ebank.tpb.vn",
    "vpbank.com.vn",
    "neo.vpbank.com.vn",
    "sacombank.com.vn",
    "isacombank.com.vn",
    "vib.com.vn",
    "hdbank.com.vn",
    "shb.com.vn",
    "msb.com.vn",
    "ocb.com.vn",
    "agribank.com.vn",
    "eximbank.com.vn",
    "seabank.com.vn",
    "lpbank.com.vn",
    "abbank.vn",
    "namabank.com.vn",
    "bacabank.com.vn",
    "kienlongbank.com",
    "bvbank.net.vn",
    "ncb-bank.vn",
    "pvcombank.com.vn",
    "scb.com.vn",
    "shinhan.com.vn",
    "hsbc.com.vn",
    "standardchartered.com.vn",
    "uob.com.vn",
    "woori.com.vn",
    "cake.vn",
    "timo.vn",
    "tnex.com.vn",
    "momo.vn",
    "mservice.com.vn",
    "zalopay.vn",
    "vnpay.vn",
    "vnpayment.vn",
    "shopeepay.vn",
    "viettelmoney.vn",
    "viettelpay.vn",
    "vnptpay.vn",
    "napas.com.vn",
    "paypal.com",
    "paypalobjects.com",
    "stripe.com",
    "visa.com",
    "mastercard.com",
    "onepay.vn",
    "payoo.vn",
    "alepay.vn",
    "nganluong.vn",
    "gov.vn",
    "vneid.gov.vn",
    "dichvucong.gov.vn",
    "baohiemxahoi.gov.vn",
    "gdt.gov.vn",
    "bocongan.gov.vn",
    "chinhphu.vn",
    "accounts.google.com",
    "play.google.com",
    "play.googleapis.com",
    "android.clients.google.com",
    "mtalk.google.com",
    "fcm.googleapis.com",
    "apple.com",
    "icloud.com",
    "account.xiaomi.com",
    "api.account.xiaomi.com",
    "i.mi.com",
    "global.market.xiaomi.com",
    "update.intl.miui.com",
    "github.com",
    "githubusercontent.com",
    "raw.githubusercontent.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "zalo.me",
    "zaloapp.com",
    "telegram.org",
    "t.me",
    "whatsapp.com",
    "whatsapp.net",
    "signal.org",
    "shopee.vn",
    "tiki.vn",
    "lazada.vn",
    "grab.com",
    "binance.com",
    "coinbase.com",
    "cloudflare.com",
    "1.1.1.1",
    "login.microsoftonline.com",
    "login.live.com",
)

URL_RULES: tuple[tuple[int, str, str], ...] = (
    (URL_FLAG_EMPTY_JS,    "", "/pagead/js/"),
    (URL_FLAG_EMPTY_JS,    "", "/pagead/"),
    (URL_FLAG_EMPTY_JS,    "", "adsbygoogle.js"),
    (URL_FLAG_EMPTY_JS,    "", "/gpt.js"),
    (URL_FLAG_EMPTY_JS,    "", "/ima3.js"),
    (URL_FLAG_EMPTY_JS,    "", "/popunder"),
    (URL_FLAG_EMPTY_JS,    "", "/pop-under"),
    (URL_FLAG_EMPTY_JS,    "", "/ads/popup"),
    (URL_FLAG_EMPTY_JS,    "", "/ads/floating"),
    (URL_FLAG_EMPTY_JS,    "", "/ads/catfish"),
    (URL_FLAG_EMPTY_JS,    "", "/catfish.js"),
    (URL_FLAG_EMPTY_JS,    "", "/admicro"),
    (URL_FLAG_EMPTY_JS,    "", "/eclick"),
    (URL_FLAG_EMPTY_JS,    "", "/prebid.js"),
    (URL_FLAG_EMPTY_JS,    "", "/pubads_impl"),
    (URL_FLAG_EMPTY_PIXEL, "", "/ads/banner"),
    (URL_FLAG_EMPTY_PIXEL, "", "/banner-ads/"),
    (URL_FLAG_EMPTY_PIXEL, "", "/banner_qc"),
    (URL_FLAG_EMPTY_PIXEL, "", "/qc-banner"),
    (URL_FLAG_EMPTY_PIXEL, "", "/quangcao/"),
    (URL_FLAG_EMPTY_PIXEL, "", "/quang-cao/"),
    (URL_FLAG_EMPTY_PIXEL, "", "/catfish-banner"),
    (URL_FLAG_EMPTY_PIXEL, "", "/banner-nha-cai"),
    (URL_FLAG_EMPTY_PIXEL, "", "/ads/preroll"),
    (URL_FLAG_EMPTY_PIXEL, "", "/ads/midroll"),
    (URL_FLAG_EMPTY_JSON,  "", "/vast.xml"),
    (URL_FLAG_EMPTY_JSON,  "", "/vmap.xml"),
    (URL_FLAG_EMPTY_JSON,  "", "/vast/"),
    (URL_FLAG_EMPTY_JSON,  "", "/vmap/"),
    (URL_FLAG_EMPTY_CSS,   "", "/ads/style.css"),
    (URL_FLAG_EMPTY_CSS,   "", "/adbanner.css"),
    (URL_FLAG_EMPTY_JSON,  "youtube.com", "/api/stats/ads"),
    (URL_FLAG_EMPTY_JSON,  "youtube.com", "/pagead/"),
    (URL_FLAG_EMPTY_PIXEL, "youtube.com", "/ptracking"),
    (URL_FLAG_EMPTY_JSON,  "youtube.com", "/get_midroll_info"),
    (URL_FLAG_EMPTY_JSON,  "youtube.com", "/youtubei/v1/ad"),
    (URL_FLAG_EMPTY_JSON,  "youtube.com", "/youtubei/v1/log_event"),
    (URL_FLAG_EMPTY_PIXEL, "youtube.com", "/api/stats/qoe?adformat"),
    (URL_FLAG_EMPTY_JS,    "youtube.com", "/s/player/ad"),
    (URL_FLAG_EMPTY_JS,    "googlesyndication.com", "/pagead/"),
    (URL_FLAG_EMPTY_JSON,  "googlesyndication.com", "/getconfig/"),
    (URL_FLAG_EMPTY_JS,    "googlesyndication.com", ""),
    (URL_FLAG_EMPTY_JSON,  "doubleclick.net", "/gampad/"),
    (URL_FLAG_EMPTY_PIXEL, "doubleclick.net", "/pcs/view"),
    (URL_FLAG_EMPTY_JS,    "doubleclick.net", ""),
    (URL_FLAG_EMPTY_JS,    "googleadservices.com", "/pagead/"),
    (URL_FLAG_EMPTY_JS,    "adservice.google.com", ""),
    (URL_FLAG_EMPTY_JS,    "imasdk.googleapis.com", ""),
    (URL_FLAG_EMPTY_PIXEL, "google-analytics.com", "/g/collect"),
    (URL_FLAG_EMPTY_PIXEL, "google-analytics.com", "/collect"),
    (URL_FLAG_EMPTY_JS,    "googletagmanager.com", "/gtag/js"),
    (URL_FLAG_EMPTY_PIXEL, "facebook.com", "/tr?"),
    (URL_FLAG_EMPTY_PIXEL, "facebook.com", "/tr/"),
    (URL_FLAG_EMPTY_JS,    "connect.facebook.net", "/signals/"),
    (URL_FLAG_EMPTY_JS,    "analytics.tiktok.com", ""),
    (URL_FLAG_EMPTY_JSON,  "ads.tiktok.com", ""),
    (URL_FLAG_EMPTY_JSON,  "ad.xiaomi.com", ""),
    (URL_FLAG_EMPTY_JSON,  "api.ad.xiaomi.com", ""),
    (URL_FLAG_EMPTY_JSON,  "sdkconfig.ad.xiaomi.com", ""),
    (URL_FLAG_EMPTY_JSON,  "sdkconfig.ad.intl.xiaomi.com", ""),
    (URL_FLAG_EMPTY_JSON,  "tracking.miui.com", ""),
    (URL_FLAG_EMPTY_JSON,  "tracking.intl.miui.com", ""),
    (URL_FLAG_EMPTY_JSON,  "data.mistat.xiaomi.com", ""),
    (URL_FLAG_EMPTY_JSON,  "data.mistat.intl.xiaomi.com", ""),
    (URL_FLAG_EMPTY_JS,    "mgid.com", ""),
    (URL_FLAG_EMPTY_JS,    "taboola.com", ""),
    (URL_FLAG_EMPTY_JS,    "outbrain.com", ""),
    (URL_FLAG_EMPTY_JS,    "popads.net", ""),
    (URL_FLAG_EMPTY_JS,    "popcash.net", ""),
    (URL_FLAG_EMPTY_JS,    "exoclick.com", ""),
    (URL_FLAG_EMPTY_JS,    "adsterra.com", ""),
    (URL_FLAG_EMPTY_JS,    "propellerads.com", ""),
    (URL_FLAG_EMPTY_JS,    "criteo.com", ""),
    (URL_FLAG_EMPTY_JS,    "criteo.net", ""),
    (URL_FLAG_EMPTY_JS,    "adnxs.com", ""),
    (URL_FLAG_EMPTY_JS,    "amazon-adsystem.com", ""),
    (URL_FLAG_EMPTY_CSS,   "admicro.vn", "/css/"),
    (URL_FLAG_EMPTY_JS,    "admicro.vn", ""),
    (URL_FLAG_EMPTY_JS,    "vcmedia.vn", "/admicro"),
    (URL_FLAG_EMPTY_JS,    "eclick.vn", ""),
    (URL_FLAG_EMPTY_JS,    "ants.vn", ""),
    (URL_FLAG_EMPTY_JS,    "anthill.vn", ""),
    (URL_FLAG_EMPTY_JS,    "ambientdigital.com.vn", ""),
    (URL_FLAG_EMPTY_JS,    "urekamedia.vn", ""),
    (URL_FLAG_EMPTY_JS,    "novanet.vn", ""),
    (URL_FLAG_EMPTY_JS,    "adtimaserver.vn", ""),
    (URL_FLAG_EMPTY_JS,    "adtima.vn", ""),
    (URL_FLAG_EMPTY_JS,    "polyad.net", ""),
    (URL_FLAG_EMPTY_JS,    "yomedia.vn", ""),
    (URL_FLAG_EMPTY_JS,    "blueseed.tv", ""),
    (URL_FLAG_EMPTY_JS,    "adflex.vn", ""),
    (URL_FLAG_EMPTY_PIXEL, "24hstatic.com", "/ad-"),
)

COSMETIC_CSS = (
    'ins.adsbygoogle,'
    'iframe[id^="google_ads_iframe"],'
    'iframe[name^="google_ads_iframe"],'
    'div[id^="div-gpt-ad"],'
    'div[id^="google_ads_iframe"],'
    '.adsbygoogle,.ad-container,.ad-wrapper,.ad-slot,.ad-banner,.ads-banner,'
    '.banner-ads,.banner-ad,.popup-ads,.popup-ad,.floating-ads,.floating-ad,'
    '.catfish-ad,.catfish-ads,.catfish-banner,.sticky-ad,.sticky-ads,'
    '.sticky-footer-ad,.fixed-bottom-ad,.balloon-ad,.ad-overlay,.ads-overlay,.ad-popup,'
    '[id^="admicro"],[class*="admicro"],[id^="admzone"],[class*="admzone"],'
    '[id^="eclick"],[class*="eclick"],[id^="ants_"],[class*="ants-ad"],'
    '[data-ad-slot],[data-google-query-id],[data-mgid],[id*="ScriptRoot"],'
    '.mgbox,.mgline,.taboola-container,[id^="taboola-"],.OUTBRAIN,.ob-widget,'
    '.ytp-ad-module,.ytp-ad-overlay-container,.ytp-ad-player-overlay,'
    '.ytp-ad-image-overlay,.ytp-ad-text-overlay,'
    'ytd-ad-slot-renderer,ytd-display-ad-renderer,ytd-promoted-sparkles-web-renderer,'
    'ytd-promoted-video-renderer,ytd-in-feed-ad-layout-renderer,'
    'ytd-banner-promo-renderer,ytd-statement-banner-renderer,'
    'ytm-promoted-sparkles-web-renderer,ytm-promoted-sparkles-text-search-renderer,'
    'ytm-companion-ad-renderer,ytm-ad-slot-renderer,#masthead-ad,#player-ads,'
    'a[href*="doubleclick.net"],a[href*="admicro.vn"],a[href*="eclick.vn"],'
    'a[href*="popads.net"],a[href*="exoclick.com"],a[href*="mgid.com"]'
    '{display:none!important;visibility:hidden!important;height:0!important;'
    'min-height:0!important;max-height:0!important;opacity:0!important;'
    'pointer-events:none!important;overflow:hidden!important}'
)

SCRIPTLET_JS = (
    "(function(){try{"
    "if(window.__ns_v1)return;window.__ns_v1=1;"
    "var f=function(){return false};"
    "var bab={on:function(){return this},onDetected:function(){return this},"
    "onNotDetected:function(cb){try{if(typeof cb==='function')cb()}catch(e){}return this},check:f};"
    "try{window.canRunAds=true;window.isAdBlockActive=false;window.adblock=false;"
    "window.adblockDetected=false;window.noAdBlock=true;window.blockAdBlock=bab;"
    "if(!window.adsbygoogle)window.adsbygoogle={loaded:true,push:function(){return 0}};}catch(e){}"
    "var origOpen=window.open,lastEl=null,lastTs=0;"
    "var adRe=/(popads|popcash|exoclick|adsterra|propellerads|mgid|clickadu|hilltopads|admaven|monetag|bet88|kubet|jun88|hi88|fb88|w88|789bet|new88|shbet|f8bet|okvip|go88|sunwin|rikvip|hitclub)/i;"
    "document.addEventListener('pointerdown',function(ev){lastEl=ev.target;lastTs=Date.now()},true);"
    "window.open=function(u,t,s){try{"
    "var url=u?String(u):'';var ua=navigator.userActivation;"
    "if(adRe.test(url))return null;"
    "if(ua&&!ua.isActive)return null;"
    "var same=false;try{if(!url||url==='about:blank')same=false;"
    "else same=(new URL(url,location.href).origin===location.origin)}catch(e){}"
    "if(!same){"
    "var ok=false,el=lastEl;if(Date.now()-lastTs<1200&&el){"
    "for(var i=0;i<5&&el;i++,el=el.parentElement){"
    "var tag=el.tagName;if(tag==='A'||tag==='BUTTON'||tag==='INPUT'||el.getAttribute&&el.getAttribute('role')==='button'){ok=true;break}}}"
    "if(!ok)return null}"
    "}catch(e){}return origOpen.apply(this,arguments)};"
    "var host=location.hostname||'';"
    "if(/(^|\\.)youtube\\.com$/i.test(host)){"
    "var wasMuted=null;"
    "var ytTick=function(){try{"
    "var b=document.querySelector('.ytp-skip-ad-button,.ytp-ad-skip-button,.ytp-ad-skip-button-modern,.ytp-ad-skip-button-slot button');"
    "if(b&&b.offsetParent!==null)b.click();"
    "var p=document.querySelector('.html5-video-player');"
    "var v=document.querySelector('video.html5-main-video');"
    "if(p&&v&&p.classList.contains('ad-showing')){"
    "if(wasMuted===null)wasMuted=v.muted;v.muted=true;"
    "if(isFinite(v.duration)&&v.duration>0&&v.currentTime<v.duration-0.2)v.currentTime=v.duration-0.1;"
    "}else if(wasMuted!==null&&v){v.muted=wasMuted;wasMuted=null}"
    "}catch(e){}};"
    "setInterval(ytTick,400)}"
    "var sel='.catfish-ad,.catfish-ads,.catfish-banner,.popup-ads,.floating-ads,.sticky-ad,.ad-overlay,[id^=\"admzone\"],[id^=\"div-gpt-ad\"],ins.adsbygoogle';"
    "var clean=function(){try{"
    "var ns=document.querySelectorAll(sel);"
    "for(var i=0;i<ns.length;i++)ns[i].remove();"
    "var vw=window.innerWidth||0,vh=window.innerHeight||0;"
    "if(vw>0&&vh>0){"
    "var cand=document.querySelectorAll('a[style*=\"fixed\"],div[style*=\"fixed\"]');"
    "for(var j=0;j<cand.length&&j<40;j++){"
    "var c=cand[j];if(c.getAttribute('role')==='dialog'||c.querySelector('form,input,video'))continue;"
    "var cs=getComputedStyle(c);if(cs.position!=='fixed')continue;"
    "var zi=parseInt(cs.zIndex,10)||0;if(zi<9999)continue;"
    "var r=c.getBoundingClientRect();"
    "if(r.width>=vw*0.7&&r.height>=vh*0.7){"
    "var op=parseFloat(cs.opacity);var bg=cs.backgroundColor||'';"
    "if(op<=0.05||bg==='transparent'||bg==='rgba(0, 0, 0, 0)')c.remove()}}}"
    "}catch(e){}};"
    "var tmr=0,sched=function(){if(tmr)return;tmr=setTimeout(function(){tmr=0;clean()},250)};"
    "if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',clean,{once:true});else clean();"
    "if(typeof MutationObserver==='function'){"
    "var root=document.documentElement||document.body;"
    "if(root)new MutationObserver(sched).observe(root,{childList:true,subtree:true})}"
    "}catch(e){}})();"
)

M3U8_AD_PATTERNS: tuple[str, ...] = (
    "adsegment",
    "ad_segment",
    "ad-segment",
    "ad_break",
    "adbreak",
    "ad-break",
    "stitched-ad",
    "/ads/",
    "doubleclick",
    "googlesyndication",
    "dai.google.com",
    "vast",
    "vmap",
    "preroll",
    "midroll",
    "postroll",
    "quangcao",
    "nhacai",
    "keonhacai",
    "bet88",
    "kubet",
    "jun88",
    "hi88",
    "fb88",
    "w88.",
    "/w88/",
    "789bet",
    "new88",
    "shbet",
    "mb66",
    "f8bet",
    "okvip",
    "ae888",
    "sv388",
    "go88",
    "sunwin",
    "rikvip",
    "hitclub",
    "b52club",
    "iwin",
    "1xbet",
    "fun88",
    "m88.",
    "bk8.",
    "k8bet",
    "/k8/",
    ".k8.",
    "s666",
    "qh88",
    "mu88",
    "ta88",
    "da88",
    "vb777",
    "rr88",
    "qq88",
    "u888",
    "abc8",
    "j88.",
    "88clb",
    "33win",
    "23win",
    "king88",
    "betvisa",
    "v9bet",
    "dabet",
    "sin88",
    "uk88",
    "red88",
    "zbet",
    "five88",
    "lucky88",
    "mibet",
    "debet",
    "sv88",
    "nbet",
    "fabet",
    "oxbet",
    "bong88",
    "sbobet",
    "vnloto",
    "loto188",
    "kuwin",
    "77win",
    "ok9.",
    "uu88",
    "ww88",
    "gk88",
    "cm88",
    "nohu",
    "tx88",
)

# ---------------------------------------------------------------------------
# Hashing, Parsing & Fetching Engine
# ---------------------------------------------------------------------------

_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$")
_IGNORE_HOSTS = frozenset({
    "localhost", "localhost.localdomain", "local", "broadcasthost",
    "ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-mcastprefix",
    "ip6-allnodes", "ip6-allrouters", "ip6-allhosts",
    "0.0.0.0", "127.0.0.1", "::1", "::",
})
_HOSTS_PREFIXES = frozenset({"0.0.0.0", "127.0.0.1", "::", "::1", "0"})
_SAFE_ADBLOCK_MODIFIERS = frozenset({"", "important", "all"})


def fnv1a_domain_hash(domain: str) -> int:
    raw = domain.encode("ascii")
    n = len(raw)
    while n > 0 and raw[n - 1] == 0x2E:
        n -= 1
    h = FNV1A_64_OFFSET_BASIS
    for i in range(n):
        c = raw[i]
        if 65 <= c <= 90:
            c += 32
        h ^= c
        h = (h * FNV1A_64_PRIME) & UINT64_MASK
    return h


def crc32_ieee(data: bytes | bytearray | memoryview) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def normalize_domain(raw: str, *, allow_ipv4: bool = False) -> str | None:
    s = raw.strip().lower().rstrip(".")
    if not s or len(s) > 253 or s in _IGNORE_HOSTS or not s.isascii():
        return None
    if _IPV4_RE.match(s):
        if not allow_ipv4:
            return None
        return s if all(0 <= int(p) <= 255 for p in s.split(".")) else None
    if "." not in s or ".." in s or "/" in s or ":" in s or "*" in s:
        return None
    labels = s.split(".")
    if len(labels) < 2 or labels[-1].isdigit():
        return None
    for lbl in labels:
        if not _DOMAIN_LABEL_RE.match(lbl):
            return None
    return s


def _parse_adblock_modifiers_safe(mod_str: str) -> bool:
    if not mod_str:
        return True
    return all(part.strip().lower() in _SAFE_ADBLOCK_MODIFIERS for part in mod_str.split(","))


def parse_filter_text(text: str) -> tuple[set[str], set[str]]:
    blocked: set[str] = set()
    exceptions: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line[0] in ("!", "#", "[", ";", "/"):
            continue
        if "##" in line or "#@#" in line or "#?#" in line or "#$#" in line:
            continue
        if line.startswith("@@||"):
            body = line[4:]
            idx = body.find("^")
            if idx <= 0:
                continue
            rest = body[idx + 1 :].strip()
            if rest and (not rest.startswith("$") or not _parse_adblock_modifiers_safe(rest[1:])):
                continue
            dom = normalize_domain(body[:idx])
            if dom:
                exceptions.add(dom)
            continue
        if line.startswith("||"):
            body = line[2:]
            idx = body.find("^")
            if idx <= 0:
                continue
            rest = body[idx + 1 :].strip()
            if rest and (not rest.startswith("$") or not _parse_adblock_modifiers_safe(rest[1:])):
                continue
            dom = normalize_domain(body[:idx])
            if dom:
                blocked.add(dom)
            continue
        hpos = line.find("#")
        if hpos != -1:
            line = line[:hpos].strip()
            if not line:
                continue
        if any(ch in line for ch in ("$", "/", "|", "*", "@", "?", "=", ",")):
            continue
        parts = line.split()
        if not parts:
            continue
        if parts[0] in _HOSTS_PREFIXES:
            for tok in parts[1:]:
                dom = normalize_domain(tok)
                if dom:
                    blocked.add(dom)
            continue
        if len(parts) == 1:
            dom = normalize_domain(parts[0])
            if dom:
                blocked.add(dom)
    return blocked, exceptions


def fetch_url_text(url: str, timeout: int = DEFAULT_TIMEOUT_SECONDS) -> str:
    if not url.startswith("https://"):
        raise ValueError(f"Only HTTPS URLs are permitted: {url}")
    if hasattr(urllib.request, "HTTPSHandler"):
        req = urllib.request.Request(
            url, headers={"User-Agent": USER_AGENT, "Accept": "text/plain, */*;q=0.8"}
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if getattr(resp, "status", 200) != 200:
                raise RuntimeError(f"HTTP {resp.status}")
            data = resp.read(MAX_DOWNLOAD_BYTES + 1)
            if len(data) > MAX_DOWNLOAD_BYTES:
                raise RuntimeError(f"Response exceeded {MAX_DOWNLOAD_BYTES} bytes")
            return data.decode("utf-8", errors="replace")
    curl_bin = shutil.which("curl") or shutil.which("curl.exe")
    if not curl_bin:
        raise RuntimeError("Neither Python ssl nor curl is available")
    proc = subprocess.run(
        [
            curl_bin, "-fsSL", "--max-time", str(timeout),
            "--connect-timeout", str(min(10, timeout)),
            "--max-filesize", str(MAX_DOWNLOAD_BYTES),
            "-A", USER_AGENT, "--", url,
        ],
        capture_output=True,
        timeout=timeout + 10,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"curl exit {proc.returncode}: {proc.stderr.decode('utf-8', 'replace')[:200]}")
    return proc.stdout.decode("utf-8", errors="replace")


@dataclass(frozen=True)
class SourceFetchResult:
    name: str
    url: str
    ok: bool
    blocked_count: int = 0
    exception_count: int = 0
    error: str = ""
    blocked: frozenset[str] = frozenset()
    exceptions: frozenset[str] = frozenset()


def fetch_source(
    name: str, urls: tuple[str, ...], timeout: int = DEFAULT_TIMEOUT_SECONDS, retries: int = 1
) -> SourceFetchResult:
    last_err = ""
    for url in urls:
        for attempt in range(retries + 1):
            try:
                text = fetch_url_text(url, timeout=timeout)
                b_set, e_set = parse_filter_text(text)
                if not b_set and not e_set:
                    raise RuntimeError("Parsed 0 domains")
                return SourceFetchResult(
                    name=name, url=url, ok=True,
                    blocked_count=len(b_set), exception_count=len(e_set),
                    blocked=frozenset(b_set), exceptions=frozenset(e_set),
                )
            except Exception as exc:
                last_err = f"{url} (attempt {attempt + 1}): {exc}"
                if attempt < retries:
                    time.sleep(0.75)
    return SourceFetchResult(name=name, url=urls[0], ok=False, error=last_err)


def fetch_all_online_sources(timeout: int = DEFAULT_TIMEOUT_SECONDS) -> list[SourceFetchResult]:
    results: list[SourceFetchResult] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(5, len(ONLINE_SOURCES))) as pool:
        futs = [pool.submit(fetch_source, name, urls, timeout) for name, urls in ONLINE_SOURCES]
        for fut in concurrent.futures.as_completed(futs):
            results.append(fut.result())
    order = {name: i for i, (name, _) in enumerate(ONLINE_SOURCES)}
    results.sort(key=lambda r: order.get(r.name, 999))
    return results


@dataclass(frozen=True)
class BuildArtifacts:
    domain_hashes: tuple[int, ...]
    allow_hashes: tuple[int, ...]
    sni_bypass_hashes: tuple[int, ...]
    url_rules: tuple[tuple[int, str, str], ...]
    cosmetic_css: bytes
    scriptlet_js: bytes
    m3u8_rules: tuple[str, ...]
    source_results: tuple[SourceFetchResult, ...]


def _is_under_protected_subtree(domain: str, suffixes: tuple[str, ...]) -> bool:
    return any(domain == suf or domain.endswith("." + suf) for suf in suffixes)


def merge_filter_sets(source_results: Iterable[SourceFetchResult]) -> BuildArtifacts:
    online_blocked: set[str] = set()
    online_exceptions: set[str] = set()
    src_tuple = tuple(source_results)
    for res in src_tuple:
        if res.ok:
            online_blocked.update(res.blocked)
            online_exceptions.update(res.exceptions)

    builtin_blocked = {d for x in BUILTIN_BLOCKED_DOMAINS if (d := normalize_domain(x))}
    untouchable_allow = {d for x in UNTOUCHABLE_ALLOW_DOMAINS if (d := normalize_domain(x, allow_ipv4=True))}
    sni_bypass = {d for x in SNI_BYPASS_DOMAINS if (d := normalize_domain(x, allow_ipv4=True))}

    blocked = (online_blocked - online_exceptions) | builtin_blocked
    blocked -= untouchable_allow
    blocked -= sni_bypass
    blocked = {d for d in blocked if not _is_under_protected_subtree(d, PROTECTED_SUBTREE_SUFFIXES)}
    allow = (online_exceptions - blocked) | untouchable_allow

    domain_hashes = tuple(sorted({fnv1a_domain_hash(d) for d in blocked}))
    allow_hashes = tuple(sorted({fnv1a_domain_hash(d) for d in allow}))
    sni_bypass_hashes = tuple(sorted({fnv1a_domain_hash(d) for d in sni_bypass}))

    seen_url: set[tuple[int, str, str]] = set()
    norm_urls: list[tuple[int, str, str]] = []
    for flags, host, path in URL_RULES:
        rec = (int(flags) & 0xFFFF, host.strip().lower(), path.strip().lower())
        if rec not in seen_url:
            seen_url.add(rec)
            norm_urls.append(rec)

    seen_m3u8: set[str] = set()
    norm_m3u8: list[str] = []
    for pat in M3U8_AD_PATTERNS:
        p = pat.strip().lower()
        if p and p not in seen_m3u8:
            seen_m3u8.add(p)
            norm_m3u8.append(p)

    return BuildArtifacts(
        domain_hashes=domain_hashes,
        allow_hashes=allow_hashes,
        sni_bypass_hashes=sni_bypass_hashes,
        url_rules=tuple(norm_urls),
        cosmetic_css=COSMETIC_CSS.encode("utf-8"),
        scriptlet_js=SCRIPTLET_JS.encode("utf-8"),
        m3u8_rules=tuple(norm_m3u8),
        source_results=src_tuple,
    )


def _pad_to_8(buf: bytearray) -> None:
    rem = (NSFL_HEADER_SIZE + len(buf)) % 8
    if rem:
        buf.extend(b"\x00" * (8 - rem))


def pack_nsfl_body(artifacts: BuildArtifacts) -> tuple[bytes, dict[str, int]]:
    body = bytearray()

    def cur_off() -> int:
        return NSFL_HEADER_SIZE + len(body)

    _pad_to_8(body)
    domain_off = cur_off()
    if artifacts.domain_hashes:
        body.extend(struct.pack(f"<{len(artifacts.domain_hashes)}Q", *artifacts.domain_hashes))

    _pad_to_8(body)
    allow_off = cur_off()
    if artifacts.allow_hashes:
        body.extend(struct.pack(f"<{len(artifacts.allow_hashes)}Q", *artifacts.allow_hashes))

    _pad_to_8(body)
    sni_bypass_off = cur_off()
    if artifacts.sni_bypass_hashes:
        body.extend(struct.pack(f"<{len(artifacts.sni_bypass_hashes)}Q", *artifacts.sni_bypass_hashes))

    url_rule_off = cur_off()
    for flags, host, path in artifacts.url_rules:
        hb = host.encode("utf-8")
        pb = path.encode("utf-8")
        body.extend(URL_RULE_HEADER_STRUCT.pack(flags, len(hb), len(pb)))
        body.extend(hb)
        body.extend(pb)
    url_rule_len = cur_off() - url_rule_off

    css_off = cur_off()
    body.extend(artifacts.cosmetic_css)
    css_len = len(artifacts.cosmetic_css)

    js_off = cur_off()
    body.extend(artifacts.scriptlet_js)
    js_len = len(artifacts.scriptlet_js)

    m3u8_rule_off = cur_off()
    for pat in artifacts.m3u8_rules:
        pb = pat.encode("utf-8")
        body.extend(M3U8_LEN_STRUCT.pack(len(pb)))
        body.extend(pb)
    m3u8_rule_len = cur_off() - m3u8_rule_off

    body_bytes = bytes(body)
    return body_bytes, {
        "body_crc32": crc32_ieee(body_bytes),
        "domain_count": len(artifacts.domain_hashes),
        "domain_off": domain_off,
        "allow_count": len(artifacts.allow_hashes),
        "allow_off": allow_off,
        "sni_bypass_count": len(artifacts.sni_bypass_hashes),
        "sni_bypass_off": sni_bypass_off,
        "url_rule_count": len(artifacts.url_rules),
        "url_rule_off": url_rule_off,
        "url_rule_len": url_rule_len,
        "css_off": css_off,
        "css_len": css_len,
        "js_off": js_off,
        "js_len": js_len,
        "m3u8_rule_count": len(artifacts.m3u8_rules),
        "m3u8_rule_off": m3u8_rule_off,
        "m3u8_rule_len": m3u8_rule_len,
    }


def pack_nsfl_header(layout: dict[str, int], *, filter_rev: int, timestamp: int) -> bytes:
    return HEADER_STRUCT.pack(
        NSFL_MAGIC,
        NSFL_VERSION,
        int(timestamp),
        int(filter_rev),
        layout["body_crc32"],
        layout["domain_count"],
        layout["domain_off"],
        layout["allow_count"],
        layout["allow_off"],
        layout["sni_bypass_count"],
        layout["sni_bypass_off"],
        layout["url_rule_count"],
        layout["url_rule_off"],
        layout["url_rule_len"],
        layout["css_off"],
        layout["css_len"],
        layout["js_off"],
        layout["js_len"],
        layout["m3u8_rule_count"],
        layout["m3u8_rule_off"],
        layout["m3u8_rule_len"],
        0,
        0,
    )


def _bsearch(sorted_arr: tuple[int, ...], target: int) -> bool:
    idx = bisect.bisect_left(sorted_arr, target)
    return idx < len(sorted_arr) and sorted_arr[idx] == target


def verify_nsfl_strict(data: bytes, *, offline: bool = False) -> None:
    """Strict structural, cryptographic, policy, and forbidden-string verification."""
    if len(data) < NSFL_HEADER_SIZE:
        raise ValueError("NSFL truncated")
    vals = HEADER_STRUCT.unpack_from(data, 0)
    (
        magic, version, _ts, filter_rev, body_crc32,
        dom_n, dom_off, allow_n, allow_off, sni_n, sni_off,
        url_n, url_off, url_len, css_off, css_len, js_off, js_len,
        m3u8_n, m3u8_off, m3u8_len, res0, res1,
    ) = vals

    if magic != NSFL_MAGIC or version != NSFL_VERSION or filter_rev < 1 or res0 != 0 or res1 != 0:
        raise ValueError("Invalid NSFL header fields")
    if crc32_ieee(memoryview(data)[NSFL_HEADER_SIZE:]) != body_crc32:
        raise ValueError("NSFL CRC32 mismatch")

    def read_sorted_u64(off: int, count: int, name: str) -> tuple[int, ...]:
        if off % 8 != 0 or off < NSFL_HEADER_SIZE or off + count * 8 > len(data):
            raise ValueError(f"{name} offset/bounds invalid")
        arr = struct.unpack_from(f"<{count}Q", data, off) if count else ()
        for i in range(1, len(arr)):
            if arr[i - 1] >= arr[i]:
                raise ValueError(f"{name} unsorted/duplicate at {i}")
        return arr

    doms = read_sorted_u64(dom_off, dom_n, "domains")
    allows = read_sorted_u64(allow_off, allow_n, "allow")
    snis = read_sorted_u64(sni_off, sni_n, "sni_bypass")

    min_domains = 100 if offline else 100_000
    if dom_n < min_domains:
        raise ValueError(f"Suspiciously low domain_count={dom_n} (< {min_domains})")
    if allow_n < len(UNTOUCHABLE_ALLOW_DOMAINS):
        raise ValueError(f"allow_count too small: {allow_n}")
    if sni_n < len(SNI_BYPASS_DOMAINS):
        raise ValueError(f"sni_bypass_count too small: {sni_n}")
    if url_n < 60 or css_len < 300 or js_len < 600 or m3u8_n < 60:
        raise ValueError("URL/CSS/JS/M3U8 section count/length below safety threshold")

    # Walk URL rules & M3U8 rules to guarantee exact length integrity
    pos = url_off
    end = url_off + url_len
    if url_off < NSFL_HEADER_SIZE or end > len(data):
        raise ValueError("url_rule bounds invalid")
    for _ in range(url_n):
        if pos + 6 > end:
            raise ValueError("Truncated UrlRuleHeader")
        _flags, hlen, plen = URL_RULE_HEADER_STRUCT.unpack_from(data, pos)
        pos += 6 + hlen + plen
    if pos != end:
        raise ValueError("url_rule trailing bytes")

    if css_off + css_len > len(data) or js_off + js_len > len(data):
        raise ValueError("CSS/JS bounds invalid")
    data[css_off : css_off + css_len].decode("utf-8")
    data[js_off : js_off + js_len].decode("utf-8")

    pos = m3u8_off
    end = m3u8_off + m3u8_len
    if m3u8_off < NSFL_HEADER_SIZE or end > len(data):
        raise ValueError("m3u8_rule bounds invalid")
    for _ in range(m3u8_n):
        if pos + 2 > end:
            raise ValueError("Truncated m3u8 length")
        (plen,) = M3U8_LEN_STRUCT.unpack_from(data, pos)
        pos += 2 + plen
    if pos != end:
        raise ValueError("m3u8_rule trailing bytes")

    # Policy checks: ad domains blocked, critical domains protected, banks in SNI bypass
    for ad_dom in ("doubleclick.net", "ad.xiaomi.com", "admicro.vn", "eclick.vn"):
        if not _bsearch(doms, fnv1a_domain_hash(ad_dom)):
            raise ValueError(f"Expected ad domain missing: {ad_dom}")
    for safe_dom in UNTOUCHABLE_ALLOW_DOMAINS:
        h = fnv1a_domain_hash(safe_dom)
        if _bsearch(doms, h):
            raise ValueError(f"Untouchable domain leaked into blocklist: {safe_dom}")
        if not _bsearch(allows, h):
            raise ValueError(f"Untouchable domain missing from allowlist: {safe_dom}")
    for bank in ("vietcombank.com.vn", "mbbank.com.vn", "momo.vn", "vneid.gov.vn", "github.com"):
        if not _bsearch(snis, fnv1a_domain_hash(bank)):
            raise ValueError(f"SNI bypass missing critical domain: {bank}")

    # Forbidden strings check (0/17)
    low = data.lower()
    for tok in _FORBIDDEN_AUDIT_TOKENS:
        if tok in low:
            raise ValueError("Forbidden token detected inside NSFL binary")


# ---------------------------------------------------------------------------
# Manifest, Release Upload & jsDelivr Purge Helpers
# ---------------------------------------------------------------------------

def validate_repo(repo: str) -> None:
    if not _REPO_RE.match(repo):
        raise ValueError(f"Invalid GitHub repository format: {repo!r}")


def validate_release_tag(tag: str) -> None:
    if not _RELEASE_TAG_RE.match(tag):
        raise ValueError(f"Invalid GitHub release tag: {tag!r}")


def validate_branch(branch: str) -> None:
    if not _BRANCH_RE.match(branch) or ".." in branch:
        raise ValueError(f"Invalid branch name: {branch!r}")


def write_bytes_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        with tmp.open("wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def load_manifest(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("manifest.json root must be a JSON object")
    return data


def save_manifest_atomic(path: Path, manifest: dict[str, Any]) -> None:
    text = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    write_bytes_atomic(path, text.encode("utf-8"))


def is_payload_unchanged(
    existing_filters: dict[str, Any] | None,
    body_bytes: bytes,
    layout: dict[str, int],
) -> bool:
    """Detect zero-diff filter builds without adding extra metadata fields to manifest.json."""
    if not isinstance(existing_filters, dict):
        return False
    old_sha = str(existing_filters.get("sha256", "")).strip().upper()
    old_ts = existing_filters.get("timestamp")
    old_rev = existing_filters.get("filter_rev")
    if not old_sha or not isinstance(old_ts, int) or not isinstance(old_rev, int) or old_rev < 1:
        return False
    probe_hdr = pack_nsfl_header(layout, filter_rev=old_rev, timestamp=old_ts)
    probe_sha = hashlib.sha256(probe_hdr + body_bytes).hexdigest().upper()
    return probe_sha == old_sha


def apply_filters_to_manifest(
    manifest: dict[str, Any],
    *,
    info: dict[str, Any],
    repo: str,
    release_tag: str,
) -> None:
    """Update ONLY manifest['netshield']['filters'], preserving default_mode & daemon."""
    ns = manifest.get("netshield")
    if not isinstance(ns, dict):
        ns = {"default_mode": 2}
        manifest["netshield"] = ns
    elif "default_mode" not in ns:
        ns["default_mode"] = 2

    ns["filters"] = {
        "url": f"https://github.com/{repo}/releases/download/{release_tag}/{NSFL_ASSET_NAME}",
        "sha256": info["sha256"],
        "filter_rev": info["filter_rev"],
        "size": info["size"],
        "timestamp": info["timestamp"],
        "domain_count": info["domain_count"],
        "allow_count": info["allow_count"],
        "sni_bypass_count": info["sni_bypass_count"],
        "url_rule_count": info["url_rule_count"],
        "m3u8_rule_count": info["m3u8_rule_count"],
    }


def upload_release_asset(asset_path: Path, *, repo: str, release_tag: str) -> None:
    gh_bin = shutil.which("gh")
    if not gh_bin:
        raise RuntimeError("gh CLI not found in PATH")
    cmd = [
        gh_bin, "release", "upload", release_tag, str(asset_path),
        "--repo", repo, "--clobber",
    ]
    proc = subprocess.run(
        cmd, capture_output=True, text=True, timeout=GH_UPLOAD_TIMEOUT_SECONDS, check=False
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"gh release upload failed (rc={proc.returncode}): {(proc.stderr or proc.stdout).strip()}"
        )
    print(f"[RELEASE] Uploaded {asset_path.name} to {repo}@{release_tag}")


def purge_jsdelivr_manifest(*, repo: str, branch: str = DEFAULT_BRANCH) -> None:
    validate_repo(repo)
    validate_branch(branch)
    purge_url = f"https://purge.jsdelivr.net/gh/{repo}@{branch}/manifest.json"
    try:
        resp_text = fetch_url_text(purge_url, timeout=15)
        print(f"[CDN] Purged {purge_url}: {resp_text.strip()[:160]}")
    except Exception as exc:
        print(f"[WARN] jsDelivr purge best-effort warning ({purge_url}): {exc}", file=sys.stderr)


def build_and_verify_nsfl(
    out_path: Path,
    *,
    filter_rev: int,
    offline: bool = False,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    timestamp: int | None = None,
) -> dict[str, Any]:
    src_results = [] if offline else fetch_all_online_sources(timeout=timeout)
    if not offline:
        ok_count = sum(1 for r in src_results if r.ok)
        if ok_count < MIN_ONLINE_SOURCES:
            raise RuntimeError(
                f"Only {ok_count}/{len(src_results)} online sources succeeded (min {MIN_ONLINE_SOURCES})"
            )
    artifacts = merge_filter_sets(src_results)
    body_bytes, layout = pack_nsfl_body(artifacts)
    ts = int(time.time()) if timestamp is None else int(timestamp)
    blob = pack_nsfl_header(layout, filter_rev=filter_rev, timestamp=ts) + body_bytes
    verify_nsfl_strict(blob, offline=offline)
    write_bytes_atomic(out_path, blob)
    return {
        "path": str(out_path),
        "size": len(blob),
        "sha256": hashlib.sha256(blob).hexdigest().upper(),
        "filter_rev": filter_rev,
        "timestamp": ts,
        "body_crc32": layout["body_crc32"],
        "domain_count": layout["domain_count"],
        "allow_count": layout["allow_count"],
        "sni_bypass_count": layout["sni_bypass_count"],
        "url_rule_count": layout["url_rule_count"],
        "m3u8_rule_count": layout["m3u8_rule_count"],
    }


def write_step_summary(markdown: str) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    with Path(summary_path).open("a", encoding="utf-8", newline="\n") as f:
        f.write(markdown)
        f.write("\n")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build, verify, and sync NetShield Filter List (netshield_filters.nsfl)."
    )
    parser.add_argument("--manifest", default="manifest.json", help="Path to manifest.json")
    parser.add_argument("--out", default="", help="Optional output path for netshield_filters.nsfl")
    parser.add_argument("--dry-run", action="store_true", help="Build & verify only; do not upload or modify manifest.json")
    parser.add_argument("--upload-release", action="store_true", help="Upload netshield_filters.nsfl to GitHub Release & update manifest.json")
    parser.add_argument("--release-tag", default=DEFAULT_RELEASE_TAG, help=f"GitHub Release tag (default: {DEFAULT_RELEASE_TAG})")
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY") or DEFAULT_REPO, help="GitHub owner/repo")
    parser.add_argument("--branch", default=os.environ.get("GITHUB_REF_NAME") or DEFAULT_BRANCH, help="Branch for jsDelivr purge")
    parser.add_argument("--force", action="store_true", help="Force revision bump and upload even if payload is unchanged")
    parser.add_argument("--offline", action="store_true", help="Offline build using built-in seed lists only")
    parser.add_argument("--purge-jsdelivr", action="store_true", help="Purge jsDelivr manifest.json cache after update")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECONDS, help="Per-source HTTP timeout seconds")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        validate_repo(args.repo)
        validate_release_tag(args.release_tag)
        validate_branch(args.branch)
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    manifest_path = Path(args.manifest).resolve()
    if not manifest_path.is_file():
        print(f"[ERROR] manifest not found: {manifest_path}", file=sys.stderr)
        return 2

    manifest = load_manifest(manifest_path)
    existing_ns = manifest.get("netshield") if isinstance(manifest.get("netshield"), dict) else {}
    existing_filters = existing_ns.get("filters") if isinstance(existing_ns.get("filters"), dict) else {}
    old_rev = int(existing_filters.get("filter_rev", 0) or 0)

    # 1. Fetch online lists & pack payload
    if args.offline:
        src_results: list[SourceFetchResult] = []
    else:
        src_results = fetch_all_online_sources(timeout=args.timeout)
        ok_count = sum(1 for r in src_results if r.ok)
        for r in src_results:
            if r.ok:
                print(f"[SRC OK]   {r.name:14s} blocked={r.blocked_count:7d} exc={r.exception_count:5d} ({r.url})")
            else:
                print(f"[SRC WARN] {r.name:14s} failed: {r.error}", file=sys.stderr)
        if ok_count < MIN_ONLINE_SOURCES:
            print(f"[ERROR] Only {ok_count}/{len(src_results)} online sources succeeded", file=sys.stderr)
            return 1

    artifacts = merge_filter_sets(src_results)
    body_bytes, layout = pack_nsfl_body(artifacts)

    # 2. Check if filter content changed vs manifest.json
    if not args.force and is_payload_unchanged(existing_filters, body_bytes, layout):
        old_sha = str(existing_filters.get("sha256", ""))
        print(
            f"[UNCHANGED] NetShield filters identical to manifest.json "
            f"(rev={old_rev}, sha256={old_sha[:16]}, domains={layout['domain_count']})"
        )
        write_step_summary(
            f"## NetShield Filter Sync — **UNCHANGED** (`rev={old_rev}`, `{layout['domain_count']}` domains, `{old_sha[:16]}`)\n"
        )
        return 0

    new_rev = max(1, old_rev + 1)
    new_ts = int(time.time())
    blob = pack_nsfl_header(layout, filter_rev=new_rev, timestamp=new_ts) + body_bytes

    # 3. Strict verification before writing/uploading
    try:
        verify_nsfl_strict(blob, offline=args.offline)
    except Exception as exc:
        print(f"[ERROR] NSFL strict verification failed: {exc}", file=sys.stderr)
        return 1

    sha256_hex = hashlib.sha256(blob).hexdigest().upper()
    info = {
        "size": len(blob),
        "sha256": sha256_hex,
        "filter_rev": new_rev,
        "timestamp": new_ts,
        "body_crc32": layout["body_crc32"],
        "domain_count": layout["domain_count"],
        "allow_count": layout["allow_count"],
        "sni_bypass_count": layout["sni_bypass_count"],
        "url_rule_count": layout["url_rule_count"],
        "m3u8_rule_count": layout["m3u8_rule_count"],
    }

    temp_dir: Path | None = None
    try:
        if args.out:
            out_path = Path(args.out).resolve()
        else:
            temp_dir = Path(tempfile.mkdtemp(prefix="sync_adblock_filters_"))
            out_path = temp_dir / NSFL_ASSET_NAME

        write_bytes_atomic(out_path, blob)
        status_label = "DRY-RUN" if args.dry_run else "VERIFIED"

        if args.upload_release and not args.dry_run:
            upload_release_asset(out_path, repo=args.repo, release_tag=args.release_tag)
            apply_filters_to_manifest(
                manifest, info=info, repo=args.repo, release_tag=args.release_tag
            )
            save_manifest_atomic(manifest_path, manifest)
            print(f"[MANIFEST] Updated netshield.filters -> rev={new_rev} sha256={sha256_hex[:16]}")
            status_label = "UPDATED"
            if args.purge_jsdelivr:
                purge_jsdelivr_manifest(repo=args.repo, branch=args.branch)

        md = "\n".join([
            f"## NetShield Filter Sync — **{status_label}** (`{args.repo}` @ `{args.release_tag}`)",
            "",
            "| Field | Value |",
            "|---|---|",
            f"| `filter_rev` | `{new_rev}` (prev `{old_rev}`) |",
            f"| `size` | `{len(blob):,}` bytes |",
            f"| `sha256` | `{sha256_hex}` |",
            f"| `body_crc32` | `{layout['body_crc32']:#010x}` |",
            f"| `domain_count` | `{layout['domain_count']:,}` |",
            f"| `allow_count` | `{layout['allow_count']:,}` |",
            f"| `sni_bypass_count` | `{layout['sni_bypass_count']:,}` |",
            f"| `url_rule_count` | `{layout['url_rule_count']:,}` |",
            f"| `m3u8_rule_count` | `{layout['m3u8_rule_count']:,}` |",
            "",
        ])
        print("\n" + md)
        write_step_summary(md)
        return 0
    finally:
        if temp_dir is not None:
            shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())

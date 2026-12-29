#!/usr/bin/env python3
"""Build, verify, and synchronize NetShield Filter Lists (NSFL v1 + compact NSFL v2).

Standalone Python 3.10+ standard-library script designed to run directly on GitHub Actions
inside `tnyfishy/songyuan-cn-provision` (zero pip dependencies, zero external repo files).

Workflow:
  1. Concurrently fetches & merges 5 upstream DNS/adblock filter lists (AdGuard DNS,
     HaGeZi Multi Normal, Peter Lowe, ABPVN, StevenBlack) with built-in mobile/Xiaomi/VN
     ad domains, comprehensive zero-omission allowlist + SNI bypass, URL path rules,
     cosmetic CSS, 8-layer anti-gambling scriptlet JS, and M3U8 SSAI ad patterns.
  2. Packs BOTH NSFL v1 (netshield_filters.nsfl, REV20 compat) and compact NSFL v2
     (netshield_filters_v2.nsfl, LZMA1 + 40-bit delta-varint, ~1.24 MiB, REV21.1+).
  3. Checks whether payload changed relative to manifest.json -> netshield.filters / filters_v2.
  4. Runs strict self-verification (v1 & v2 structure, CRC32, sorting, ad blocking,
     critical allowlist, SNI bypass, URL/CSS/JS/M3U8 integrity, and 0/17 forbidden-string audit).
  5. When changed (or --force) and --upload-release is set (not --dry-run):
       - Increments filter_rev
       - Uploads BOTH assets to GitHub Release tag (`gh release upload --clobber`)
       - Atomically updates ONLY `manifest.json -> netshield.{filters,filters_v2}`
       - Optionally purges jsDelivr cache for manifest.json.
"""

from __future__ import annotations

import argparse
import bisect
import concurrent.futures
import hashlib
import json
import lzma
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
# Repository & NSFL v1 / v2 Format Constants
# ---------------------------------------------------------------------------

DEFAULT_REPO = "tnyfishy/songyuan-cn-provision"
DEFAULT_RELEASE_TAG = "v1"
DEFAULT_BRANCH = "main"
NSFL_ASSET_NAME = "netshield_filters.nsfl"
NSFL_V2_ASSET_NAME = "netshield_filters_v2.nsfl"

NSFL_MAGIC = b"NSFL"
NSFL_VERSION = 1
NSFL_VERSION_V2 = 2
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

NSFL_V2_LZMA_FILTER = {
    "id": lzma.FILTER_LZMA1,
    "dict_size": 1 << 22,
    "lc": 3,
    "lp": 0,
    "pb": 2,
    "mode": lzma.MODE_NORMAL,
    "nice_len": 273,
    "mf": lzma.MF_BT4,
    "depth": 512,
}
NSFL_V2_LZMA_PROPS = (NSFL_V2_LZMA_FILTER["pb"] * 5 + NSFL_V2_LZMA_FILTER["lp"]) * 9 + NSFL_V2_LZMA_FILTER["lc"]

USER_AGENT = "NetShieldFilterSync/2.0 (+https://github.com/tnyfishy/songyuan-cn-provision)"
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
# Online Sources & Built-in Curated Lists (lockstep with tools/build_nsfl.py)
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
    (
        "hagezi_gambling",
        (
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/gambling.mini-onlydomains.txt",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/gambling.mini-onlydomains.txt",
        ),
    ),
    (
        "hagezi_tif_mini",
        (
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/tif.mini-onlydomains.txt",
        ),
    ),
    (
        "phishing_army",
        (
            "https://phishing.army/download/phishing_army_blocklist_extended.txt",
        ),
    ),
    (
        "openphish",
        (
            "https://openphish.com/feed.txt",
        ),
    ),
)

PHISHING_SOURCE_NAMES: frozenset[str] = frozenset({
    "hagezi_tif_mini",
    "phishing_army",
    "openphish",
})

PHISH_SHARED_PLATFORM_ROOTS: frozenset[str] = frozenset({
    "pages.dev", "workers.dev", "trycloudflare.com", "framer.website", "framer.app",
    "github.io", "gitlab.io", "vercel.app", "netlify.app", "web.app", "firebaseapp.com",
    "appspot.com", "herokuapp.com", "render.com", "onrender.com", "railway.app",
    "azurewebsites.net", "cloudfront.net", "amazonaws.com", "s3.amazonaws.com",
    "storage.googleapis.com", "sites.google.com", "docs.google.com", "drive.google.com",
    "forms.gle", "blogspot.com", "wordpress.com", "weebly.com", "wixsite.com",
    "notion.site", "notion.so", "canva.site", "canva.com", "typeform.com",
    "linktr.ee", "bit.ly", "tinyurl.com", "t.me", "discord.gg", "dropbox.com",
    "onedrive.live.com", "sharepoint.com", "box.com", "mediafire.com", "mega.nz",
    "ngrok-free.app", "ngrok.io", "glitch.me", "replit.dev", "replit.app",
    "surge.sh", "duckdns.org", "ddns.net", "no-ip.org", "000webhostapp.com",
})

BUILTIN_PHISHING_DOMAINS: tuple[str, ...] = (
    "phishing-test.netshield.invalid",
    "vneid-capnhat-test.netshield.invalid",
)

BUILTIN_BLOCKED_DOMAINS: tuple[str, ...] = (
    "doubleclick.net", "ad.doubleclick.net", "stats.g.doubleclick.net",
    "googleads.g.doubleclick.net", "pubads.g.doubleclick.net",
    "securepubads.g.doubleclick.net", "cm.g.doubleclick.net", "bid.g.doubleclick.net",
    "googlesyndication.com", "pagead2.googlesyndication.com",
    "tpc.googlesyndication.com", "ade.googlesyndication.com",
    "googleadservices.com", "adservice.google.com", "adservice.google.com.vn",
    "ads.youtube.com", "admob.com", "app-measurement.com",
    "imasdk.googleapis.com", "firebase-settings.crashlytics.com",
    "crashlyticsreports-pa.googleapis.com",
    "applovin.com", "applvn.com", "d.applovin.com", "ms.applovin.com",
    "rt.applovin.com", "prod-a.applovin.com",
    "unityads.unity3d.com", "adserver.unityads.unity3d.com",
    "config.unityads.unity3d.com", "auction.unityads.unity3d.com",
    "webview.unityads.unity3d.com",
    "pangolin-sdk-toutiao.com", "pangolin-sdk-toutiao-b.com",
    "api-access.pangolin-sdk-toutiao.com", "pangle-global.com",
    "sf16-fe-tos-sg.i18n-pglstatp.com",
    "ads.tiktok.com", "analytics.tiktok.com", "ads-sg.tiktok.com",
    "log-va.tiktokv.com", "mon-va.tiktokv.com",
    "an.facebook.com", "ads.facebook.com", "ad.facebook.com", "pixel.facebook.com",
    "vungle.com", "ads.api.vungle.com", "events.api.vungle.com",
    "ironsrc.com", "init.supersonicads.com", "outcome-ssp.supersonicads.com",
    "chartboost.com", "live.chartboost.com",
    "mbridge.com", "rayjump.com", "net.rayjump.com",
    "inmobi.com", "ads.inmobi.com", "mopub.com", "ads.mopub.com",
    "startappservice.com", "startappexchange.com",
    "tapjoy.com", "tapjoyads.com", "fyber.com", "inner-active.mobi",
    "liftoff.io", "moloco.com", "adcolony.com", "ads30.adcolony.com",
    "smaato.net", "app.adjust.com", "adj.st",
    "app.appsflyer.com", "launches.appsflyer.com", "events.appsflyer.com",
    "t.appsflyer.com", "conversions.appsflyer.com", "api2.branch.io",
    "ads.pubmatic.com", "adnxs.com", "ib.adnxs.com",
    "criteo.com", "criteo.net", "bidswitch.net", "rubiconproject.com",
    "openx.net", "casalemedia.com", "smartadserver.com",
    "amazon-adsystem.com", "aax.amazon-adsystem.com",
    "flurry.com", "data.flurry.com", "yandexadexchange.net", "mc.yandex.ru",
    "ad.xiaomi.com", "api.ad.xiaomi.com", "new.api.ad.xiaomi.com",
    "globalapi.ad.xiaomi.com", "sdkconfig.ad.xiaomi.com",
    "sdkconfig.ad.intl.xiaomi.com", "zeus.ad.xiaomi.com",
    "zeus.ad.intl.xiaomi.com", "ssp.ad.xiaomi.com", "e.ad.xiaomi.com",
    "test.ad.xiaomi.com", "ad1.xiaomi.com", "ad.mi.com", "a.stat.xiaomi.com",
    "tracking.miui.com", "tracking.intl.miui.com", "tracking.rus.miui.com",
    "fcanr.tracking.miui.com", "data.mistat.xiaomi.com",
    "data.mistat.intl.xiaomi.com", "data.mistat.india.xiaomi.com",
    "data.mistat.rus.xiaomi.com", "mistat.xiaomi.com", "mistat.intl.xiaomi.com",
    "abtest.mistat.xiaomi.com", "abtest.mistat.intl.xiaomi.com",
    "adv.sec.miui.com", "adv.sec.intl.miui.com", "mazu.sec.miui.com",
    "logupdate.avlyun.sec.miui.com", "sa.api.intl.miui.com",
    "calopenupdate.comm.miui.com",
    "popads.net", "c1.popads.net", "c2.popads.net",
    "popcash.net", "cdn.popcash.net",
    "exoclick.com", "a.exoclick.com", "syndication.exoclick.com",
    "exosrv.com", "realsrv.com", "magsrv.com", "tsyndicate.com", "adtng.com",
    "juicyads.com", "trafficjunky.net", "trafficfactory.biz",
    "mgid.com", "jsc.mgid.com", "servicer.mgid.com",
    "taboola.com", "cdn.taboola.com", "trc.taboola.com",
    "outbrain.com", "widgets.outbrain.com", "revcontent.com",
    "propellerads.com", "adsterra.com", "effectivegatecpm.com",
    "highperformanceformat.com", "hilltopads.net",
    "adcash.com", "acscdn.com", "admaven.com", "monetag.com", "galaksion.com",
    "clickadu.com", "clickaine.com", "onclickalgo.com", "onclickmax.com",
    "adsco.re", "bidvertiser.com", "pushground.com", "richpush.co",
    "evadav.com", "notix.io", "pushame.com", "izooto.com",
    "a-ads.com", "coinzilla.com",
    "ants.vn", "anthill.vn", "e-vcdn.anthill.vn",
    "admicro.vn", "media1.admicro.vn", "static.admicro.vn",
    "logging.admicro.vn", "lg1.logging.admicro.vn",
    "admicro1.vcmedia.vn", "admicro2.vcmedia.vn", "admicro3.vcmedia.vn",
    "admicro4.vcmedia.vn", "admicro5.vcmedia.vn", "admicro6.vcmedia.vn",
    "eclick.vn", "s.eclick.vn", "e.eclick.vn",
    "ambientdigital.com.vn", "ambientdigitalgroup.com",
    "urekamedia.vn", "novanet.vn", "static.novanet.vn",
    "adx.vn", "adtimaserver.vn", "adtima.vn", "ad.zing.vn",
    "adnetwork.vn", "polyad.net", "blueseed.tv", "yomedia.vn",
    "adbro.me", "adflex.vn", "adpia.vn", "clk.adpia.vn",
    "masoffer.com", "qc.coccoc.com", "ads.coccoc.com",
    "quangcao.24h.com.vn", "ad-hn.24hstatic.com", "ad-hcm.24hstatic.com",
    "stc.za.zaloapp.com",
    "kubet.com", "kubet.net", "kubet.vip",
    "8xbet.com", "8xbet.net", "8xbet.vip",
    "may88.com", "may88.vip", "may88.bet",
    "debet.com", "debet.vip", "debet.win",
    "go88.com", "go88.vin", "go88.club",
    "sunwin.com", "sunwin.club", "sunwin.win",
    "hitclub.com", "hitclub.win", "hitclub.club",
    "rikvip.com", "rikvip.win",
    "b52club.com", "b52club.win",
    "jun88.com", "jun88.vip",
    "hi88.com", "hi88.vip",
    "shbet.com", "shbet.vip",
    "f8bet.com", "f8bet.vip",
    "new88.com", "new88.vip",
    "789bet.com", "789bet.vip",
    "okvip.com", "okvip.vip",
    "fb88.com", "fun88.com", "w88.com", "1xbet.com", "bk8.com", "sv388.com",
    "thabet.com", "mb66.com", "88clb.com", "zowin.com", "ta88.com", "da88.com",
    "qh88.com", "s666.com", "sodo66.com", "fcb8.com", "vn88.com", "11bet.com",
    "dabet.com", "sin88.com", "uk88.com", "red88.com", "zbet.com", "five88.com",
    "mibet.com", "sv88.com", "nbet.com", "fabet.com", "oxbet.com", "bong88.com",
    "sbobet.com", "loto188.com", "betvisa.com", "v9bet.com", "lucky88.com",
    "bet88.com", "k8bet.com", "kuwin.com", "77win.com", "33win.com", "23win.com",
    "king88.com", "tx88.com", "uu88.com", "ww88.com", "gk88.com", "cm88.com", "mm88.com", "mm88.vip",
    "rr88.com", "qq88.com", "u888.com", "abc8.com", "lode88.com", "haywin.com",
    "fo88.com", "vic88.com", "rik88.com", "88bet.com",
    "magsrv.com", "realsrv.com", "pemsrv.com", "exdynsrv.com", "tsyndicate.com",
    "adspyglass.com", "clksite.com", "hilltopads.net", "hilltopads.com",
    "clickadu.com", "clickaine.com", "acscdn.com", "onclickalgo.com",
    "monetag.com", "galaksion.com", "evadav.com", "admaven.com",
    "mfuazkgtirid.de", "marvelous-respond.com", "bucklechemistdensity.com",
    "agileskincareunrented.com", "canceltrustingunderuse.com",
    "acquiredeceasedundress.com", "avalanchetremorunfilled.com", "acquirecardedsullen.com",
    "applovin.com", "applvn.com", "unityads.unity3d.com", "vungle.com",
    "pangolin-sdk-toutiao.com", "pangolin-sdk-toutiao-b.com", "pangle-global.com", "pglstatp-toutiao.com",
    "mintegral.com", "mbridge.com", "rayjump.com", "ironsrc.com", "supersonicads.com",
    "chartboost.com", "inmobi.com", "inmobicdn.net", "startappservice.com", "startappexchange.com",
    "adcolony.com", "tapjoy.com", "tapjoyads.com", "fyber.com", "inner-active.mobi",
    "liftoff.io", "smaato.net", "pubmatic.com", "rubiconproject.com", "openx.net",
    "casalemedia.com", "an.facebook.com", "mopub.com", "appodeal.com", "yandexadexchange.net",
    # VN football/movie gambling ad-injector CDNs (DNS-level instant block)
    "sportliveapiz.com", "ads.api-score.com",
)

PROTECTED_SUBTREE_SUFFIXES: tuple[str, ...] = (
    "vietcombank.com.vn", "techcombank.com.vn", "techcombank.com",
    "mbbank.com.vn", "bidv.com.vn", "vietinbank.vn",
    "acb.com.vn", "acb.vn", "tpb.vn", "vpbank.com.vn", "sacombank.com.vn",
    "vib.com.vn", "hdbank.com.vn", "shb.com.vn", "msb.com.vn", "ocb.com.vn",
    "agribank.com.vn", "eximbank.com.vn", "seabank.com.vn", "lpbank.com.vn",
    "abbank.vn", "namabank.com.vn", "bacabank.com.vn", "kienlongbank.com",
    "bvbank.net.vn", "ncb-bank.vn", "pvcombank.com.vn", "scb.com.vn",
    "vietbank.com.vn", "saigonbank.com.vn", "pgbank.com.vn", "baovietbank.vn",
    "vietabank.com.vn", "cbbank.vn", "oceanbank.vn", "gpbank.com.vn", "vikki.vn",
    "shinhan.com.vn", "hsbc.com.vn", "standardchartered.com.vn",
    "uob.com.vn", "woori.com.vn", "publicbank.com.vn", "indovinabank.com.vn",
    "vrbank.com.vn", "hongleong.com.vn", "cimbbank.com.vn", "citibank.com.vn",
    "dbs.com", "anz.com",
    "cake.vn", "timo.vn", "tnex.com.vn", "liobank.vn", "kbank.vn",
    "momo.vn", "mservice.com.vn", "zalopay.vn", "vnpay.vn", "vnpayment.vn",
    "shopeepay.vn", "airpay.vn", "viettelmoney.vn", "viettelpay.vn",
    "vnptpay.vn", "vnptmoney.vn", "mobifonemoney.vn", "foxpay.vn", "9pay.vn",
    "appotapay.com", "baokim.vn", "senpay.vn", "vtcpay.vn", "payme.vn",
    "kredivo.vn", "homecredit.vn", "fecredit.com.vn", "fundiin.vn",
    "napas.com.vn", "paypal.com", "paypalobjects.com", "stripe.com",
    "visa.com", "mastercard.com", "jcb.co.jp", "americanexpress.com",
    "onepay.vn", "payoo.vn", "alepay.vn", "nganluong.vn", "wise.com", "payoneer.com",
    "ssi.com.vn", "vndirect.com.vn", "tcbs.com.vn", "vps.com.vn",
    "hsc.com.vn", "mbs.com.vn", "vcbs.com.vn", "fpts.com.vn", "acbs.com.vn",
    "dnse.com.vn", "entrade.com.vn", "pinetree.vn", "kbsv.com.vn", "masvn.com",
    "yuanta.com.vn", "bsc.com.vn", "bvsc.com.vn", "finhay.com.vn", "tikop.vn", "infina.vn",
    "binance.com", "okx.com", "bybit.com", "coinbase.com", "kraken.com", "kucoin.com", "bitget.com",
    "gov.vn", "edu.vn", "chinhphu.vn",
    "evn.com.vn", "evnhanoi.vn", "evnhcmc.vn", "evnspc.vn", "evnnpc.vn", "evncpc.vn",
    "epass-vdtc.com.vn", "vetc.com.vn",
    "viettel.vn", "vietteltelecom.vn", "vnpt.com.vn", "vinaphone.com.vn",
    "mobifone.vn", "vietnamobile.com.vn", "wintel.vn", "fpt.vn",
    "vietnamairlines.com", "vietjetair.com", "bambooairways.com", "vietravelairlines.com",
    "dsvn.vn", "vexere.com", "ghn.vn", "giaohangtietkiem.vn", "ghtk.vn",
    "viettelpost.com.vn", "vnpost.vn", "jtexpress.vn", "spx.vn", "ahamove.com", "lalamove.com",
    "shopee.vn", "susercontent.com", "shopeemobile.com",
    "lazada.vn", "lazcdn.com", "tiki.vn", "tikicdn.com", "sendo.vn",
    "thegioididong.com", "dienmayxanh.com", "bachhoaxanh.com",
    "fptshop.com.vn", "cellphones.com.vn", "hasaki.vn",
    "nhathuoclongchau.com.vn", "pharmacity.vn",
    "grab.com", "be.com.vn", "xanhsm.com", "gojek.com",
    "traveloka.com", "agoda.com", "booking.com", "airbnb.com", "klook.com",
    "cgv.vn", "lottecinemavn.com", "galaxycine.vn",
    "recaptcha.net", "hcaptcha.com", "challenges.cloudflare.com", "turnstile.cloudflare.com",
    "zalo.me", "zdn.vn", "zadn.vn", "telegram.org", "t.me",
    "whatsapp.com", "whatsapp.net", "signal.org", "viber.com",
    "discord.com", "discordapp.com", "slack.com", "zoom.us",
    "github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org",
    "openai.com", "chatgpt.com", "claude.ai", "anthropic.com", "perplexity.ai",
    "1password.com", "bitwarden.com", "dashlane.com", "okta.com", "auth0.com", "duosecurity.com",
    "microsoftonline.com", "office.com", "office365.com", "sharepoint.com", "onedrive.com",
    "dropbox.com", "notion.so", "figma.com", "canva.com",
    "wikipedia.org", "wikimedia.org", "spotify.com", "netflix.com",
    "nflxvideo.net", "nflxso.net", "fptplay.vn", "vieon.vn", "tv360.vn",
    "vtvgo.vn", "kplus.vn", "galaxyplay.vn", "vnecdn.net",
    "vcb.com.vn", "tpbank.vn", "vpbank.com", "mbbank.com", "acb.com",
    "msb.com", "vib.com", "hdbank.com", "sacombank.com", "shb.com", "ocb.com",
    "mservice.io", "zalopay.com.vn", "vnpay.com.vn", "napas.vn", "payoo.com.vn",
    "epass.com.vn", "vneid.vn", "dichvucong.vn", "baohiemxahoi.vn",
    "shopee.com.vn", "tiki.com.vn", "lazada.com.vn", "sendo.com.vn",
    "grabtaxi.com", "grab.vn", "be.xyz", "shopeefood.vn", "foody.vn",
    "vietlott.vn", "sy-svc-node.workers.dev", "fishyrom.com",
    "vietcombank.com", "bidv.com", "vietinbank.com.vn", "agribank.com", "mb.com.vn",
    "seabank.com", "lpbank.vn", "hdsaison.com.vn", "mcredit.com.vn",
    "shinhanfinance.com.vn", "mafc.com.vn", "f88.vn",
    "baoviet.com.vn", "pvi.com.vn", "prudential.com.vn", "manulife.com.vn",
    "aia.com.vn", "dai-ichi-life.com.vn", "generali.vn", "sunlife.com.vn",
    "fwd.com.vn", "chubb.com", "pti.com.vn", "mic.vn", "bic.vn",
    "meinvoice.vn", "misa.vn", "amis.vn", "kiotviet.vn", "sapo.vn",
    "haravan.com", "pancake.vn", "nhanh.vn", "base.vn", "fast.com.vn",
    "bkav.com.vn", "ehoadon.vn", "sinvoice.viettel.vn", "vnpt-invoice.com.vn",
    "fireant.vn", "simplize.vn", "wichart.vn", "sjc.com.vn", "pnj.com.vn",
    "doji.vn", "btmc.vn", "vinfastauto.com", "vingroup.net", "vinhomes.vn",
    "vinmec.com", "vinpearl.com", "vinid.net", "onehousing.vn",
    "batdongsan.com.vn", "chotot.com", "bonbanh.com",
    "topcv.vn", "vietnamworks.com", "itviec.com", "careerviet.vn", "jobsgo.vn",
    "medlatec.vn", "medpro.vn", "bookingcare.vn", "youmed.vn",
    "tamanhhospital.vn", "benhvien108.vn", "choray.vn", "nhidong.org.vn",
    "nhathuocankhang.com", "tiemchunglongchau.com.vn", "vnvc.vn",
    "hoanghamobile.com", "didongviet.vn", "phongvu.vn", "gearvn.com",
    "hacom.vn", "anphatpc.com.vn", "nguyenkim.com", "mediamart.vn", "pico.vn",
    "concung.com", "kidsplaza.vn", "bibomart.com.vn", "guardian.com.vn",
    "watsons.vn", "coolmate.me", "canifa.com", "uniqlo.com", "decathlon.vn",
    "aeon.com.vn", "winmart.vn", "coopmart.vn", "lotte.vn", "mmvietnam.com",
    "kingfoodmart.com", "highlandscoffee.com.vn", "phuclong.com.vn",
    "thecoffeehouse.com", "katinat.vn", "golden-gate.com.vn", "pizzahut.vn",
    "dominos.vn", "kfcvietnam.com.vn", "lotteria.vn", "jollibee.com.vn",
    "starbucks.vn", "ticketbox.vn", "bhdstar.vn", "cinestar.com.vn",
    "betacinemas.vn", "fshare.vn",
    # VN Digital Signature CAs, Consumer Finance, Additional Securities, Utilities, MVNOs, Mobility & Education
    "smartca.vnpt.vn", "vnpt-ca.vn", "mysign.viettel.vn", "viettel-ca.vn",
    "efyca.vn", "fpt-ca.vn", "easyca.vn", "fastca.vn", "newca.vn",
    "smartsign.com.vn", "cavn.vn", "cyberlotus.com",
    "fecredit.com.vn", "homecredit.vn", "lottefinance.vn", "kredivo.vn", "fundiin.vn",
    "vietcap.com.vn", "vcsc.com.vn", "fpts.com.vn", "bsc.com.vn", "kbsec.com.vn",
    "kisvn.vn", "yuanta.com.vn", "acbs.com.vn", "pinetree.vn", "entradex.vn",
    "finhay.com.vn", "infina.vn",
    "evnspc.vn", "evnnpc.com.vn", "evncpc.vn",
    "sawaco.com.vn", "hawacom.vn", "capnuocthuduc.vn", "capnuoccholon.com.vn",
    "capnuocbenthanh.com", "capnuocgiadinh.vn", "petrolimex.com.vn", "pvoil.com.vn",
    "itel.vn", "wintel.vn", "vnsky.vn", "myvnsky.vn", "mylocal.vn",
    "vietmap.vn", "vietmap.com.vn", "gsm.net.vn", "xanhsm.com", "vinfast.vn",
    "futabus.vn", "vexere.com", "ghtk.vn", "giaohangtietkiem.vn", "ghn.vn",
    "spx.vn", "jtexpress.vn", "ahamove.com", "lalamove.com",
    "vnedu.vn", "enetviet.com", "vio.edu.vn", "violympic.vn", "ioe.vn",
    "azota.vn", "olm.vn", "hocmai.vn", "tuyensinh247.com", "1office.vn",
    "nhathuoclongchau.com.vn", "pharmacity.vn", "ankhang.com", "cooponline.vn",
    "cgv.vn", "lottecinemavn.com", "galaxycine.vn", "oneu.vn", "urbox.vn", "gotit.vn",
    "mytv.com.vn", "fptplay.net", "vtvcab.vn", "danet.vn",
    "google.com.vn", "grok.com", "x.ai", "deepseek.com", "mistral.ai",
    "huggingface.co", "poe.com", "cursor.com", "vercel.com", "netlify.com",
    "railway.app", "render.com", "supabase.com", "digitalocean.com",
    "linode.com", "vultr.com", "hetzner.com", "ovh.com", "namecheap.com",
    "godaddy.com", "porkbun.com", "pavietnam.vn", "matbao.net", "tenten.vn",
    "inet.vn", "azdigi.com", "vietnix.vn", "npmjs.com", "pypi.org",
    "maven.org", "mvnrepository.com", "gradle.org", "docker.com", "docker.io",
    "ghcr.io", "rust-lang.org", "crates.io", "go.dev", "python.org",
    "nodejs.org", "mozilla.org", "w3.org", "medium.com", "substack.com",
    "dev.to", "leetcode.com", "hackerrank.com", "codeforces.com",
    "coursera.org", "udemy.com", "edx.org", "duolingo.com", "khanacademy.org",
    "quizlet.com", "trello.com", "asana.com", "linear.app", "atlassian.com",
    "atlassian.net", "miro.com", "airtable.com", "clickup.com", "monday.com",
    "larksuite.com", "feishu.cn", "dingtalk.com", "wechat.com", "weixin.qq.com",
    "line.me", "kakao.com", "webex.com", "calendly.com", "mega.nz",
    "mediafire.com", "box.com", "pcloud.com", "wetransfer.com", "unsplash.com",
    "pexels.com", "adobe.com", "behance.net", "dribbble.com", "pinterest.com",
    "steampowered.com", "steamcommunity.com", "steamstatic.com", "epicgames.com",
    "riotgames.com", "leagueoflegends.com", "valorant.com", "garena.vn",
    "garena.com", "vnggames.com", "zingmp3.vn", "nhaccuatui.com",
    "soundcloud.com", "tidal.com", "deezer.com", "twitch.tv", "vimeo.com",
    "bilibili.com", "xbox.com", "playstation.com", "nintendo.com", "ea.com",
    "ubisoft.com", "blizzard.com", "battle.net", "hoyoverse.com", "mihoyo.com",
    "roblox.com", "minecraft.net", "supercell.com", "amazon.com", "ebay.com",
    "aliexpress.com", "temu.com", "shein.com", "etsy.com", "ikea.com",
    "nike.com", "adidas.com", "adidas.com.vn", "samsung.com", "sony.com",
    "lg.com", "asus.com", "dell.com", "hp.com", "lenovo.com", "acer.com",
    "msi.com", "gigabyte.com", "nvidia.com", "amd.com", "intel.com",
    "qualcomm.com", "oppo.com", "vivo.com", "realme.com", "oneplus.com",
    "huawei.com", "honor.com", "shopify.com", "wordpress.org", "wordpress.com",
    "webflow.com", "adyen.com", "checkout.com", "squareup.com", "klarna.com",
    "revolut.com",
)

UNTOUCHABLE_ALLOW_DOMAINS: tuple[str, ...] = (
    *PROTECTED_SUBTREE_SUFFIXES,
    "vcbdigibank.vietcombank.com.vn", "smartbanking.bidv.com.vn",
    "ipay.vietinbank.vn", "ebank.tpb.vn", "neo.vpbank.com.vn", "isacombank.com.vn",
    "js.stripe.com", "api.stripe.com",
    "vneid.gov.vn", "dichvucong.gov.vn", "baohiemxahoi.gov.vn",
    "gdt.gov.vn", "thuedientu.gdt.gov.vn", "bocongan.gov.vn", "moh.gov.vn", "csgt.vn",
    "chat.zalo.me", "zaloapp.com", "cf.shopee.vn", "web.telegram.org",
    "messenger.com", "facebook.com", "www.facebook.com", "m.facebook.com", "fbcdn.net",
    "instagram.com", "threads.net", "tiktok.com", "x.com", "twitter.com",
    "reddit.com", "linkedin.com",
    "vnexpress.net", "tuoitre.vn", "thanhnien.vn", "dantri.com.vn", "vietnamnet.vn",
    "baomoi.com", "tinhte.vn", "voz.vn", "genk.vn", "kenh14.vn",
    "cafef.vn", "cafebiz.vn", "viblo.asia", "spiderum.com", "24h.com.vn",
    "laodong.vn", "tienphong.vn", "sggp.org.vn", "nld.com.vn", "soha.vn",
    "vtv.vn", "vov.vn", "baochinhphu.vn", "vneconomy.vn", "znews.vn",
    "zingnews.vn", "bongdaplus.vn", "thethao247.vn", "gamek.vn", "eva.vn",
    "afamily.vn", "suckhoedoisong.vn", "plo.vn", "phunuonline.com.vn",
    "nguoiduatin.vn", "vietstock.vn", "tinnhanhchungkhoan.vn",
    "thesaigontimes.vn", "techrum.vn", "stackoverflow.com", "quora.com",
    "bbc.com", "reuters.com", "theverge.com", "techcrunch.com",
    "gsmarena.com", "xda-developers.com", "notebookcheck.net",
    "google.com", "www.google.com", "accounts.google.com", "mail.google.com",
    "drive.google.com", "docs.google.com", "maps.google.com", "photos.google.com",
    "gemini.google.com", "translate.google.com", "googleapis.com", "www.googleapis.com",
    "gstatic.com", "connectivitycheck.gstatic.com", "googleusercontent.com",
    "gvt1.com", "gvt2.com", "android.com", "android.clients.google.com",
    "clients1.google.com", "clients2.google.com", "clients3.google.com", "clients4.google.com",
    "play.google.com", "play.googleapis.com", "mtalk.google.com", "fcm.googleapis.com",
    "youtube.com", "www.youtube.com", "m.youtube.com", "music.youtube.com", "youtu.be",
    "googlevideo.com", "ytimg.com", "i.ytimg.com", "ggpht.com",
    "api.github.com", "raw.githubusercontent.com", "objects.githubusercontent.com",
    "release-assets.githubusercontent.com", "cdn.jsdelivr.net", "fastly.jsdelivr.net",
    "global.market.xiaomi.com", "update.intl.miui.com", "update.miui.com",
    "account.xiaomi.com", "api.account.xiaomi.com", "i.mi.com",
    "micloud.xiaomi.net", "api.micloud.xiaomi.net",
    "resolver.gslb.mi-idc.com", "api.developer.xiaomi.com",
    "api.hybrid.xiaomi.com", "cdn.fds.api.xiaomi.com",
    "cnbj0.fds.api.xiaomi.com", "cnbj1.fds.api.xiaomi.com",
    "zhuti.xiaomi.com", "api.zhuti.xiaomi.com", "thm.market.xiaomi.com",
    "app.market.xiaomi.com", "file.market.xiaomi.com",
    "f1.market.xiaomi.com", "f2.market.xiaomi.com", "f3.market.xiaomi.com",
    "f4.market.xiaomi.com", "f5.market.xiaomi.com", "f6.market.xiaomi.com",
    "f7.market.xiaomi.com", "f8.market.xiaomi.com", "f9.market.xiaomi.com", "f10.market.xiaomi.com",
    "t1.market.xiaomi.com", "t2.market.xiaomi.com", "t3.market.xiaomi.com",
    "t4.market.xiaomi.com", "t5.market.xiaomi.com", "t6.market.xiaomi.com",
    "t7.market.xiaomi.com", "t8.market.xiaomi.com", "t9.market.xiaomi.com", "t10.market.xiaomi.com",
    "file.market.mi-img.com", "f1.market.mi-img.com", "f2.market.mi-img.com", "f3.market.mi-img.com",
    "t1.market.mi-img.com", "t2.market.mi-img.com", "t3.market.mi-img.com",
    "cdn.cnbj0.fds.api.mi-img.com", "cdn.cnbj1.fds.api.mi-img.com",
    "m.app.mi.com", "app.mi.com",
    "cdnorg.d.miui.com", "bn.d.miui.com",
    "bigota.d.miui.com", "hugeota.d.miui.com", "ultimateota.d.miui.com",
    "mi.com", "www.mi.com",
    "cloudflare.com", "one.one.one.one", "1.1.1.1", "dns.google",
    "dns.adguard-dns.com", "time.cloudflare.com",
    "apple.com", "icloud.com", "microsoft.com", "live.com", "outlook.com",
    "login.microsoftonline.com", "login.live.com",
    "t.co", "bit.ly", "tinyurl.com", "goo.gl", "g.co", "youtu.be", "fb.me", "m.me", "t.me", "wa.me",
    "l.facebook.com", "lm.facebook.com", "l.messenger.com", "l.instagram.com", "out.reddit.com",
    "vt.tiktok.com", "vm.tiktok.com", "discord.gg", "linktr.ee", "amzn.to", "a.co", "avast.com", "vast.ai",
    "go.isclix.com", "accesstrade.vn", "fast.accesstrade.vn",
    "s.shopee.vn", "shope.ee", "s.lazada.vn", "c.lazada.vn",
    # VN URL shorteners, Cốc Cốc & Captive Portal login domains (allowed at DNS; HTTP 302 phish pre-scan still active)
    "s.net.vn", "bom.so", "by.com.vn", "rutgon.com.vn", "coccoc.com",
    "captive.apple.com", "msftconnecttest.com", "wifi.vnpt.vn", "awingu.vn", "wi-mesh.vn",
)

SNI_BYPASS_DOMAINS: tuple[str, ...] = (
    *PROTECTED_SUBTREE_SUFFIXES,
    "vcbdigibank.vietcombank.com.vn", "smartbanking.bidv.com.vn",
    "ipay.vietinbank.vn", "ebank.tpb.vn", "neo.vpbank.com.vn", "isacombank.com.vn",
    "vneid.gov.vn", "dichvucong.gov.vn", "baohiemxahoi.gov.vn",
    "gdt.gov.vn", "thuedientu.gdt.gov.vn", "bocongan.gov.vn", "moh.gov.vn",
    "zaloapp.com",
    "accounts.google.com", "play.google.com", "play.googleapis.com",
    "android.clients.google.com", "mtalk.google.com", "fcm.googleapis.com",
    "mail.google.com", "drive.google.com",
    "apple.com", "icloud.com",
    "account.xiaomi.com", "api.account.xiaomi.com", "i.mi.com",
    "global.market.xiaomi.com", "update.intl.miui.com",
    "cdnorg.d.miui.com", "bn.d.miui.com", "bigota.d.miui.com",
    "hugeota.d.miui.com", "ultimateota.d.miui.com",
    "raw.githubusercontent.com", "api.github.com", "objects.githubusercontent.com",
    "release-assets.githubusercontent.com", "cdn.jsdelivr.net", "fastly.jsdelivr.net",
    "cloudflare.com", "1.1.1.1", "login.microsoftonline.com", "login.live.com",
    "outlook.com", "live.com",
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
    (URL_FLAG_EMPTY_JS,    "", "/catfish_"),
    (URL_FLAG_EMPTY_JS,    "", "/popup-ads"),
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
    (URL_FLAG_EMPTY_PIXEL, "", "/floating-banner"),
    (URL_FLAG_EMPTY_PIXEL, "", "/banner-nha-cai"),
    (URL_FLAG_EMPTY_PIXEL, "", "/banner_nhacai"),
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
    # Self-hosted Revive AdServer (disguised on random first-party subdomains on VN movie/manga/sport sites)
    (URL_FLAG_EMPTY_JS,    "", "/c-asyncjs.php"),
    (URL_FLAG_EMPTY_JS,    "", "/asyncjs.php"),
    (URL_FLAG_EMPTY_JSON,  "", "/c-asyncspc.php"),
    (URL_FLAG_EMPTY_JSON,  "", "/asyncspc.php"),
    (URL_FLAG_EMPTY_PIXEL, "", "/c-lg.php"),
    (URL_FLAG_EMPTY_PIXEL, "", "/c-cl.php"),
    (URL_FLAG_EMPTY_JS,    "", "/delivery/ajs.php"),
    (URL_FLAG_EMPTY_JS,    "", "/delivery/spc.php"),
    (URL_FLAG_EMPTY_PIXEL, "", "/delivery/avw.php"),
    (URL_FLAG_EMPTY_PIXEL, "", "/delivery/afr.php"),
    (URL_FLAG_EMPTY_PIXEL, "", "/delivery/ck.php"),
    (URL_FLAG_EMPTY_PIXEL, "", "/delivery/lg.php"),
    # Hardcoded gambling sponsor logo assets (including /_next/image?url=... proxy paths)
    (URL_FLAG_EMPTY_PIXEL, "", "may-logo.png"),
    (URL_FLAG_EMPTY_PIXEL, "", "may88-logo"),
    (URL_FLAG_EMPTY_PIXEL, "", "debet-logo"),
    (URL_FLAG_EMPTY_PIXEL, "", "8xbet-logo"),
    (0,                    "", "aid=start_html"),
    (0,                    "", "aid=pause_html"),
    (0,                    "", "aid=pre_roll"),
    (0,                    "", "aid=post_roll"),
    (URL_FLAG_EMPTY_PIXEL, "", "player-fallback-"),
    (URL_FLAG_EMPTY_JS,    "", "/widget/popunder-core.js"),
    (URL_FLAG_EMPTY_JS,    "", "/widget/widget-core.js"),
    (URL_FLAG_EMPTY_JS,    "sportliveapiz.com", ""),
    (URL_FLAG_EMPTY_JS,    "ads.api-score.com", ""),
    (URL_FLAG_EMPTY_JS,    "", "/ad-provider.js"),
    (URL_FLAG_EMPTY_JS,    "", "/cupsa/"),
    (URL_FLAG_EMPTY_JS,    "", "/xax/"),
    (URL_FLAG_EMPTY_PIXEL, "", "/static/video/bn/"),
    (URL_FLAG_EMPTY_JS,    "magsrv.com", ""),
    (URL_FLAG_EMPTY_JS,    "realsrv.com", ""),
    (URL_FLAG_EMPTY_JS,    "pemsrv.com", ""),
    (URL_FLAG_EMPTY_JS,    "exdynsrv.com", ""),
    (URL_FLAG_EMPTY_JS,    "tsyndicate.com", ""),
)

COSMETIC_CSS = (
    'ins.adsbygoogle,'
    'iframe[id^="google_ads_iframe"],'
    'iframe[name^="google_ads_iframe"],'
    'div[id^="div-gpt-ad"],'
    'div[id^="google_ads_iframe"],'
    '.adsbygoogle,.ad-container,.ad-wrapper,.ad-slot,.ad-banner,.ads-banner,'
    '.ad-box,.adsbox,.ad-unit,.ad-space,.ad-placement,.text-ad,.banner_ad,.sponsor-banner,'
    '.ads-header,.header-ads,.top-banner-ad,.float-ad,.float-ads,.floating-banner,'
    '.bottom-banner-ad,.modal-ad,.modal-ads,.popup-ad-overlay,'
    '.banner-ads,.banner-ad,.popup-ads,.popup-ad,.floating-ads,.floating-ad,'
    '.catfish,.catfish-ad,.catfish-ads,.catfish-banner,.catfish_bottom,.catfish_top,'
    '.catfish-box,.catfish-wrap,.catfish-container,.block-catfish,'
    '.ads-item,.ads-header-mobile,.banner_ads-bdn-cofr,#banner-left-right,#dnn_float_left,#dnn_float_right,.redirectPopup,'
    '#catfish,#catfish-banner,#balloon-ad,#popup-banner,.popup-banner,.banner-floating,'
    '.banner-catfish,.banner-fixed,.quangcao,.quang-cao,.qc-box,.qc-banner,'
    '.ad-catfish,.ads-catfish,.ads-popup,.ads-floating,.ads-sticky,'
    '.sticky-ad,.sticky-ads,.sticky-footer-ad,.fixed-bottom-ad,.balloon-ad,'
    '.ad-overlay,.ads-overlay,.ad-popup,'
    '[id^="catfish"],[class*="balloon-ad"],[class*="float-ad"],'
    '[id*="banner-ad"],[id*="ad-banner"],.ads-bottom,.ads-top,.ads-center,'
    '[class*="banner-nhacai"],[class*="banner_nhacai"],'
    '[class*="quangcao"]:not(html):not(body):not(main),[class*="quang-cao"]:not(html):not(body):not(main),'
    '[id^="admicro"],[class*="admicro"]:not(a):not(.footer-admicro),[id^="admzone"],[class*="admzone"],'
    '[id^="adm_zone"],[id^="ban-top-site"],[data-admssprqid],[data-ssp^="sspbid_"],[adslot],[data-adslot],[revenue="cpm"],'
    '#banner_top,#TOP_BANNER,.ads_content,[id^="sis_masthead"],[id^="sis_breakpage"],[id^="sis_large"],[id^="sis_b"],'
    '[id^="adnzone"],[id^="adm-slot"],[class*="adm-slot"],.adv-box,[id^="ADS_"][id$="_container"],[class^="ADS_"][class*="_15s"],'
    '[id^="eclick"],[class^="eclick"],[class*=" eclick"],[id^="ants_"],[class*="ants-ad"],'
    '[data-ad-slot],[data-google-query-id],[data-mgid],[id*="ScriptRoot"],'
    '[id^="__clb-spot"],[class*="__clb-"],[data-cl-spot-id],[data-spot-id],'
    'ins[data-zoneid],ins[class^="eas"],.exo-native-widget,[id^="ts_ad_"],'
    '.fxPane,#fxStartPane,.fxPaneClose,'
    'iframe[src*="aid=start_html"],iframe[src*="aid=pause_html"],'
    'iframe[src*="aid=pre_roll"],iframe[src*="aid=post_roll"],'
    '.mgbox,.mgline,.taboola-container,[id^="taboola-"],.OUTBRAIN,.ob-widget,'
    '.ytp-ad-module,.ytp-ad-overlay-container,.ytp-ad-player-overlay,'
    '.ytp-ad-image-overlay,.ytp-ad-text-overlay,'
    'ytd-ad-slot-renderer,ytd-display-ad-renderer,ytd-promoted-sparkles-web-renderer,'
    'ytd-promoted-video-renderer,ytd-in-feed-ad-layout-renderer,'
    'ytd-banner-promo-renderer,ytd-statement-banner-renderer,'
    'ytm-promoted-sparkles-web-renderer,ytm-promoted-sparkles-text-search-renderer,'
    'ytm-rich-item-renderer[is-ad],ytm-video-with-context-renderer[is-ad],ad-slot-renderer,'
    'ytm-companion-ad-renderer,ytm-ad-slot-renderer,#masthead-ad,#player-ads,'
    'a[href*="doubleclick.net"],a[href*="admicro.vn"]:not(.footer-admicro):not(.footer-email),a[href*="eclick.vn"]:not(.guitoasoan_btn),'
    'a[href*="popads.net"],a[href*="exoclick.com"],a[href*="mgid.com"],'
    'a[href*="kubet"],a[href*="8xbet"],a[href*="789bet"],a[href*="okvip"],'
    'a[href*="rikvip"],a[href*="hitclub"],a[href*="b52club"],a[href*="bong88"],'
    'a[href*="sbobet"],a[href*="loto188"],a[href*="nhacai"],a[href*="keonhacai"],'
    'a[href*="taixiu"],a[href*="/c-cl.php"],a[href*="/delivery/ck.php"],'
    'a[href*="://bet88"],a[href*="://may88"],a[href*="://jun88"],a[href*="://hi88"],'
    'a[href*="://new88"],a[href*="://shbet"],a[href*="://f8bet"],a[href*="://go88"],'
    'a[href*="://fb88"],a[href*="://mb66"],a[href*="://88clb"],a[href*="://thabet"],'
    'a[href*="://1xbet"],a[href*="://fun88"],a[href*="://v9bet"],a[href*="://dabet"],'
    'a[href*="://sin88"],a[href*="://uk88"],a[href*="://red88"],a[href*="://zbet"],'
    'a[href*="://five88"],a[href*="://mibet"],a[href*="://sv88"],a[href*="://oxbet"],'
    'a[href*="://kuwin"],a[href*="://77win"],a[href*="://uu88"],a[href*="://ww88"],'
    'a[href*="://gk88"],a[href*="://cm88"],a[href*="://mm88"],a[href*="://rr88"],a[href*="://qq88"],'
    'a[href*="://u888"],a[href*="://abc8"],a[href*="://33win"],a[href*="://23win"],'
    'a[href*="://tx88"],a[href*="://vn88"],a[href*="://11bet"],a[href*="://fcb8"],'
    'a[href*="://sodo66"],a[href*="://qh88"],a[href*="://mu88"],a[href*="://ta88"],'
    'a[href*="://da88"],a[href*="://s666"],'
    'a[href*="://sunwin."],a[href*="://debet."],a[href*="://fabet."],'
    'a[href*="://nbet."],a[href*="://nohu."],a[href*="://king88."],'
    '.revive-frame,ins[data-revive-zoneid],ins[data-revive-id],'
    '.site-header-promo,.site-rail-promo,.home-rail-mini-banner,'
    'html .catfish-banner,html .revive-frame,html .site-header-promo,'
    '[class*="placement--728"],[class*="placement--320"],[class*="placement--336"],'
    '[class*="placement--160"],[class*="placement--rail"],[class*="placement--catfish"],'
    '[role="complementary"][aria-label="Quảng cáo"],[aria-label="Tắt quảng cáo"],'
    '.catfish-banner__mobile-dismiss,'
    'img[alt="MAY88"],img[alt="DEBET"],img[alt="8XBET"],img[alt="OKVIP"],'
    'img[alt="KUBET"],img[alt="JUN88"],img[alt="HI88"],img[alt="SHBET"],'
    'img[alt="F8BET"],img[alt="NEW88"],img[alt="789BET"],img[alt="FB88"],'
    'img[alt="GO88"],img[alt="SUNWIN"],img[alt="HITCLUB"],img[alt="RIKVIP"],'
    'img[alt="ZOWIN"],img[alt="FO88"],img[alt="VIC88"],img[alt="RIK88"],'
    'img[alt="MM88"],img[alt="CM88"],img[alt="88BET"],img[src*="may-logo"],'
    '#onetrust-consent-sdk,#CybotCookiebotDialog,#CybotCookiebotDialogBodyUnderlay,'
    '.qc-cmp2-container,.fc-consent-root,.didomi-popup-container,#didomi-host,'
    '#cookie-banner,.cookie-consent-banner,.smartbanner,.app-download-banner,.open-in-app-banner'
    '{display:none!important;visibility:hidden!important;height:0!important;'
    'min-height:0!important;max-height:0!important;opacity:0!important;'
    'pointer-events:none!important;overflow:hidden!important}'
)

SCRIPTLET_JS = (
    "(function(){try{"
    "var _k=Symbol.for('_ns_i');if(window[_k])return;"
    "try{Object.defineProperty(window,_k,{value:1,enumerable:false,configurable:false})}catch(e){window[_k]=1}"
    # Undetectable Function.prototype.toString native-code masking via private WeakMap (0 window globals)
    "var _wm=typeof WeakMap==='function'?new WeakMap():null,_oTS=Function.prototype.toString;"
    "var _mask=function(fn,orig){try{if(_wm&&typeof fn==='function'&&orig){"
    "_wm.set(fn,typeof orig==='string'?orig:_oTS.call(orig))}}catch(e){}return fn};"
    "try{if(_wm){var _mTS=function(){return _wm.has(this)?_wm.get(this):_oTS.apply(this,arguments)};"
    "_wm.set(_mTS,_oTS.call(_oTS));Function.prototype.toString=_mTS}}catch(e){}"
    # 0. Anti-adblock defuser & safe stubs (always active)
    "var f=function(){return false};"
    "var bab={on:function(){return this},onDetected:function(){return this},"
    "onNotDetected:function(cb){try{if(typeof cb==='function')cb()}catch(e){}return this},check:f};"
    "try{window.canRunAds=true;window.isAdBlockActive=false;window.adblock=false;"
    "window.adblockDetected=false;window.noAdBlock=true;window.blockAdBlock=bab;"
    "window.fuckAdBlock=bab;window.sniffAdBlock=bab;"
    "if(!window.adsbygoogle)window.adsbygoogle={loaded:true,push:function(){return 0}};}catch(e){}"
    "var host=(location.hostname||'').toLowerCase();"
    # 0b. Kèo #9: YouTube Web Premium-style Boost (ad auto-skip + anti-adblock/idle killer + m.youtube.com background play)
    "if(/(^|\\.)youtube\\.com$/i.test(host)){"
    "if(/^m\\.youtube\\.com$/i.test(host)){try{"
    "Object.defineProperty(document,'hidden',{get:function(){return false},configurable:true});"
    "Object.defineProperty(document,'visibilityState',{get:function(){return 'visible'},configurable:true});"
    "var _swV=function(e){e.stopImmediatePropagation()};"
    "document.addEventListener('visibilitychange',_swV,true);"
    "document.addEventListener('webkitvisibilitychange',_swV,true);"
    "window.addEventListener('pagehide',_swV,true);}catch(e){}}"
    "var wasMuted=null;"
    "var ytTick=function(){try{"
    "var b=document.querySelector('.ytp-skip-ad-button,.ytp-ad-skip-button,.ytp-ad-skip-button-modern,.ytp-ad-skip-button-slot button,.ytp-ad-overlay-close-button');"
    "if(b&&b.offsetParent!==null)b.click();"
    "var enf=document.querySelector('ytd-enforcement-message-view-model,ytm-promoted-sparkles-web-renderer');"
    "if(enf){var dl=enf.closest('tp-yt-paper-dialog')||enf;dl.remove();var rv=document.querySelector('video');if(rv&&rv.paused)try{rv.play()}catch(e){}}"
    "var cf=document.querySelector('yt-confirm-dialog-renderer #confirm-button button,yt-confirm-dialog-renderer yt-button-renderer#confirm-button');"
    "if(cf&&cf.offsetParent!==null)cf.click();"
    "var sr=document.querySelector('ytm-reel-item-renderer ytm-ad-slot-renderer,ytd-reel-video-renderer ytd-ad-slot-renderer');"
    "if(sr){var ri=sr.closest('ytm-reel-item-renderer,ytd-reel-video-renderer');if(ri&&ri.nextElementSibling)try{ri.nextElementSibling.scrollIntoView()}catch(e){}}"
    "var p=document.querySelector('.html5-video-player');"
    "var v=document.querySelector('video.html5-main-video,video.video-stream');"
    "if(p&&v&&p.classList.contains('ad-showing')){"
    "if(wasMuted===null)wasMuted=v.muted;v.muted=true;"
    "if(isFinite(v.duration)&&v.duration>0&&v.currentTime<v.duration-0.2)v.currentTime=v.duration-0.1;"
    "}else if(wasMuted!==null&&v){v.muted=wasMuted;wasMuted=null}"
    "}catch(e){}};"
    "setInterval(ytTick,350)}"
    # 0c. Kèo #12: Neutralize navigator.sendBeacon calls to ad/analytics trackers (0 network bytes)
    "try{if(navigator.sendBeacon){var _oSB=navigator.sendBeacon;"
    "var _sbRe=/(doubleclick|googlesyndication|google-analytics|googletagmanager|analytics\\.|telemetry|admicro|eclick|ants\\.vn|criteo|taboola|mgid|popads|exoclick|adsterra|propellerads|pixel\\.|\\/collect\\?|\\/beacon|\\/track\\?)/i;"
    "navigator.sendBeacon=_mask(function(u){try{if(u&&_sbRe.test(String(u)))return true}catch(e){}return _oSB.apply(this,arguments)},_oSB)}}catch(e){}"
    # Tier 3 SAFE_HOSTS guard: disables aggressive gambling/popunder heuristics on trusted sites
    "var SAFE_HOSTS=/(^|\\.)(gov\\.vn|edu\\.vn|gov|edu|vietcombank\\.com(\\.vn)?|vcb\\.com\\.vn|techcombank\\.com(\\.vn)?|mbbank\\.com(\\.vn)?|mb\\.com\\.vn|bidv\\.com(\\.vn)?|vietinbank\\.(vn|com\\.vn)|acb\\.com(\\.vn)?|acb\\.vn|tpb\\.vn|tpbank\\.vn|vpbank\\.com(\\.vn)?|sacombank\\.com(\\.vn)?|vib\\.com(\\.vn)?|hdbank\\.com(\\.vn)?|shb\\.com(\\.vn)?|msb\\.com(\\.vn)?|ocb\\.com(\\.vn)?|agribank\\.com(\\.vn)?|eximbank\\.com\\.vn|seabank\\.com(\\.vn)?|lpbank\\.(vn|com\\.vn)|abbank\\.vn|namabank\\.com\\.vn|bacabank\\.com\\.vn|kienlongbank\\.com|bvbank\\.net\\.vn|ncb-bank\\.vn|pvcombank\\.com\\.vn|scb\\.com\\.vn|shinhan\\.com\\.vn|hsbc\\.com\\.vn|standardchartered\\.com\\.vn|uob\\.com\\.vn|woori\\.com\\.vn|cake\\.vn|timo\\.vn|tnex\\.com\\.vn|liobank\\.vn|vikki\\.vn|momo\\.vn|mservice\\.com\\.vn|mservice\\.io|zalopay\\.vn|zalopay\\.com\\.vn|vnpay\\.vn|vnpay\\.com\\.vn|vnpayment\\.vn|shopeepay\\.vn|viettelmoney\\.vn|viettelpay\\.vn|vnptpay\\.vn|napas\\.com\\.vn|napas\\.vn|onepay\\.vn|payoo\\.vn|payoo\\.com\\.vn|alepay\\.vn|nganluong\\.vn|paypal\\.com|stripe\\.com|ssi\\.com\\.vn|vndirect\\.com\\.vn|tcbs\\.com\\.vn|vps\\.com\\.vn|hsc\\.com\\.vn|mbs\\.com\\.vn|vcbs\\.com\\.vn|fpts\\.com\\.vn|dnse\\.com\\.vn|fireant\\.vn|simplize\\.vn|vietstock\\.vn|binance\\.com|okx\\.com|bybit\\.com|coinbase\\.com|evn\\.com\\.vn|evnhanoi\\.vn|evnhcmc\\.vn|epass-vdtc\\.com\\.vn|epass\\.com\\.vn|vetc\\.com\\.vn|vneid\\.vn|dichvucong\\.vn|baohiemxahoi\\.vn|vietlott\\.vn|sy-svc-node\\.workers\\.dev|fishyrom\\.com|viettel\\.vn|vietteltelecom\\.vn|vnpt\\.com\\.vn|mobifone\\.vn|fpt\\.vn|meinvoice\\.vn|misa\\.vn|amis\\.vn|kiotviet\\.vn|sapo\\.vn|haravan\\.com|pancake\\.vn|nhanh\\.vn|base\\.vn|bkav\\.com\\.vn|ehoadon\\.vn|baoviet\\.com\\.vn|pvi\\.com\\.vn|prudential\\.com\\.vn|manulife\\.com\\.vn|aia\\.com\\.vn|generali\\.vn|sjc\\.com\\.vn|pnj\\.com\\.vn|doji\\.vn|vinfastauto\\.com|vingroup\\.net|vinhomes\\.vn|vinmec\\.com|vinpearl\\.com|batdongsan\\.com\\.vn|chotot\\.com|bonbanh\\.com|topcv\\.vn|vietnamworks\\.com|itviec\\.com|careerviet\\.vn|medlatec\\.vn|medpro\\.vn|bookingcare\\.vn|youmed\\.vn|tamanhhospital\\.vn|vnvc\\.vn|vietnamairlines\\.com|vietjetair\\.com|bambooairways\\.com|dsvn\\.vn|vexere\\.com|ghn\\.vn|ghtk\\.vn|giaohangtietkiem\\.vn|viettelpost\\.com\\.vn|vnpost\\.com\\.vn|vnpost\\.vn|jtexpress\\.vn|shopee\\.vn|shopee\\.com\\.vn|shopeefood\\.vn|foody\\.vn|lazada\\.vn|lazada\\.com\\.vn|tiki\\.vn|tiki\\.com\\.vn|sendo\\.vn|sendo\\.com\\.vn|thegioididong\\.com|dienmayxanh\\.com|bachhoaxanh\\.com|fptshop\\.com\\.vn|cellphones\\.com\\.vn|hoanghamobile\\.com|didongviet\\.vn|phongvu\\.vn|gearvn\\.com|hacom\\.vn|anphatpc\\.com\\.vn|nguyenkim\\.com|mediamart\\.vn|concung\\.com|kidsplaza\\.vn|winmart\\.vn|aeon\\.com\\.vn|coolmate\\.me|uniqlo\\.com|hasaki\\.vn|nhathuoclongchau\\.com\\.vn|nhathuocankhang\\.com|pharmacity\\.vn|grab\\.com|grab\\.vn|grabtaxi\\.com|be\\.com\\.vn|be\\.xyz|xanhsm\\.com|traveloka\\.com|agoda\\.com|booking\\.com|airbnb\\.com|klook\\.com|cgv\\.vn|lottecinemavn\\.com|galaxycine\\.vn|bhdstar\\.vn|betacinemas\\.vn|ticketbox\\.vn|google\\.com(\\.vn)?|youtube\\.com|youtu\\.be|facebook\\.com|messenger\\.com|instagram\\.com|threads\\.net|tiktok\\.com|x\\.com|twitter\\.com|reddit\\.com|quora\\.com|linkedin\\.com|zalo\\.me|zaloapp\\.com|telegram\\.org|t\\.me|whatsapp\\.com|discord\\.com|slack\\.com|zoom\\.us|larksuite\\.com|github\\.com|gitlab\\.com|stackoverflow\\.com|npmjs\\.com|pypi\\.org|mozilla\\.org|vercel\\.com|netlify\\.com|supabase\\.com|atlassian\\.(com|net)|trello\\.com|linear\\.app|microsoft\\.com|live\\.com|outlook\\.com|office\\.com|apple\\.com|icloud\\.com|xiaomi\\.com|mi\\.com|samsung\\.com|sony\\.com|asus\\.com|dell\\.com|hp\\.com|lenovo\\.com|nvidia\\.com|amd\\.com|intel\\.com|openai\\.com|chatgpt\\.com|claude\\.ai|anthropic\\.com|perplexity\\.ai|grok\\.com|x\\.ai|deepseek\\.com|mistral\\.ai|huggingface\\.co|cursor\\.com|notion\\.so|figma\\.com|canva\\.com|adobe\\.com|dropbox\\.com|mega\\.nz|wikipedia\\.org|coursera\\.org|udemy\\.com|duolingo\\.com|spotify\\.com|zingmp3\\.vn|nhaccuatui\\.com|soundcloud\\.com|netflix\\.com|twitch\\.tv|vimeo\\.com|bilibili\\.com|fptplay\\.vn|vieon\\.vn|tv360\\.vn|vtvgo\\.vn|steampowered\\.com|steamcommunity\\.com|epicgames\\.com|riotgames\\.com|garena\\.(vn|com)|roblox\\.com|amazon\\.com|ebay\\.com|aliexpress\\.com|vnexpress\\.net|tuoitre\\.vn|thanhnien\\.vn|dantri\\.com\\.vn|vietnamnet\\.vn|baomoi\\.com|laodong\\.vn|tienphong\\.vn|sggp\\.org\\.vn|nld\\.com\\.vn|soha\\.vn|vtv\\.vn|vov\\.vn|baochinhphu\\.vn|vneconomy\\.vn|znews\\.vn|zingnews\\.vn|bongdaplus\\.vn|thethao247\\.vn|tinhte\\.vn|voz\\.vn|genk\\.vn|gamek\\.vn|kenh14\\.vn|cafef\\.vn|cafebiz\\.vn|24h\\.com\\.vn|eva\\.vn|afamily\\.vn|suckhoedoisong\\.vn|plo\\.vn|viblo\\.asia|spiderum\\.com|techrum\\.vn|gsmarena\\.com|xda-developers\\.com|bbc\\.com|reuters\\.com|theverge\\.com|techcrunch\\.com|coccoc\\.com|smartca\\.vnpt\\.vn|vnpt-ca\\.vn|mysign\\.viettel\\.vn|fecredit\\.com\\.vn|homecredit\\.vn|hdsaison\\.com\\.vn|mcredit\\.com\\.vn|vietcap\\.com\\.vn|vietmap\\.vn|futabus\\.vn|vnedu\\.vn|enetviet\\.com|vio\\.edu\\.vn|azota\\.vn|olm\\.vn|sawaco\\.com\\.vn|hawacom\\.vn|petrolimex\\.com\\.vn|pvoil\\.com\\.vn|itel\\.vn|wintel\\.vn|vnsky\\.vn|oneu\\.vn|urbox\\.vn|gotit\\.vn|mytv\\.com\\.vn|vtvcab\\.vn|localhost|127\\.0\\.0\\.1)$/i;"
    "var isSafe=SAFE_HOSTS.test(host);"
    "var adPathRe=/(popads|popcash|exoclick|exosrv|realsrv|adsterra|propellerads|mgid|clickadu|clickaine|hilltopads|admaven|monetag|galaksion|evadav|acscdn|onclickalgo|kubet|8xbet|may88|789bet|okvip|hitclub|rikvip|b52club|1xbet|ae888|sv388|sbobet|bong88|loto188|sodo66|may-logo|may88-logo|debet-logo|8xbet-logo|c-asyncjs|c-asyncspc|c-cl\\.php|c-lg\\.php|nhacai|keonhacai|taixiu|tai-xiu|xoso88)/i;"
    "var adHostLongRe=/(kubet|8xbet|may88|jun88|shbet|f8bet|new88|789bet|okvip|hitclub|rikvip|b52club|fun88|sin88|five88|bong88|sbobet|loto188|kuwin|77win|33win|23win|11bet|sodo66|thabet|1xbet|ae888|sv388|88clb|zowin|haywin|vic88|rik88|88bet|nhacai|keonhacai|taixiu|lode88|betvisa|v9bet|lucky88|bet88|k8bet|popads|popcash|exoclick|adsterra|propellerads|mgid|clickadu|clickaine|hilltopads|admaven|monetag|galaksion|evadav)/i;"
    "var adHostBoundRe=/(?:^|[-_])(sunwin|debet|king88|go88|hi88|fb88|dabet|fabet|mibet|oxbet|zbet|nbet|uk88|red88|sv88|ta88|da88|mu88|qh88|fo88|tx88|vn88|uu88|ww88|gk88|cm88|mm88|rr88|qq88|u888|s666|mb66|fcb8|abc8|nohu|iwin)\\d*(?:$|[-_]|(?:vn|vip|bet|win|club)(?:$|[-_]))/i;"
    "var adHost3Re=/(?:^|[-_])(w88|m88|bk8|j88|ok9)(?:$|[-_]|(?:vn|vip|bet|club)(?:$|[-_]))/i;"
    "var euDebitRe=/\\.(nl|de|be|at|ch|cz|sk|pl|se|no|dk)$/i;"
    "var brandAltRe=/(^|[\\s\\-_])(kubet|8xbet|may88|debet|go88|sunwin|hitclub|rikvip|b52club|jun88|hi88|shbet|f8bet|new88|789bet|okvip|fb88|fun88|w88|1xbet|bk8|sv388|thabet|mb66|88clb|zowin|haywin|fo88|vic88|rik88|cm88|mm88|88bet|nhacai|nohu|taixiu)\\d*($|[\\s\\-_])/i;"
    "var affRe=/(go\\.isclix|accesstrade|s\\.shopee\\.vn|shope\\.ee|s\\.lazada\\.vn|c\\.lazada\\.vn)/i;"
    "var deepRe=/^(intent:|market:|shopee[a-z0-9]*:|lazada[a-z0-9]*:|tiki[a-z0-9]*:|snssdk[0-9]*:|tg:|zalo:)/i;"
    "var redirRe=/\\/(go|out|click|link|redirect|ref|r|qc|ads|ad|banner|promo|aff|track|jump|c-cl\\.php|ck\\.php)(\\/|\\?|$)/i;"
    "var kwRe=/(nh[aà]\\s*c[aá]i|t[aà]i\\s*x[iỉ]u|n[oổ]\\s*h[uũ]|b[aắ]n\\s*c[aá]|c[aá]\\s*c[uư][oợ]c|k[eè]o\\s*nh[aà]\\s*c[aá]i|l[oô]\\s*[dđ][eề]|x[oổ]\\s*s[oố]\\s*88|khuy[eế]n\\s*m[aã]i\\s*n[aạ]p|n[aạ]p\\s*[dđ][aầ]u|code\\s*t[aâ]n\\s*th[uủ]|ho[aà]n\\s*tr[aả]|casino|bet88|kubet|jun88|hi88|789bet|new88|shbet|f8bet|okvip|go88|sunwin|rikvip|hitclub|b52club|8xbet|thabet|may88|debet|zowin|haywin|fo88|vic88|rik88|cm88|mm88|88bet|uy\\s*t[ií]n\\s*nh[aấ]t|t[aặ]ng\\s*\\d+k)/i;"
    "var closeTxtRe=/^([x×✕✖╳]|[dđ][oó]ng|t[aắ]t|close|skip|b[oỏ]\\s*qua|hide|[aẩ]n|t[aắ]t\\s*qc|[dđ][oó]ng\\s*qc|t[aắ]t\\s*qu[aả]ng\\s*c[aá]o|[dđ][oó]ng\\s*qu[aả]ng\\s*c[aá]o)$/i;"
    "var closeAttrRe=/(close|dismiss|skip|tat-qc|dong-qc|btn-close|ad-close|catfish-close)/i;"
    "var sameOrigin=function(u){try{if(!u||u==='about:blank'||/^javascript:/i.test(u))return false;"
    "return new URL(u,location.href).origin===location.origin}catch(e){return false}};"
    "var badHost=function(h){if(!h||SAFE_HOSTS.test(h))return false;var d=h.lastIndexOf('.');if(d<=0)return false;"
    "var ls=h.slice(0,d).split('.');for(var i=0;i<ls.length;i++){var lb=ls[i];if(!lb)continue;"
    "if(adHostLongRe.test(lb))return true;"
    "if(adHostBoundRe.test(lb)){if(lb==='debet'&&euDebitRe.test(h))continue;return true}"
    "if(adHost3Re.test(lb))return true}return false};"
    "var badUrl=function(u){if(!u)return false;if(deepRe.test(u)||adPathRe.test(u))return true;"
    "try{var p=new URL(u,location.href);if(badHost((p.hostname||'').toLowerCase()))return true}catch(e){}return false};"
    "var popBadUrl=function(u){return badUrl(u)||(!!u&&affRe.test(u))};"
    "var suspHref=function(h,el){if(!h)return false;if(popBadUrl(h))return true;"
    "if(!sameOrigin(h))return true;if(redirRe.test(h))return true;"
    "return !!(el&&(el.target==='_blank'||/nofollow|sponsored/i.test(el.rel||'')))};"
    # Light cleanup on SAFE_HOSTS only; full 8-layer lockdown on untrusted sites
    "if(isSafe){"
    "var sSel='.catfish-ad,.catfish-ads,.catfish-banner,.popup-ads,.floating-ads,.sticky-ad,.ad-overlay,[id^=\"admzone\"],[id^=\"adm_zone\"],[id^=\"adm-slot\"],.adv-box,[id^=\"ban-top-site\"],[data-admssprqid],[data-ssp^=\"sspbid_\"],[adslot],[data-adslot],[revenue=\"cpm\"],#banner_top,#TOP_BANNER,.ads_content,[id^=\"sis_masthead\"],[id^=\"sis_breakpage\"],[id^=\"ADS_\"][id$=\"_container\"],[id^=\"div-gpt-ad\"],ins.adsbygoogle,xpromo-app-selector,xpromo-nsfw-blocking-container,[data-testid=\"xpromo-bottom-sheet\"],.XPromoPopup';"
    "var sClean=function(){try{var rm=0,ns=document.querySelectorAll(sSel);for(var i=0;i<ns.length;i++){ns[i].remove();rm++}"
    "if(rm>0&&/(^|\\.)(reddit\\.com|quora\\.com|medium\\.com)$/i.test(host)){"
    "if(document.documentElement)document.documentElement.style.overflow='';if(document.body)document.body.style.overflow=''}"
    "}catch(e){}};"
    "if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',sClean,{once:true});else sClean();"
    "setTimeout(sClean,900);setTimeout(sClean,2400);"
    "return}"
    # Layer 1: Force closed Shadow DOM -> open & track roots + freeze Revive AdServer stub (Zero-DOM CSS via adoptedStyleSheets)
    "try{var inertRev={start:function(){},refresh:function(){},load:function(){}};"
    "Object.defineProperty(window,'reviveAsync',{value:inertRev,writable:false,configurable:false})}catch(e){}"
    # Layer 1b: Defuse VN MD5-class anti-adblock engines (__PopConfig/__WidgetConfig/__PupConfig) & popunder globals
    "try{var zA={zones:[]},zO={zones:{}};"
    "Object.defineProperty(window,'__PopConfig',{value:zA,writable:false,configurable:false});"
    "Object.defineProperty(window,'__WidgetConfig',{value:zO,writable:false,configurable:false});"
    "Object.defineProperty(window,'__PupConfig',{value:zA,writable:false,configurable:false});"
    "Object.defineProperty(window,'__ADS__',{value:{},writable:false,configurable:false});"
    "var noop=function(){};"
    "Object.defineProperty(window,'popMagic',{value:{init:noop},writable:false,configurable:false});"
    "Object.defineProperty(window,'BetterJsPop',{value:{add:noop,config:noop},writable:false,configurable:false});"
    "Object.defineProperty(window,'ExoLoader',{value:{addZone:noop,serve:noop},writable:false,configurable:false});"
    "Object.defineProperty(window,'kpycgc',{value:noop,writable:false,configurable:false});"
    "}catch(e){}"
    # Layer 1c: Sanitize KVS/Flowplayer/JWPlayer ad config objects + block dynamic DGA ad script injection
    "var cleanPlayerConf=function(o){try{if(!o||typeof o!=='object')return;"
    "for(var k in o){if(/^(adv_|popunder_|vast_|preroll|midroll|postroll|advertising|adTagUrl|adSchedule)/i.test(k)){try{o[k]='';delete o[k]}catch(e){}}}"
    "}catch(e){}};"
    # Wrap JWPlayer / Artplayer / DPlayer / Video.js setup to strip advertising/VAST blocks before init
    "try{var hookCtor=function(name){var orig=window[name];if(typeof orig!=='function'||orig.__nsW)return;"
    "var wrapped=function(){try{for(var i=0;i<arguments.length;i++)cleanPlayerConf(arguments[i])}catch(e){}return orig.apply(this,arguments)};"
    "wrapped.prototype=orig.prototype;wrapped.__nsW=1;try{Object.assign(wrapped,orig)}catch(e){}window[name]=wrapped};"
    "var wrapJw=function(){try{var jw=window.jwplayer;if(typeof jw!=='function'||jw.__nsW)return;"
    "var wjw=function(){var inst=jw.apply(this,arguments);try{if(inst&&typeof inst.setup==='function'&&!inst.setup.__nsW){var os=inst.setup;inst.setup=function(cfg){cleanPlayerConf(cfg);return os.apply(this,arguments)};inst.setup.__nsW=1}}catch(e){}return inst};"
    "wjw.__nsW=1;try{Object.assign(wjw,jw)}catch(e){}window.jwplayer=wjw}catch(e){}};"
    "var hookPlayers=function(){wrapJw();hookCtor('Artplayer');hookCtor('DPlayer');hookCtor('videojs')};"
    "if(!window.google)window.google={};"
    "if(!window.google.ima){var imaNo=function(){};window.google.ima={AdDisplayContainer:function(){this.initialize=imaNo},AdsLoader:function(){this.addEventListener=imaNo;this.requestAds=imaNo;this.contentComplete=imaNo},AdsRequest:function(){},AdEvent:{Type:{LOADED:'loaded',ALL_ADS_COMPLETED:'allAdsCompleted',CONTENT_RESUME_REQUESTED:'contentResumeRequested'}},AdsManagerLoadedEvent:{Type:{ADS_MANAGER_LOADED:'adsManagerLoaded'}},AdErrorEvent:{Type:{AD_ERROR:'adError'}},settings:{setVpaidMode:imaNo,setLocale:imaNo,setPlayerType:imaNo,setPlayerVersion:imaNo}}}"
    "}catch(e){}"
    "var isAdScriptUrl=function(u){if(!u)return false;var s=String(u);"
    "if(badUrl(s)||/\\/widget\\/(?:popunder|widget)-core\\.js/i.test(s))return true;"
    "if(!sameOrigin(s)&&/(?:\\/(?:on|bn|pu|popunder|invoke|ad-provider)\\.js(?:\\?|$)|\\/(?:cupsa|xax)\\/|\\/static\\/video\\/bn\\/)/i.test(s))return true;"
    "return false};"
    "try{var origAC=Node.prototype.appendChild,origIB=Node.prototype.insertBefore;"
    "Node.prototype.appendChild=_mask(function(n){try{if(n&&n.tagName==='SCRIPT'&&isAdScriptUrl(n.src||n.getAttribute&&n.getAttribute('src')))return n}catch(e){}return origAC.apply(this,arguments)},origAC);"
    "Node.prototype.insertBefore=_mask(function(n){try{if(n&&n.tagName==='SCRIPT'&&isAdScriptUrl(n.src||n.getAttribute&&n.getAttribute('src')))return n}catch(e){}return origIB.apply(this,arguments)},origIB);"
    "}catch(e){}"
    "var sRoots=[];"
    "try{var origAS=Element.prototype.attachShadow;"
    "if(origAS){Element.prototype.attachShadow=_mask(function(init){"
    "var opt=init?Object.assign({},init,{mode:'open'}):{mode:'open'};"
    "var sr=origAS.call(this,opt);if(sRoots.length<64)sRoots.push(sr);return sr},origAS)}}catch(e){}"
    # Layer 1d: Anti-Fingerprinting (Canvas/Audio/WebGL Farbling + Battery stub) & WebRTC IP Leak Killer (non-SAFE_HOSTS only)
    "try{var _seed=0x811c9dc5;for(var _si=0;_si<host.length;_si++){_seed^=host.charCodeAt(_si);_seed=Math.imul(_seed,16777619)>>>0}"
    "try{var _sk='__s_fp';var _sv=sessionStorage.getItem(_sk);"
    "if(!_sv){var _rb=new Uint32Array(1);if(window.crypto&&crypto.getRandomValues)crypto.getRandomValues(_rb);else _rb[0]=(Date.now()^(Math.random()*0xffffffff))>>>0;_sv=String(_rb[0]);sessionStorage.setItem(_sk,_sv)}"
    "_seed=(_seed^((parseInt(_sv,10)||1337)>>>0))>>>0}catch(e){}"
    "var _dlt=((_seed&1)?1:-1);"
    "if(window.CanvasRenderingContext2D&&CanvasRenderingContext2D.prototype.getImageData){"
    "var _oGID=CanvasRenderingContext2D.prototype.getImageData;"
    "CanvasRenderingContext2D.prototype.getImageData=_mask(function(sx,sy,sw,sh){"
    "var im=_oGID.apply(this,arguments);try{var d=im&&im.data;if(d&&d.length>=4&&im.width*im.height<=250000){"
    "var px=(_seed%(im.width*im.height))*4;if(d[px+3]>0){var ch=(_seed>>4)%3;d[px+ch]=d[px+ch]>0?d[px+ch]-1:1}"
    "}}catch(e){}return im},_oGID)}"
    "if(window.HTMLCanvasElement&&HTMLCanvasElement.prototype.toDataURL){"
    "var _oTDU=HTMLCanvasElement.prototype.toDataURL;"
    "HTMLCanvasElement.prototype.toDataURL=_mask(function(){"
    "try{var w=this.width|0,h=this.height|0;if(w>0&&h>0&&w*h<=250000){"
    "var c2=document.createElement('canvas');c2.width=w;c2.height=h;var g2=c2.getContext('2d');"
    "if(g2){g2.drawImage(this,0,0);var x=_seed%w,y=(_seed>>8)%h;var id=_oGID?_oGID.call(g2,x,y,1,1):g2.getImageData(x,y,1,1);"
    "if(id&&id.data&&id.data[3]>0){var ch=(_seed>>4)%3;id.data[ch]=Math.max(0,Math.min(255,id.data[ch]+_dlt));g2.putImageData(id,x,y)}"
    "return _oTDU.apply(c2,arguments)}}}catch(e){}return _oTDU.apply(this,arguments)},_oTDU)}"
    "if(window.AudioBuffer&&AudioBuffer.prototype.getChannelData){"
    "var _oGCD=AudioBuffer.prototype.getChannelData,_afSet=typeof WeakSet==='function'?new WeakSet():null;"
    "AudioBuffer.prototype.getChannelData=_mask(function(){"
    "var arr=_oGCD.apply(this,arguments);try{if(arr&&arr.length>0&&(!_afSet||!_afSet.has(arr))){"
    "if(_afSet)_afSet.add(arr);arr[0]+=(((_seed&7)-3)||1)*1e-7}}catch(e){}return arr},_oGCD)}"
    "if(navigator&&typeof navigator.getBattery==='function'){"
    "var _oBat=navigator.getBattery;"
    "navigator.getBattery=_mask(function(){return Promise.resolve({charging:true,chargingTime:0,dischargingTime:Infinity,level:1,addEventListener:function(){},removeEventListener:function(){}})},_oBat)}"
    "if(window.RTCPeerConnection){"
    "var _oRTC=window.RTCPeerConnection;"
    "var _wRTC=_mask(function(cfg,cons){var c=cfg?Object.assign({},cfg):{};if(!c.iceTransportPolicy||c.iceTransportPolicy==='all')c.iceTransportPolicy='relay';return new _oRTC(c,cons)},_oRTC);"
    "_wRTC.prototype=_oRTC.prototype;window.RTCPeerConnection=_wRTC;"
    "if(window.webkitRTCPeerConnection)window.webkitRTCPeerConnection=_wRTC}"
    "}catch(e){}"
    # Layer 2: Lock window.open, HTMLAnchorElement.click, HTMLFormElement.submit, synthetic click, fetch/XHR, Location
    "var origOpen=window.open,lastEl=null,lastTs=0;"
    "document.addEventListener('pointerdown',function(ev){if(ev.isTrusted){lastEl=ev.target;lastTs=Date.now()}},true);"
    "var guardedOpen=_mask(function(u,t,s){try{"
    "var url=u?String(u):'';var ua=navigator.userActivation;"
    "if(!url||url==='about:blank'||popBadUrl(url))return null;"
    "if(ua&&!ua.isActive)return null;"
    "if(!sameOrigin(url)){"
    "var ok=false,el=lastEl;if(Date.now()-lastTs<900&&el){"
    "for(var i=0;i<4&&el;i++,el=el.parentElement){"
    "if(el.tagName==='A'&&el.href&&el.href===url&&!popBadUrl(el.href)){ok=true;break}}}"
    "if(!ok)return null}"
    "}catch(e){}return origOpen.apply(this,arguments)},origOpen);"
    "window.open=guardedOpen;"
    "try{Object.defineProperty(window,'open',{value:guardedOpen,writable:false,configurable:false})}catch(e){}"
    "try{var origAClick=HTMLAnchorElement.prototype.click;"
    "HTMLAnchorElement.prototype.click=_mask(function(){try{"
    "var h=this.getAttribute('href')||this.href||'';"
    "if(popBadUrl(h)||(!sameOrigin(h)&&(this.target==='_blank'||!navigator.userActivation||!navigator.userActivation.isActive)))return;"
    "}catch(e){}return origAClick.apply(this,arguments)},origAClick)}catch(e){}"
    "try{var origFSub=HTMLFormElement.prototype.submit;"
    "HTMLFormElement.prototype.submit=_mask(function(){try{"
    "var act=this.getAttribute('action')||'';"
    "if(popBadUrl(act)||((this.target==='_blank'||this.target==='_new')&&act&&!sameOrigin(act)))return;"
    "}catch(e){}return origFSub.apply(this,arguments)},origFSub)}catch(e){}"
    "try{var origDE=EventTarget.prototype.dispatchEvent;"
    "EventTarget.prototype.dispatchEvent=_mask(function(ev){try{"
    "if(ev&&!ev.isTrusted&&ev.type==='click'&&this&&this.tagName==='A'){"
    "var h=this.getAttribute('href')||this.href||'';"
    "if(popBadUrl(h)||!sameOrigin(h))return false}"
    "}catch(e){}return origDE.apply(this,arguments)},origDE)}catch(e){}"
    "try{if(window.fetch){var origFetch=window.fetch;"
    "window.fetch=_mask(function(res){try{var u=typeof res==='string'?res:(res&&res.url?res.url:'');"
    "if(popBadUrl(u))return Promise.resolve(new Response(null,{status:204}))}catch(e){}return origFetch.apply(this,arguments)},origFetch)}}catch(e){}"
    "try{var origXhr=XMLHttpRequest.prototype.open;"
    "XMLHttpRequest.prototype.open=_mask(function(m,u){try{if(popBadUrl(String(u||''))){this.__nsBlk=1;return}}catch(e){}"
    "return origXhr.apply(this,arguments)},origXhr);"
    "var origXSend=XMLHttpRequest.prototype.send;"
    "XMLHttpRequest.prototype.send=_mask(function(){if(this.__nsBlk)return;return origXSend.apply(this,arguments)},origXSend)}catch(e){}"
    "try{var origLA=Location.prototype.assign,origLR=Location.prototype.replace;"
    "if(origLA)Location.prototype.assign=_mask(function(u){if(popBadUrl(String(u||'')))return;return origLA.apply(this,arguments)},origLA);"
    "if(origLR)Location.prototype.replace=_mask(function(u){if(popBadUrl(String(u||'')))return;return origLR.apply(this,arguments)},origLR)}catch(e){}"
    # Layer 3 + 4: Capture-phase Fake-X / Close-button & Invisible-Overlay & Banner Click Hijack Killer
    "var findBannerBox=function(el){"
    "var cur=el,best=el;"
    "for(var i=0;i<7&&cur&&cur!==document.body&&cur!==document.documentElement;i++,cur=cur.parentElement){"
    "var cs=getComputedStyle(cur);var idc=(cur.id||'')+' '+(typeof cur.className==='string'?cur.className:'');"
    "if(cs.position==='fixed'||cs.position==='sticky'||/(catfish|popup|modal|banner|float|ad-|ads-|quangcao|overlay|qc)/i.test(idc)){best=cur}}"
    "return best};"
    "var dropBanner=function(el){try{if(!el||!el.isConnected)return;"
    "var vs=el.tagName==='VIDEO'?[el]:el.querySelectorAll('video');"
    "for(var vi=0;vi<vs.length;vi++){try{vs[vi].pause();vs[vi].removeAttribute('src');vs[vi].load()}catch(e){}}"
    "var p=el.parentElement;el.remove();"
    "for(var i=0;i<2&&p&&p!==document.body&&p!==document.documentElement;i++){"
    "if((p.textContent||'').trim().length>0||p.querySelector('img,video,iframe,a,button,input,canvas'))break;"
    "var np=p.parentElement;p.remove();p=np}}catch(e){}};"
    "var onClickTrap=function(ev){try{"
    "var t=ev.target;if(!t||!t.nodeType)return;"
    "var txt=((t.textContent||'').trim());"
    "var tidc=((t.id||'')+' '+(typeof t.className==='string'?t.className:''));"
    "var looksClose=(txt.length>0&&txt.length<=12&&closeTxtRe.test(txt))||(txt.length<=16&&closeAttrRe.test(tidc));"
    "var ancA=null,cur=t;"
    "for(var i=0;i<6&&cur&&cur!==document.body;i++,cur=cur.parentElement){"
    "if(!ancA&&cur.tagName==='A')ancA=cur;"
    "if(!looksClose&&i<3){var ctxt=(cur.textContent||'').trim();"
    "var cid=(cur.id||'')+' '+(typeof cur.className==='string'?cur.className:'');"
    "if((ctxt.length>0&&ctxt.length<=12&&closeTxtRe.test(ctxt))||(ctxt.length<=16&&closeAttrRe.test(cid)))looksClose=true}}"
    "if(ancA){"
    "var href=ancA.getAttribute('href')||ancA.href||'';"
    "var xOrig=href&&!sameOrigin(href);"
    "if(badUrl(href)){"
    "ev.preventDefault();ev.stopImmediatePropagation();dropBanner(findBannerBox(ancA));return}"
    "if(looksClose&&(xOrig||redirRe.test(href)||ancA.target==='_blank')){"
    "ev.preventDefault();ev.stopImmediatePropagation();dropBanner(findBannerBox(ancA));return}"
    "if(xOrig||redirRe.test(href)||ancA.target==='_blank'){"
    "var r=ancA.getBoundingClientRect();var vw=window.innerWidth||1,vh=window.innerHeight||1;"
    "var csA=getComputedStyle(ancA);"
    "var isShield=(r.width>=vw*0.55&&r.height>=vh*0.55&&(parseFloat(csA.opacity)<=0.15||csA.backgroundColor==='rgba(0, 0, 0, 0)'||csA.backgroundColor==='transparent'));"
    "var im=ancA.querySelector('img,video,canvas,picture');"
    "var isAdBanner=false;"
    "if(im){var ir=im.getBoundingClientRect();var iw=ir.width||0,ih=ir.height||0;"
    "var sr=im.currentSrc||im.src||'';"
    "if((iw>=220&&ih>=28&&ih<=210&&iw/ih>=2.3)||/\\.(gif|webp)(\\?|$)/i.test(sr)||kwRe.test((im.alt||'')+' '+(ancA.title||'')+' '+href))isAdBanner=true}"
    "if(isShield||isAdBanner||csA.position==='fixed'||csA.position==='sticky'){"
    "ev.preventDefault();ev.stopImmediatePropagation();dropBanner(findBannerBox(ancA));return}}}"
    "if(looksClose){"
    "var box=findBannerBox(t);if(box&&box!==document.body){"
    "var bcs=getComputedStyle(box);var isOverlay=(bcs.position==='fixed'||bcs.position==='sticky');"
    "var hasAd=false,ls=box.querySelectorAll('a[href],[onclick]');"
    "for(var k=0;k<ls.length;k++){var lh=ls[k].getAttribute('href')||'';if(suspHref(lh,ls[k])||ls[k].getAttribute('onclick')){hasAd=true;break}}"
    "if((hasAd||isOverlay)&&(box.textContent||'').trim().length<240&&!box.querySelector('input[type=\"password\"],video[controls]')){"
    "ev.preventDefault();ev.stopImmediatePropagation();box.remove();"
    "document.documentElement.style.overflow='';if(document.body)document.body.style.overflow=''}}}"
    "}catch(e){}};"
    "window.addEventListener('click',onClickTrap,true);"
    "window.addEventListener('auxclick',onClickTrap,true);"
    # Layer 5: Back-button history.pushState trap guard
    "try{var origPS=history.pushState,psCnt=0,psWin=0;"
    "history.pushState=_mask(function(st,ti,url){try{"
    "var now=Date.now();if(now-psWin>2500){psWin=now;psCnt=0}"
    "var us=url?String(url):'';"
    "if(badUrl(us)||++psCnt>3)return;"
    "}catch(e){}return origPS.apply(this,arguments)},origPS)}catch(e){}"
    # Layer 6: Web Push spam & Ad ServiceWorker killer
    "try{if(window.Notification){var _oNP=Notification.requestPermission;Notification.requestPermission=_mask(function(){return Promise.resolve('denied')},_oNP)}}catch(e){}"
    "try{if(navigator.serviceWorker&&navigator.serviceWorker.register){"
    "var origSW=navigator.serviceWorker.register;"
    "navigator.serviceWorker.register=_mask(function(u){try{"
    "var s=u?String(u):'';"
    "if(badUrl(s)||/(sw-push|push-sw|onesignal|propeller|monetag|galaksion|evadav|pushground|richpush|notix|izooto)/i.test(s))"
    "return Promise.reject(new Error('blocked'));"
    "}catch(e){}return origSW.apply(this,arguments)},origSW)}}catch(e){}"
    # Layer 8: Ad/redirect document.write guard
    "try{var origDW=document.write;"
    "document.write=_mask(function(s){try{"
    "var t=s?String(s):'';if(adPathRe.test(t)||affRe.test(t)||/<meta[^>]+http-equiv\\s*=\\s*['\"]?refresh/i.test(t))return;"
    "}catch(e){}return origDW.apply(this,arguments)},origDW)}catch(e){}"
    # Layer 7: Zero-Blind-Spot Fixed/Sticky + Self-Hosted PNG/JPG/GIF/WebP/Video/Stacked/Revive/Sponsor Banner Sweeper
    "var sel='.catfish,.catfish-ad,.catfish-ads,.catfish-banner,.catfish_bottom,.catfish_top,#catfish,#catfish-banner,#balloon-ad,#popup-banner,.popup-banner,.popup-ads,.floating-ads,.floating-banner,.banner-floating,.banner-catfish,.sticky-ad,.ad-overlay,.quangcao,.quang-cao,.ads-banner,.ad-banner,.ad-box,.adsbox,.revive-frame,ins[data-revive-zoneid],ins[data-revive-id],.site-header-promo,.site-rail-promo,.home-rail-mini-banner,[class*=\"placement--728\"],[class*=\"placement--320\"],[class*=\"placement--336\"],[class*=\"placement--160\"],[class*=\"placement--catfish\"],[id^=\"admzone\"],[id^=\"div-gpt-ad\"],ins.adsbygoogle';"
    "var unlockScroll=function(){try{"
    "var de=document.documentElement,db=document.body;"
    "if(de&&getComputedStyle(de).overflow==='hidden')de.style.setProperty('overflow','auto','important');"
    "if(db&&getComputedStyle(db).overflow==='hidden')db.style.setProperty('overflow','auto','important');"
    "}catch(e){}};"
    "var inNav=function(el){return !!(el&&el.closest&&el.closest('header,nav,[role=\"navigation\"]'))};"
    "var hasCloseBtn=function(el,br,mr){try{"
    "var refs=[];if(br&&br.width>=80&&br.height>=40)refs.push(br);"
    "else{var er=el.getBoundingClientRect();if(er.width>=80&&er.height>=40)refs.push(er)}"
    "if(mr&&mr.width>=80&&mr.height>=40)refs.push(mr);"
    "else{var fm=el.querySelector('img,picture,canvas,iframe');if(fm){var fr=fm.getBoundingClientRect();if(fr.width>=80&&fr.height>=40)refs.push(fr)}}"
    "var bs=el.querySelectorAll('a,button,span,div,i');"
    "for(var i=0;i<bs.length&&i<36;i++){"
    "var b=bs[i];if(b===el)continue;"
    "var bt=(b.textContent||'').trim();"
    "var bi=(b.id||'')+' '+(typeof b.className==='string'?b.className:'')+' '+(b.getAttribute('aria-label')||'')+' '+(b.getAttribute('title')||'');"
    "if((bt.length>0&&bt.length<=12&&closeTxtRe.test(bt))||(bt.length<=16&&closeAttrRe.test(bi)))return true;"
    "if(bt.length===0&&refs.length>0&&b.querySelector('svg')&&!b.querySelector('img,video,iframe,input')){"
    "var r=b.getBoundingClientRect();"
    "if(r.width>=14&&r.width<=52&&r.height>=14&&r.height<=52&&r.width/r.height>=0.65&&r.width/r.height<=1.55){"
    "var bcs=getComputedStyle(b);"
    "var isAct=(b.tagName==='BUTTON'||b.tagName==='A'||bcs.cursor==='pointer'||bcs.position==='absolute'||bcs.position==='fixed'||parseFloat(bcs.borderRadius)>=8);"
    "if(isAct){for(var ri=0;ri<refs.length;ri++){var rf=refs[ri];"
    "if(r.top>=rf.top-22&&r.top<=rf.top+44&&r.right>=rf.right-44&&r.right<=rf.right+22)return true}}}}}"
    "}catch(e){}return false};"
    "var isPlayerUi=function(el){"
    "var idc=(el.id||'')+' '+(typeof el.className==='string'?el.className:'');"
    "if(/(control|seek|progress|scrub|timeline|time-|volume|mute|caption|subtitle|setting|quality|speed|playlist|episode|chapter|buffer|spinner|loader|\\bfp-ui\\b)/i.test(idc))return true;"
    "return !!el.querySelector('input[type=\"range\"],select,textarea,input[type=\"password\"],.fp-controls,.vjs-control-bar,.jw-controls,.plyr__controls,.art-bottom,[class*=\"control-bar\"],[class*=\"controls\"]')};"
    "var sweepPlayerAds=function(root){try{"
    "if(typeof hookPlayers==='function')hookPlayers();"
    "cleanPlayerConf(window.xnConf);cleanPlayerConf(window.flashvars);"
    # Bait Spoofer: keep empty anti-adblock bait nodes off-screen with 1px height so offsetHeight > 0
    "var baits=root.querySelectorAll('#adsbox,.adsbox,.pub_300x250,.pub_728x90');"
    "for(var bi=0;bi<baits.length&&bi<8;bi++){var bt=baits[bi];"
    "if(bt&&!bt.querySelector('img,iframe,a,video')&&(bt.textContent||'').trim()===''){"
    "bt.style.cssText='display:block!important;visibility:visible!important;position:absolute!important;left:-9999px!important;width:1px!important;height:1px!important;min-height:1px!important;max-height:none!important;opacity:0!important;pointer-events:none!important'}}"
    "var vids=root.querySelectorAll('video');"
    "for(var vi=0;vi<vids.length&&vi<8;vi++){"
    "var v=vids[vi];if(!v||!v.isConnected)continue;"
    "if(!v.__nsV){v.__nsV=1;v.addEventListener('play',sched,{passive:true});v.addEventListener('playing',sched,{passive:true});v.addEventListener('pause',sched,{passive:true});v.addEventListener('loadedmetadata',sched,{passive:true})}"
    "var vr=v.getBoundingClientRect();if(vr.width<160||vr.height<90)continue;"
    "var wrap=v.parentElement,bestWrap=wrap;"
    "for(var up=0;up<5&&wrap&&wrap!==document.body&&wrap!==document.documentElement;up++,wrap=wrap.parentElement){"
    "var wr=wrap.getBoundingClientRect();if(wr.width<=vr.width+60&&wr.height<=vr.height+160)bestWrap=wrap;else break}"
    "if(!bestWrap)continue;"
    "var clearedPlayerAd=false;"
    "var nodes=bestWrap.querySelectorAll('div,section,aside,a,figure,iframe');"
    "for(var ni=0;ni<nodes.length&&ni<140;ni++){"
    "var el=nodes[ni];if(!el||!el.isConnected||el===v||el.contains(v))continue;"
    "var cs=getComputedStyle(el);"
    "if(cs.display==='none'||cs.visibility==='hidden'||parseFloat(cs.opacity)===0)continue;"
    "if(cs.position!=='absolute'&&cs.position!=='fixed')continue;"
    "var er=el.getBoundingClientRect();if(er.width<80||er.height<50)continue;"
    "var ox=Math.max(0,Math.min(vr.right,er.right)-Math.max(vr.left,er.left));"
    "var oy=Math.max(0,Math.min(vr.bottom,er.bottom)-Math.max(vr.top,er.top));"
    "if(ox<60||oy<40)continue;"
    "if(er.height<=68&&(er.bottom>=vr.bottom-20||er.top<=vr.top+20)&&!el.querySelector('img,iframe'))continue;"
    "if(isPlayerUi(el))continue;"
    "var idc=(el.id||'')+' '+(typeof el.className==='string'?el.className:'');"
    "var safeEmbedRe=/(^|\\.)(youtube\\.com|youtube-nocookie\\.com|youtu\\.be|vimeo\\.com|dailymotion\\.com|twitch\\.tv|tiktok\\.com|facebook\\.com|drive\\.google\\.com|soundcloud\\.com|spotify\\.com)$/i;"
    "var isSafeIframe=function(f){try{var u=f.getAttribute('src')||'';if(!u||u==='about:blank')return false;return safeEmbedRe.test((new URL(u,location.href).hostname||'').toLowerCase())}catch(e){return false}};"
    "var hasAdName=/(\\bad\\b|\\bads\\b|ad-|ads-|ad_|ads_|qc|quang|banner|sponsor|promo|vast|preroll|midroll|pause-?ad|player-?ad|overlay-?ad|fxpane)/i.test(idc);"
    "var ifrEl=(el.tagName==='IFRAME')?el:el.querySelector('iframe');"
    "var hasIframe=(!!ifrEl&&!isSafeIframe(ifrEl));"
    "var media=el.tagName==='IFRAME'?el:el.querySelector('img,picture,canvas,iframe');"
    "var hasBgImg=(!media&&cs.backgroundImage&&cs.backgroundImage.indexOf('url(')!==-1);"
    "var mr=media?media.getBoundingClientRect():null;"
    "var links=el.tagName==='A'?[el]:el.querySelectorAll('a[href],[onclick]');"
    "var hasBad=false,hasSusp=false;"
    "for(var li=0;li<links.length&&li<6;li++){"
    "var lh=links[li].getAttribute('href')||'',loc=links[li].getAttribute('onclick')||'';"
    "if(popBadUrl(lh)||popBadUrl(loc)){hasBad=true;break}"
    "if(suspHref(lh,links[li])||loc)hasSusp=true}"
    "var closeB=hasCloseBtn(el,er,mr);"
    "var tlen=(el.textContent||'').trim().length;"
    "var isAdOverlay=hasBad||hasIframe||((!!media||hasBgImg)&&tlen<220&&(hasSusp||closeB||hasAdName))||(hasAdName&&!el.querySelector('button[aria-label*=\"play\" i]')&&tlen<180);"
    "if(isAdOverlay){"
    "var target=el,par=el.parentElement;"
    "while(par&&par!==bestWrap&&!par.contains(v)&&!isPlayerUi(par)){"
    "var pcs=getComputedStyle(par);"
    "if((pcs.position==='absolute'||pcs.position==='fixed')&&par.children.length<=2&&(par.textContent||'').trim().length<=24){target=par;par=par.parentElement}else break}"
    "target.remove();clearedPlayerAd=true}}"
    "if(clearedPlayerAd){"
    "var cw=bestWrap;for(var k=0;k<4&&cw&&cw!==document.body;k++,cw=cw.parentElement){"
    "if(cw.classList){cw.classList.remove('is-ad-visible','vjs-ad-playing','jw-flag-ads')}}"
    "var pAd=bestWrap.querySelectorAll('.kt-player.is-ad-visible,.is-ad-visible');"
    "for(var j=0;j<pAd.length;j++)pAd[j].classList.remove('is-ad-visible')}}"
    "}catch(e){}};"
    # Layer 7d: Sweep blank/srcdoc IAB banner & autoplay-video DGA iframes (__clb-spot_*, AdSpyglass, Clickadu, ExoClick)
    "var sweepBlankAdIframes=function(root){try{"
    "var fs=root.querySelectorAll('iframe');"
    "for(var i=0;i<fs.length&&i<40;i++){"
    "var f=fs[i];if(!f||!f.isConnected||inNav(f))continue;"
    "var fid=f.id||'',fsrc=f.getAttribute('src')||'';"
    "if(/^(__clb-spot|aswift_|google_ads_iframe|ts_ad_)/i.test(fid)||/aid=(start_html|pause_html|pre_roll|post_roll)/i.test(fsrc)){dropBanner(f);continue}"
    "var isBlank=(!fsrc||fsrc==='about:blank'||f.hasAttribute('srcdoc'));"
    "if(!isBlank)continue;"
    "var r=f.getBoundingClientRect();var w=r.width||0,h=r.height||0;"
    "if(w<120||h<40)continue;"
    "var kill=false;"
    "try{var fd=f.contentDocument;if(fd&&fd.body){"
    "if(fd.querySelector('form,input,textarea'))continue;"
    "var av=fd.querySelector('video');if(av&&!av.controls&&(av.autoplay||av.muted||av.loop))kill=true;"
    "if(!kill&&fd.querySelector('[style*=\"cursor:pointer\"],[style*=\"cursor: pointer\"]')&&(w<=360&&h<=280))kill=true"
    "}}catch(e){}"
    "var isIab=(!f.title&&!/dialog|application|region/i.test(f.getAttribute('role')||'')&&((w>=290&&w<=340&&((h>=45&&h<=110)||(h>=240&&h<=265)))||(w>=715&&w<=740&&h>=80&&h<=105)||(w>=150&&w<=175&&h>=580&&h<=615)));"
    "if(kill||isIab)dropBanner(f)}"
    "}catch(e){}};"
    "var sweepRoot=function(root){try{"
    "var ns=root.querySelectorAll(sel);"
    "for(var i=0;i<ns.length;i++){var nx=ns[i];if(nx.matches&&nx.matches('#adsbox,.adsbox')&&!nx.querySelector('img,iframe,a,video')&&(nx.textContent||'').trim()==='')continue;dropBanner(nx)}"
    "var vw=window.innerWidth||0,vh=window.innerHeight||0;"
    "if(vw<=0||vh<=0)return;"
    "var removedModal=false;"
    # 7a. Collect fixed/sticky/catfish/popup candidates from BOTH head & tail of body + targeted attributes
    "var candSet=new Set();"
    "var pushC=function(n){if(n&&n.nodeType===1&&candSet.size<320)candSet.add(n)};"
    "var body=(root===document)?document.body:root;"
    "if(body&&body.children){"
    "var bc=body.children,bl=bc.length;"
    "for(var i=0;i<Math.min(bl,40);i++){pushC(bc[i]);var gc=bc[i].children;for(var g=0;g<Math.min(gc.length,6);g++)pushC(gc[g])}"
    "for(var i=Math.max(0,bl-80);i<bl;i++){pushC(bc[i]);var gc=bc[i].children;for(var g=0;g<Math.min(gc.length,6);g++)pushC(gc[g])}}"
    "var qSel=root.querySelectorAll('iframe,ins,aside,[style*=\"fixed\"],[style*=\"sticky\"],[style*=\"z-index\"],[class*=\"banner\"],[class*=\"catfish\"],[class*=\"popup\"],[class*=\"modal\"],[class*=\"float\"],[class*=\"ad-\"],[class*=\"ads-\"],[class*=\"ads_\"],[class*=\"quang\"],[class*=\"qc\"],[class*=\"sponsor\"],[class*=\"overlay\"],[id*=\"banner\"],[id*=\"catfish\"],[id*=\"popup\"],[id*=\"float\"],[id*=\"ad-\"],[id*=\"ads-\"],[id*=\"qc\"]');"
    "for(var qi=0;qi<qSel.length;qi++)pushC(qSel[qi]);"
    "candSet.forEach(function(c){"
    "if(!c||!c.isConnected)return;"
    "if(c.tagName==='HEADER'||c.tagName==='NAV'||c.getAttribute('role')==='navigation')return;"
    "if(c.querySelector('input[type=\"search\"],input[type=\"password\"],video[controls]'))return;"
    "var cs=getComputedStyle(c);if(cs.position!=='fixed'&&cs.position!=='sticky')return;"
    "var zi=parseInt(cs.zIndex,10)||0;var r=c.getBoundingClientRect();"
    "if(r.width<20||r.height<20)return;"
    "var op=parseFloat(cs.opacity);var bg=cs.backgroundColor||'';"
    "if(zi>=100&&r.width>=vw*0.55&&r.height>=vh*0.55&&(op<=0.12||bg==='transparent'||bg==='rgba(0, 0, 0, 0)')){"
    "c.remove();removedModal=true;return}"
    "if(zi>=5&&r.width>=vw*0.80&&r.height>=vh*0.80&&!c.querySelector('input,textarea,select,video,form')&&(c.textContent||'').trim().length<24){"
    "var idc=(c.id||'')+' '+(typeof c.className==='string'?c.className:'');"
    "var isDim=(bg.indexOf('rgba(')===0&&bg!=='rgba(0, 0, 0, 0)')||(op>0&&op<0.95);"
    "if(isDim||/(popup|modal|overlay|backdrop|dim|mask|ads|quang|banner)/i.test(idc)){c.remove();removedModal=true;return}}"
    "var ctxtLow=(c.textContent||'').trim();"
    "if(r.width>=vw*0.45&&r.height>=100&&ctxtLow.length>=12&&ctxtLow.length<600&&!c.querySelector('input[type=\"password\"],video')&&/(t[aắ]t\\s*(tr[iì]nh\\s*)?(ch[aặ]n\\s*)?qu[aả]ng\\s*c[aá]o|ph[aá]t\\s*hi[eệ]n\\s*(tr[iì]nh\\s*)?ch[aặ]n\\s*qu[aả]ng\\s*c[aá]o|disable\\s*(your\\s*)?ad\\s*block|ad\\s*block\\s*detected|turn\\s*off\\s*(your\\s*)?ad\\s*block)/i.test(ctxtLow)){"
    "c.remove();removedModal=true;return}"
    # Annoyance killer: GDPR Cookie Banners & Open-in-App nags (only fixed/sticky bars <= 360px without password/video)
    "if(r.width>=vw*0.50&&r.height>=36&&r.height<=360&&ctxtLow.length>=12&&ctxtLow.length<500&&!c.querySelector('input[type=\"password\"],video')&&/(accept\\s+(all\\s+)?cookies|we\\s+use\\s+cookies|cookie\\s+settings|ch[aấ]p\\s*nh[aậ]n\\s*cookie|m[oở]\\s*trong\\s*[uứ]ng\\s*d[uụ]ng|open\\s+in\\s+app)/i.test(ctxtLow)){"
    "c.remove();removedModal=true;return}"
    "var links=c.tagName==='A'?[c]:c.querySelectorAll('a[href],[onclick]');"
    "var hasBad=false,hasSusp=false;"
    "for(var li=0;li<links.length&&li<8;li++){"
    "var lh=links[li].getAttribute('href')||'',loc=links[li].getAttribute('onclick')||'';"
    "if(popBadUrl(lh)||popBadUrl(loc)){hasBad=true;break}"
    "if(suspHref(lh,links[li])||loc)hasSusp=true}"
    "if(hasBad){c.remove();removedModal=true;return}"
    "var hasMedia=!!c.querySelector('img,video,canvas,picture,iframe');"
    "var tlen=(c.textContent||'').trim().length;"
    "var closeB=hasCloseBtn(c,r);"
    "var isEdgeBar=(r.width>=vw*0.60&&r.height>=28&&r.height<=Math.max(260,vh*0.35)&&(r.bottom>=vh-36||r.top<=36));"
    "var isSideFloat=(r.width>=48&&r.width<=220&&r.height>=180&&(r.left<=24||r.right>=vw-24));"
    "var isCenterPop=(zi>=50&&r.width>=vw*0.42&&r.height>=100&&r.height<=vh*0.88&&(closeB||hasSusp));"
    "if(hasMedia&&tlen<220&&(hasSusp||closeB)&&(isEdgeBar||isSideFloat||isCenterPop||zi>=99)){"
    "c.remove();removedModal=true}});"
    # 7e (FIRST). Pluck hardcoded gambling sponsor logo badges (e.g. MAY88 stamped inside movie cards)
    # & 'Tai Tro boi' / 'Nha cai uy tin' widgets BEFORE 7b so movie cards <a href="/phim/..."> stay 100% intact!
    "var spImgs=root.querySelectorAll('img[alt],img[src]');"
    "for(var si=0;si<spImgs.length&&si<240;si++){"
    "var sim=spImgs[si];if(!sim||!sim.isConnected)continue;"
    "var salt=(sim.alt||'').trim(),ssrc=sim.getAttribute('src')||sim.src||'';"
    "if((salt&&salt.length<=24&&brandAltRe.test(salt))||/(may-logo|may88-logo|debet-logo|8xbet-logo)/i.test(ssrc)){"
    "var sp=sim.parentElement;sim.remove();"
    "if(sp&&sp!==document.body&&sp.tagName!=='A'&&(sp.textContent||'').trim().length<=2&&!sp.querySelector('img,video,a,button,input'))sp.remove()}}"
    "var spSpans=root.querySelectorAll('span,div,p,h2,h3');"
    "for(var ti=0;ti<spSpans.length&&ti<240;ti++){"
    "var se=spSpans[ti];if(!se||!se.isConnected)continue;"
    "var stx=(se.textContent||'').trim();"
    "if(se.children.length<=1&&stx.length>=8&&stx.length<=28&&/^(?:[-–—·]\\s*)?t[aà]i\\s*tr[oợ]\\s*b[oở]i$/i.test(stx)){"
    "var pr=se.previousSibling;for(var pi=0;pi<4&&pr;pi++){var p2=pr.previousSibling;"
    "if(pr.nodeType===8){pr=p2;continue}"
    "if(pr.nodeType===3&&/^[\\s\\-–—·:]+$/.test(pr.nodeValue||'')){pr.remove();pr=p2;continue}break}"
    "se.remove();continue}"
    "if((se.tagName==='H2'||se.tagName==='H3')&&stx.length<=40&&/nh[aà]\\s*c[aá]i\\s*uy\\s*t[ií]n/i.test(stx)){"
    "var sec=se.closest('section,aside')||se.parentElement;"
    "if(sec&&sec!==document.body&&!sec.querySelector('a[href*=\"/phim/\"],a[href*=\"/truyen/\"],video'))sec.remove()}}"
    # 7b. Sweep inline self-hosted PNG/JPG/GIF/WebP/Video gambling banners & stacked banner strips
    "var mediaNodes=root.querySelectorAll('a[href] img,a[href] video,a[href] picture,[onclick] img,[onclick] video');"
    "var mLim=Math.min(mediaNodes.length,200);"
    "var stackParents=new Map();"
    "for(var k=0;k<mLim;k++){"
    "var m=mediaNodes[k];if(!m||!m.isConnected)continue;"
    "var a=m.closest('a[href],[onclick]');if(!a||!a.isConnected||inNav(a))continue;"
    "var ah=a.getAttribute('href')||'',oc=a.getAttribute('onclick')||'';"
    "var src=m.currentSrc||m.src||'';"
    "var isSusp=suspHref(ah,a)||!!oc;"
    "var meta=(m.alt||'')+' '+(a.title||'')+' '+ah+' '+oc+' '+(typeof a.className==='string'?a.className:'')+' '+(a.id||'');"
    "if(badUrl(ah)||badUrl(oc)||(isSusp&&kwRe.test(meta))){dropBanner(a);continue}"
    "var ir=m.getBoundingClientRect();"
    "if(m.tagName==='IMG'&&m.complete&&m.naturalWidth===0&&(isSusp||(ir.width>=Math.min(200,vw*0.55)&&ir.height<=200&&(!m.alt||m.alt.length<=2)))){"
    "dropBanner(a);continue}"
    "var w=ir.width||m.naturalWidth||0,h=ir.height||m.naturalHeight||0;"
    "if(w<120||h<24)continue;"
    "if(h<=54&&w<=190&&ir.top>=0&&ir.top<90)continue;"
    "var ratio=w/h;"
    "var isGif=/\\.gif(\\?|$)/i.test(src),isWebp=/\\.webp(\\?|$)/i.test(src);"
    "if(isSusp&&((w>=Math.min(240,vw*0.65)&&h>=28&&h<=210&&ratio>=2.35)||"
    "(isGif&&w>=150&&h>=32&&h<=450)||(isWebp&&w>=200&&h>=32&&h<=260&&ratio>=2.0)||"
    "(m.tagName==='VIDEO'&&!m.controls&&w>=200&&h<=220&&ratio>=2.0))){"
    "dropBanner(a);continue}"
    "if(isSusp&&w>=vw*0.62&&h>=28&&h<=210&&ratio>=1.95&&a.parentElement){"
    "var pe=a.parentElement;var arr=stackParents.get(pe)||[];arr.push(a);stackParents.set(pe,arr)}}"
    "stackParents.forEach(function(arr){if(arr.length>=2){for(var i=0;i<arr.length;i++)dropBanner(arr[i])}});"
    # 7c. Sweep absolute/fixed overlay ads inside video players (square/rect self-hosted cards, SVG close X)
    "sweepPlayerAds(root);"
    "sweepBlankAdIframes(root);"
    # Kèo #10 & #13: Unlock scroll + clear paywall blur & anti-copy locks on untrusted reading sites
    "if(removedModal){unlockScroll();try{var bl=root.querySelectorAll('[style*=\"blur(\"]');for(var bi=0;bi<bl.length&&bi<16;bi++){if((bl[bi].textContent||'').trim().length>80)bl[bi].style.setProperty('filter','none','important')}}catch(e){}}"
    "if(root===document&&!document.__nsCp){document.__nsCp=1;try{"
    "var _clrCp=function(ev){ev.stopPropagation()};"
    "['copy','cut','selectstart','contextmenu'].forEach(function(t){document.addEventListener(t,_clrCp,true)});"
    "document.oncopy=null;document.onselectstart=null;document.oncontextmenu=null;"
    "if(document.body){document.body.oncopy=null;document.body.onselectstart=null;document.body.oncontextmenu=null}"
    "var _as=document.querySelectorAll('body,main,article,p,#content,#chapter-content,.chapter-c,.content,.reading-content,.detail-content,.entry-content,.post-content,[style*=\"user-select\"]');"
    "for(var ai=0;ai<_as.length&&ai<64;ai++){var acs=getComputedStyle(_as[ai]);if(acs.userSelect==='none'||acs.webkitUserSelect==='none'){_as[ai].style.setProperty('user-select','text','important');_as[ai].style.setProperty('-webkit-user-select','text','important')}}"
    "}catch(e){}}"
    "}catch(e){}};"
    "var clean=function(){sweepRoot(document);for(var i=0;i<sRoots.length;i++)sweepRoot(sRoots[i])};"
    "var tmr=0,sched=function(){if(tmr)return;tmr=setTimeout(function(){tmr=0;clean()},180)};"
    "if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',clean,{once:true});else clean();"
    "window.addEventListener('load',clean,{once:true});"
    "setTimeout(clean,900);"
    "setTimeout(clean,2200);"
    "document.addEventListener('load',function(ev){if(ev.target&&ev.target.tagName==='IMG')sched()},true);"
    "document.addEventListener('error',function(ev){if(ev.target&&ev.target.tagName==='IMG')sched()},true);"
    "if(typeof MutationObserver==='function'){"
    "var rootEl=document.documentElement||document.body;"
    "if(rootEl)new MutationObserver(sched).observe(rootEl,{childList:true,subtree:true})}"
    "var scTmr=0;window.addEventListener('scroll',function(){if(scTmr)return;scTmr=setTimeout(function(){scTmr=0;clean()},700)},{passive:true});"
    "}catch(e){}})();"
)

M3U8_AD_PATTERNS: tuple[str, ...] = (
    "adsegment", "ad_segment", "ad-segment", "ad_break", "adbreak", "ad-break",
    "stitched-ad", "/ads/", "doubleclick", "googlesyndication", "dai.google.com",
    "/vast/", "/vast.xml", "vast_", "/vmap/", "/vmap.xml", "vmap_", "preroll", "midroll", "postroll",
    "quangcao", "nhacai", "keonhacai",
    "bet88", "kubet", "jun88", "hi88", "fb88", "w88.", "/w88/",
    "789bet", "new88", "shbet", "mb66", "f8bet", "okvip", "ae888", "sv388",
    "go88", "sunwin", "rikvip", "hitclub", "b52club", "iwin", "1xbet", "fun88",
    "m88.", "bk8.", "k8bet", "/k8/", ".k8.", "s666", "qh88", "mu88", "ta88", "da88",
    "vb777", "rr88", "qq88", "u888", "abc8", "j88.", "88clb", "33win", "23win",
    "king88", "betvisa", "v9bet", "dabet", "sin88", "uk88", "red88", "zbet",
    "five88", "lucky88", "mibet", "debet", "sv88", "nbet", "fabet", "oxbet",
    "bong88", "sbobet", "vnloto", "loto188", "kuwin", "77win", "ok9.",
    "uu88", "ww88", "gk88", "cm88", "mm88", "nohu", "tx88",
    "8xbet", "thabet", "vn88.", "/vn88/", "11bet", "may88", "fcb8.",
    "lode88", "sodo66", "d9bet", "sv66.", "w388", "ku11.", "jbovn",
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


def fnv1a_domain_hash40(domain: str) -> int:
    return fnv1a_domain_hash(domain) >> 24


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
        if line.startswith("http://") or line.startswith("https://"):
            rest = line.split("://", 1)[1]
            host_port = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
            if "@" in host_port:
                host_port = host_port.rsplit("@", 1)[1]
            if ":" in host_port:
                host_port = host_port.split(":", 1)[0]
            dom = normalize_domain(host_port)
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
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, len(ONLINE_SOURCES))) as pool:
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
    phish_hashes40: tuple[int, ...] = ()


def _is_under_protected_subtree(domain: str, suffixes: tuple[str, ...]) -> bool:
    return any(domain == suf or domain.endswith("." + suf) for suf in suffixes)


def merge_filter_sets(source_results: Iterable[SourceFetchResult]) -> BuildArtifacts:
    online_blocked: set[str] = set()
    online_phish: set[str] = set()
    online_exceptions: set[str] = set()
    src_tuple = tuple(source_results)
    for res in src_tuple:
        if res.ok:
            if res.name in PHISHING_SOURCE_NAMES:
                filtered_p = {d for d in res.blocked if d not in PHISH_SHARED_PLATFORM_ROOTS}
                online_phish.update(filtered_p)
                online_blocked.update(filtered_p)
            else:
                online_blocked.update(res.blocked)
            online_exceptions.update(res.exceptions)

    builtin_blocked = {d for x in BUILTIN_BLOCKED_DOMAINS if (d := normalize_domain(x))}
    builtin_phish = {d for x in BUILTIN_PHISHING_DOMAINS if (d := normalize_domain(x))}
    untouchable_allow = {d for x in UNTOUCHABLE_ALLOW_DOMAINS if (d := normalize_domain(x, allow_ipv4=True))}
    sni_bypass = {d for x in SNI_BYPASS_DOMAINS if (d := normalize_domain(x, allow_ipv4=True))}

    blocked = (online_blocked - online_exceptions) | builtin_blocked | builtin_phish
    blocked -= untouchable_allow
    blocked -= sni_bypass
    blocked = {d for d in blocked if not _is_under_protected_subtree(d, PROTECTED_SUBTREE_SUFFIXES)}

    phish = (online_phish - online_exceptions) | builtin_phish
    phish -= untouchable_allow
    phish -= sni_bypass
    phish -= PHISH_SHARED_PLATFORM_ROOTS
    phish = {d for d in phish if not _is_under_protected_subtree(d, PROTECTED_SUBTREE_SUFFIXES)}

    allow = (online_exceptions - blocked) | untouchable_allow

    domain_hashes = tuple(sorted({fnv1a_domain_hash(d) for d in blocked}))
    allow_hashes = tuple(sorted({fnv1a_domain_hash(d) for d in allow}))
    sni_bypass_hashes = tuple(sorted({fnv1a_domain_hash(d) for d in sni_bypass}))
    phish_hashes40 = tuple(sorted({fnv1a_domain_hash40(d) for d in phish}))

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
        phish_hashes40=phish_hashes40,
    )


def _pad_to_8(buf: bytearray) -> None:
    rem = (NSFL_HEADER_SIZE + len(buf)) % 8
    if rem:
        buf.extend(b"\x00" * (8 - rem))


def _append_common_sections(body: bytearray, artifacts: BuildArtifacts) -> dict[str, int]:
    def cur_off() -> int:
        return NSFL_HEADER_SIZE + len(body)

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

    if artifacts.phish_hashes40:
        body.extend(b"PHSH")
        body.extend(struct.pack("<I", len(artifacts.phish_hashes40)))
        p_acc = 0
        for h40 in artifacts.phish_hashes40:
            delta = h40 - p_acc
            p_acc = h40
            while True:
                b = delta & 0x7F
                delta >>= 7
                if delta:
                    body.append(b | 0x80)
                else:
                    body.append(b)
                    break

    return {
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
        "phish_count": len(artifacts.phish_hashes40),
    }


def pack_nsfl_body(artifacts: BuildArtifacts) -> tuple[bytes, dict[str, int]]:
    body = bytearray()
    _pad_to_8(body)
    domain_off = NSFL_HEADER_SIZE + len(body)
    if artifacts.domain_hashes:
        body.extend(struct.pack(f"<{len(artifacts.domain_hashes)}Q", *artifacts.domain_hashes))
    common = _append_common_sections(body, artifacts)
    body_bytes = bytes(body)
    return body_bytes, {
        "version": NSFL_VERSION,
        "body_crc32": crc32_ieee(body_bytes),
        "domain_count": len(artifacts.domain_hashes),
        "domain_off": domain_off,
        "reserved0": 0,
        "reserved1": 0,
        **common,
    }


def pack_nsfl_body_v2(artifacts: BuildArtifacts) -> tuple[bytes, dict[str, int]]:
    body = bytearray()
    domain_off = NSFL_HEADER_SIZE + len(body)
    d40 = sorted({h >> 24 for h in artifacts.domain_hashes})
    acc = 0
    for h40 in d40:
        delta = h40 - acc
        acc = h40
        while True:
            b = delta & 0x7F
            delta >>= 7
            if delta:
                body.append(b | 0x80)
            else:
                body.append(b)
                break
    common = _append_common_sections(body, artifacts)
    unpacked_body = bytes(body)
    compressed_body = lzma.compress(
        unpacked_body, format=lzma.FORMAT_RAW, filters=[NSFL_V2_LZMA_FILTER]
    )
    if lzma.decompress(
        compressed_body, format=lzma.FORMAT_RAW, filters=[NSFL_V2_LZMA_FILTER]
    ) != unpacked_body:
        raise RuntimeError("NSFL v2 LZMA1 round-trip verification failed")
    return compressed_body, {
        "version": NSFL_VERSION_V2,
        "body_crc32": crc32_ieee(compressed_body),
        "domain_count": len(d40),
        "domain_off": domain_off,
        "reserved0": len(unpacked_body),
        "reserved1": NSFL_V2_LZMA_PROPS,
        **common,
    }


def pack_nsfl_header(layout: dict[str, int], *, filter_rev: int, timestamp: int) -> bytes:
    return HEADER_STRUCT.pack(
        NSFL_MAGIC,
        int(layout.get("version", NSFL_VERSION)),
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
        int(layout.get("reserved0", 0)),
        int(layout.get("reserved1", 0)),
    )


def _bsearch(sorted_arr: tuple[int, ...], target: int) -> bool:
    idx = bisect.bisect_left(sorted_arr, target)
    return idx < len(sorted_arr) and sorted_arr[idx] == target


def verify_nsfl_strict(data: bytes, *, offline: bool = False) -> None:
    """Strict structural, cryptographic, policy, and forbidden-string verification for v1 & v2."""
    if len(data) < NSFL_HEADER_SIZE:
        raise ValueError("NSFL truncated")
    vals = HEADER_STRUCT.unpack_from(data, 0)
    (
        magic, version, _ts, filter_rev, body_crc32,
        dom_n, dom_off, allow_n, allow_off, sni_n, sni_off,
        url_n, url_off, url_len, css_off, css_len, js_off, js_len,
        m3u8_n, m3u8_off, m3u8_len, res0, res1,
    ) = vals

    if magic != NSFL_MAGIC or version not in (NSFL_VERSION, NSFL_VERSION_V2) or filter_rev < 1:
        raise ValueError("Invalid NSFL header fields")
    if crc32_ieee(memoryview(data)[NSFL_HEADER_SIZE:]) != body_crc32:
        raise ValueError("NSFL CRC32 mismatch")

    if version == NSFL_VERSION:
        if res0 != 0 or res1 != 0:
            raise ValueError("Non-zero reserved fields in v1")
        logical = data
    else:
        if res0 == 0 or res0 > 32 * 1024 * 1024 or res1 > 224:
            raise ValueError("Invalid NSFL v2 reserved metadata")
        lc, lp, pb = res1 % 9, (res1 // 9) % 5, res1 // 45
        unpacked = lzma.decompress(
            data[NSFL_HEADER_SIZE:],
            format=lzma.FORMAT_RAW,
            filters=[{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 22, "lc": lc, "lp": lp, "pb": pb}],
        )
        if len(unpacked) != res0:
            raise ValueError("NSFL v2 unpacked size mismatch")
        logical = data[:NSFL_HEADER_SIZE] + unpacked

    def read_sorted_u64(off: int, count: int, name: str) -> tuple[int, ...]:
        if off % 8 != 0 or off < NSFL_HEADER_SIZE or off + count * 8 > len(logical):
            raise ValueError(f"{name} offset/bounds invalid")
        arr = struct.unpack_from(f"<{count}Q", logical, off) if count else ()
        for i in range(1, len(arr)):
            if arr[i - 1] >= arr[i]:
                raise ValueError(f"{name} unsorted/duplicate at {i}")
        return arr

    if version == NSFL_VERSION:
        doms = read_sorted_u64(dom_off, dom_n, "domains")
        doms40: tuple[int, ...] = ()
    else:
        if dom_off < NSFL_HEADER_SIZE or dom_off > len(logical):
            raise ValueError("v2 domain_off invalid")
        pos, end, acc = dom_off, len(logical), 0
        d40_list: list[int] = []
        for idx in range(dom_n):
            delta, shift, ok_v = 0, 0, False
            while pos < end and shift < 64:
                b = logical[pos]
                pos += 1
                delta |= (b & 0x7F) << shift
                if (b & 0x80) == 0:
                    ok_v = True
                    break
                shift += 7
            if not ok_v or (idx > 0 and delta == 0):
                raise ValueError(f"v2 domain varint invalid at {idx}")
            acc += delta
            if acc >= (1 << 40):
                raise ValueError(f"v2 domain hash40 overflow at {idx}")
            d40_list.append(acc)
        doms = ()
        doms40 = tuple(d40_list)

    allows = read_sorted_u64(allow_off, allow_n, "allow")
    snis = read_sorted_u64(sni_off, sni_n, "sni_bypass")

    min_domains = 100 if offline else 100_000
    if dom_n < min_domains:
        raise ValueError(f"Suspiciously low domain_count={dom_n} (< {min_domains})")
    if allow_n < len(set(UNTOUCHABLE_ALLOW_DOMAINS)):
        raise ValueError(f"allow_count too small: {allow_n}")
    if sni_n < len(set(SNI_BYPASS_DOMAINS)):
        raise ValueError(f"sni_bypass_count too small: {sni_n}")
    if url_n < 60 or css_len < 300 or js_len < 600 or m3u8_n < 60:
        raise ValueError("URL/CSS/JS/M3U8 section count/length below safety threshold")

    pos, end = url_off, url_off + url_len
    if url_off < NSFL_HEADER_SIZE or end > len(logical):
        raise ValueError("url_rule bounds invalid")
    for _ in range(url_n):
        if pos + 6 > end:
            raise ValueError("Truncated UrlRuleHeader")
        _flags, hlen, plen = URL_RULE_HEADER_STRUCT.unpack_from(logical, pos)
        pos += 6 + hlen + plen
    if pos != end:
        raise ValueError("url_rule trailing bytes")

    if css_off + css_len > len(logical) or js_off + js_len > len(logical):
        raise ValueError("CSS/JS bounds invalid")
    logical[css_off : css_off + css_len].decode("utf-8")
    logical[js_off : js_off + js_len].decode("utf-8")

    pos, end = m3u8_off, m3u8_off + m3u8_len
    if m3u8_off < NSFL_HEADER_SIZE or end > len(logical):
        raise ValueError("m3u8_rule bounds invalid")
    for _ in range(m3u8_n):
        if pos + 2 > end:
            raise ValueError("Truncated m3u8 length")
        (plen,) = M3U8_LEN_STRUCT.unpack_from(logical, pos)
        pos += 2 + plen
    if pos != end:
        raise ValueError("m3u8_rule trailing bytes")

    def dom_blocked(d: str) -> bool:
        if version == NSFL_VERSION:
            return _bsearch(doms, fnv1a_domain_hash(d))
        return _bsearch(doms40, fnv1a_domain_hash40(d))

    for ad_dom in (
        "doubleclick.net", "ad.xiaomi.com", "admicro.vn", "eclick.vn",
        "kubet.com", "8xbet.com", "may88.com", "debet.com", "go88.com", "sunwin.com", "hitclub.com", "okvip.com",
    ):
        if not dom_blocked(ad_dom):
            raise ValueError(f"Expected ad/gambling domain missing: {ad_dom}")
    for safe_dom in UNTOUCHABLE_ALLOW_DOMAINS:
        h = fnv1a_domain_hash(safe_dom)
        if dom_blocked(safe_dom):
            raise ValueError(f"Untouchable domain leaked into blocklist: {safe_dom}")
        if not _bsearch(allows, h):
            raise ValueError(f"Untouchable domain missing from allowlist: {safe_dom}")
    for bank in (
        "vietcombank.com.vn", "vcb.com.vn", "mbbank.com.vn", "momo.vn", "mservice.io",
        "vneid.gov.vn", "shopee.com.vn", "epass.com.vn", "vietlott.vn",
        "sy-svc-node.workers.dev", "github.com",
    ):
        if not _bsearch(snis, fnv1a_domain_hash(bank)):
            raise ValueError(f"SNI bypass missing critical domain: {bank}")

    for raw_buf in (data, logical):
        low = raw_buf.lower()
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
    info_v2: dict[str, Any] | None = None,
) -> None:
    """Update ONLY manifest['netshield']['filters'] (and ['filters_v2']), preserving default_mode & daemon."""
    ns = manifest.get("netshield")
    if not isinstance(ns, dict):
        ns = {"default_mode": 0}
        manifest["netshield"] = ns
    elif "default_mode" not in ns:
        ns["default_mode"] = 0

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
    if info_v2 is not None:
        ns["filters_v2"] = {
            "url": f"https://github.com/{repo}/releases/download/{release_tag}/{NSFL_V2_ASSET_NAME}",
            "sha256": info_v2["sha256"],
            "filter_rev": info_v2["filter_rev"],
            "size": info_v2["size"],
            "timestamp": info_v2["timestamp"],
            "domain_count": info_v2["domain_count"],
            "allow_count": info_v2["allow_count"],
            "sni_bypass_count": info_v2["sni_bypass_count"],
            "url_rule_count": info_v2["url_rule_count"],
            "m3u8_rule_count": info_v2["m3u8_rule_count"],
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
    out_v2_path: Path | None = None,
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
    res: dict[str, Any] = {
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
    if out_v2_path is not None:
        body_v2, layout_v2 = pack_nsfl_body_v2(artifacts)
        blob_v2 = pack_nsfl_header(layout_v2, filter_rev=filter_rev, timestamp=ts) + body_v2
        verify_nsfl_strict(blob_v2, offline=offline)
        write_bytes_atomic(out_v2_path, blob_v2)
        res["v2"] = {
            "path": str(out_v2_path),
            "size": len(blob_v2),
            "sha256": hashlib.sha256(blob_v2).hexdigest().upper(),
            "filter_rev": filter_rev,
            "timestamp": ts,
            "body_crc32": layout_v2["body_crc32"],
            "domain_count": layout_v2["domain_count"],
            "allow_count": layout_v2["allow_count"],
            "sni_bypass_count": layout_v2["sni_bypass_count"],
            "url_rule_count": layout_v2["url_rule_count"],
            "m3u8_rule_count": layout_v2["m3u8_rule_count"],
        }
    return res


def write_step_summary(markdown: str) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    with Path(summary_path).open("a", encoding="utf-8", newline="\n") as f:
        f.write(markdown)
        f.write("\n")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build, verify, and sync NetShield Filter Lists (NSFL v1 + v2)."
    )
    parser.add_argument("--manifest", default="manifest.json", help="Path to manifest.json")
    parser.add_argument("--out", default="", help="Optional output path for netshield_filters.nsfl")
    parser.add_argument("--out-v2", default="", help="Optional output path for netshield_filters_v2.nsfl")
    parser.add_argument("--dry-run", action="store_true", help="Build & verify only; do not upload or modify manifest.json")
    parser.add_argument("--upload-release", action="store_true", help="Upload v1 + v2 assets to GitHub Release & update manifest.json")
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
    existing_filters_v2 = existing_ns.get("filters_v2") if isinstance(existing_ns.get("filters_v2"), dict) else {}
    old_rev = int(existing_filters.get("filter_rev", 0) or 0)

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
    body_v2_bytes, layout_v2 = pack_nsfl_body_v2(artifacts)

    if (
        not args.force
        and is_payload_unchanged(existing_filters, body_bytes, layout)
        and is_payload_unchanged(existing_filters_v2, body_v2_bytes, layout_v2)
    ):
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
    blob_v2 = pack_nsfl_header(layout_v2, filter_rev=new_rev, timestamp=new_ts) + body_v2_bytes

    try:
        verify_nsfl_strict(blob, offline=args.offline)
        verify_nsfl_strict(blob_v2, offline=args.offline)
    except Exception as exc:
        print(f"[ERROR] NSFL strict verification failed: {exc}", file=sys.stderr)
        return 1

    sha256_hex = hashlib.sha256(blob).hexdigest().upper()
    sha256_v2_hex = hashlib.sha256(blob_v2).hexdigest().upper()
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
    info_v2 = {
        "size": len(blob_v2),
        "sha256": sha256_v2_hex,
        "filter_rev": new_rev,
        "timestamp": new_ts,
        "body_crc32": layout_v2["body_crc32"],
        "domain_count": layout_v2["domain_count"],
        "allow_count": layout_v2["allow_count"],
        "sni_bypass_count": layout_v2["sni_bypass_count"],
        "url_rule_count": layout_v2["url_rule_count"],
        "m3u8_rule_count": layout_v2["m3u8_rule_count"],
    }

    temp_dir: Path | None = None
    try:
        if args.out:
            out_path = Path(args.out).resolve()
            out_v2_path = Path(args.out_v2).resolve() if args.out_v2 else out_path.with_name(NSFL_V2_ASSET_NAME)
        else:
            temp_dir = Path(tempfile.mkdtemp(prefix="sync_adblock_filters_"))
            out_path = temp_dir / NSFL_ASSET_NAME
            out_v2_path = Path(args.out_v2).resolve() if args.out_v2 else (temp_dir / NSFL_V2_ASSET_NAME)

        write_bytes_atomic(out_path, blob)
        write_bytes_atomic(out_v2_path, blob_v2)
        status_label = "DRY-RUN" if args.dry_run else "VERIFIED"

        if args.upload_release and not args.dry_run:
            upload_release_asset(out_path, repo=args.repo, release_tag=args.release_tag)
            upload_release_asset(out_v2_path, repo=args.repo, release_tag=args.release_tag)
            apply_filters_to_manifest(
                manifest, info=info, info_v2=info_v2, repo=args.repo, release_tag=args.release_tag
            )
            save_manifest_atomic(manifest_path, manifest)
            print(
                f"[MANIFEST] Updated filters (rev={new_rev}, v1={sha256_hex[:16]}, v2={sha256_v2_hex[:16]})"
            )
            status_label = "UPDATED"
            if args.purge_jsdelivr:
                purge_jsdelivr_manifest(repo=args.repo, branch=args.branch)

        md = "\n".join([
            f"## NetShield Filter Sync — **{status_label}** (`{args.repo}` @ `{args.release_tag}`)",
            "",
            "| Field | Value |",
            "|---|---|",
            f"| `filter_rev` | `{new_rev}` (prev `{old_rev}`) |",
            f"| `v1 size` | `{len(blob):,}` bytes (`{sha256_hex[:16]}`) |",
            f"| `v2 size` | `{len(blob_v2):,}` bytes (`{sha256_v2_hex[:16]}`) |",
            f"| `domain_count` | `{layout['domain_count']:,}` (v2 40-bit: `{layout_v2['domain_count']:,}`) |",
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

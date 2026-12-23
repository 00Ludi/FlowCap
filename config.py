"""
FlowCap — Kalıcı Yapılandırma ve Sabitler Modülü (config.py)
============================================================
Bu modül, FlowCap'in tüm kullanıcı tercihlerini (Otomatik/VIP/Kısıtlı/Susturulmuş
uygulama listeleri, alan adı/IP kuralları, hız limitleri, Ping Kalkanı ve
Sınıflandırıcı eşikleri, oturum kotası, otomatik başlatma ve hotspot ayarları)
proje klasöründeki `config.json` dosyasında (Schema v2) güvenli ve kalıcı
olarak yönetir.

Tasarım ilkeleri:
- Proje kökü (`BASE_DIR`) her zaman bu dosyanın bulunduğu klasördür (`FlowCap/`).
  Böylece Windows Task Scheduler farklı bir çalışma dizininden başlatsa bile
  ayar ve log dosyaları hep aynı yerde kalır.
- Dokunulmaz sistem süreçleri (`PROTECTED_PROCESS_NAMES`) ve hayati ağ portları
  (`VITAL_PORTS`) kodda sabittir; kullanıcı ayarlarıyla devre dışı bırakılamaz.
- Schema v1 dosyası algılanırsa `config.v1.bak` olarak yedeklenir, mevcut manuel
  uygulama kuralları korunarak otomatik olarak Schema v2'ye yükseltilir.
- Kaydetme işlemi 0.5 saniye debounce (birleştirme) ve atomik dosya değişimi
  (`config.json.tmp` -> `os.replace`) ile yapılır; ani kapanmada dosya bozulmaz.
- Bozuk JSON algılanırsa mevcut dosya `config.json.bak` olarak yedeklenir ve
  program çökmeden varsayılan ayarlarla çalışmaya devam eder.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import logging
import math
import os
import shutil
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

logger = logging.getLogger("flowcap.config")

# ---------------------------------------------------------------------------
# Proje Dizinleri (kaynak kodda FlowCap/, frozen .exe'de %LOCALAPPDATA%\FlowCap)
# ---------------------------------------------------------------------------
def _resolve_base_dir() -> Path:
    if getattr(sys, "frozen", False):
        local_app = os.environ.get("LOCALAPPDATA")
        if local_app:
            return Path(local_app) / "FlowCap"
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


BASE_DIR: Path = _resolve_base_dir()
DEFAULT_CONFIG_PATH: Path = BASE_DIR / "config.json"
LOGS_DIR: Path = BASE_DIR / "logs"
DEFAULT_LOG_PATH: Path = LOGS_DIR / "flowcap.log"

# ---------------------------------------------------------------------------
# Uygulama Durum Sabitleri (PROJECT_SPEC §4E)
# ---------------------------------------------------------------------------
STATE_AUTO: str = "auto"          # Otomatik (Varsayılan — sınıflandırıcı + aktif moda göre)
STATE_VIP: str = "vip"            # Sınırsız tam hız (kullanıcı veya timer seçimi)
STATE_THROTTLE: str = "throttle"  # Sabit düşük hız (5 / 10 / 20 KB/s)
STATE_MUTE: str = "mute"          # 0 KB/s (TCP RST + UDP Drop)
VALID_STATES: frozenset[str] = frozenset({
    STATE_AUTO,
    STATE_VIP,
    STATE_THROTTLE,
    STATE_MUTE,
})

# Koruma Modu Sabitleri (PROJECT_SPEC §4A)
MODE_AUTO: str = "auto"                  # Adaptör / SSID / ağ geçidine göre otomatik
MODE_PING_SHIELD: str = "ping_shield"    # Sınırsız İnternet -> Dinamik AIMD Ping Kalkanı
MODE_MOBILE_QUOTA: str = "mobile_quota"  # Mobil Veri -> Sabit Kota Koruması
VALID_PROTECTION_MODES: frozenset[str] = frozenset({
    MODE_AUTO,
    MODE_PING_SHIELD,
    MODE_MOBILE_QUOTA,
})

# Ping Kalkanı Hassasiyet Profilleri (Settings -> Ping Shield Sensitivity)
SENSITIVITY_BALANCED: str = "balanced"
SENSITIVITY_STRICT: str = "strict"
SENSITIVITY_COMPETITIVE: str = "competitive"
VALID_PING_SENSITIVITIES: frozenset[str] = frozenset({
    SENSITIVITY_BALANCED,
    SENSITIVITY_STRICT,
    SENSITIVITY_COMPETITIVE,
})
PING_SHIELD_PRESETS: dict[str, dict[str, float | int]] = {
    SENSITIVITY_BALANCED: {
        "threshold_ms": 15,
        "medium_threshold_ms": 35,
        "severe_threshold_ms": 75,
        "calm_ms": 5,
        "mild_factor": 0.85,
        "medium_factor": 0.75,
        "severe_factor": 0.60,
    },
    SENSITIVITY_STRICT: {
        "threshold_ms": 10,
        "medium_threshold_ms": 25,
        "severe_threshold_ms": 60,
        "calm_ms": 4,
        "mild_factor": 0.80,
        "medium_factor": 0.72,
        "severe_factor": 0.60,
    },
    SENSITIVITY_COMPETITIVE: {
        "threshold_ms": 7,
        "medium_threshold_ms": 18,
        "severe_threshold_ms": 45,
        "calm_ms": 3,
        "mild_factor": 0.75,
        "medium_factor": 0.68,
        "severe_factor": 0.55,
    },
}

# Alan Adı / IP Kural Aksiyonları (PROJECT_SPEC §4D & §5)
DOMAIN_ACTION_THROTTLE: str = "throttle"  # "Bir dahakine kısıtla" (sabit düşük hız)
DOMAIN_ACTION_BLOCK: str = "block"        # "Bir dahakine izin verme" (kara liste + TCP RST)
VALID_DOMAIN_ACTIONS: frozenset[str] = frozenset({
    DOMAIN_ACTION_THROTTLE,
    DOMAIN_ACTION_BLOCK,
})

# Kullanıcı seçimli izin verilen sabit hız kademeleri (KB/s)
ALLOWED_RATES_KBPS: tuple[int, ...] = (5, 10, 20)

# ---------------------------------------------------------------------------
# 4 Katmanlı Güvenlik Filtresi — Değiştirilemez Sabitler (PROJECT_SPEC §5)
# ---------------------------------------------------------------------------
# Bu süreçler ne uygulama kurallarıyla ne de IP kara listesiyle engellenebilir.
PROTECTED_PROCESS_NAMES: frozenset[str] = frozenset({
    "system",              # Windows Çekirdek Süreci (PID 4)
    "system idle process", # Windows Çekirdek Boşta Süreci (PID 0)
    "lsass.exe",           # Yerel Güvenlik Yetkilisi (oturum/kimlik)
    "csrss.exe",           # İstemci/Sunucu Çalışma Zamanı Alt Sistemi
    "services.exe",        # Windows Hizmet Denetim Yöneticisi
    "wininit.exe",         # Windows Başlatma Uygulaması
    "smss.exe",            # Oturum Yöneticisi Alt Sistemi
    "svchost.exe",         # Windows Hizmet Ana Bilgisayarı (izole edilmemiş tüm servisler)
})

# YALNIZCA kendi izole PID'inde tek başına çalıştığında yönetilebilen
# yüksek veri / ping tüketen Windows arka plan servisleri (DNS/DHCP vb. ASLA dahil değildir!)
MANAGED_SVCHOST_SERVICES: frozenset[str] = frozenset({
    "dosvc",      # Windows Delivery Optimization (P2P güncelleme indirme/yükleme)
    "wuauserv",   # Windows Update
    "bits",       # Background Intelligent Transfer Service (Store / Edge / Office)
    "diagtrack",  # Connected User Experiences and Telemetry
})

# Rules canlı domain keşfinde varsayılan olarak gizlenen Windows arka plan/güvenlik süreçleri
SYSTEM_NOISE_PROCESS_NAMES: frozenset[str] = PROTECTED_PROCESS_NAMES | frozenset({
    "system",
    "system idle process",
    "mpdefendercoreservice.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "smartscreen.exe",
    "securityhealthservice.exe",
    "backgroundtaskhost.exe",
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
    "searchhost.exe",
    "searchapp.exe",
    "runtimebroker.exe",
    "sihost.exe",
    "taskhostw.exe",
    "ctfmon.exe",
    "widgets.exe",
    "widgetboard.exe",
})

# Live listesinde 0 bayt boşta beklerken gizlenecek arka plan üretici/donanım servisleri
# (gerçek veri kullandıklarında, kural aldıklarında veya "Show idle & system" açılınca görünürler)
IDLE_DAEMON_NOISE_EXES: frozenset[str] = SYSTEM_NOISE_PROCESS_NAMES | frozenset({
    "esrv.exe",
    "esrv_svc.exe",
    "ipf_helper.exe",
    "jhi_service.exe",
    "spoolsv.exe",
    "explorer.exe",
    "nvidia web helper.exe",
})

# Dokunulmaz çekirdek PID'leri (System Idle Process ve System)
PROTECTED_PIDS: frozenset[int] = frozenset({0, 4})

# Uygulamadan bağımsız olarak asla dokunulmayan hayati ağ portları
VITAL_PORTS: frozenset[int] = frozenset({
    53,   # DNS
    67,   # DHCPv4 Sunucu
    68,   # DHCPv4 İstemci
    546,  # DHCPv6 İstemci (LTE / 5G mobil hotspot IPv6)
    547,  # DHCPv6 Sunucu
})
# Protokol bazlı hayati portlar: DHCP yalnızca UDP'dir; TCP 67/68/546/547 kural atlatma deliği olmasın
VITAL_TCP_PORTS: frozenset[int] = frozenset({
    53,   # DNS over TCP
})
VITAL_UDP_PORTS: frozenset[int] = VITAL_PORTS

# ---------------------------------------------------------------------------
# Varsayılan Yapılandırma Şeması (schema_version = 2)
# ---------------------------------------------------------------------------
CURRENT_SCHEMA_VERSION: int = 2

DEFAULTS: dict[str, Any] = {
    "schema_version": CURRENT_SCHEMA_VERSION,
    # Exe adı (küçük harf) -> "auto" | "vip" | "throttle" | "mute"
    "app_rules": {},
    # Listede özel kuralı olmayan uygulamaların varsayılan durumu ("Minimum Karar")
    "default_state": STATE_AUTO,
    # Bağlantı koruma stratejisi: "auto" | "ping_shield" | "mobile_quota"
    "protection_mode": MODE_AUTO,
    # Kısıtlı uygulamalar için yön başına (indirme/yükleme ayrı) hız limiti (KB/s)
    "throttle_rate_kbps": 10,
    "allowed_rates_kbps": list(ALLOWED_RATES_KBPS),
    # Mobil Kota modunda VIP olmayan Auto uygulamaları 10 KB/s yerine 0 KB/s (Mute) yap
    "mobile_strict_mute": False,
    # Kullanıcının ön planda aktif kullandığı uygulama (+ alt süreç ailesi) otomatik Focus VIP
    "foreground_auto_vip": True,
    # Uygulama bazlı geçici izin zamanlayıcısı varsayılan süresi (dakika)
    "app_timer_default_min": 15,
    # Genel uyku modu zamanlayıcısı varsayılan süresi (dakika)
    "sleep_timer_default_min": 30,
    # Opsiyonel oturum kotası ayarları
    "quota": {
        "enabled": False,
        "limit_mb": 1024,
        "warn_percents": [80, 100],
    },
    # Aynı anda bu sayıdan fazla uygulama susturulursa CPU uyarısı gösterilir
    "mute_warning_threshold": 8,
    # Kullanıcı seçimli Windows ile başlatma (Task Scheduler) — varsayılan KAPALI
    "autostart": {
        "enabled": False,
        "start_mode": "active",  # "active" veya "wait_for_trigger"
    },
    # Opsiyonel uyku uyandırıcısı
    "trigger": {
        "enabled": False,
        "adapter_keywords": ["RNDIS", "Mobile", "USB"],
        "wifi_ssids": [],
        "target_exes": [],
    },
    # Mobil Veri / Telefon Hotspot otomatik algılama ayarları (PROJECT_SPEC §4A)
    "hotspot": {
        "ssids": [],
        "adapter_keywords": ["RNDIS", "Mobile", "USB"],
        "gateway_heuristic": True,  # Android (192.168.43.1) / iPhone (172.20.10.1) tanıması
    },
    # Dinamik Oransal Sweet-Spot Ping Kalkanı parametreleri (PROJECT_SPEC §4C)
    # Çoklu yansıtıcı (1.1.1.1 / 8.8.8.8 / 9.9.9.9) + ICMP -> UDP:53 -> TCP + uyarlanabilir hız
    "ping_shield": {
        "sensitivity": SENSITIVITY_STRICT,
        "target": "1.1.1.1",
        "reflectors": ["1.1.1.1", "8.8.8.8", "9.9.9.9"],
        "tcp_fallback_port": 443,
        "interval_ms": 400,
        "idle_interval_ms": 1000,
        "threshold_ms": 10,
        "medium_threshold_ms": 25,
        "severe_threshold_ms": 60,
        "calm_ms": 4,
        "mild_factor": 0.80,
        "medium_factor": 0.72,
        "severe_factor": 0.60,
        "brake_cooldown_s": 1.2,
        "ai_step_kbps": 64,
        "ai_percent": 0.05,
        "calm_seconds": 2.0,
        "ceiling_near_ratio": 0.85,
        "ceiling_slow_percent": 0.02,
        "ceiling_slow_seconds": 5.0,
        "ceiling_reset_idle_s": 900.0,
        "floor_kbps": 100,
    },
    # SNI-Only Otomatik Telemetri Kalkanı (paylaşımlı CDN IP'lerini kirletmeden ClientHello anında keser)
    "telemetry_shield": {
        "enabled": True,
    },
    # Sıfır ayarlı trafik sınıflandırıcı eşikleri (PROJECT_SPEC §4B)
    "classifier": {
        "realtime_max_avg_bytes": 400,
        "realtime_min_pps": 20,
        "bulk_min_avg_bytes": 1000,
        "bulk_min_kbps": 200,
    },
    # Sessiz arka plan Upload kalkanı ayarları (PROJECT_SPEC §4D)
    "upload_shield": {
        "enabled": True,
        "threshold_kbps": 100,
        "sustain_seconds": 4,
        "brake_kbps": 32,
    },
    # Alan adı / IP bazlı kalıcı kurallar: [{"exe": "*", "domain": "example.com", "action": "block"}]
    "domain_rules": [],
    # Manuel/konsol ping ölçümü hedefi
    "ping_host": "8.8.8.8",
    # Arayüz tercihleri
    "ui": {
        "refresh_ms": 1000,
        "show_all_processes": False,
    },
}


def normalize_domain_target(raw: str) -> str:
    """
    Kullanıcının veya SNI/DNS modülünün girdiği alan adı ya da IP hedefini
    temizler ve standart küçük harf biçimine getirir.

    Örnekler:
        "https://Sub.Example.com:443/path?x=1" -> "sub.example.com"
        "*.Example.COM."                       -> "example.com"
        "93.184.216.34"                        -> "93.184.216.34"
        "https://[2001:0db8::0001]:443/a"      -> "2001:db8::1"
        "fe80::1%eth0"                         -> "fe80::1"
    """
    if not isinstance(raw, str):
        return ""
    text = raw.strip().lower()
    if not text:
        return ""

    # URL yapıştırıldıysa şema, yol, sorgu, parça ve portu ayıkla (bozuk köşeli parantez güvenli)
    if "://" in text:
        try:
            parsed = urlsplit(text)
            host = parsed.hostname or ""
        except ValueError:
            return ""
        text = host.strip().lower()
        if not text:
            return ""
    else:
        # Şemasız "example.com/path?x=1#frag" veya "[2001:db8::1]:443" durumları
        text = text.split("#", 1)[0].split("?", 1)[0].split("/", 1)[0].strip()
        if not text:
            return ""
        if text.startswith("[") and "]" in text:
            inside = text[1:text.index("]")].split("%", 1)[0].strip()
            try:
                return str(ipaddress.ip_address(inside))
            except ValueError:
                return ""
        if text.count(":") == 1:
            text = text.split(":", 1)[0].strip()

    # IPv6 bölge eki (%eth0 / %12) varsa ayır ve doğrudan geçerli IPv4/IPv6 ise kanonikleştir
    ip_candidate = text.split("%", 1)[0] if ":" in text else text
    try:
        return str(ipaddress.ip_address(ip_candidate))
    except ValueError:
        pass

    # Çoklu ':' içeren ama geçerli IPv6 olmayan dizgeleri reddet (örn. "2001:db8::invalid")
    if ":" in text or "%" in text:
        return ""

    # Önek wildcard ("*.example.com") alt alan eşleşmesi zaten kapsandığı için temizlenir
    while text.startswith("*."):
        text = text[2:]
    if "*" in text:
        return ""

    text = text.strip(". ")
    # Boşluk veya geçersiz ASCII kontrol karakteri içeren hedefleri reddet
    if not text or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in text):
        return ""
    return text


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """
    Varsayılan sözlük (`base`) üzerine dosyadan okunan değerleri (`override`)
    özyinelemeli olarak birleştirir. Sözlük beklenen bölümlerde dict dışı
    (null/list/int) değerler varsayılan bölümü ezmez.
    """
    result = copy.deepcopy(base)
    for key, val in override.items():
        if key in result and isinstance(result[key], dict):
            if not isinstance(val, dict):
                continue
            if key == "app_rules":
                result[key] = copy.deepcopy(val)
            else:
                result[key] = _deep_merge(result[key], val)
        else:
            result[key] = copy.deepcopy(val)
    return result


def _migrate_if_needed(parsed: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """
    Eski Schema v1 `config.json` sözlüğünü veri kaybetmeden Schema v2'ye taşır.
    Dönüş: `(güncellenmiş_sözlük, taşındı_mı)`.
    """
    version = parsed.get("schema_version")
    if version != 1:
        return parsed, False

    migrated = copy.deepcopy(parsed)
    migrated["schema_version"] = CURRENT_SCHEMA_VERSION

    # v1'de varsayılan durum "throttle" idi; v2 otonom mimaride "auto" oldu.
    # Kullanıcının app_rules içindeki manuel VIP/Throttle/Mute kuralları korunur.
    if migrated.get("default_state") == STATE_THROTTLE:
        migrated["default_state"] = STATE_AUTO

    # v1'de trigger altında kayıtlı Wi-Fi SSID'leri varsa hotspot.ssids'e de taşı
    trig = migrated.get("trigger")
    if isinstance(trig, dict) and "hotspot" not in migrated:
        ssids = trig.get("wifi_ssids")
        keywords = trig.get("adapter_keywords")
        hotspot_dict: dict[str, Any] = {"gateway_heuristic": True}
        if isinstance(ssids, list):
            hotspot_dict["ssids"] = list(ssids)
        if isinstance(keywords, list):
            hotspot_dict["adapter_keywords"] = list(keywords)
        migrated["hotspot"] = hotspot_dict

    return migrated, True


def _clamp_int(val: Any, default: int, low: int, high: int) -> int:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return default
    if not math.isfinite(val):
        return default
    ival = int(val)
    if ival < low or ival > high:
        return default
    return ival


def _clamp_float(val: Any, default: float, low: float, high: float) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return default
    fval = float(val)
    if not math.isfinite(fval):
        return default
    if fval < low or fval > high:
        return default
    return fval


def _sanitize_domain_rules(raw_rules: Any) -> list[dict[str, str]]:
    """
    `domain_rules` listesini doğrular, tekrar eden `(exe, domain)` çiftlerini
    tekilleştirir ve korumalı sistem süreçlerine kural yazılmasını engeller.
    """
    if not isinstance(raw_rules, list):
        return []

    dedup: dict[tuple[str, str], dict[str, str]] = {}
    for item in raw_rules:
        if not isinstance(item, dict):
            continue
        raw_exe = item.get("exe", "*")
        raw_dom = item.get("domain", "")
        raw_act = item.get("action", DOMAIN_ACTION_BLOCK)
        if not isinstance(raw_exe, str) or not isinstance(raw_dom, str) or not isinstance(raw_act, str):
            continue

        exe_norm = raw_exe.strip().lower() or "*"
        if exe_norm != "*" and exe_norm in PROTECTED_PROCESS_NAMES:
            continue

        dom_norm = normalize_domain_target(raw_dom)
        act_norm = raw_act.strip().lower()
        if not dom_norm or act_norm not in VALID_DOMAIN_ACTIONS:
            continue

        dedup[(exe_norm, dom_norm)] = {
            "exe": exe_norm,
            "domain": dom_norm,
            "action": act_norm,
        }

    return list(dedup.values())


def _sanitize_config(data: dict[str, Any]) -> dict[str, Any]:
    """
    Yüklenen yapılandırmadaki tüm alanları doğrular ve geçersiz/bozuk değerleri
    güvenli varsayılanlara çeker.
    """
    cfg = _deep_merge(DEFAULTS, data)

    cfg["schema_version"] = CURRENT_SCHEMA_VERSION
    cfg["allowed_rates_kbps"] = list(ALLOWED_RATES_KBPS)

    if cfg.get("default_state") not in VALID_STATES:
        cfg["default_state"] = STATE_AUTO

    if cfg.get("protection_mode") not in VALID_PROTECTION_MODES:
        cfg["protection_mode"] = MODE_AUTO

    rate = cfg.get("throttle_rate_kbps")
    if isinstance(rate, bool) or not isinstance(rate, int) or rate not in ALLOWED_RATES_KBPS:
        cfg["throttle_rate_kbps"] = 10

    cfg["mobile_strict_mute"] = bool(cfg.get("mobile_strict_mute", False))
    cfg["foreground_auto_vip"] = bool(cfg.get("foreground_auto_vip", True))

    # app_rules doğrulama: anahtarları küçük harfe çevir, korumalı süreçleri reddet
    raw_rules = cfg.get("app_rules")
    clean_rules: dict[str, str] = {}
    if isinstance(raw_rules, dict):
        for exe, state in raw_rules.items():
            if not isinstance(exe, str) or not isinstance(state, str):
                continue
            exe_norm = exe.strip().lower()
            state_norm = state.strip().lower()
            if exe_norm and state_norm in VALID_STATES and exe_norm not in PROTECTED_PROCESS_NAMES:
                clean_rules[exe_norm] = state_norm
    cfg["app_rules"] = clean_rules

    cfg["app_timer_default_min"] = _clamp_int(cfg.get("app_timer_default_min"), 15, 1, 1440)
    cfg["sleep_timer_default_min"] = _clamp_int(cfg.get("sleep_timer_default_min"), 30, 1, 1440)
    cfg["mute_warning_threshold"] = _clamp_int(cfg.get("mute_warning_threshold"), 8, 1, 100)

    # Alt sözlük bölümlerinin tamamı için non-dict koruması
    for sec_key in (
        "quota",
        "autostart",
        "trigger",
        "hotspot",
        "ping_shield",
        "telemetry_shield",
        "classifier",
        "upload_shield",
        "ui",
    ):
        if not isinstance(cfg.get(sec_key), dict):
            cfg[sec_key] = copy.deepcopy(DEFAULTS[sec_key])

    # Kota doğrulama
    quota = cfg["quota"]
    quota["enabled"] = bool(quota.get("enabled", False))
    quota["limit_mb"] = _clamp_int(quota.get("limit_mb"), 1024, 1, 10_000_000)
    warns = quota.get("warn_percents")
    if isinstance(warns, list):
        valid_warns = sorted({
            int(p) for p in warns
            if not isinstance(p, bool)
            and isinstance(p, (int, float))
            and math.isfinite(p)
            and 1 <= p <= 100
        })
        quota["warn_percents"] = valid_warns if valid_warns else [80, 100]
    else:
        quota["warn_percents"] = [80, 100]

    # Autostart doğrulama
    autostart = cfg["autostart"]
    autostart["enabled"] = bool(autostart.get("enabled", False))
    if autostart.get("start_mode") not in ("active", "wait_for_trigger"):
        autostart["start_mode"] = "active"

    # Trigger doğrulama
    trigger = cfg["trigger"]
    trigger["enabled"] = bool(trigger.get("enabled", False))
    for list_key, default_list in (
        ("adapter_keywords", ["RNDIS", "Mobile", "USB"]),
        ("wifi_ssids", []),
        ("target_exes", []),
    ):
        raw_list = trigger.get(list_key)
        if isinstance(raw_list, list):
            cleaned = [str(item).strip() for item in raw_list if isinstance(item, str) and item.strip()]
            if list_key == "target_exes":
                cleaned = [item.lower() for item in cleaned]
            trigger[list_key] = cleaned
        else:
            trigger[list_key] = list(default_list)

    # Hotspot doğrulama
    hotspot = cfg["hotspot"]
    hotspot["gateway_heuristic"] = bool(hotspot.get("gateway_heuristic", True))
    for list_key, default_list in (
        ("ssids", []),
        ("adapter_keywords", ["RNDIS", "Mobile", "USB"]),
    ):
        raw_list = hotspot.get(list_key)
        if isinstance(raw_list, list):
            hotspot[list_key] = [str(item).strip() for item in raw_list if isinstance(item, str) and item.strip()]
        else:
            hotspot[list_key] = list(default_list)

    # Ping Shield doğrulama (Oransal Sweet-Spot + Çoklu Yansıtıcı parametreleri)
    ps = cfg["ping_shield"]
    ps_target = ps.get("target")
    ps["target"] = ps_target.strip() if isinstance(ps_target, str) and ps_target.strip() else "1.1.1.1"
    raw_refs = ps.get("reflectors")
    if isinstance(raw_refs, list):
        clean_refs = [str(r).strip() for r in raw_refs if isinstance(r, str) and str(r).strip()]
        ps["reflectors"] = clean_refs if clean_refs else ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
    else:
        ps["reflectors"] = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
    ps["idle_interval_ms"] = _clamp_int(ps.get("idle_interval_ms"), 1000, 300, 5000)

    # SNI-Only Telemetri Kalkanı doğrulama
    ts = cfg.get("telemetry_shield")
    if not isinstance(ts, dict):
        ts = {"enabled": True}
        cfg["telemetry_shield"] = ts
    ts["enabled"] = bool(ts.get("enabled", True))
    raw_sens = str(ps.get("sensitivity", "")).strip().lower()
    if raw_sens not in VALID_PING_SENSITIVITIES:
        raw_sens = SENSITIVITY_STRICT
    ps["sensitivity"] = raw_sens
    preset = PING_SHIELD_PRESETS[raw_sens]
    ps["tcp_fallback_port"] = _clamp_int(ps.get("tcp_fallback_port"), 443, 1, 65535)
    ps["interval_ms"] = _clamp_int(ps.get("interval_ms"), 400, 200, 5000)
    ps["idle_interval_ms"] = max(ps["interval_ms"], _clamp_int(ps.get("idle_interval_ms"), 1000, 300, 5000))
    ps["threshold_ms"] = _clamp_int(ps.get("threshold_ms"), int(preset["threshold_ms"]), 3, 500)
    ps["medium_threshold_ms"] = max(ps["threshold_ms"] + 5, _clamp_int(ps.get("medium_threshold_ms"), int(preset["medium_threshold_ms"]), 10, 1000))
    ps["severe_threshold_ms"] = max(ps["medium_threshold_ms"] + 5, _clamp_int(ps.get("severe_threshold_ms"), int(preset["severe_threshold_ms"]), 20, 2000))
    ps["calm_ms"] = min(ps["threshold_ms"] - 1, _clamp_int(ps.get("calm_ms"), int(preset["calm_ms"]), 1, 200))
    ps["mild_factor"] = _clamp_float(ps.get("mild_factor"), float(preset["mild_factor"]), 0.30, 0.98)
    ps["medium_factor"] = min(ps["mild_factor"], _clamp_float(ps.get("medium_factor"), float(preset["medium_factor"]), 0.25, 0.95))
    ps["severe_factor"] = min(ps["medium_factor"], _clamp_float(ps.get("severe_factor"), float(preset["severe_factor"]), 0.20, 0.90))
    ps["brake_cooldown_s"] = _clamp_float(ps.get("brake_cooldown_s"), 1.2, 0.3, 15.0)
    ps["ai_step_kbps"] = _clamp_int(ps.get("ai_step_kbps"), 64, 8, 10240)
    ps["ai_percent"] = _clamp_float(ps.get("ai_percent"), 0.05, 0.01, 0.25)
    ps["calm_seconds"] = _clamp_float(ps.get("calm_seconds"), 2.0, 0.5, 60.0)
    ps["ceiling_near_ratio"] = _clamp_float(ps.get("ceiling_near_ratio"), 0.85, 0.50, 0.99)
    ps["ceiling_slow_percent"] = _clamp_float(ps.get("ceiling_slow_percent"), 0.02, 0.005, 0.15)
    ps["ceiling_slow_seconds"] = _clamp_float(ps.get("ceiling_slow_seconds"), 5.0, 1.0, 60.0)
    ps["ceiling_reset_idle_s"] = _clamp_float(ps.get("ceiling_reset_idle_s"), 900.0, 30.0, 86400.0)
    ps["floor_kbps"] = _clamp_int(ps.get("floor_kbps"), 100, 10, 50000)

    # Classifier doğrulama
    cls_cfg = cfg["classifier"]
    cls_cfg["realtime_max_avg_bytes"] = _clamp_int(cls_cfg.get("realtime_max_avg_bytes"), 400, 64, 1400)
    cls_cfg["realtime_min_pps"] = _clamp_int(cls_cfg.get("realtime_min_pps"), 20, 5, 1000)
    cls_cfg["bulk_min_avg_bytes"] = _clamp_int(cls_cfg.get("bulk_min_avg_bytes"), 1000, 300, 1500)
    cls_cfg["bulk_min_kbps"] = _clamp_int(cls_cfg.get("bulk_min_kbps"), 200, 20, 100000)

    # Upload Shield doğrulama
    up_cfg = cfg["upload_shield"]
    up_cfg["enabled"] = bool(up_cfg.get("enabled", True))
    up_cfg["threshold_kbps"] = _clamp_int(up_cfg.get("threshold_kbps"), 100, 10, 100000)
    up_cfg["sustain_seconds"] = _clamp_int(up_cfg.get("sustain_seconds"), 4, 1, 120)
    up_cfg["brake_kbps"] = min(up_cfg["threshold_kbps"], _clamp_int(up_cfg.get("brake_kbps"), 32, 5, 10000))

    # Alan adı kuralları doğrulama
    cfg["domain_rules"] = _sanitize_domain_rules(cfg.get("domain_rules"))

    # Ping host doğrulama
    ping_host = cfg.get("ping_host")
    cfg["ping_host"] = ping_host.strip() if isinstance(ping_host, str) and ping_host.strip() else "8.8.8.8"

    # UI ayarları doğrulama
    ui = cfg["ui"]
    ui["refresh_ms"] = _clamp_int(ui.get("refresh_ms"), 1000, 250, 10000)
    ui["show_all_processes"] = bool(ui.get("show_all_processes", False))

    return cfg


class ConfigStore:
    """
    Thread-güvenli, debounce destekli ve atomik yazım yapan ayar yöneticisi.
    """

    def __init__(
        self,
        path: Path | str | None = None,
        debounce_seconds: float = 0.5,
    ) -> None:
        self.path: Path = Path(path) if path is not None else DEFAULT_CONFIG_PATH
        self._debounce_seconds: float = max(0.0, float(debounce_seconds))
        self._lock = threading.RLock()
        self._notify_lock = threading.RLock()
        self._version: int = 0
        self._last_notified_version: int = 0
        self._data: dict[str, Any] = copy.deepcopy(DEFAULTS)
        self._dirty: bool = False
        self._save_timer: threading.Timer | None = None
        self._listeners: list[Callable[[dict[str, Any]], None]] = []

        self.corrupt_recovered: bool = False
        self.backup_path: Path | None = None
        self.migrated_from_v1: bool = False

    # ------------------------------------------------------------------
    # Yükleme, Şema Yükseltme (v1->v2) ve Atomik Kaydetme
    # ------------------------------------------------------------------
    def _read_text_with_retry(self) -> str:
        """Geçici AV/Windows dosya kilitlerine karşı 3 kısa denemeyle metni okur."""
        last_exc: PermissionError | None = None
        for attempt in range(3):
            try:
                return self.path.read_text(encoding="utf-8")
            except PermissionError as exc:
                last_exc = exc
                time.sleep(0.03 * (attempt + 1))
        assert last_exc is not None
        raise last_exc

    def load(self) -> dict[str, Any]:
        """
        `config.json` dosyasını diskten okur.
        - Dosya yoksa Schema v2 varsayılanlarıyla hemen oluşturur.
        - Schema v1 ise `config.v1.bak` yedeği alıp Schema v2'ye taşır.
        - Dosya geçici olarak kilitliyse (PermissionError/OSError) diskteki dosyayı
          SİLMEDEN bellek içi varsayılanlarla devam eder.
        - Dosya gerçekten bozuk JSON ise `config.json.bak` olarak yedekleyip varsayılanlara döner.
        """
        with self._lock:
            self.corrupt_recovered = False
            self.backup_path = None
            self.migrated_from_v1 = False

            if not self.path.exists():
                self._data = copy.deepcopy(DEFAULTS)
                try:
                    self._write_atomic(self._data)
                    logger.info("Varsayılan v2 yapılandırma oluşturuldu: %s", self.path)
                except OSError as write_exc:
                    logger.warning("Varsayılan yapılandırma diske yazılamadı (%s); bellek içi devam ediliyor.", write_exc)
                return copy.deepcopy(self._data)

            try:
                raw_text = self._read_text_with_retry()
                parsed = json.loads(raw_text)
                if not isinstance(parsed, dict):
                    raise ValueError("Yapılandırma kökü JSON nesnesi (dict) olmalıdır.")

                parsed, was_migrated = _migrate_if_needed(parsed)
                self._data = _sanitize_config(parsed)

                if was_migrated:
                    self.migrated_from_v1 = True
                    v1_bak = self.path.with_suffix(".v1.bak")
                    try:
                        if not v1_bak.exists():
                            shutil.copy2(self.path, v1_bak)
                    except OSError as exc:
                        logger.warning("v1 yapılandırma yedeği alınamadı: %s", exc)
                    try:
                        self._write_atomic(self._data)
                    except OSError as write_exc:
                        logger.warning("v2 taşınmış yapılandırma diske yazılamadı: %s", write_exc)
                    logger.info("Yapılandırma Schema v1 -> v2'ye yükseltildi: %s", self.path)
                else:
                    logger.info("Yapılandırma yüklendi: %s", self.path)
            except OSError as io_exc:
                # Disk/izin/AV kilidi: kullanıcının mevcut config.json dosyasını ASLA ezme!
                self._data = copy.deepcopy(DEFAULTS)
                logger.error(
                    "Yapılandırma dosyası okunamadı (%s); diskteki dosya korunarak bellek içi varsayılanlar yüklendi.",
                    io_exc,
                )
            except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
                bak_path = self.path.with_suffix(self.path.suffix + ".bak")
                try:
                    shutil.copy2(self.path, bak_path)
                    self.backup_path = bak_path
                except OSError as copy_exc:
                    logger.warning("Bozuk ayar dosyası yedeklenemedi: %s", copy_exc)

                self.corrupt_recovered = True
                self._data = copy.deepcopy(DEFAULTS)
                try:
                    self._write_atomic(self._data)
                except OSError as write_exc:
                    logger.warning("Kurtarılan varsayılan ayarlar diske yazılamadı: %s", write_exc)
                logger.error(
                    "Yapılandırma dosyası bozuktu (%s); varsayılanlar yüklendi. Yedek: %s",
                    exc,
                    self.backup_path,
                )

            return copy.deepcopy(self._data)

    def _write_atomic(self, payload: dict[str, Any]) -> None:
        """Ayarları `.tmp` dosyasına yazıp `os.replace` ile atomik olarak kaydeder (Windows Defender kilit denemeli)."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.path.with_suffix(self.path.suffix + ".tmp")
        serialized = json.dumps(payload, indent=2, ensure_ascii=False)
        tmp_path.write_text(serialized + "\n", encoding="utf-8")
        last_exc: OSError | None = None
        for attempt in range(3):
            try:
                os.replace(tmp_path, self.path)
                return
            except PermissionError as exc:
                last_exc = exc
                time.sleep(0.03 * (attempt + 1))
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        if last_exc is not None:
            raise last_exc

    def _schedule_save_locked(self) -> None:
        """Kilit altındayken çağrılır; 0.5 s debounce ile disk yazımını planlar."""
        self._dirty = True
        if self._save_timer is not None:
            self._save_timer.cancel()
            self._save_timer = None

        if self._debounce_seconds <= 0:
            try:
                self._write_atomic(self._data)
                self._dirty = False
            except OSError as exc:
                logger.error("Yapılandırma diske yazılamadı: %s", exc)
            return

        timer = threading.Timer(self._debounce_seconds, self.flush)
        timer.daemon = True
        self._save_timer = timer
        timer.start()

    def flush(self) -> None:
        """Bekleyen tüm değişiklikleri hemen diske yazar (çıkışta mutlaka çağrılır)."""
        with self._lock:
            if self._save_timer is not None:
                self._save_timer.cancel()
                self._save_timer = None
            if not self._dirty:
                return
            try:
                self._write_atomic(self._data)
                self._dirty = False
            except OSError as exc:
                logger.error("Yapılandırma diske yazılamadı: %s", exc)

    # ------------------------------------------------------------------
    # Okuma / Yazma API'si
    # ------------------------------------------------------------------
    def snapshot(self) -> dict[str, Any]:
        """Tüm yapılandırmanın güvenli bir derin kopyasını döndürür."""
        with self._lock:
            return copy.deepcopy(self._data)

    def get(self, key: str, default: Any = None) -> Any:
        """Üst düzey veya nokta ayrılmış (`"quota.limit_mb"`) anahtarı okur."""
        with self._lock:
            node: Any = self._data
            for part in key.split("."):
                if isinstance(node, dict) and part in node:
                    node = node[part]
                else:
                    return copy.deepcopy(default)
            return copy.deepcopy(node)

    def set(self, key: str, value: Any) -> None:
        """Üst düzey veya nokta ayrılmış anahtarı günceller, doğrular ve kaydeder."""
        self.update({key: value})

    def update(self, patch: dict[str, Any]) -> dict[str, Any]:
        """
        Birden çok nokta-ayrılmış anahtarı tek bir atomik işlemde günceller,
        doğrular ve dinleyicileri yalnızca 1 kez bilgilendirir (`Settings -> Save` için).
        """
        if not patch:
            return self.snapshot()
        with self._lock:
            candidate = copy.deepcopy(self._data)
            for key, value in patch.items():
                parts = key.split(".")
                node: Any = candidate
                for part in parts[:-1]:
                    if not isinstance(node.get(part), dict):
                        node[part] = {}
                    node = node[part]
                node[parts[-1]] = copy.deepcopy(value)

            self._data = _sanitize_config(candidate)
            self._version += 1
            ver = self._version
            self._schedule_save_locked()
            snap = copy.deepcopy(self._data)

        self._notify_listeners(snap, ver)
        return snap

    def set_app_rule(self, exe_name: str, state: str | None) -> bool:
        """
        Bir `.exe` için kalıcı kural (`auto` / `vip` / `throttle` / `mute`) atar.
        `state` None verilirse özel kural silinir ve uygulama `default_state` olur.

        Korumalı sistem süreçleri için değişiklik reddedilir ve False döner.
        """
        exe_norm = exe_name.strip().lower()
        if not exe_norm or exe_norm in PROTECTED_PROCESS_NAMES:
            return False

        with self._lock:
            rules = self._data["app_rules"]
            if state is None:
                rules.pop(exe_norm, None)
            else:
                state_norm = state.strip().lower()
                if state_norm not in VALID_STATES:
                    return False
                # Varsayılan zaten "auto" iken "auto" seçilirse sözlüğü şişirmemek
                # için özel kaydı temizle (özel default_state varsa açıkça sakla)
                if state_norm == STATE_AUTO and self._data.get("default_state") == STATE_AUTO:
                    rules.pop(exe_norm, None)
                else:
                    rules[exe_norm] = state_norm
            self._version += 1
            ver = self._version
            self._schedule_save_locked()
            snap = copy.deepcopy(self._data)

        self._notify_listeners(snap, ver)
        return True

    def get_app_rule(self, exe_name: str) -> str:
        """Verilen `.exe` için etkin kalıcı kuralı döndürür."""
        exe_norm = exe_name.strip().lower()
        with self._lock:
            return self._data["app_rules"].get(exe_norm, self._data["default_state"])

    # ------------------------------------------------------------------
    # Alan Adı / IP Kural Yönetimi (PROJECT_SPEC §4D & §5)
    # ------------------------------------------------------------------
    def add_domain_rule(
        self,
        domain: str,
        action: str = DOMAIN_ACTION_BLOCK,
        exe: str = "*",
    ) -> bool:
        """
        Alan adı veya IP için kalıcı `block` ("Bir dahakine izin verme" / TCP RST)
        veya `throttle` ("Bir dahakine kısıtla") kuralı ekler/günceller.

        `exe="*"` ise tüm (korumasız) uygulamalar için, `exe="x.exe"` ise yalnızca
        o uygulama için geçerli olur.
        """
        dom_norm = normalize_domain_target(domain)
        act_norm = action.strip().lower() if isinstance(action, str) else ""
        exe_norm = exe.strip().lower() if isinstance(exe, str) and exe.strip() else "*"

        if not dom_norm or act_norm not in VALID_DOMAIN_ACTIONS:
            return False
        if exe_norm != "*" and exe_norm in PROTECTED_PROCESS_NAMES:
            return False

        with self._lock:
            existing: list[dict[str, str]] = [
                r for r in self._data.get("domain_rules", [])
                if not (r.get("exe") == exe_norm and r.get("domain") == dom_norm)
            ]
            existing.append({
                "exe": exe_norm,
                "domain": dom_norm,
                "action": act_norm,
            })
            self._data["domain_rules"] = existing
            self._version += 1
            ver = self._version
            self._schedule_save_locked()
            snap = copy.deepcopy(self._data)

        self._notify_listeners(snap, ver)
        return True

    def remove_domain_rule(self, domain: str, exe: str | None = None) -> int:
        """
        Verilen alan adı/IP kuralını kaldırır.
        `exe` None ise bu alan adına ait tüm kuralları, verilmişse yalnızca
        `(exe, domain)` çiftini siler. Silinen kural sayısını döndürür.
        """
        dom_norm = normalize_domain_target(domain)
        if not dom_norm:
            return 0
        exe_norm = exe.strip().lower() if isinstance(exe, str) and exe.strip() else None

        with self._lock:
            before = self._data.get("domain_rules", [])
            kept: list[dict[str, str]] = []
            removed = 0
            for r in before:
                same_dom = r.get("domain") == dom_norm
                same_exe = (exe_norm is None) or (r.get("exe") == exe_norm)
                if same_dom and same_exe:
                    removed += 1
                else:
                    kept.append(r)

            if removed == 0:
                return 0

            self._data["domain_rules"] = kept
            self._version += 1
            ver = self._version
            self._schedule_save_locked()
            snap = copy.deepcopy(self._data)

        self._notify_listeners(snap, ver)
        return removed

    def get_domain_rules(self) -> list[dict[str, str]]:
        """Kayıtlı tüm alan adı / IP kurallarının kopyasını döndürür."""
        with self._lock:
            return copy.deepcopy(self._data.get("domain_rules", []))

    # ------------------------------------------------------------------
    # Değişiklik Dinleyicileri (Observer)
    # ------------------------------------------------------------------
    def subscribe(self, callback: Callable[[dict[str, Any]], None]) -> None:
        """Ayarlar her değiştiğinde çağrılacak bir geri çağırım kaydeder."""
        with self._lock:
            if callback not in self._listeners:
                self._listeners.append(callback)

    def unsubscribe(self, callback: Callable[[dict[str, Any]], None]) -> None:
        """Kayıtlı geri çağırımı kaldırır."""
        with self._lock:
            if callback in self._listeners:
                self._listeners.remove(callback)

    def _notify_listeners(self, snap: dict[str, Any], version: int | None = None) -> None:
        with self._notify_lock:
            if version is not None:
                if version <= self._last_notified_version:
                    return
                self._last_notified_version = version
            with self._lock:
                listeners = list(self._listeners)
            for cb in listeners:
                if version is not None and self._last_notified_version > version:
                    # Reentrant güncelleme tüm abonelere daha yeni sürümü zaten iletti
                    return
                try:
                    cb(copy.deepcopy(snap))
                except Exception as exc:
                    logger.warning("Ayar dinleyicisi hata verdi: %s", exc)

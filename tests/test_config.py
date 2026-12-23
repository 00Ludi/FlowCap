"""
FlowCap — ConfigStore Birim Testleri (tests/test_config.py)
===========================================================
Yönetici yetkisi gerektirmez; geçici klasörlerde (`tmp_path`) çalışır.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

# `FlowCap` paket kökünü import yoluna ekle
_FLOWCAP_DIR = Path(__file__).resolve().parent.parent
if str(_FLOWCAP_DIR) not in sys.path:
    sys.path.insert(0, str(_FLOWCAP_DIR))

from config import (  # noqa: E402
    ConfigStore,
    DOMAIN_ACTION_BLOCK,
    DOMAIN_ACTION_THROTTLE,
    STATE_AUTO,
    STATE_MUTE,
    STATE_THROTTLE,
    STATE_VIP,
)


def test_creates_default_config_when_missing(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.json"
    assert not cfg_path.exists()

    store = ConfigStore(path=cfg_path, debounce_seconds=0.05)
    data = store.load()

    assert cfg_path.exists()
    assert data["schema_version"] == 2
    assert data["throttle_rate_kbps"] == 10
    assert data["default_state"] == STATE_AUTO
    assert data["autostart"]["enabled"] is False
    assert data["trigger"]["enabled"] is False
    assert data["hotspot"]["gateway_heuristic"] is True
    assert store.corrupt_recovered is False


def test_merges_missing_keys_with_defaults(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.json"
    # Eski veya eksik bir dosya simülasyonu
    cfg_path.write_text(
        json.dumps({"throttle_rate_kbps": 20, "quota": {"enabled": True}}),
        encoding="utf-8",
    )

    store = ConfigStore(path=cfg_path)
    data = store.load()

    assert data["throttle_rate_kbps"] == 20
    assert data["quota"]["enabled"] is True
    # Eksik alt anahtarlar varsayılandan tamamlanmalı
    assert data["quota"]["limit_mb"] == 1024
    assert data["quota"]["warn_percents"] == [80, 100]
    assert data["autostart"]["enabled"] is False


def test_sanitizes_invalid_values_and_protects_system_exes(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(
        json.dumps(
            {
                "throttle_rate_kbps": 999,  # geçersiz -> 10 olmalı
                "default_state": "ucan_tekme",  # geçersiz -> throttle olmalı
                "app_rules": {
                    "Chrome.EXE": "VIP",        # normalize edilmeli
                    "svchost.exe": "mute",      # korumalı süreç -> reddedilmeli
                    "bad.exe": "bilinmeyen",    # geçersiz durum -> atlanmalı
                },
                "app_timer_default_min": -5,    # geçersiz -> 15
            }
        ),
        encoding="utf-8",
    )

    store = ConfigStore(path=cfg_path)
    data = store.load()

    assert data["throttle_rate_kbps"] == 10
    assert data["default_state"] == STATE_AUTO
    assert data["app_rules"] == {"chrome.exe": STATE_VIP}
    assert data["app_timer_default_min"] == 15

    # Çalışma anında korumalı sürece kural ekleme reddedilmeli
    assert store.set_app_rule("lsass.exe", STATE_MUTE) is False
    assert store.set_app_rule("steam.exe", STATE_MUTE) is True
    assert store.get_app_rule("STEAM.EXE") == STATE_MUTE
    assert store.get_app_rule("bilinmeyen.exe") == STATE_AUTO


def test_corrupt_json_is_backed_up_and_recovered(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text("{ bozuk json !!!", encoding="utf-8")

    store = ConfigStore(path=cfg_path)
    data = store.load()

    assert store.corrupt_recovered is True
    assert store.backup_path is not None
    assert store.backup_path.exists()
    assert store.backup_path.read_text(encoding="utf-8") == "{ bozuk json !!!"
    # Yeni dosya geçerli JSON ve varsayılanlarla yazılmış olmalı
    assert data["throttle_rate_kbps"] == 10
    reloaded = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert reloaded["schema_version"] == 2


def test_debounce_flush_and_no_tmp_leftover(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.json"
    store = ConfigStore(path=cfg_path, debounce_seconds=0.3)
    store.load()

    store.set("throttle_rate_kbps", 5)
    store.set("quota.limit_mb", 500)
    store.set_app_rule("discord.exe", STATE_VIP)

    # Flush hemen diske yazmalı ve .tmp artığı bırakmamalı
    store.flush()
    assert not cfg_path.with_suffix(".json.tmp").exists()

    raw = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert raw["throttle_rate_kbps"] == 5
    assert raw["quota"]["limit_mb"] == 500
    assert raw["app_rules"]["discord.exe"] == STATE_VIP


def test_debounce_automatic_save(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.json"
    store = ConfigStore(path=cfg_path, debounce_seconds=0.1)
    store.load()

    store.set("throttle_rate_kbps", 20)
    time.sleep(0.25)

    raw = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert raw["throttle_rate_kbps"] == 20


def test_subscribe_and_unsubscribe(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.json"
    store = ConfigStore(path=cfg_path, debounce_seconds=0.0)
    store.load()

    events: list[int] = []
    cb = lambda snap: events.append(snap["throttle_rate_kbps"])
    store.subscribe(cb)

    store.set("throttle_rate_kbps", 5)
    store.set("throttle_rate_kbps", 20)
    store.unsubscribe(cb)
    store.set("throttle_rate_kbps", 10)

    assert events == [5, 20]


def test_v1_to_v2_migration_preserves_rules_and_backups(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.json"
    v1_payload = {
        "schema_version": 1,
        "default_state": STATE_THROTTLE,
        "throttle_rate_kbps": 20,
        "app_rules": {"zen.exe": STATE_VIP, "onedrive.exe": STATE_MUTE},
        "trigger": {
            "enabled": True,
            "adapter_keywords": ["RNDIS"],
            "wifi_ssids": ["TelefonHotspot"],
            "target_exes": [],
        },
    }
    cfg_path.write_text(json.dumps(v1_payload), encoding="utf-8")

    store = ConfigStore(path=cfg_path, debounce_seconds=0.0)
    data = store.load()

    assert store.migrated_from_v1 is True
    assert (tmp_path / "config.v1.bak").exists()
    assert data["schema_version"] == 2
    assert data["default_state"] == STATE_AUTO
    assert data["app_rules"] == {"zen.exe": STATE_VIP, "onedrive.exe": STATE_MUTE}
    assert data["hotspot"]["ssids"] == ["TelefonHotspot"]


def test_domain_rules_crud_and_url_normalization(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.json"
    store = ConfigStore(path=cfg_path, debounce_seconds=0.0)
    store.load()

    assert store.add_domain_rule("https://Sub.Example.COM:443/test?a=1", DOMAIN_ACTION_BLOCK) is True
    assert store.add_domain_rule("telemetry.vendor.com", DOMAIN_ACTION_THROTTLE, exe="App.EXE") is True
    # Korumalı sistem sürecine alan adı kuralı eklenemez
    assert store.add_domain_rule("microsoft.com", DOMAIN_ACTION_BLOCK, exe="svchost.exe") is False

    rules = store.get_domain_rules()
    assert {"exe": "*", "domain": "sub.example.com", "action": DOMAIN_ACTION_BLOCK} in rules
    assert {"exe": "app.exe", "domain": "telemetry.vendor.com", "action": DOMAIN_ACTION_THROTTLE} in rules

    assert store.remove_domain_rule("sub.example.com") == 1
    assert len(store.get_domain_rules()) == 1


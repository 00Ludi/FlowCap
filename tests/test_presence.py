"""
FlowCap — 3 Katmanlı Aktif Uygulama & Yardımcı Aile Testleri (tests/test_presence.py)
======================================================================================
`core/presence.py` modülünün tüm katmanlarını ve mod bazlı ayrımını doğrular:
1. `extract_app_install_root`: Uygulamaya özgü kök klasör çıkarma ve üretici çatı
   klasörlerini (`Epic Games`, `Microsoft`, `Riot Games`) birbirine karıştırmama.
2. `expand_process_family`:
   - Katman 1: Sınırsız süreç ağacı (kök tırmanma + tüm alt süreçler),
   - Katman 2: Aynı kurulum klasöründeki ayrık/yetim (detached) yardımcılar + onların
     alt süreçleri (`antigravity.exe` -> yetim `language_server_windows_x64.exe` -> `node.exe`),
   - Katman 3: Farklı klasördeki doğrulanmış eşlikçiler (`fortnite` -> `easyanticheat`,
     `valorant` -> `vgc.exe`) — `epicgameslauncher.exe` ASLA Fortnite ailesine sızmaz!
3. `ActivePresenceTracker`:
   - `active_focus_exes()` (Mobile Cap): mevcut odak + 90 sn etkileşim koruması;
     görev çubuğunda dokunulmadan bekleyen `epicgameslauncher.exe` 90 sn sonra
     otomatik arka plan kotasına düşer.
   - `immediate_focus_exes()` (Ping Shield): yalnızca o anki tek aktif odak ailesi.
   - `upload_exempt_exes()` (SilentUploadShield): görev çubuğunda görünür tüm açık
     uygulamalar (+ 3 katmanlı aileleri) sessiz upload freninden muaftır.
"""

from __future__ import annotations

import sys
from pathlib import Path

_FLOWCAP_DIR = Path(__file__).resolve().parent.parent
if str(_FLOWCAP_DIR) not in sys.path:
    sys.path.insert(0, str(_FLOWCAP_DIR))

from config import MODE_MOBILE_QUOTA, STATE_AUTO, STATE_MUTE  # noqa: E402
from core.presence import (  # noqa: E402
    ActivePresenceTracker,
    LOCK_SCREEN_SENTINEL,
    expand_process_family,
    extract_app_install_root,
)
from core.throttler import ActionType, DIR_DOWN, DIR_UP, PolicyEngine  # noqa: E402


class FakeClock:
    def __init__(self, start: float = 2000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def test_extract_app_install_root_separates_vendors_and_ignores_system() -> None:
    ag_main = extract_app_install_root(
        r"C:\Users\Victus\AppData\Local\Programs\Antigravity\Antigravity.exe"
    )
    ag_ls = extract_app_install_root(
        r"C:\Users\Victus\AppData\Local\Programs\Antigravity\resources\app\bin\language_server_windows_x64.exe"
    )
    assert ag_main is not None
    assert ag_main == ag_ls
    assert ag_main.endswith(r"\programs\antigravity")

    # Epic Games altındaki Fortnite ile Epic Games Launcher ASLA aynı kök olmamalı!
    fn_root = extract_app_install_root(
        r"C:\Program Files\Epic Games\Fortnite\FortniteGame\Binaries\Win64\FortniteClient-Win64-Shipping.exe"
    )
    epic_root = extract_app_install_root(
        r"C:\Program Files\Epic Games\Launcher\Portal\Binaries\Win64\EpicGamesLauncher.exe"
    )
    assert fn_root is not None and epic_root is not None
    assert fn_root != epic_root
    assert fn_root.endswith(r"\epic games\fortnite")
    assert epic_root.endswith(r"\epic games\launcher")

    # Microsoft altındaki Edge ve OneDrive ayrı kökler olmalı
    edge_root = extract_app_install_root(
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
    )
    od_root = extract_app_install_root(
        r"C:\Users\Victus\AppData\Local\Microsoft\OneDrive\OneDrive.exe"
    )
    assert edge_root is not None and edge_root.endswith(r"\microsoft\edge")
    assert od_root is not None and od_root.endswith(r"\microsoft\onedrive")

    # Windows sistem klasörleri ve Temp asla gruplanmamalı
    assert extract_app_install_root(r"C:\Windows\System32\svchost.exe") is None
    assert extract_app_install_root(r"C:\Users\Victus\AppData\Local\Temp\random.exe") is None


def test_expand_process_family_three_layers_and_epic_isolation() -> None:
    snapshot = [
        # Antigravity ana süreci + doğrudan çocuğu + aynı klasörde YETİM (ppid=99999) language_server + onun MCP çocuğu
        (100, 1, "antigravity.exe", r"C:\Users\V\AppData\Local\Programs\Antigravity\Antigravity.exe"),
        (101, 100, "antigravity.exe", r"C:\Users\V\AppData\Local\Programs\Antigravity\Antigravity.exe"),
        (102, 101, "git.exe", r"C:\Program Files\Git\cmd\git.exe"),
        (
            200,
            99999,  # Ara süreç kapanmış -> yetim yardımcı!
            "language_server_windows_x64.exe",
            r"C:\Users\V\AppData\Local\Programs\Antigravity\resources\bin\language_server_windows_x64.exe",
        ),
        (201, 200, "node.exe", r"C:\Program Files\nodejs\node.exe"),
        # Fortnite + farklı klasördeki EasyAntiCheat + arkada boşta bekleyen Epic Games Launcher
        (
            300,
            310,
            "fortniteclient-win64-shipping.exe",
            r"C:\Program Files\Epic Games\Fortnite\FortniteGame\Binaries\Win64\FortniteClient-Win64-Shipping.exe",
        ),
        (
            305,
            4,
            "easyanticheat_eos.exe",
            r"C:\Program Files (x86)\EasyAntiCheat_EOS\EasyAntiCheat_EOS.exe",
        ),
        (
            310,
            1,
            "epicgameslauncher.exe",
            r"C:\Program Files\Epic Games\Launcher\Portal\Binaries\Win64\EpicGamesLauncher.exe",
        ),
        # Valorant + farklı klasörde Vanguard anti-cheat
        (
            400,
            1,
            "valorant-win64-shipping.exe",
            r"C:\Riot Games\VALORANT\live\ShooterGame\Binaries\Win64\VALORANT-Win64-Shipping.exe",
        ),
        (401, 4, "vgc.exe", r"C:\Program Files\Riot Vanguard\vgc.exe"),
        # Korumalı Windows süreci (asla aileye sızmamalı)
        (500, 100, "svchost.exe", r"C:\Windows\System32\svchost.exe"),
    ]

    # 1. Antigravity'nin alt pencere PID'i (101) seçilse bile tüm aile + yetim language_server + node.exe bulunmalı!
    ag_fam = expand_process_family({101}, all_procs_snapshot=snapshot)
    assert "antigravity.exe" in ag_fam
    assert "git.exe" in ag_fam
    assert "language_server_windows_x64.exe" in ag_fam
    assert "node.exe" in ag_fam
    assert "svchost.exe" not in ag_fam
    assert "epicgameslauncher.exe" not in ag_fam

    # 2. Fortnite oynarken EasyAntiCheat korunmalı ama Epic Games Launcher KORUNMAMALI!
    fn_fam = expand_process_family({300}, all_procs_snapshot=snapshot)
    assert "fortniteclient-win64-shipping.exe" in fn_fam
    assert "easyanticheat_eos.exe" in fn_fam
    assert "epicgameslauncher.exe" not in fn_fam

    # 3. Valorant oynarken Vanguard (vgc.exe) korunmalı
    val_fam = expand_process_family({400}, all_procs_snapshot=snapshot)
    assert "valorant-win64-shipping.exe" in val_fam
    assert "vgc.exe" in val_fam


def test_active_presence_tracker_mobile_grace_vs_idle_epic_and_upload_exemption() -> None:
    clock = FakeClock()
    policy = PolicyEngine(
        default_state=STATE_AUTO,
        protection_mode=MODE_MOBILE_QUOTA,
        throttle_rate_kbps=5,
        clock=clock,
    )

    desktop_all = frozenset({
        "antigravity.exe",
        "language_server.exe",
        "fortniteclient-win64-shipping.exe",
        "easyanticheat_eos.exe",
        "epicgameslauncher.exe",
        "zen.exe",
    })
    state: dict[str, tuple[str | None, frozenset[str], frozenset[str]]] = {
        "win": (
            "antigravity.exe",
            frozenset({"antigravity.exe", "language_server.exe", "node.exe"}),
            desktop_all,
        )
    }

    tracker = ActivePresenceTracker(
        on_focus_changed=policy.set_focus_exes,
        detector=lambda: state["win"],
        clock=clock,
        grace_s=90.0,
    )

    # T=0: Antigravity odakta -> Antigravity + yardımcıları Focus VIP; görev çubuğundaki boş Epic kısıtlı!
    tracker.poll_once()
    assert policy.effective_action_label("antigravity.exe") == "Auto·Focus"
    assert policy.effective_action_label("language_server.exe") == "Auto·Focus"
    assert policy.effective_action_label("epicgameslauncher.exe") == "Auto·5K"
    assert policy.decide("language_server.exe", DIR_DOWN, 1400, is_tcp=True).action == ActionType.PASS

    # UploadShield tüm açık görev çubuğu pencerelerini muaf tutar (yanlış sessiz upload freni yok)
    assert "antigravity.exe" in tracker.upload_exempt_exes()
    assert "language_server.exe" in tracker.upload_exempt_exes()
    assert "epicgameslauncher.exe" in tracker.upload_exempt_exes()
    # Penceresiz arka plan servisleri upload muafiyetinde OLMAZ!
    assert "svchost:dosvc" not in tracker.upload_exempt_exes()

    # T=10: Kullanıcı Fortnite'a geçti
    state["win"] = (
        "fortniteclient-win64-shipping.exe",
        frozenset({"fortniteclient-win64-shipping.exe", "easyanticheat_eos.exe"}),
        desktop_all,
    )
    clock.advance(10.0)
    tracker.poll_once()

    # Ping Shield yalnızca tek aktif odak ailesini (Fortnite) muaf görür
    assert tracker.immediate_focus_exes() == frozenset(
        {"fortniteclient-win64-shipping.exe", "easyanticheat_eos.exe"}
    )

    # T=55 (+45 sn): Antigravity hâlâ 90 sn etkileşim koruması içinde (kısa alt-tab kesinti yapmaz)
    clock.advance(45.0)
    tracker.poll_once()
    assert "antigravity.exe" in tracker.active_focus_exes()
    assert "fortniteclient-win64-shipping.exe" in tracker.active_focus_exes()
    assert "epicgameslauncher.exe" not in tracker.active_focus_exes()

    # T=105 (+95 sn): Antigravity 90 sn'yi aştığı için Mobile Cap arka plan kotasına döner;
    # Fortnite + EasyAntiCheat tam hız Focus VIP kalır; Epic hâlâ 5 KB/s kısıtlı!
    clock.advance(50.0)
    tracker.poll_once()
    assert policy.effective_action_label("fortniteclient-win64-shipping.exe") == "Auto·Focus"
    assert policy.effective_action_label("easyanticheat_eos.exe") == "Auto·Focus"
    assert policy.effective_action_label("antigravity.exe") == "Auto·5K"
    assert policy.effective_action_label("epicgameslauncher.exe") == "Auto·5K"
    assert policy.decide("fortniteclient-win64-shipping.exe", DIR_UP, 500, is_tcp=False).action == ActionType.PASS


def test_presence_strict_mobile_self_ignore_lock_screen_and_manual_mute_priority() -> None:
    """
    1. FlowCap kendi penceresine tıklanınca (`None`) önceki gerçek odak korunur.
    2. `Win+L` kilit ekranında (`LOCK_SCREEN_SENTINEL`) önceki uygulama sonsuza kadar
       Focus VIP kilitli kalmaz; grace süresi bitince düşer.
    3. Manuel `Mute` kuralı her zaman `Focus · VIP`'in üstündedir.
    4. `stop()` `_recent_seen` geçmişini temizler.
    """
    clock = FakeClock(start=5000.0)
    policy = PolicyEngine(
        default_state=STATE_AUTO,
        protection_mode=MODE_MOBILE_QUOTA,
        throttle_rate_kbps=10,
        clock=clock,
    )
    policy.set_mobile_strict_mute(True)

    state: dict[str, tuple[str | None, frozenset[str], frozenset[str]]] = {
        "win": ("zen.exe", frozenset({"zen.exe"}), frozenset({"zen.exe"})),
    }
    tracker = ActivePresenceTracker(
        on_focus_changed=policy.set_focus_exes,
        detector=lambda: state["win"],
        clock=clock,
        grace_s=10.0,
    )

    tracker.poll_once()
    assert policy.effective_action_label("zen.exe") == "Auto·Focus"
    assert policy.effective_action_label("onedrive.exe") == "Auto·Mute"
    assert policy.decide("onedrive.exe", DIR_UP, 500, is_tcp=True).action == ActionType.REJECT

    # FlowCap kendi penceresi (None) -> odak korunur
    state["win"] = (None, frozenset(), frozenset({"zen.exe"}))
    clock.advance(4.0)
    tracker.poll_once()
    assert policy.effective_action_label("zen.exe") == "Auto·Focus"

    # Win+L kilit ekranı -> anlık odak hemen boşalır, grace sonrası Focus VIP de biter
    state["win"] = (LOCK_SCREEN_SENTINEL, frozenset(), frozenset())
    tracker.poll_once()
    assert tracker.immediate_focus_exes() == frozenset()
    clock.advance(11.0)
    tracker.poll_once()
    assert tracker.active_focus_exes() == frozenset()
    assert policy.effective_action_label("zen.exe") == "Auto·Mute"

    # Yeniden odak al + manuel Mute her zaman Focus VIP'i yener
    state["win"] = ("zen.exe", frozenset({"zen.exe"}), frozenset({"zen.exe"}))
    tracker.poll_once()
    assert policy.effective_action_label("zen.exe") == "Auto·Focus"
    policy.set_rule("zen.exe", STATE_MUTE)
    assert policy.effective_action_label("zen.exe") == "Mute"
    assert policy.decide("zen.exe", DIR_UP, 500, is_tcp=True).action == ActionType.REJECT

    # stop() sonrası bayat grace geçmişi kalmamalı
    tracker.stop()
    assert tracker.active_focus_exes() == frozenset()

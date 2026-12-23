"""
FlowCap — UI, DPI Ölçekleme ve Sistem Tepsisi Duman Testleri (tests/test_ui_smoke.py)
=====================================================================================
Yönetici yetkisi veya WinDivert açmadan:
1. `Pillow` tepsi ikonu üretimini (`ping_shield`, `mobile_quota`, `sleeping`),
2. `PingChartCard` çizimini (Catmull-Rom eğri + aktif / mobil / uyku modları),
3. `DashboardWindow` tembel görünüm yüklemesini (`Live` -> `Rules` -> `Settings`),
   gruplu canlı alan adı keşfinden tek tık kural eklemeyi ve UI Uyku
   Optimizasyonu (`close_window`) kapanışını doğrular.
"""

from __future__ import annotations

import sys
import tkinter as tk
from pathlib import Path

_FLOWCAP_DIR = Path(__file__).resolve().parent.parent
if str(_FLOWCAP_DIR) not in sys.path:
    sys.path.insert(0, str(_FLOWCAP_DIR))

from config import ConfigStore, DOMAIN_ACTION_BLOCK, MODE_MOBILE_QUOTA, MODE_PING_SHIELD  # noqa: E402
from core.app import FlowCapApp  # noqa: E402
from ui.dashboard import DashboardWindow, VIEW_LIVE, VIEW_RULES, VIEW_SETTINGS  # noqa: E402
from ui.ping_chart import PingChartCard, _build_smooth_points  # noqa: E402
from ui.theme import apply_stitch_theme  # noqa: E402
from ui.tray import _create_tray_icon_image  # noqa: E402


def test_tray_icon_images_generate_cleanly() -> None:
    for key in ("ping_shield", "mobile_quota", "sleeping"):
        img = _create_tray_icon_image(key, size=64)
        assert img.size == (64, 64)
        assert img.mode == "RGBA"


def test_smooth_curve_points_never_overshoot_bounds() -> None:
    raw = [(0.0, 100.0), (20.0, 20.0), (40.0, 100.0), (60.0, 30.0)]
    pts = _build_smooth_points(raw, y_min_px=10.0, y_max_px=110.0, substeps=4)
    assert len(pts) > len(raw)
    assert pts[0] == raw[0]
    assert pts[-1] == raw[-1]
    assert all(10.0 <= y <= 110.0 for _, y in pts)


def test_ping_chart_card_renders_all_modes_without_error() -> None:
    root = tk.Tk()
    root.withdraw()
    try:
        apply_stitch_theme(root)
        chart = PingChartCard(root, height=128)
        chart.pack(fill="both", expand=True)
        root.update_idletasks()

        chart.render(
            {
                "sleeping": False,
                "active_protection_mode": MODE_PING_SHIELD,
                "rate_kbps": 10,
                "ping_shield": {
                    "target": "1.1.1.1",
                    "history_ms": [22.0, 23.0, 25.0, 42.0, 68.0, 38.0, 26.0, 24.0],
                    "baseline_rtt_ms": 22.0,
                    "median_rtt_ms": 26.0,
                    "jitter_ms": 4.2,
                    "threshold_ms": 15.0,
                    "probe_method": "tcp",
                    "bulk_limit_down_bps": 4_200_000.0,
                    "safe_ceiling_down_bps": 4_500_000.0,
                },
            }
        )

        chart.render(
            {
                "sleeping": False,
                "active_protection_mode": MODE_MOBILE_QUOTA,
                "mobile_strict_mute": False,
                "rate_kbps": 10,
                "total_down_bps": 14_500.0,
                "total_up_bps": 2_200.0,
                "capped_app_count": 12,
                "bandwidth_history_kbps": [(5.0, 1.0), (12.0, 2.0), (14.2, 2.1), (9.8, 1.5)],
                "network_info": {"reason": "Phone Hotspot gateway detected (192.168.43.1)"},
                "ping_shield": {},
            }
        )

        chart.render({"sleeping": True, "active_protection_mode": MODE_PING_SHIELD, "ping_shield": {}})
    finally:
        root.destroy()


def test_dashboard_lazy_views_grouped_rules_and_clean_close(tmp_path: Path) -> None:
    store = ConfigStore(tmp_path / "config.json")
    app = FlowCapApp(store)

    app.sni_inspector.cache.record("142.250.74.78", "rr1.sn-demo.googlevideo.com")
    app.sni_inspector.record_upload("zen.exe", "142.250.74.78", 2048)

    groups = app.observed_domain_groups()
    assert any(g["root_domain"] == "googlevideo.com" for g in groups)

    root = tk.Tk()
    root.withdraw()
    closed_flag = {"called": False}

    try:
        apply_stitch_theme(root)
        win = DashboardWindow(
            root,
            app,
            on_closed=lambda: closed_flag.__setitem__("called", True),
            on_request_exit=lambda: None,
            on_tray_sync=lambda: None,
        )
        root.update_idletasks()

        # Tembel yükleme: başlangıçta yalnızca Live oluşturulmuş olmalı
        assert VIEW_LIVE in win._views
        assert VIEW_RULES not in win._views
        assert VIEW_SETTINGS not in win._views

        # Rules sekmesine geç -> şimdi oluşturulmalı ve tek tıkla kural ekleyebilmeli
        win._switch_view(VIEW_RULES)
        root.update_idletasks()
        assert VIEW_RULES in win._views
        rules_view = win._views[VIEW_RULES]
        rules_view._set_scope_mode("app")  # type: ignore[attr-defined]
        rules_view._apply_quick_rule("zen.exe", "googlevideo.com", DOMAIN_ACTION_BLOCK)  # type: ignore[attr-defined]
        assert any(r["domain"] == "googlevideo.com" and r["exe"] == "zen.exe" for r in app.get_domain_rules())

        # Settings sekmesine geç -> şimdi oluşturulmalı
        win._switch_view(VIEW_SETTINGS)
        root.update_idletasks()
        assert VIEW_SETTINGS in win._views

        # Mobile Cap geçişinde Live yeniden çizimi hatasız çalışmalı
        app.set_protection_mode(MODE_MOBILE_QUOTA)
        win._switch_view(VIEW_LIVE)
        root.update_idletasks()

        # UI Uyku Optimizasyonu: kapatınca zamanlayıcı iptal edilip pencere yok edilir
        win.close_window()
        assert closed_flag["called"] is True
        assert win._refresh_job is None
    finally:
        store.flush()
        root.destroy()


def test_live_view_hover_freeze_and_idle_daemon_filter(tmp_path: Path) -> None:
    """
    1. Açık soketi olan gerçek masaüstü uygulamaları (`zen.exe`, `code.exe`) 0 bayt
       olsa bile görünmeli; 0 bayt bekleyen `esrv.exe` gibi üretici servisleri gizlenmeli.
    2. Fare tablo üzerindeyken (hover-freeze) hızlar değişse bile satır sırası kaymamalı.
    """
    from ui.view_live import LiveView

    store = ConfigStore(tmp_path / "config.json")
    app = FlowCapApp(store)
    root = tk.Tk()
    root.withdraw()

    def _app_entry(exe: str, *, down: float = 0.0, used: int = 0, ports: int = 2) -> dict:
        return {
            "exe": exe,
            "display_name": exe,
            "publisher": "",
            "hint": "",
            "recent_domains": [],
            "pids": [100],
            "port_count": ports,
            "exe_path": None,
            "state": "auto",
            "action_label": "Auto·Open",
            "protected": False,
            "traffic_class": "normal",
            "traffic_label": "Normal",
            "down_bps": down,
            "up_bps": 0.0,
            "used_bytes": used,
            "blocked_bytes": 0,
            "disk_write_bps": 0.0,
            "disk_session_bytes": 0,
            "timer_remaining_s": None,
        }

    def _snap(apps_list: list[dict]) -> dict:
        return {
            "sleeping": False,
            "active_protection_mode": MODE_PING_SHIELD,
            "mobile_strict_mute": False,
            "rate_kbps": 10,
            "apps": apps_list,
        }

    try:
        apply_stitch_theme(root)
        view = LiveView(root, app, on_action_applied=lambda: None)
        view._freeze_order_override = False

        # 1. Filtre testi: zen.exe (0 B ama soket açık) görünür; esrv.exe (0 B gürültü) gizlenir
        view._refresh_apps(
            _snap([
                _app_entry("spotify.exe", down=50_000.0, used=100_000),
                _app_entry("zen.exe", down=0.0, used=0, ports=3),
                _app_entry("esrv.exe", down=0.0, used=0, ports=2),
            ])
        )
        assert view._displayed_order == ["spotify.exe", "zen.exe"]

        # 2. Hover-freeze testi: zen.exe bir anda 2 MB/s indirse bile fare üstündeyken sıra kaymamalı!
        view._freeze_order_override = True
        view._refresh_apps(
            _snap([
                _app_entry("spotify.exe", down=0.0, used=100_000),
                _app_entry("zen.exe", down=2_000_000.0, used=5_000_000, ports=3),
            ])
        )
        assert view._displayed_order == ["spotify.exe", "zen.exe"]

        # 3. Fare ayrılınca sıra normal şekilde güncellenir (zen.exe üste çıkar)
        view._freeze_order_override = False
        view._refresh_apps(
            _snap([
                _app_entry("spotify.exe", down=0.0, used=100_000),
                _app_entry("zen.exe", down=2_000_000.0, used=5_000_000, ports=3),
            ])
        )
        assert view._displayed_order == ["zen.exe", "spotify.exe"]
    finally:
        store.flush()
        root.destroy()


def test_tooltip_singleton_prevents_overlapping_popups() -> None:
    """Aynı anda ekranda en fazla 1 Tooltip açık olmalı (üst üste binme imkânsız)."""
    from ui.theme import Tooltip

    root = tk.Tk()
    root.withdraw()
    try:
        apply_stitch_theme(root)
        w1 = tk.Label(root, text="Row 1")
        w2 = tk.Label(root, text="Row 2")
        w1.pack()
        w2.pack()
        root.update_idletasks()

        tip1 = Tooltip(w1, "First tooltip", extra_widgets=())
        tip2 = Tooltip(w2, "Second tooltip")

        tip1._show()
        assert tip1._tip is not None
        assert Tooltip._active is tip1

        # İkinci tooltip açıldığında birincisi otomatik yok edilmeli
        tip2._show()
        assert tip1._tip is None
        assert tip2._tip is not None
        assert Tooltip._active is tip2

        Tooltip.hide_active()
        assert tip2._tip is None
        assert Tooltip._active is None
    finally:
        Tooltip.hide_active()
        root.destroy()


def test_domain_info_and_responsive_settings_layout(tmp_path: Path) -> None:
    """
    1. `describe_domain` aynı kök domainin (`microsoft.com` / `googleapis.com`)
       alt alan adına göre telemetri, güncelleme veya giriş servisi olduğunu ayırır.
    2. `RulesView` varsayılan kapsamı güvenli `This App` olarak başlar.
    3. `SettingsView` geniş pencerede 2 sütun, dar pencerede 1 sütun kaydırılabilir düzene geçer.
    """
    from core.domain_info import describe_domain
    from ui.view_rules import RulesView
    from ui.view_settings import SettingsView

    ms_tel = describe_domain("microsoft.com", ["mobile.events.data.microsoft.com"])
    assert ms_tel["category"] == "Telemetry"

    ms_upd = describe_domain("microsoft.com", ["officecdn.microsoft.com"])
    assert ms_upd["category"] == "Updates"

    g_auth = describe_domain("googleapis.com", ["oauth2.googleapis.com"])
    assert g_auth["category"] == "Auth / Login"

    yt_vid = describe_domain("googlevideo.com", ["rr1.sn-demo.googlevideo.com"])
    assert yt_vid["category"] == "Video / Media"

    store = ConfigStore(tmp_path / "config.json")
    app = FlowCapApp(store)
    root = tk.Tk()
    root.withdraw()
    try:
        apply_stitch_theme(root)
        rv = RulesView(root, app, on_rules_changed=lambda: None)
        assert rv._scope_mode == "app"

        sv = SettingsView(root, app, on_settings_saved=lambda: None)
        sv._apply_responsive_layout(1200)
        assert sv._layout_cols == 2
        sv._apply_responsive_layout(620)
        assert sv._layout_cols == 1

        # Rules ikili toggle testi: Block -> Blocked -> Limit'e tek tık geçiş -> tekrar basınca iptal
        app.sni_inspector.cache.record("20.50.1.10", "login.live.com")
        app.sni_inspector.record_upload("officeclicktorun.exe", "20.50.1.10", 1024)
        rv.refresh()
        assert len(rv._disc_pool) >= 1
        slot = rv._disc_pool[0]
        assert slot._btn_limit.cget("text") == "Limit"
        assert slot._btn_block.cget("text") == "Block"

        slot._click_block()
        assert slot._btn_block.cget("text") == "Blocked"
        assert slot._btn_limit.cget("text") == "Limit"

        # Blocked -> tek tıkla doğrudan Limited'a geçiş (Clear tuşuna gerek yok!)
        slot._click_limit()
        assert slot._btn_limit.cget("text") == "Limited"
        assert slot._btn_block.cget("text") == "Block"

        # Limited'a tekrar basınca kural tamamen kalkar
        slot._click_limit()
        assert slot._btn_limit.cget("text") == "Limit"
        assert slot._btn_block.cget("text") == "Block"
        assert app.get_domain_rules() == []
    finally:
        store.flush()
        root.destroy()


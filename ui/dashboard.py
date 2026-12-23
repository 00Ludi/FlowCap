"""
FlowCap — DPI-Duyarlı Komuta Merkezi Kabuğu ve GUI Çalıştırıcı (ui/dashboard.py)
================================================================================
Tek Sorumluluk Prensibi (SRP) gereği bu modül YALNIZCA ana pencere kabuğunu
(sol gezinme çubuğu, üst durum/mod başlığı, tembel görünüm anahtarlayıcı) ve
sistem tepsisiyle koordineli `GuiRunner` yaşam döngüsünü yönetir.

Performans ve Keskinlik Garantileri:
- **Per-Monitor DPI Aware v2:** `GuiRunner.__init__()` `tk.Tk()` açılmadan önce
  DPI farkındalığını etkinleştirir; 125% / 150% / 175% / 4K ekranlarda bulanıklık
  sıfırlanır ve tüm boyutlar `sx()` ile doğal ölçeklenir.
- **Tembel Görünüm Oluşturma (Lazy Init):** `RulesView` ve `SettingsView` yalnızca
  ilk kez tıklandığında oluşturulur; açılış hızlanır ve RAM kullanımı düşer.
- **UI Uyku Optimizasyonu:** Pencere `X` ile kapatılınca `Toplevel` ve tüm
  `after()` döngüleri tamamen yok edilir; FlowCap yalnızca tepside kalır.
"""

from __future__ import annotations

import logging
import queue
import tkinter as tk
from typing import Any, Callable

from config import MODE_AUTO, MODE_MOBILE_QUOTA, MODE_PING_SHIELD
from core.app import FlowCapApp
from core.winsys import enable_dpi_awareness, set_windows_app_user_model_id
from ui.theme import (
    AMBER,
    AMBER_BG,
    AMBER_BORDER,
    BG_CANVAS,
    BG_ELEVATED,
    BG_SURFACE,
    BG_WELL,
    BORDER,
    BORDER_STRONG,
    EMERALD,
    EMERALD_BG,
    EMERALD_BORDER,
    FONT_BODY_BOLD,
    FONT_LABEL,
    FONT_MONO_SM,
    FONT_SMALL,
    ROSE,
    SKY,
    SKY_BG,
    SKY_BORDER,
    StitchButton,
    TEXT_DIM,
    TEXT_MUTED,
    TEXT_PRIMARY,
    Tooltip,
    apply_dark_titlebar,
    apply_stitch_theme,
    draw_flowcap_logo,
    draw_nav_icon,
    ensure_flowcap_ico,
    make_dark_menu,
    sx,
)
from ui.tray import TrayController
from ui.view_live import LiveView
from ui.view_rules import RulesView
from ui.view_settings import SettingsView

logger = logging.getLogger("flowcap.ui.dashboard")

VIEW_LIVE = "live"
VIEW_RULES = "rules"
VIEW_SETTINGS = "settings"


def _fmt_countdown(seconds: float | None) -> str:
    if seconds is None or seconds <= 0:
        return ""
    total = int(seconds)
    mins, secs = divmod(total, 60)
    return f"{mins:02d}:{secs:02d}"


class _CustomSleepPrompt(tk.Toplevel):
    """Özel uyku süresi (dakika) girmek için karanlık mini diyalog."""

    def __init__(self, parent: tk.Widget, default_min: float) -> None:
        super().__init__(parent)
        self.result: float | None = None
        self.title("Sleep Timer")
        dlg_w = sx(330)
        dlg_h = sx(162)
        self.resizable(False, False)
        self.configure(bg=BG_SURFACE)
        self.transient(parent)
        apply_dark_titlebar(self)

        # Ana pencerenin ortasında konumlandır
        try:
            parent.update_idletasks()
            px = parent.winfo_rootx() + max(0, (parent.winfo_width() - dlg_w) // 2)
            py = parent.winfo_rooty() + max(0, (parent.winfo_height() - dlg_h) // 2)
            self.geometry(f"{dlg_w}x{dlg_h}+{px}+{py}")
        except tk.TclError:
            self.geometry(f"{dlg_w}x{dlg_h}")
        self.grab_set()

        wrap = tk.Frame(self, bg=BG_SURFACE, padx=sx(16), pady=sx(14))
        wrap.pack(fill="both", expand=True)

        tk.Label(
            wrap,
            text="Pause protection for how many minutes?",
            bg=BG_SURFACE,
            fg=TEXT_PRIMARY,
            font=FONT_BODY_BOLD,
        ).pack(anchor="w", pady=(0, sx(8)))

        self._val_var = tk.StringVar(master=self, value=f"{default_min:g}")
        self._entry = tk.Entry(
            wrap,
            textvariable=self._val_var,
            bg=BG_WELL,
            fg=TEXT_PRIMARY,
            insertbackground=TEXT_PRIMARY,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER_STRONG,
            font=FONT_MONO_SM,
        )
        self._entry.pack(fill="x", pady=(0, sx(4)))
        self._entry.focus_set()
        self._entry.select_range(0, "end")

        self._err_lbl = tk.Label(wrap, text=" ", bg=BG_SURFACE, fg=ROSE, font=FONT_SMALL)
        self._err_lbl.pack(anchor="w", pady=(0, sx(6)))

        self.bind("<Return>", lambda _e: self._confirm())
        self.bind("<Escape>", lambda _e: self.destroy())

        btns = tk.Frame(wrap, bg=BG_SURFACE)
        btns.pack(fill="x")
        StitchButton(btns, text="Start Sleep", command=self._confirm, variant="primary", padx=12, pady=4).pack(side="right")
        StitchButton(btns, text="Cancel", command=self.destroy, variant="secondary", padx=10, pady=4).pack(
            side="right", padx=(0, sx(8))
        )

    def _confirm(self) -> None:
        try:
            val = float(self._val_var.get().strip())
            if 0.5 <= val <= 1440.0:
                self.result = val
                self.destroy()
                return
        except ValueError:
            pass
        self._err_lbl.configure(text="Enter a value between 0.5 and 1440 minutes.")
        self._entry.configure(highlightbackground=ROSE)
        self._entry.focus_set()
        self._entry.select_range(0, "end")


# ---------------------------------------------------------------------------
# Ana Kontrol Paneli Penceresi (`Toplevel` — Kapanınca Tamamen Yok Edilir)
# ---------------------------------------------------------------------------
class DashboardWindow(tk.Toplevel):
    """
    Sol gezinme çubuğu (`Live | Rules | Settings`), üst durum/mod başlığı ve
    tembel yüklenen çalışma alanından oluşan masaüstü kontrol paneli.
    """

    def __init__(
        self,
        master: tk.Tk,
        app: FlowCapApp,
        *,
        on_closed: Callable[[], None],
        on_request_exit: Callable[[], None],
        on_tray_sync: Callable[[], None],
    ) -> None:
        super().__init__(master)
        self._app = app
        self._on_closed = on_closed
        self._on_request_exit = on_request_exit
        self._on_tray_sync = on_tray_sync

        self._active_view: str = VIEW_LIVE
        self._views: dict[str, tk.Frame] = {}
        self._refresh_job: str | None = None
        self._tick_count: int = 0
        self._closing: bool = False
        self._is_minimized: bool = False

        self.title("FlowCap — Autonomous Network Guard")
        ico = ensure_flowcap_ico()
        if ico is not None:
            try:
                self.iconbitmap(str(ico))
            except tk.TclError:
                pass

        # DPI-ölçekli doğal pencere boyutu (ekran dışına taşmayı engeller)
        win_w = min(sx(1200), max(920, self.winfo_screenwidth() - sx(60)))
        win_h = min(sx(740), max(580, self.winfo_screenheight() - sx(80)))
        self.geometry(f"{win_w}x{win_h}")
        self.minsize(min(sx(1020), win_w), min(sx(620), win_h))

        self.configure(bg=BG_CANVAS)
        apply_dark_titlebar(self)
        self.protocol("WM_DELETE_WINDOW", self.close_window)
        self.bind("<Unmap>", self._on_unmap)
        self.bind("<Map>", self._on_map)

        self._sleep_menu: tk.Menu | None = None

        self._build_shell()
        self.after(20, lambda: (not self._closing) and apply_dark_titlebar(self))
        self._switch_view(VIEW_LIVE)
        self._app.set_ui_visible(True)
        self._schedule_refresh(immediate=True)

    # ------------------------------------------------------------------
    # Kabuk Kurulumu (Sol Gezinme Çubuğu + Üst Başlık + Çalışma Alanı)
    # ------------------------------------------------------------------
    def _build_shell(self) -> None:
        shell = tk.Frame(self, bg=BG_CANVAS)
        shell.pack(fill="both", expand=True)

        # === 1. SOL GEZİNME ÇUBUĞU ===
        rail = tk.Frame(shell, bg=BG_SURFACE, width=sx(66))
        rail.pack(side="left", fill="y")
        rail.pack_propagate(False)
        tk.Frame(shell, bg=BORDER, width=1).pack(side="left", fill="y")

        logo_sz = sx(36)
        logo_canvas = tk.Canvas(
            rail,
            width=logo_sz,
            height=logo_sz,
            bg=BG_SURFACE,
            highlightthickness=0,
            bd=0,
            cursor="hand2",
        )
        logo_canvas.pack(pady=(sx(14), sx(18)))
        draw_flowcap_logo(logo_canvas, size=logo_sz)
        logo_canvas.bind("<Button-1>", lambda _e: self._switch_view(VIEW_LIVE))
        Tooltip(logo_canvas, "FlowCap — Autonomous Network Guard")

        self._nav_icon_sz = sx(20)
        self._nav_items: dict[str, tuple[tk.Frame, tk.Frame, tk.Canvas, tk.Label]] = {}
        nav_specs = [
            (VIEW_LIVE, "Live", "Live Ping, Telemetry & App Controls"),
            (VIEW_RULES, "Rules", "Grouped Live Discovered Domains & Saved Rules"),
            (VIEW_SETTINGS, "Settings", "Protection, Quota, Hotspot & Startup Settings"),
        ]
        for key, label, tip in nav_specs:
            item = tk.Frame(rail, bg=BG_SURFACE, cursor="hand2")
            item.pack(fill="x", pady=sx(2))

            accent = tk.Frame(item, bg=BG_SURFACE, width=sx(3))
            accent.pack(side="left", fill="y")

            inner = tk.Frame(item, bg=BG_SURFACE, pady=sx(9))
            inner.pack(side="left", fill="both", expand=True)

            ic_cv = tk.Canvas(
                inner,
                width=self._nav_icon_sz,
                height=self._nav_icon_sz,
                bg=BG_SURFACE,
                highlightthickness=0,
                bd=0,
                cursor="hand2",
            )
            ic_cv.pack()
            draw_nav_icon(ic_cv, key, TEXT_DIM, bg=BG_SURFACE, size=self._nav_icon_sz)
            tx_lbl = tk.Label(inner, text=label, bg=BG_SURFACE, fg=TEXT_MUTED, font=FONT_LABEL, cursor="hand2")
            tx_lbl.pack(pady=(sx(3), 0))

            for w in (item, inner, ic_cv, tx_lbl):
                w.bind("<Button-1>", lambda _e, k=key: self._switch_view(k))
                w.bind("<Enter>", lambda _e, k=key: self._on_nav_hover(k, True))
                w.bind("<Leave>", lambda _e, k=key: self._on_nav_hover(k, False))
            Tooltip(item, tip, extra_widgets=(inner, ic_cv, tx_lbl))
            self._nav_items[key] = (item, accent, ic_cv, tx_lbl)

        # Alt: Durum Noktası + Exit Düğmesi
        bottom_rail = tk.Frame(rail, bg=BG_SURFACE)
        bottom_rail.pack(side="bottom", fill="x", pady=(0, sx(10)))

        dot_sz = sx(12)
        self._rail_dot_canvas = tk.Canvas(
            bottom_rail,
            width=dot_sz,
            height=dot_sz,
            bg=BG_SURFACE,
            highlightthickness=0,
            bd=0,
        )
        self._rail_dot_canvas.pack(pady=(0, sx(10)))
        self._rail_dot_id = self._rail_dot_canvas.create_oval(
            sx(2), sx(2), dot_sz - sx(2), dot_sz - sx(2), fill=EMERALD, outline=""
        )
        Tooltip(self._rail_dot_canvas, "Guard Engine Status")

        exit_box = tk.Frame(bottom_rail, bg=BG_SURFACE, pady=sx(7), cursor="hand2")
        exit_box.pack(fill="x")
        exit_ic_sz = sx(18)
        exit_ic = tk.Canvas(
            exit_box,
            width=exit_ic_sz,
            height=exit_ic_sz,
            bg=BG_SURFACE,
            highlightthickness=0,
            bd=0,
            cursor="hand2",
        )
        exit_ic.pack()
        draw_nav_icon(exit_ic, "exit", TEXT_DIM, bg=BG_SURFACE, size=exit_ic_sz)
        exit_tx = tk.Label(exit_box, text="Exit", bg=BG_SURFACE, fg=TEXT_MUTED, font=FONT_LABEL, cursor="hand2")
        exit_tx.pack(pady=(sx(2), 0))

        def _exit_hover(entering: bool) -> None:
            bg = BG_ELEVATED if entering else BG_SURFACE
            fg = ROSE if entering else TEXT_MUTED
            ic_fg = ROSE if entering else TEXT_DIM
            exit_box.configure(bg=bg)
            draw_nav_icon(exit_ic, "exit", ic_fg, bg=bg, size=exit_ic_sz)
            exit_tx.configure(bg=bg, fg=fg)

        for w in (exit_box, exit_ic, exit_tx):
            w.bind("<Button-1>", lambda _e: self._on_request_exit())
            w.bind("<Enter>", lambda _e: _exit_hover(True))
            w.bind("<Leave>", lambda _e: _exit_hover(False))
        Tooltip(exit_box, "Stop WinDivert cleanly and exit FlowCap", extra_widgets=(exit_ic, exit_tx))

        # === 2. SAĞ ANA SÜTUN ===
        right_col = tk.Frame(shell, bg=BG_CANVAS)
        right_col.pack(side="left", fill="both", expand=True)

        # --- ÜST BAŞLIK ÇUBUĞU ---
        header = tk.Frame(right_col, bg=BG_SURFACE, height=sx(54))
        header.pack(fill="x")
        header.pack_propagate(False)
        tk.Frame(right_col, bg=BORDER, height=1).pack(fill="x")

        h_left = tk.Frame(header, bg=BG_SURFACE)
        h_left.pack(side="left", padx=sx(16), pady=sx(10))

        self._status_pill = tk.Frame(
            h_left,
            bg=EMERALD_BG,
            highlightthickness=1,
            highlightbackground=EMERALD_BORDER,
            padx=sx(10),
            pady=sx(4),
        )
        self._status_pill.pack(side="left")

        self._status_dot = tk.Label(self._status_pill, text="●", bg=EMERALD_BG, fg=EMERALD, font=("Segoe UI", 7))
        self._status_dot.pack(side="left", padx=(0, sx(6)))
        self._status_txt = tk.Label(
            self._status_pill,
            text="ACTIVE · Ping Shield",
            bg=EMERALD_BG,
            fg=EMERALD,
            font=FONT_LABEL,
        )
        self._status_txt.pack(side="left")

        tk.Frame(h_left, bg=BORDER_STRONG, width=1, height=sx(20)).pack(side="left", padx=sx(12))

        mode_box = tk.Frame(
            h_left,
            bg=BG_WELL,
            highlightthickness=1,
            highlightbackground=BORDER,
            padx=sx(2),
            pady=sx(2),
        )
        mode_box.pack(side="left")

        self._mode_btns: dict[str, tk.Label] = {}
        mode_tips = {
            MODE_AUTO: "Auto mode: automatically switches between Ping Shield (Wi-Fi) and Mobile Cap (Hotspot / USB).",
            MODE_PING_SHIELD: "Ping Shield (Wi-Fi): full speed while ping is calm; smoothly brakes heavy background downloads if ping spikes.",
            MODE_MOBILE_QUOTA: "Mobile Cap (Cellular): caps background apps to save data while keeping your active foreground app & calls at full speed.",
        }
        for m_key, m_lbl in (
            (MODE_AUTO, "Auto"),
            (MODE_PING_SHIELD, "Ping Shield"),
            (MODE_MOBILE_QUOTA, "Mobile Cap"),
        ):
            mb = tk.Label(
                mode_box,
                text=m_lbl,
                bg=BG_WELL,
                fg=TEXT_MUTED,
                font=FONT_LABEL,
                padx=sx(10),
                pady=sx(3),
                cursor="hand2",
            )
            mb.pack(side="left", padx=1)
            mb.bind("<Button-1>", lambda _e, m=m_key: self._on_mode_click(m))
            Tooltip(mb, mode_tips[m_key])
            self._mode_btns[m_key] = mb

        h_right = tk.Frame(header, bg=BG_SURFACE)
        h_right.pack(side="right", padx=sx(16), pady=sx(10))

        self._sleep_btn = StitchButton(
            h_right,
            text="Sleep ▾",
            command=self._open_sleep_menu,
            variant="secondary",
            font=FONT_BODY_BOLD,
            padx=11,
            pady=4,
        )
        self._sleep_btn.pack(side="right")

        self._wake_btn = StitchButton(
            h_right,
            text="Wake Now",
            command=self._do_wake,
            variant="primary",
            font=FONT_BODY_BOLD,
            padx=11,
            pady=4,
        )

        self._health_pill = tk.Label(
            h_right,
            text="CPU 0.00% · RAM 0.0 MB",
            bg=BG_WELL,
            fg=TEXT_MUTED,
            font=FONT_MONO_SM,
            padx=sx(10),
            pady=sx(4),
            highlightthickness=1,
            highlightbackground=BORDER,
        )
        self._health_pill.pack(side="right", padx=(0, sx(8)))

        # Tek sefer oluşturulan yeniden kullanılabilir Uyku menüsü (widget sızıntısı sıfır)
        self._sleep_menu = make_dark_menu(self)
        for mins in (15, 30, 60, 120):
            self._sleep_menu.add_command(
                label=f"Sleep for {mins} min",
                command=lambda m=mins: self._do_sleep(m),
            )
        self._sleep_menu.add_separator()
        self._sleep_menu.add_command(label="Sleep indefinitely", command=lambda: self._do_sleep(None))
        self._sleep_menu.add_command(label="Custom duration...", command=self._do_custom_sleep)

        # --- ANA ÇALIŞMA ALANI KONTEYNERİ (Tembel Yükleme) ---
        self._workspace = tk.Frame(right_col, bg=BG_CANVAS, padx=sx(14), pady=sx(14))
        self._workspace.pack(fill="both", expand=True)

    def _get_or_create_view(self, view_key: str) -> tk.Frame:
        """Görünüm ilk kez istendiğinde oluşturulur (düşük RAM + hızlı açılış)."""
        existing = self._views.get(view_key)
        if existing is not None:
            return existing

        if view_key == VIEW_LIVE:
            view: tk.Frame = LiveView(
                self._workspace,
                self._app,
                on_action_applied=self._refresh_now,
                on_sensitivity_changed=self._on_sensitivity_changed_from_live,
            )
        elif view_key == VIEW_RULES:
            view = RulesView(self._workspace, self._app, on_rules_changed=self._refresh_now)
        elif view_key == VIEW_SETTINGS:
            view = SettingsView(self._workspace, self._app, on_settings_saved=self._refresh_now)
        else:
            raise ValueError(f"Unknown view key: {view_key}")

        self._views[view_key] = view
        return view

    # ------------------------------------------------------------------
    # Görünüm Değiştirme (`Live` / `Rules` / `Settings`)
    # ------------------------------------------------------------------
    def _switch_view(self, view_key: str) -> None:
        if view_key not in (VIEW_LIVE, VIEW_RULES, VIEW_SETTINGS):
            return
        Tooltip.hide_active()
        self._active_view = view_key
        already_existed = view_key in self._views
        target = self._get_or_create_view(view_key)

        for k, view in self._views.items():
            if k == view_key:
                view.pack(fill="both", expand=True)
            else:
                view.pack_forget()

        self._sync_nav_styles()

        if view_key == VIEW_RULES:
            target.refresh()  # type: ignore[attr-defined]
        elif view_key == VIEW_SETTINGS:
            if already_existed:
                sync_fn = getattr(target, "reload_if_clean", None)
                if callable(sync_fn):
                    sync_fn()
                else:
                    target.reload_from_store()  # type: ignore[attr-defined]
        elif view_key == VIEW_LIVE:
            self._refresh_now()

    def _sync_nav_styles(self) -> None:
        for key, (item, accent, ic, tx) in self._nav_items.items():
            active = key == self._active_view
            bg = BG_ELEVATED if active else BG_SURFACE
            fg = TEXT_PRIMARY if active else TEXT_MUTED
            item.configure(bg=bg)
            accent.configure(bg=EMERALD if active else BG_SURFACE)
            for child in item.winfo_children():
                if child is not accent:
                    child.configure(bg=bg)
            draw_nav_icon(ic, key, EMERALD if active else TEXT_DIM, bg=bg, size=self._nav_icon_sz)
            tx.configure(bg=bg, fg=fg)

    def _on_nav_hover(self, key: str, entering: bool) -> None:
        if key == self._active_view:
            return
        item, accent, ic, tx = self._nav_items[key]
        bg = BG_ELEVATED if entering else BG_SURFACE
        fg = TEXT_PRIMARY if entering else TEXT_MUTED
        item.configure(bg=bg)
        accent.configure(bg=BG_SURFACE)
        for child in item.winfo_children():
            if child is not accent:
                child.configure(bg=bg)
        draw_nav_icon(ic, key, fg if entering else TEXT_DIM, bg=bg, size=self._nav_icon_sz)
        tx.configure(bg=bg, fg=fg)

    # ------------------------------------------------------------------
    # Pencere Uyku / Kapanış Optimizasyonu (PROJECT_SPEC §8)
    # ------------------------------------------------------------------
    def _on_unmap(self, event=None) -> None:
        if event is not None and event.widget is not self:
            return
        Tooltip.hide_active()
        try:
            if self.state() == "iconic":
                self._is_minimized = True
                self._app.set_ui_visible(False)
        except tk.TclError:
            pass

    def _on_map(self, event=None) -> None:
        if event is not None and event.widget is not self:
            return
        if self._is_minimized:
            self._is_minimized = False
            self._app.set_ui_visible(True)
            self._refresh_now()

    def close_window(self) -> None:
        """Pencere kapatıldığında tüm yenileme döngülerini iptal edip yok eder."""
        if self._closing:
            return
        self._closing = True
        Tooltip.hide_active()
        if self._refresh_job is not None:
            try:
                self.after_cancel(self._refresh_job)
            except tk.TclError:
                pass
            self._refresh_job = None
        self._app.set_ui_visible(False)
        try:
            self.destroy()
        except tk.TclError:
            pass
        self._on_closed()

    # ------------------------------------------------------------------
    # Canlı Yenileme Döngüsü (1 sn)
    # ------------------------------------------------------------------
    def _schedule_refresh(self, immediate: bool = False) -> None:
        if self._closing:
            return
        delay = 60 if immediate else int(self._app.store.get("ui.refresh_ms", 1000))
        self._refresh_job = self.after(delay, self._refresh_tick)

    def _refresh_tick(self) -> None:
        self._refresh_job = None
        if self._closing:
            return
        if not self._is_minimized:
            try:
                self._refresh_now()
            except Exception as exc:
                logger.debug("Dashboard yenileme hatası: %s", exc)
        self._schedule_refresh(immediate=False)

    def _refresh_now(self) -> None:
        if self._closing:
            return
        self._tick_count += 1

        # Settings sekmesinde süreç listesi snapshot'ı çekme (sıfır gereksiz CPU yükü)
        if self._active_view == VIEW_SETTINGS:
            light_snap = {
                "self_stats": self._app.monitor.self_stats(),
                "protection_mode_setting": str(self._app.store.get("protection_mode", MODE_AUTO)),
                "active_protection_mode": self._app.policy.protection_mode,
                "mobile_strict_mute": self._app.policy.mobile_strict_mute,
                "sleeping": self._app.is_sleeping,
                "sleep_remaining_s": self._app.timers.remaining_sleep_seconds(),
                "ping_shield": self._app.ping_shield.snapshot(),
            }
            self._update_header(light_snap)
            self._on_tray_sync()
            return

        snap = self._app.snapshot()
        self._update_header(snap)

        active = self._views.get(self._active_view)
        if active is not None:
            if self._active_view == VIEW_LIVE:
                active.refresh(snap)  # type: ignore[attr-defined]
            elif self._active_view == VIEW_RULES and (self._tick_count % 2 == 0):
                active.refresh(snap)  # type: ignore[attr-defined]

        self._on_tray_sync()

    def _update_header(self, snap: dict[str, Any]) -> None:
        st = snap["self_stats"]
        self._health_pill.configure(text=f"CPU {st['cpu_percent']:.2f}% · RAM {st['ram_mb']:.1f} MB")

        setting_mode = snap["protection_mode_setting"]
        for m_key, btn in self._mode_btns.items():
            if m_key == setting_mode:
                fg = SKY if m_key == MODE_MOBILE_QUOTA else TEXT_PRIMARY
                btn.configure(bg=BG_ELEVATED, fg=fg)
            else:
                btn.configure(bg=BG_WELL, fg=TEXT_MUTED)

        sleeping = bool(snap["sleeping"])
        if sleeping:
            rem = _fmt_countdown(snap["sleep_remaining_s"])
            txt = f"SLEEPING · {rem}" if rem else "SLEEPING · WinDivert Closed"
            self._set_status_style(txt, AMBER, AMBER_BG, AMBER_BORDER)
            if not self._wake_btn.winfo_manager():
                self._wake_btn.pack(side="right", padx=(0, sx(8)), before=self._health_pill)
        else:
            if self._wake_btn.winfo_manager():
                self._wake_btn.pack_forget()
            act_mode = snap["active_protection_mode"]
            if act_mode == MODE_MOBILE_QUOTA:
                strict_tag = " [Strict]" if snap.get("mobile_strict_mute") else ""
                self._set_status_style(f"ACTIVE · Mobile Cap{strict_tag}", SKY, SKY_BG, SKY_BORDER)
            else:
                ps = snap["ping_shield"]
                lbl = "ACTIVE · Ping Shield [Braking]" if ps.get("braking") else "ACTIVE · Ping Shield"
                self._set_status_style(lbl, EMERALD, EMERALD_BG, EMERALD_BORDER)

    def _set_status_style(self, text: str, fg: str, bg: str, border: str) -> None:
        self._status_pill.configure(bg=bg, highlightbackground=border, highlightcolor=border)
        self._status_dot.configure(bg=bg, fg=fg)
        self._status_txt.configure(text=text, bg=bg, fg=fg)
        self._rail_dot_canvas.itemconfigure(self._rail_dot_id, fill=fg)

    # ------------------------------------------------------------------
    # Üst Çubuk Etkileşimleri
    # ------------------------------------------------------------------
    def _on_sensitivity_changed_from_live(self, sensitivity: str) -> None:
        settings_view = self._views.get(VIEW_SETTINGS)
        if settings_view is not None:
            sync_sens = getattr(settings_view, "sync_sensitivity_from_live", None)
            if callable(sync_sens):
                sync_sens(sensitivity)

    def _on_mode_click(self, mode: str) -> None:
        self._app.set_protection_mode(mode)
        settings_view = self._views.get(VIEW_SETTINGS)
        if settings_view is not None:
            sync_mode = getattr(settings_view, "sync_mode_from_header", None)
            if callable(sync_mode):
                sync_mode(mode)
        self._refresh_now()

    def _open_sleep_menu(self) -> None:
        if self._sleep_menu is None:
            return
        x = self._sleep_btn.winfo_rootx()
        y = self._sleep_btn.winfo_rooty() + self._sleep_btn.winfo_height() + sx(4)
        self._sleep_menu.tk_popup(x, y)

    def _do_sleep(self, minutes: float | None) -> None:
        self._app.sleep(minutes=minutes)
        self._refresh_now()

    def _do_custom_sleep(self) -> None:
        default_m = float(self._app.store.get("sleep_timer_default_min", 30))
        dlg = _CustomSleepPrompt(self, default_m)
        self.wait_window(dlg)
        if dlg.result is not None:
            self._do_sleep(dlg.result)

    def _do_wake(self) -> None:
        try:
            self._app.wake(reason="dashboard")
        except Exception as exc:
            logger.warning("Dashboard uyandırma hatası: %s", exc)
        finally:
            self._refresh_now()


# ---------------------------------------------------------------------------
# GUI + Sistem Tepsisi Ana Çalıştırıcı (Tk Ana Thread + pystray Arka Plan)
# ---------------------------------------------------------------------------
class GuiRunner:
    """
    Gizli Tk kök penceresini, `TrayController`'ı ve isteğe bağlı açılan
    `DashboardWindow` penceresini koordine eder.
    """

    def __init__(self, app: FlowCapApp, *, open_on_start: bool = True) -> None:
        enable_dpi_awareness()
        set_windows_app_user_model_id()
        self._app = app
        self._open_on_start = open_on_start
        self._cmd_queue: queue.Queue[str] = queue.Queue()
        self._dashboard: DashboardWindow | None = None
        self._exiting: bool = False
        self._poll_counter: int = 0

        self._root = tk.Tk()
        self._root.withdraw()
        ico = ensure_flowcap_ico()
        if ico is not None:
            try:
                self._root.iconbitmap(str(ico))
            except tk.TclError:
                pass
        apply_stitch_theme(self._root)

        self._tray = TrayController(
            self._app,
            on_open_dashboard=lambda: self._cmd_queue.put("open"),
            on_request_exit=lambda: self._cmd_queue.put("exit"),
        )
        self._app._on_critical_alert = self._on_critical_alert

    def _on_critical_alert(self, kind: str, message: str) -> None:
        title = "FlowCap — Data Quota Alert" if kind == "quota" else "FlowCap — Warning"
        self._tray.notify(title, message)

    def _open_dashboard(self) -> None:
        if self._exiting:
            return
        if self._dashboard is not None:
            try:
                self._dashboard.deiconify()
                self._dashboard.lift()
                self._dashboard.focus_force()
                return
            except tk.TclError:
                self._dashboard = None

        self._dashboard = DashboardWindow(
            self._root,
            self._app,
            on_closed=self._on_dashboard_closed,
            on_request_exit=lambda: self._cmd_queue.put("exit"),
            on_tray_sync=self._tray.refresh_state,
        )

    def _on_dashboard_closed(self) -> None:
        self._dashboard = None

    def _poll_commands(self) -> None:
        if self._exiting:
            return
        while True:
            try:
                cmd = self._cmd_queue.get_nowait()
            except queue.Empty:
                break
            if cmd == "open":
                self._open_dashboard()
            elif cmd == "exit":
                self._shutdown_gui()
                return

        self._poll_counter += 1
        if self._poll_counter >= 8:
            self._poll_counter = 0
            self._tray.refresh_state()

        self._root.after(250, self._poll_commands)

    def _shutdown_gui(self) -> None:
        if self._exiting:
            return
        self._exiting = True
        if self._dashboard is not None:
            self._dashboard.close_window()
        self._tray.stop()
        try:
            self._root.quit()
            self._root.destroy()
        except tk.TclError:
            pass

    def run(self, *, start_sleeping: bool = False) -> int:
        try:
            self._app.start(start_sleeping=start_sleeping)
            self._app.set_ui_visible(self._open_on_start)
            self._tray.start()

            if self._open_on_start:
                self._root.after(100, self._open_dashboard)
            self._root.after(250, self._poll_commands)

            self._root.mainloop()
            return 0
        except KeyboardInterrupt:
            return 0
        finally:
            self._tray.stop()
            self._app.shutdown()
            try:
                self._root.destroy()
            except Exception:
                pass

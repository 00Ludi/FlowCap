"""
FlowCap — Rehberli Gömülü Ayarlar Görünümü (ui/view_settings.py)
================================================================
Tek Sorumluluk Prensibi (SRP) gereği `Settings` sekmesinin tüm ayar kartlarını
ana pencere içinde sunar.

Kullanıcı dostu geliştirmeler:
- `Mobile Cap Strict Mode`: İsteğe bağlı olarak Mobil Kota modunda VIP olmayan
  tüm uygulamaları 10 KB/s yerine `0 KB/s (Mute)` yapma anahtarı.
- **Rehberli Hotspot & Auto-Wake (3. foto düzeltmesi):**
  - Boş gizemli metin kutuları yerine net açıklamalar ve silik örnek metinler.
  - **`+ Add Current Wi-Fi`** canlı butonu: bağlı olunan Wi-Fi adını tek tıkla ekler.
  - **`+ Pick App ▾`** menüsü: şu an bilgisayarda çalışan kullanıcı uygulamalarını
    listeler; `.exe` adı ezberlemeye gerek kalmadan tek tıkla seçilir.
  - Auto-Wake kapalıyken ilgili hedef uygulama girişi otomatik soluklaşır.
"""

from __future__ import annotations

import queue
import threading
import tkinter as tk
from typing import Callable
import weakref

from config import (
    MODE_AUTO,
    MODE_MOBILE_QUOTA,
    MODE_PING_SHIELD,
    PING_SHIELD_PRESETS,
    SENSITIVITY_BALANCED,
    SENSITIVITY_COMPETITIVE,
    SENSITIVITY_STRICT,
    SYSTEM_NOISE_PROCESS_NAMES,
)
from core.app import FlowCapApp
from core.winsys import install_launch_shortcuts
from ui.theme import (
    AMBER,
    BG_CANVAS,
    BG_ELEVATED,
    BG_SURFACE,
    BG_WELL,
    BORDER,
    BORDER_STRONG,
    CardFrame,
    EMERALD,
    EMERALD_BG,
    EMERALD_BORDER,
    FONT_BODY,
    FONT_BODY_BOLD,
    FONT_HEADLINE,
    FONT_LABEL,
    FONT_MONO_SM,
    FONT_SMALL,
    PlaceholderEntry,
    ROSE,
    ScrollableFrame,
    StitchButton,
    TEXT_DIM,
    TEXT_MUTED,
    TEXT_PRIMARY,
    ToggleSwitch,
    ensure_flowcap_ico,
    make_dark_menu,
    sx,
)


class _SegmentedSelector(tk.Frame):
    """Ayarlar kartları içinde kullanılan çok seçenekli nötr hap seçicisi."""

    def __init__(
        self,
        parent: tk.Widget,
        options: list[tuple[object, str]],
        initial: object,
        *,
        on_change: Callable[[object], None] | None = None,
    ) -> None:
        super().__init__(
            parent,
            bg=BG_WELL,
            highlightthickness=1,
            highlightbackground=BORDER,
            padx=sx(2),
            pady=sx(2),
        )
        self._value = initial
        self._on_change = on_change
        self._enabled = True
        self._btns: dict[object, tk.Label] = {}

        for val, text in options:
            btn = tk.Label(
                self,
                text=text,
                bg=BG_ELEVATED if val == initial else BG_WELL,
                fg=TEXT_PRIMARY if val == initial else TEXT_MUTED,
                font=FONT_LABEL,
                padx=sx(9),
                pady=sx(3),
                cursor="hand2",
            )
            btn.pack(side="left", padx=1)
            btn.bind("<Button-1>", lambda _e, v=val: self._on_click(v))
            self._btns[val] = btn

    def _on_click(self, value: object) -> None:
        if self._enabled:
            self.set(value, notify=True)

    def set_enabled(self, enabled: bool) -> None:
        self._enabled = bool(enabled)
        self._refresh_styles()

    def get(self) -> object:
        return self._value

    def set(self, value: object, *, notify: bool = False) -> None:
        self._value = value
        self._refresh_styles()
        if notify and self._on_change is not None:
            self._on_change(value)

    def _refresh_styles(self) -> None:
        for val, btn in self._btns.items():
            if not self._enabled:
                btn.configure(bg=BG_WELL, fg=TEXT_DIM, cursor="arrow")
            elif val == self._value:
                btn.configure(bg=BG_ELEVATED, fg=TEXT_PRIMARY, cursor="hand2")
            else:
                btn.configure(bg=BG_WELL, fg=TEXT_MUTED, cursor="hand2")


class SettingsView(tk.Frame):
    """Ana pencere içinde açılan 2x2 kartlı rehberli `Settings` ekranı."""

    def __init__(
        self,
        parent: tk.Widget,
        app: FlowCapApp,
        *,
        on_settings_saved: Callable[[], None],
    ) -> None:
        super().__init__(parent, bg=BG_CANVAS)
        self._app = app
        self._on_settings_saved = on_settings_saved
        self._feedback_job: str | None = None
        self._detected_ssid: str | None = None
        self._layout_cols: int = 0
        self._last_wrap_px: int = 0
        self._dirty: bool = False
        self._loading: bool = False
        self._ssid_fetching: bool = False
        self._ssid_queue: queue.Queue[str | None] = queue.Queue()
        self._ssid_poll_job: str | None = None
        self._quota_trace_id: str | None = None
        self._pick_menu: tk.Menu | None = None
        self._cards: list[CardFrame] = []
        self._wrap_labels: list[tk.Label] = []

        self._build_layout()
        self.bind("<Destroy>", self._on_destroy, add="+")
        self.reload_from_store()

    def _on_destroy(self, event=None) -> None:
        if event is not None and event.widget is not self:
            return
        if self._feedback_job is not None:
            try:
                self.after_cancel(self._feedback_job)
            except tk.TclError:
                pass
            self._feedback_job = None
        if self._ssid_poll_job is not None:
            try:
                self.after_cancel(self._ssid_poll_job)
            except tk.TclError:
                pass
            self._ssid_poll_job = None
        if self._quota_trace_id is not None:
            try:
                self._quota_mb_var.trace_remove("write", self._quota_trace_id)
            except tk.TclError:
                pass
            self._quota_trace_id = None

    def _mark_dirty(self, *_args) -> None:
        if self._loading:
            return
        if not self._dirty:
            self._dirty = True
            try:
                self._feedback_lbl.configure(text="Unsaved changes", fg=AMBER)
            except tk.TclError:
                pass

    def _build_layout(self) -> None:
        self.grid_rowconfigure(0, weight=0)
        self.grid_rowconfigure(1, weight=1)
        self.grid_rowconfigure(2, weight=0)
        self.grid_columnconfigure(0, weight=1)

        # === Başlık (sabit) ===
        hdr = tk.Frame(self, bg=BG_CANVAS)
        hdr.grid(row=0, column=0, sticky="ew", pady=(0, sx(10)))
        tk.Label(hdr, text="Settings", bg=BG_CANVAS, fg=TEXT_PRIMARY, font=FONT_HEADLINE).pack(anchor="w")
        tk.Label(
            hdr,
            text="Configure protection defaults, mobile quota strictness, hotspot triggers, and Windows startup.",
            bg=BG_CANVAS,
            fg=TEXT_MUTED,
            font=FONT_SMALL,
            anchor="w",
            justify="left",
        ).pack(anchor="w", pady=(sx(1), 0))

        # === Orta Kaydırılabilir Kart Alanı (pencere küçülünce asla kırpılmaz!) ===
        self._scroll = ScrollableFrame(self, bg=BG_CANVAS)
        self._scroll.grid(row=1, column=0, sticky="nsew", pady=(0, sx(10)))

        self._cards_grid = tk.Frame(self._scroll.inner, bg=BG_CANVAS)
        self._cards_grid.pack(fill="both", expand=True, padx=(0, sx(6)))

        # === KART 1: Protection & Speed Limits ===
        c1 = CardFrame(self._cards_grid)
        self._card_header(c1, "Protection & Speed Limits", "CORE ENGINE")
        b1 = tk.Frame(c1, bg=BG_SURFACE, padx=sx(14), pady=sx(10))
        b1.pack(fill="both", expand=True)

        self._mode_sel = self._labeled_selector(
            b1,
            "Protection Mode",
            [(MODE_AUTO, "Auto"), (MODE_PING_SHIELD, "Ping Shield"), (MODE_MOBILE_QUOTA, "Mobile Cap")],
            MODE_AUTO,
            on_change=self._mark_dirty,
        )
        self._sens_sel = self._labeled_selector(
            b1,
            "Ping Shield Sensitivity",
            [
                (SENSITIVITY_BALANCED, "Balanced"),
                (SENSITIVITY_STRICT, "Strict"),
                (SENSITIVITY_COMPETITIVE, "Competitive"),
            ],
            SENSITIVITY_STRICT,
            on_change=self._on_sensitivity_changed,
        )
        self._sens_hint = tk.Label(
            b1,
            text="",
            bg=BG_SURFACE,
            fg=TEXT_DIM,
            font=FONT_SMALL,
            anchor="w",
        )
        self._sens_hint.pack(fill="x", pady=(0, sx(6)))
        self._sync_sensitivity_hint(SENSITIVITY_STRICT)

        self._rate_sel = self._labeled_selector(
            b1,
            "Fixed Throttle Rate (per direction)",
            [(5, "5 KB/s"), (10, "10 KB/s"), (20, "20 KB/s")],
            10,
            on_change=self._mark_dirty,
        )

        self._fg_vip_var = tk.BooleanVar(master=self, value=True)
        ToggleSwitch(
            b1,
            self._fg_vip_var,
            label="Auto-VIP active foreground app (Focus priority)",
            command=self._mark_dirty,
            bg=BG_SURFACE,
            fg=TEXT_PRIMARY,
            font=FONT_BODY,
        ).pack(anchor="w", pady=(sx(2), sx(4)))

        self._strict_mobile_var = tk.BooleanVar(master=self, value=False)
        ToggleSwitch(
            b1,
            self._strict_mobile_var,
            label="Strict Mobile Cap (mute background apps to 0 KB/s)",
            command=self._mark_dirty,
            bg=BG_SURFACE,
            fg=TEXT_PRIMARY,
            font=FONT_BODY,
        ).pack(anchor="w", pady=(sx(2), sx(4)))

        self._telemetry_block_var = tk.BooleanVar(master=self, value=True)
        ToggleSwitch(
            b1,
            self._telemetry_block_var,
            label="Auto-block background telemetry (SNI-only, zero CDN impact)",
            command=self._mark_dirty,
            bg=BG_SURFACE,
            fg=TEXT_PRIMARY,
            font=FONT_BODY,
        ).pack(anchor="w", pady=(sx(2), sx(6)))

        tk.Frame(b1, bg=BORDER, height=1).pack(fill="x", pady=(sx(4), sx(8)))

        self._up_en_var = tk.BooleanVar(master=self, value=True)
        ToggleSwitch(
            b1,
            self._up_en_var,
            label="Background Upload Shield (foreground exempt)",
            command=self._on_upload_toggle,
            bg=BG_SURFACE,
            fg=TEXT_PRIMARY,
            font=FONT_BODY_BOLD,
        ).pack(anchor="w", pady=(0, sx(6)))

        self._up_brake_sel = self._labeled_selector(
            b1,
            "Silent Upload Brake Cap",
            [(16, "16 KB/s"), (32, "32 KB/s"), (64, "64 KB/s")],
            32,
            on_change=self._mark_dirty,
        )

        # === KART 2: Session Data Quota ===
        c2 = CardFrame(self._cards_grid)
        self._card_header(c2, "Session Data Quota", "ALERTS")
        b2 = tk.Frame(c2, bg=BG_SURFACE, padx=sx(14), pady=sx(10))
        b2.pack(fill="both", expand=True)

        self._quota_en_var = tk.BooleanVar(master=self, value=False)
        ToggleSwitch(
            b2,
            self._quota_en_var,
            label="Enable session quota alerts (80% & 100%)",
            command=self._on_quota_toggle,
            bg=BG_SURFACE,
            fg=TEXT_PRIMARY,
            font=FONT_BODY_BOLD,
        ).pack(anchor="w", pady=(0, sx(12)))

        q_row = tk.Frame(b2, bg=BG_SURFACE)
        q_row.pack(fill="x", pady=(0, sx(10)))
        tk.Label(q_row, text="Session Limit", bg=BG_SURFACE, fg=TEXT_MUTED, font=FONT_BODY).pack(side="left")

        q_input_wrap = tk.Frame(q_row, bg=BG_SURFACE)
        q_input_wrap.pack(side="right")
        self._quota_mb_var = tk.StringVar(master=self, value="1024")
        self._quota_trace_id = self._quota_mb_var.trace_add("write", self._mark_dirty)
        self._quota_entry = tk.Entry(
            q_input_wrap,
            textvariable=self._quota_mb_var,
            bg=BG_WELL,
            fg=TEXT_PRIMARY,
            disabledbackground=BG_WELL,
            disabledforeground=TEXT_DIM,
            insertbackground=TEXT_PRIMARY,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER_STRONG,
            width=10,
            justify="right",
            font=FONT_MONO_SM,
        )
        self._quota_entry.pack(side="left", padx=(0, sx(6)))
        tk.Label(q_input_wrap, text="MB", bg=BG_SURFACE, fg=TEXT_MUTED, font=FONT_MONO_SM).pack(side="left")

        info_box = tk.Frame(b2, bg=BG_WELL, highlightthickness=1, highlightbackground=BORDER, padx=sx(10), pady=sx(8))
        info_box.pack(fill="x", pady=(sx(4), 0))
        lbl_quota_info = tk.Label(
            info_box,
            text="Quiet notifications: balloon alerts fire ONLY at 80% and 100% session quota, or if more than 8 apps are muted at once.",
            bg=BG_WELL,
            fg=TEXT_MUTED,
            font=FONT_SMALL,
            wraplength=sx(360),
            anchor="w",
            justify="left",
        )
        lbl_quota_info.pack(fill="x", anchor="w")
        self._wrap_labels.append(lbl_quota_info)

        # === KART 3: Mobile Hotspot & Auto-Wake (Tam Rehberli + 1-Tık Seçiciler) ===
        c3 = CardFrame(self._cards_grid)
        self._card_header(c3, "Mobile Hotspot & Auto-Wake", "NETWORK")
        b3 = tk.Frame(c3, bg=BG_SURFACE, padx=sx(14), pady=sx(10))
        b3.pack(fill="both", expand=True)

        self._gw_heur_var = tk.BooleanVar(master=self, value=True)
        ToggleSwitch(
            b3,
            self._gw_heur_var,
            label="Auto-detect Android / iPhone hotspot via gateway",
            command=self._mark_dirty,
            bg=BG_SURFACE,
            fg=TEXT_PRIMARY,
            font=FONT_BODY_BOLD,
        ).pack(anchor="w")

        lbl_hs_hint = tk.Label(
            b3,
            text="Standard phone hotspots switch automatically. Add custom Wi-Fi names below only if needed:",
            bg=BG_SURFACE,
            fg=TEXT_DIM,
            font=FONT_SMALL,
            wraplength=sx(360),
            anchor="w",
            justify="left",
        )
        lbl_hs_hint.pack(fill="x", anchor="w", pady=(sx(2), sx(5)))
        self._wrap_labels.append(lbl_hs_hint)

        ssid_row = tk.Frame(b3, bg=BG_SURFACE)
        ssid_row.pack(fill="x", pady=(0, sx(6)))
        self._ssid_entry = PlaceholderEntry(
            ssid_row,
            placeholder="e.g. My iPhone, Galaxy S24",
            width=18,
            font=FONT_MONO_SM,
            on_change=self._mark_dirty,
        )
        self._ssid_entry.pack(side="left", fill="x", expand=True, padx=(0, sx(8)))

        self._add_wifi_btn = StitchButton(
            ssid_row,
            text="+ Add Current Wi-Fi",
            command=self._on_add_current_wifi,
            variant="secondary",
            font=FONT_LABEL,
            padx=8,
            pady=3,
        )
        self._add_wifi_btn.pack(side="right")

        tk.Frame(b3, bg=BORDER, height=1).pack(fill="x", pady=(sx(6), sx(8)))

        self._trig_en_var = tk.BooleanVar(master=self, value=False)
        ToggleSwitch(
            b3,
            self._trig_en_var,
            label="Auto-wake from Sleep when selected apps open",
            command=self._on_trigger_toggle,
            bg=BG_SURFACE,
            fg=TEXT_PRIMARY,
            font=FONT_BODY_BOLD,
        ).pack(anchor="w")

        lbl_wake_hint = tk.Label(
            b3,
            text="While FlowCap is in Sleep Mode, launching any app below automatically resumes protection:",
            bg=BG_SURFACE,
            fg=TEXT_DIM,
            font=FONT_SMALL,
            wraplength=sx(360),
            anchor="w",
            justify="left",
        )
        lbl_wake_hint.pack(fill="x", anchor="w", pady=(sx(2), sx(5)))
        self._wrap_labels.append(lbl_wake_hint)

        exe_row = tk.Frame(b3, bg=BG_SURFACE)
        exe_row.pack(fill="x")
        self._exe_entry = PlaceholderEntry(
            exe_row,
            placeholder="e.g. valorant.exe, zoom.exe",
            width=18,
            font=FONT_MONO_SM,
            on_change=self._mark_dirty,
        )
        self._exe_entry.pack(side="left", fill="x", expand=True, padx=(0, sx(8)))

        self._pick_app_btn = StitchButton(
            exe_row,
            text="+ Pick Running App ▾",
            command=self._on_pick_running_app,
            variant="secondary",
            font=FONT_LABEL,
            padx=8,
            pady=3,
        )
        self._pick_app_btn.pack(side="right")

        # === KART 4: Windows Startup & Storage ===
        c4 = CardFrame(self._cards_grid)
        self._card_header(c4, "Windows Startup & Storage", "SYSTEM")
        b4 = tk.Frame(c4, bg=BG_SURFACE, padx=sx(14), pady=sx(10))
        b4.pack(fill="both", expand=True)

        start_row = tk.Frame(b4, bg=BG_SURFACE)
        start_row.pack(fill="x", pady=(0, sx(6)))
        self._autostart_var = tk.BooleanVar(master=self, value=False)
        ToggleSwitch(
            start_row,
            self._autostart_var,
            label="Start at Windows logon (Admin via Task Scheduler)",
            command=self._mark_dirty,
            bg=BG_SURFACE,
            fg=TEXT_PRIMARY,
            font=FONT_BODY_BOLD,
        ).pack(side="left")

        self._autostart_pill = tk.Label(
            start_row,
            text="OFF",
            bg=BG_WELL,
            fg=TEXT_MUTED,
            font=FONT_MONO_SM,
            padx=sx(6),
            pady=sx(1),
            highlightthickness=1,
            highlightbackground=BORDER,
        )
        self._autostart_pill.pack(side="right")

        lbl_start_hint = tk.Label(
            b4,
            text="Runs silently in the system tray with zero UAC prompt; works on battery power.",
            bg=BG_SURFACE,
            fg=TEXT_DIM,
            font=FONT_SMALL,
            wraplength=sx(360),
            anchor="w",
            justify="left",
        )
        lbl_start_hint.pack(fill="x", anchor="w", pady=(0, sx(10)))
        self._wrap_labels.append(lbl_start_hint)

        sc_row = tk.Frame(b4, bg=BG_SURFACE)
        sc_row.pack(fill="x", pady=(0, sx(10)))
        tk.Label(
            sc_row,
            text="Desktop & Start Menu Shortcut (Admin, no console)",
            bg=BG_SURFACE,
            fg=TEXT_MUTED,
            font=FONT_SMALL,
        ).pack(side="left")
        StitchButton(
            sc_row,
            text="Create Shortcuts",
            command=self._on_create_shortcuts,
            variant="secondary",
            font=FONT_LABEL,
            padx=9,
            pady=3,
        ).pack(side="right")

        meta_box = tk.Frame(b4, bg=BG_WELL, highlightthickness=1, highlightbackground=BORDER, padx=sx(10), pady=sx(8))
        meta_box.pack(fill="x")
        cfg_path = str(getattr(self._app.store, "path", "FlowCap/config.json"))
        lbl_cfg = tk.Label(
            meta_box,
            text=f"Config: {cfg_path}",
            bg=BG_WELL,
            fg=TEXT_MUTED,
            font=FONT_MONO_SM,
            wraplength=sx(360),
            anchor="w",
            justify="left",
        )
        lbl_cfg.pack(fill="x", anchor="w")
        self._wrap_labels.append(lbl_cfg)

        lbl_eng = tk.Label(
            meta_box,
            text="Engine: User-Mode WinDivert (No custom kernel driver · No HTTPS MITM)",
            bg=BG_WELL,
            fg=TEXT_DIM,
            font=FONT_SMALL,
            wraplength=sx(360),
            anchor="w",
            justify="left",
        )
        lbl_eng.pack(fill="x", anchor="w", pady=(sx(3), 0))
        self._wrap_labels.append(lbl_eng)

        self._cards = [c1, c2, c3, c4]
        self._apply_responsive_layout(sx(980))
        self._scroll.bind_canvas_configure(self._on_scroll_canvas_configure)
        self._pick_menu = make_dark_menu(self)

        # === ALT SABİT KAYDETME ÇUBUĞU (kaydırmadan bağımsız hep görünür) ===
        footer = CardFrame(self)
        footer.grid(row=2, column=0, sticky="ew")
        f_in = tk.Frame(footer, bg=BG_SURFACE, padx=sx(14), pady=sx(9))
        f_in.pack(fill="x")

        self._feedback_lbl = tk.Label(f_in, text="Ready", bg=BG_SURFACE, fg=TEXT_MUTED, font=FONT_SMALL)
        self._feedback_lbl.pack(side="left")

        StitchButton(
            f_in,
            text="Save Changes",
            command=self._on_save,
            variant="primary",
            font=FONT_BODY_BOLD,
            padx=16,
            pady=5,
        ).pack(side="right")

        StitchButton(
            f_in,
            text="Revert",
            command=self._on_revert,
            variant="secondary",
            font=FONT_BODY,
            padx=12,
            pady=5,
        ).pack(side="right", padx=(0, sx(8)))

    def _on_scroll_canvas_configure(self, event: tk.Event) -> None:
        self._apply_responsive_layout(int(event.width))

    def _apply_responsive_layout(self, width_px: int) -> None:
        """Geniş ekranda 2x2 ızgara, dar pencerede tek sütunlu tam kaydırılabilir düzen kurar."""
        w = max(sx(300), int(width_px))
        cols = 2 if w >= sx(840) else 1

        if cols != self._layout_cols:
            self._layout_cols = cols
            if cols == 2:
                self._cards_grid.grid_columnconfigure(0, weight=1, uniform="setcol")
                self._cards_grid.grid_columnconfigure(1, weight=1, uniform="setcol")
                positions = ((0, 0, (0, sx(12))), (0, 1, 0), (1, 0, (0, sx(12))), (1, 1, 0))
            else:
                self._cards_grid.grid_columnconfigure(0, weight=1, uniform="setcol")
                self._cards_grid.grid_columnconfigure(1, weight=0, uniform="")
                positions = ((0, 0, 0), (1, 0, 0), (2, 0, 0), (3, 0, 0))

            for card, (r, c, px) in zip(self._cards, positions):
                card.grid_forget()
                card.grid(row=r, column=c, sticky="nsew", padx=px, pady=(0, sx(12)))

        card_w = (w - sx(24)) // cols
        wrap_px = max(sx(200), card_w - sx(56))
        if abs(wrap_px - self._last_wrap_px) >= sx(10):
            self._last_wrap_px = wrap_px
            for lbl in self._wrap_labels:
                try:
                    lbl.configure(wraplength=wrap_px)
                except tk.TclError:
                    pass

    @staticmethod
    def _card_header(card: tk.Widget, title: str, tag: str) -> None:
        hdr = tk.Frame(card, bg=BG_SURFACE)
        hdr.pack(fill="x", padx=sx(14), pady=(sx(10), sx(6)))
        tk.Label(hdr, text=title, bg=BG_SURFACE, fg=TEXT_PRIMARY, font=FONT_HEADLINE).pack(side="left")
        tk.Label(hdr, text=tag, bg=BG_SURFACE, fg=TEXT_DIM, font=FONT_LABEL).pack(side="right")
        tk.Frame(card, bg=BORDER, height=1).pack(fill="x")

    @staticmethod
    def _labeled_selector(
        parent: tk.Widget,
        label: str,
        options: list[tuple[object, str]],
        initial: object,
        *,
        on_change: Callable[[object], None] | None = None,
    ) -> _SegmentedSelector:
        row = tk.Frame(parent, bg=BG_SURFACE)
        row.pack(fill="x", pady=(0, sx(7)))
        tk.Label(row, text=label, bg=BG_SURFACE, fg=TEXT_MUTED, font=FONT_BODY).pack(side="left")
        sel = _SegmentedSelector(row, options, initial, on_change=on_change)
        sel.pack(side="right")
        return sel

    # ------------------------------------------------------------------
    # Veri Yükleme ve Rehberli Yardımcılar
    # ------------------------------------------------------------------
    def reload_if_clean(self) -> None:
        """Kullanıcının kaydedilmemiş düzenlemeleri yoksa mağazadan yeniler."""
        if not self._dirty:
            self.reload_from_store()

    def sync_mode_from_header(self, mode: str) -> None:
        """Üst başlıktan koruma modu değiştiğinde Settings seçicisini eşler."""
        prev_loading = self._loading
        self._loading = True
        try:
            self._mode_sel.set(mode)
        finally:
            self._loading = prev_loading

    def sync_sensitivity_from_live(self, sensitivity: str) -> None:
        """Live grafiğinden Ping Shield hassasiyeti değiştiğinde Settings seçicisini eşler."""
        if sensitivity not in PING_SHIELD_PRESETS:
            return
        prev_loading = self._loading
        self._loading = True
        try:
            self._sens_sel.set(sensitivity)
            self._sync_sensitivity_hint(sensitivity)
        finally:
            self._loading = prev_loading

    def reload_from_store(self) -> None:
        self._loading = True
        try:
            cfg = self._app.store.snapshot()
            self._mode_sel.set(cfg.get("protection_mode", MODE_AUTO))
            sens = str(cfg.get("ping_shield", {}).get("sensitivity", SENSITIVITY_STRICT))
            if sens not in PING_SHIELD_PRESETS:
                sens = SENSITIVITY_STRICT
            self._sens_sel.set(sens)
            self._sync_sensitivity_hint(sens)
            self._rate_sel.set(int(cfg.get("throttle_rate_kbps", 10)))
            self._fg_vip_var.set(bool(cfg.get("foreground_auto_vip", True)))
            self._strict_mobile_var.set(bool(cfg.get("mobile_strict_mute", False)))
            self._telemetry_block_var.set(bool(cfg.get("telemetry_shield", {}).get("enabled", True)))

            up_cfg = cfg.get("upload_shield", {})
            self._up_en_var.set(bool(up_cfg.get("enabled", True)))
            self._up_brake_sel.set(int(up_cfg.get("brake_kbps", 32)))
            self._up_brake_sel.set_enabled(bool(up_cfg.get("enabled", True)))

            q_cfg = cfg.get("quota", {})
            self._quota_en_var.set(bool(q_cfg.get("enabled", False)))
            self._quota_mb_var.set(str(int(q_cfg.get("limit_mb", 1024))))
            self._sync_quota_enabled_ui()

            hs_cfg = cfg.get("hotspot", {})
            tr_cfg = cfg.get("trigger", {})
            self._gw_heur_var.set(bool(hs_cfg.get("gateway_heuristic", True)))
            self._ssid_entry.set_value(", ".join(hs_cfg.get("ssids", [])))
            self._trig_en_var.set(bool(tr_cfg.get("enabled", False)))
            self._exe_entry.set_value(", ".join(tr_cfg.get("target_exes", [])))
            self._sync_trigger_enabled_ui()

            # Önce önbellekteki SSID'yi 0 ms göster, yoksa UI'ı dondurmadan arka planda oku
            cached_ssid = self._app.conn_detector.info().get("ssid")
            self._apply_detected_ssid(str(cached_ssid) if cached_ssid else None)
            if not cached_ssid:
                self._fetch_wifi_ssid_async()

            auto_en = bool(cfg.get("autostart", {}).get("enabled", False))
            self._autostart_var.set(auto_en)
            self._sync_autostart_pill(auto_en)
            self._dirty = False
            self._feedback_lbl.configure(text="Ready", fg=TEXT_MUTED)
        finally:
            self._loading = False

    def _apply_detected_ssid(self, ssid: str | None) -> None:
        self._detected_ssid = ssid
        try:
            if not self.winfo_exists():
                return
            if ssid:
                short = ssid if len(ssid) <= 16 else ssid[:14] + ".."
                self._add_wifi_btn.configure(text=f'+ Add "{short}"')
                self._add_wifi_btn.set_disabled(False)
            else:
                self._add_wifi_btn.configure(text="No Wi-Fi")
                self._add_wifi_btn.set_disabled(True)
        except tk.TclError:
            pass

    def _fetch_wifi_ssid_async(self) -> None:
        if self._ssid_fetching:
            return
        self._ssid_fetching = True
        app = self._app
        ssid_queue = self._ssid_queue
        view_ref = weakref.ref(self)

        def _worker() -> None:
            try:
                ssid = app.current_wifi_ssid()
            except Exception:
                ssid = None
            finally:
                view = view_ref()
                if view is not None:
                    view._ssid_fetching = False
            ssid_queue.put(ssid)

        threading.Thread(target=_worker, name="FlowCap-WifiLookup", daemon=True).start()
        if self._ssid_poll_job is None:
            try:
                self._ssid_poll_job = self.after(120, self._poll_ssid_queue)
            except tk.TclError:
                self._ssid_poll_job = None

    def _poll_ssid_queue(self) -> None:
        self._ssid_poll_job = None
        try:
            if not self.winfo_exists():
                return
        except tk.TclError:
            return
        try:
            ssid = self._ssid_queue.get_nowait()
        except queue.Empty:
            if self._ssid_fetching:
                try:
                    self._ssid_poll_job = self.after(120, self._poll_ssid_queue)
                except tk.TclError:
                    pass
            return
        self._apply_detected_ssid(ssid)

    def _on_sensitivity_changed(self, value: object) -> None:
        self._sync_sensitivity_hint(str(value))
        self._mark_dirty()

    def _sync_sensitivity_hint(self, sens: str) -> None:
        hints = {
            SENSITIVITY_BALANCED: "Brakes at +15 ms above baseline (×0.85) — favors higher download speed.",
            SENSITIVITY_STRICT: "Brakes at +10 ms above baseline (×0.80) — tighter ping on Wi-Fi (recommended).",
            SENSITIVITY_COMPETITIVE: "Brakes at +7 ms above baseline (×0.75) — tightest ping control for Ethernet / gaming.",
        }
        self._sens_hint.configure(text=hints.get(sens, hints[SENSITIVITY_STRICT]))

    def _on_upload_toggle(self) -> None:
        self._up_brake_sel.set_enabled(bool(self._up_en_var.get()))
        self._mark_dirty()

    def _on_quota_toggle(self) -> None:
        self._sync_quota_enabled_ui()
        self._mark_dirty()

    def _sync_quota_enabled_ui(self) -> None:
        enabled = bool(self._quota_en_var.get())
        self._quota_entry.configure(
            state="normal" if enabled else "disabled",
            highlightbackground=BORDER_STRONG if enabled else BORDER,
        )

    def _on_trigger_toggle(self) -> None:
        self._sync_trigger_enabled_ui()
        self._mark_dirty()

    def _sync_trigger_enabled_ui(self) -> None:
        enabled = bool(self._trig_en_var.get())
        self._exe_entry.set_enabled(enabled)
        self._pick_app_btn.set_disabled(not enabled)

    def _on_add_current_wifi(self) -> None:
        if not self._detected_ssid:
            return
        existing = [s.strip() for s in self._ssid_entry.value().split(",") if s.strip()]
        if self._detected_ssid.lower() not in {x.lower() for x in existing}:
            existing.append(self._detected_ssid)
            self._ssid_entry.set_value(", ".join(existing))
            self._mark_dirty()
            self._set_feedback(f'Added Wi-Fi "{self._detected_ssid}" (click Save Changes to apply).', color=EMERALD)

    def _on_pick_running_app(self) -> None:
        if self._pick_menu is None:
            return
        menu = self._pick_menu
        menu.delete(0, "end")

        # Önce aktif soketi / trafiği olan uygulamaları öne al (alfabetik kesme yüzünden S-Z gizlenmesin!)
        proc_snap = self._app.monitor.process_snapshot()
        active_first: list[str] = []
        active_set: set[str] = set()
        for exe, info in sorted(
            proc_snap.items(),
            key=lambda kv: (int(kv[1].get("port_count", 0)), float(kv[1].get("write_bps", 0.0))),
            reverse=True,
        ):
            if exe and exe not in SYSTEM_NOISE_PROCESS_NAMES and int(info.get("port_count", 0)) > 0:
                active_first.append(exe)
                active_set.add(exe)

        rest = [e for e in self._app.running_user_exes() if e not in active_set]
        exes = (active_first + rest)[:35]
        if not exes:
            menu.add_command(label="No user apps detected", state="disabled")
        else:
            for exe in exes:
                menu.add_command(label=exe, command=lambda e=exe: self._append_target_exe(e))
        x = self._pick_app_btn.winfo_rootx()
        y = self._pick_app_btn.winfo_rooty() + self._pick_app_btn.winfo_height() + sx(2)
        menu.tk_popup(x, y)

    def _append_target_exe(self, exe: str) -> None:
        existing = [e.strip().lower() for e in self._exe_entry.value().split(",") if e.strip()]
        if exe.lower() not in existing:
            existing.append(exe.lower())
            self._exe_entry.set_value(", ".join(existing))
            self._mark_dirty()

    def _sync_autostart_pill(self, enabled: bool) -> None:
        if enabled:
            self._autostart_pill.configure(
                text="ENABLED",
                bg=EMERALD_BG,
                fg=EMERALD,
                highlightbackground=EMERALD_BORDER,
            )
        else:
            self._autostart_pill.configure(
                text="OFF",
                bg=BG_WELL,
                fg=TEXT_MUTED,
                highlightbackground=BORDER,
            )

    def _on_create_shortcuts(self) -> None:
        ico = ensure_flowcap_ico()
        ok, created, msg = install_launch_shortcuts(
            self._app.script_path,
            icon_path=ico,
            include_desktop=True,
            include_start_menu=True,
            include_project_dir=True,
        )
        if ok:
            places = ", ".join(p.parent.name for p in created)
            self._set_feedback(f"Shortcuts created ({places}). Pin to Taskbar or search 'FlowCap'!", color=EMERALD)
        else:
            self._set_feedback(f"Shortcut error: {msg}", color=ROSE)

    def _on_revert(self) -> None:
        self.reload_from_store()
        self._set_feedback("Reverted to saved configuration.", color=TEXT_MUTED)

    def _on_save(self) -> None:
        quota_enabled = bool(self._quota_en_var.get())
        if quota_enabled:
            try:
                q_mb = int(self._quota_mb_var.get().strip())
                if not (1 <= q_mb <= 10_000_000):
                    raise ValueError
            except ValueError:
                self._set_feedback("Invalid quota limit: enter 1 – 10,000,000 MB.", color=ROSE)
                return
        else:
            # Kota kapalıyken kutudaki geçersiz/boş metin diğer ayarların kaydedilmesini engellemez
            try:
                cand_mb = int(self._quota_mb_var.get().strip())
                q_mb = cand_mb if (1 <= cand_mb <= 10_000_000) else int(self._app.store.get("quota.limit_mb", 1024))
            except ValueError:
                q_mb = int(self._app.store.get("quota.limit_mb", 1024))

        # Autostart değiştiyse önce Task Scheduler işlemini doğrula (yarım kayıt önlenir)
        prev_auto = bool(self._app.store.get("autostart.enabled", False))
        want_auto = bool(self._autostart_var.get())
        if want_auto != prev_auto:
            ok, msg = self._app.set_autostart(want_auto)
            if not ok:
                self._autostart_var.set(prev_auto)
                self._sync_autostart_pill(prev_auto)
                self._set_feedback(f"Task Scheduler error: {msg}", color=ROSE)
                return
            self._sync_autostart_pill(want_auto)

        ssids = [s.strip() for s in self._ssid_entry.value().split(",") if s.strip()]
        texes: list[str] = []
        for raw in self._exe_entry.value().split(","):
            e = raw.strip().lower()
            if not e:
                continue
            if "." not in e and ":" not in e:
                e = f"{e}.exe"
            if e not in texes:
                texes.append(e)

        want_trig = bool(self._trig_en_var.get())
        chosen_sens = str(self._sens_sel.get())
        if chosen_sens not in PING_SHIELD_PRESETS:
            chosen_sens = SENSITIVITY_STRICT
        ps_preset = PING_SHIELD_PRESETS[chosen_sens]

        # Tüm yapılandırmayı tek atomik toplu güncelleme ile yaz (11 ayrı yayın yerine 1!)
        self._app.store.update(
            {
                "protection_mode": str(self._mode_sel.get()),
                "ping_shield.sensitivity": chosen_sens,
                "ping_shield.threshold_ms": int(ps_preset["threshold_ms"]),
                "ping_shield.medium_threshold_ms": int(ps_preset["medium_threshold_ms"]),
                "ping_shield.severe_threshold_ms": int(ps_preset["severe_threshold_ms"]),
                "ping_shield.calm_ms": int(ps_preset["calm_ms"]),
                "ping_shield.mild_factor": float(ps_preset["mild_factor"]),
                "ping_shield.medium_factor": float(ps_preset["medium_factor"]),
                "ping_shield.severe_factor": float(ps_preset["severe_factor"]),
                "throttle_rate_kbps": int(self._rate_sel.get()),
                "foreground_auto_vip": bool(self._fg_vip_var.get()),
                "mobile_strict_mute": bool(self._strict_mobile_var.get()),
                "telemetry_shield.enabled": bool(self._telemetry_block_var.get()),
                "upload_shield.enabled": bool(self._up_en_var.get()),
                "upload_shield.brake_kbps": int(self._up_brake_sel.get()),
                "quota.enabled": bool(self._quota_en_var.get()),
                "quota.limit_mb": q_mb,
                "hotspot.gateway_heuristic": bool(self._gw_heur_var.get()),
                "hotspot.ssids": ssids,
                "trigger.wifi_ssids": ssids,
                "trigger.target_exes": texes,
                "trigger.enabled": want_trig,
            }
        )
        # Uyku modundaysa TriggerWatcher başlat/durdur durumunu eşle
        if want_trig and self._app.is_sleeping:
            self._app.trigger.start()
        elif not want_trig:
            self._app.trigger.stop()

        self._app.store.flush()
        self._dirty = False
        self._exe_entry.set_value(", ".join(texes))
        self._set_feedback("Settings saved to config.json", color=EMERALD)
        self._on_settings_saved()

    def _set_feedback(self, text: str, *, color: str) -> None:
        self._feedback_lbl.configure(text=text, fg=color)
        if self._feedback_job is not None:
            try:
                self.after_cancel(self._feedback_job)
            except tk.TclError:
                pass
        self._feedback_job = self.after(3500, self._reset_feedback)

    def _reset_feedback(self) -> None:
        self._feedback_job = None
        try:
            if not self._dirty:
                self._feedback_lbl.configure(text="Ready", fg=TEXT_MUTED)
        except tk.TclError:
            pass

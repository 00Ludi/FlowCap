"""
FlowCap — Canlı İzleme Görünümü Orkestratörü (ui/view_live.py)
==============================================================
Tek Sorumluluk Prensibi (SRP) gereği `Live` sekmesinin 4 kartlık komuta merkezi
düzenini koordine eder:
1. Üst Sol (~%66): `PingChartCard` (`ui/ping_chart.py`)
2. Üst Sağ (~%34): `Live Telemetry` (2x2 kutular, `VIP / Auto / Sys / Cap` veri
   kırılımı, tek tık `Reset`, yalnızca >0 iken renklenen durum çipleri ve Kota çubuğu)
3. Alt Sol (~%66): `Active Applications` satır havuzu (`ui/live_row.py`)
4. Alt Sağ (~%34): `EventLogCard` (`ui/live_events.py`)
"""

from __future__ import annotations

import os
import subprocess
import tkinter as tk
from typing import Any, Callable

from config import (
    IDLE_DAEMON_NOISE_EXES,
    MODE_MOBILE_QUOTA,
    PING_SHIELD_PRESETS,
    STATE_AUTO,
    STATE_MUTE,
    STATE_THROTTLE,
    STATE_VIP,
)
from core.app import FlowCapApp
from core.monitor import _format_bytes
from ui.live_events import EventLogCard
from ui.live_row import (
    _APP_COL_WEIGHTS,
    _AppRowWidget,
    _fmt_compact_bytes,
    _fmt_compact_rate,
    _fmt_timer,
)
from ui.ping_chart import PingChartCard
from ui.theme import (
    AMBER,
    AMBER_BG,
    AMBER_BORDER,
    BG_CANVAS,
    BG_ELEVATED,
    BG_SURFACE,
    BG_WELL,
    BORDER,
    CardFrame,
    EMERALD,
    EMERALD_BG,
    EMERALD_BORDER,
    FONT_BODY,
    FONT_HEADLINE,
    FONT_LABEL,
    FONT_MONO_LG,
    FONT_MONO_SM,
    FONT_SMALL,
    ROSE,
    ROSE_BG,
    ROSE_BORDER,
    ScrollableFrame,
    SearchEntry,
    SKY,
    SKY_BG,
    SKY_BORDER,
    StitchButton,
    TEXT_DIM,
    TEXT_MUTED,
    TEXT_PRIMARY,
    ToggleSwitch,
    Tooltip,
    make_dark_menu,
    sx,
)

# Tembel büyüyen satır havuzu üst sınırı (düşük RAM)
MAX_VISIBLE_APP_ROWS = 40

__all__ = [
    "LiveView",
    "MAX_VISIBLE_APP_ROWS",
    "_AppRowWidget",
    "_fmt_compact_bytes",
    "_fmt_compact_rate",
    "_fmt_timer",
]


class LiveView(tk.Frame):
    """4 kartlı `Live` ana izleme ekranı."""

    def __init__(
        self,
        parent: tk.Widget,
        app: FlowCapApp,
        *,
        on_action_applied: Callable[[], None],
        on_sensitivity_changed: Callable[[str], None] | None = None,
    ) -> None:
        super().__init__(parent, bg=BG_CANVAS)
        self._app = app
        self._on_action_applied = on_action_applied
        self._on_sensitivity_changed = on_sensitivity_changed
        self._last_snap: dict[str, Any] | None = None
        self._last_quota_state: dict[str, Any] | None = None
        self._row_pool: list[_AppRowWidget] = []
        # Fare tablo üzerindeyken satır sırasını dondurmak için önceki görünür sıra
        self._displayed_order: list[str] = []
        self._freeze_order_override: bool | None = None
        # Uygulama tablosu hızlı filtre seçimi ("all" | "active" | "rules")
        self._app_filter: str = "all"
        self._filter_btns: dict[str, tk.Label] = {}

        # Yeniden kullanılabilir bağlam menüleri (sıfır tk.Menu sızıntısı!)
        self._timer_menu = make_dark_menu(self)
        self._rclick_menu = make_dark_menu(self)

        self._build_layout()

    def _build_layout(self) -> None:
        self.grid_rowconfigure(0, weight=0)
        self.grid_rowconfigure(1, weight=1)
        self.grid_columnconfigure(0, weight=66, uniform="livecol")
        self.grid_columnconfigure(1, weight=34, uniform="livecol")

        # === 1. ÜST SOL: Live Ping & Bufferbloat / Mobile Bandwidth ===
        self._ping_chart = PingChartCard(
            self,
            height=92,
            on_select_sensitivity=self._on_select_sensitivity,
        )
        self._ping_chart.grid(row=0, column=0, sticky="nsew", padx=(0, sx(10)), pady=(0, sx(10)))

        # === 2. ÜST SAĞ: Live Telemetry ===
        self._build_telemetry_card()

        # === 3. ALT SOL: Active Applications ===
        self._build_apps_card()

        # === 4. ALT SAĞ: Event Log ===
        self._event_log_card = EventLogCard(self, self._app, on_action_applied=self._on_action_applied)
        self._event_log_card.grid(row=1, column=1, sticky="nsew")

    # ------------------------------------------------------------------
    # Kart 2: Live Telemetry (Reset + Kırılım + Yalnızca >0 Renkli Çipler)
    # ------------------------------------------------------------------
    def _build_telemetry_card(self) -> None:
        card = CardFrame(self)
        card.grid(row=0, column=1, sticky="nsew", pady=(0, sx(10)))

        hdr = tk.Frame(card, bg=BG_SURFACE)
        hdr.pack(fill="x", padx=sx(12), pady=(sx(7), sx(4)))
        tk.Label(hdr, text="Live Telemetry", bg=BG_SURFACE, fg=TEXT_PRIMARY, font=FONT_HEADLINE).pack(side="left")

        right_h = tk.Frame(hdr, bg=BG_SURFACE)
        right_h.pack(side="right")
        tk.Label(right_h, text="SESSION", bg=BG_SURFACE, fg=TEXT_DIM, font=FONT_LABEL).pack(side="left", padx=(0, sx(6)))
        reset_btn = StitchButton(
            right_h,
            text="Reset",
            command=self._on_reset_counters,
            variant="subtle",
            font=FONT_SMALL,
            padx=6,
            pady=1,
        )
        reset_btn.pack(side="left")
        Tooltip(reset_btn, "Reset session Used / Dropped / RST counters and quota alerts to zero")

        # 2x2 sade 3-satırlı metrik kutuları (kompakt yükseklik + sıfır çakışma)
        grid = tk.Frame(card, bg=BG_SURFACE)
        grid.pack(fill="x", padx=sx(12))
        grid.grid_columnconfigure(0, weight=1, uniform="tile")
        grid.grid_columnconfigure(1, weight=1, uniform="tile")

        self._tile_used, self._tile_used_sub, used_box, used_kids = self._make_metric_tile(
            grid, "Data Used", "0.0 KB", 0, 0, sub_initial="Apps 0B · Sys 0B", padx=(0, sx(4)), pady=(0, sx(4))
        )
        self._used_tip = Tooltip(used_box, "Session total allowed traffic", extra_widgets=used_kids)

        self._tile_blocked, self._tile_blocked_sub, blk_box, blk_kids = self._make_metric_tile(
            grid, "Data Blocked", "0.0 KB", 0, 1, sub_initial="0 connections cut", padx=(sx(4), 0), pady=(0, sx(4))
        )
        self._blk_tip = Tooltip(
            blk_box,
            "Blocked packet bytes and connections cut immediately before downloading megabytes.",
            extra_widgets=blk_kids,
        )

        self._tile_caps, self._tile_caps_sub, cap_box, cap_kids = self._make_metric_tile(
            grid, "Protection", "Standby", 1, 0, sub_initial="Line calm · ready", padx=(0, sx(4)), pady=(0, sx(4))
        )
        self._cap_tip = Tooltip(
            cap_box,
            "Live background protection status (Ping Shield interventions & capped apps).",
            extra_widgets=cap_kids,
        )

        self._tile_sni, self._tile_sni_sub, sni_box, sni_kids = self._make_metric_tile(
            grid, "Trackers Blocked", "0", 1, 1, sub_initial="0 domains seen", padx=(sx(4), 0), pady=(0, sx(4))
        )
        self._sni_tip = Tooltip(
            sni_box,
            "Telemetry trackers blocked automatically via TLS SNI (Zero-MITM, no HTTPS decryption).",
            extra_widgets=sni_kids,
        )

        # Kalıcı kullanıcı kuralları özeti (üstteki otomatik kısıtlanan sayıyla çelişmez)
        chips = tk.Frame(card, bg=BG_SURFACE)
        chips.pack(fill="x", padx=sx(12), pady=(sx(1), sx(5)))

        tk.Label(
            chips,
            text="Saved rules",
            bg=BG_SURFACE,
            fg=TEXT_DIM,
            font=FONT_SMALL,
        ).pack(side="left", padx=(0, sx(6)))

        self._chip_vip = self._make_chip(chips, "VIP 0")
        self._chip_thr = self._make_chip(chips, "Limit 0")
        self._chip_mute = self._make_chip(chips, "Mute 0")

        self._chip_vip.pack(side="left", expand=True, fill="x", padx=(0, sx(4)))
        self._chip_thr.pack(side="left", expand=True, fill="x", padx=(0, sx(4)))
        self._chip_mute.pack(side="left", expand=True, fill="x")

        # İnce Oturum Kotası Çubuğu (pencere yeniden boyutlanınca canlı yeniden çizilir)
        q_wrap = tk.Frame(card, bg=BG_SURFACE)
        q_wrap.pack(fill="x", padx=sx(12), pady=(0, sx(7)))

        q_top = tk.Frame(q_wrap, bg=BG_SURFACE)
        q_top.pack(fill="x", pady=(0, sx(3)))
        self._quota_lbl = tk.Label(q_top, text="Session Quota: Disabled", bg=BG_SURFACE, fg=TEXT_MUTED, font=FONT_SMALL)
        self._quota_lbl.pack(side="left")
        self._quota_pct_lbl = tk.Label(q_top, text="∞", bg=BG_SURFACE, fg=TEXT_DIM, font=FONT_MONO_SM)
        self._quota_pct_lbl.pack(side="right")

        self._quota_canvas = tk.Canvas(
            q_wrap,
            height=sx(5),
            bg=BG_WELL,
            highlightthickness=1,
            highlightbackground=BORDER,
            bd=0,
        )
        self._quota_canvas.pack(fill="x")
        self._quota_canvas.bind("<Configure>", lambda _e: self._redraw_quota_bar())

        self._mute_warn = tk.Label(
            card,
            text="Warning: >8 muted apps may raise background CPU.",
            bg=ROSE_BG,
            fg=ROSE,
            font=FONT_SMALL,
            padx=sx(8),
            pady=sx(2),
        )

    @staticmethod
    def _make_metric_tile(
        parent: tk.Widget,
        title: str,
        initial: str,
        row: int,
        col: int,
        *,
        sub_initial: str = "",
        **grid_kw,
    ) -> tuple[tk.Label, tk.Label, tk.Frame, tuple[tk.Widget, ...]]:
        tile = tk.Frame(
            parent,
            bg=BG_WELL,
            highlightthickness=1,
            highlightbackground=BORDER,
            padx=sx(8),
            pady=sx(4),
        )
        tile.grid(row=row, column=col, sticky="ew", **grid_kw)
        t_lbl = tk.Label(tile, text=title, bg=BG_WELL, fg=TEXT_MUTED, font=FONT_SMALL, anchor="w")
        t_lbl.pack(fill="x")
        val = tk.Label(tile, text=initial, bg=BG_WELL, fg=TEXT_PRIMARY, font=FONT_MONO_LG, anchor="w")
        val.pack(fill="x", pady=(sx(1), 0))
        sub = tk.Label(tile, text=sub_initial, bg=BG_WELL, fg=TEXT_DIM, font=FONT_SMALL, anchor="w")
        sub.pack(fill="x")
        return val, sub, tile, (t_lbl, val, sub)

    @staticmethod
    def _make_chip(parent: tk.Widget, text: str) -> tk.Label:
        return tk.Label(
            parent,
            text=text,
            bg=BG_WELL,
            fg=TEXT_MUTED,
            font=FONT_MONO_SM,
            padx=sx(5),
            pady=sx(2),
            highlightthickness=1,
            highlightbackground=BORDER,
        )

    # ------------------------------------------------------------------
    # Kart 3: Active Applications (Session Sütunu Dahil)
    # ------------------------------------------------------------------
    def _build_apps_card(self) -> None:
        card = CardFrame(self)
        card.grid(row=1, column=0, sticky="nsew", padx=(0, sx(10)))

        toolbar = tk.Frame(card, bg=BG_SURFACE)
        toolbar.pack(fill="x", padx=sx(14), pady=sx(9))

        self._search_box = SearchEntry(
            toolbar,
            placeholder="Search apps...",
            width=22,
            on_change=self._on_filter_changed,
        )
        self._search_box.pack(side="left")

        # Tek-tık hızlı filtre hapları (All | Active | Rules)
        flt_box = tk.Frame(
            toolbar,
            bg=BG_WELL,
            highlightthickness=1,
            highlightbackground=BORDER,
            padx=sx(2),
            pady=sx(2),
        )
        flt_box.pack(side="left", padx=(sx(10), 0))
        for f_key, f_lbl, f_tip in (
            ("all", "All", "Show all apps with recent network or disk activity"),
            ("active", "Active", "Show only apps actively transferring data right now"),
            ("rules", "Rules", "Show only apps with saved VIP / Limit / Mute rules or active timers"),
        ):
            fb = tk.Label(
                flt_box,
                text=f_lbl,
                bg=BG_ELEVATED if f_key == self._app_filter else BG_WELL,
                fg=TEXT_PRIMARY if f_key == self._app_filter else TEXT_MUTED,
                font=FONT_LABEL,
                padx=sx(8),
                pady=sx(2),
                cursor="hand2",
            )
            fb.pack(side="left", padx=1)
            fb.bind("<Button-1>", lambda _e, k=f_key: self._set_app_filter(k))
            Tooltip(fb, f_tip)
            self._filter_btns[f_key] = fb

        self._freeze_badge = tk.Label(
            toolbar,
            text="Order paused",
            bg=BG_WELL,
            fg=TEXT_DIM,
            font=FONT_SMALL,
            padx=sx(7),
            pady=sx(1),
            highlightthickness=1,
            highlightbackground=BORDER,
        )
        Tooltip(self._freeze_badge, "Row order pauses while your mouse is over the table so tooltips & buttons never jump.")

        self._show_all_var = tk.BooleanVar(
            master=self,
            value=bool(self._app.store.get("ui.show_all_processes", False)),
        )
        ToggleSwitch(
            toolbar,
            self._show_all_var,
            label="Show idle & system",
            command=self._on_show_all_toggled,
            bg=BG_SURFACE,
            fg=TEXT_MUTED,
        ).pack(side="right")

        tk.Frame(card, bg=BORDER, height=1).pack(fill="x")
        col_hdr = tk.Frame(card, bg=BG_WELL)
        col_hdr.pack(fill="x")
        for col_i, weight in enumerate(_APP_COL_WEIGHTS):
            col_hdr.grid_columnconfigure(col_i, weight=weight, uniform="appcol")

        hdr_specs = [
            (0, "Application", "w", (sx(12), sx(4))),
            (1, "Status", "w", sx(3)),
            (2, "Down", "e", sx(3)),
            (3, "Up", "e", sx(3)),
            (4, "Session", "e", sx(3)),
            (5, "Disk", "e", (sx(3), sx(6))),
            (6, "Controls", "e", (0, sx(18))),
        ]
        for idx, text, anchor, pad in hdr_specs:
            tk.Label(
                col_hdr,
                text=text,
                bg=BG_WELL,
                fg=TEXT_MUTED,
                font=FONT_LABEL,
                anchor=anchor,
                pady=sx(6),
            ).grid(row=0, column=idx, sticky="ew", padx=pad)
        tk.Frame(card, bg=BORDER, height=1).pack(fill="x")

        self._apps_scroll = ScrollableFrame(card, bg=BG_SURFACE)
        self._apps_scroll.pack(fill="both", expand=True)

        self._empty_apps_lbl = tk.Label(
            self._apps_scroll.inner,
            text="No active network applications match your filter.",
            bg=BG_SURFACE,
            fg=TEXT_MUTED,
            font=FONT_BODY,
            pady=sx(24),
        )

    # ------------------------------------------------------------------
    # Canlı Yenileme
    # ------------------------------------------------------------------
    def refresh(self, snap: dict[str, Any]) -> None:
        self._last_snap = snap
        self._ping_chart.render(snap)
        self._refresh_telemetry(snap)
        self._refresh_apps(snap)
        self._event_log_card.refresh()

    def _refresh_telemetry(self, snap: dict[str, Any]) -> None:
        tot = snap["totals"]
        sni = snap["sni_inspector"]
        bd = snap.get("usage_breakdown", {})

        rst_cnt = int(snap["rst_sent_count"])
        tel_cnt = int(snap.get("telemetry_blocked_count", 0))
        ping_saves = int(snap.get("ping_saves_count", snap.get("ping_shield", {}).get("brake_count", 0)))
        rwnd_cnt = int(snap.get("rwnd_clamped_count", 0))
        delayed_b = int(tot.get("delayed_bytes", 0))
        dropped_s = _format_bytes(tot["blocked_bytes"]).strip()
        shaped_s = _format_bytes(delayed_b).strip()

        vip_b = int(bd.get("vip_bytes", 0))
        other_b = int(bd.get("other_bytes", 0))
        sys_b = int(bd.get("system_bytes", 0))
        cap_b = int(bd.get("capped_bytes", 0))
        apps_total_s = _format_bytes(vip_b + other_b + cap_b).strip()
        sys_s = _format_bytes(sys_b).strip()
        vip_s = _format_bytes(vip_b).strip()
        other_s = _format_bytes(other_b).strip()
        cap_s = _format_bytes(cap_b).strip()

        # 1. Data Used (kısa birim biçimi: dar pencerede asla sağdan taşmaz)
        self._tile_used.configure(text=_format_bytes(tot["allowed_bytes"]).strip())
        apps_short = self._fmt_short_bytes(vip_b + other_b + cap_b)
        sys_short = self._fmt_short_bytes(sys_b)
        self._tile_used_sub.configure(text=f"Apps {apps_short} · Sys {sys_short}")
        self._used_tip.set_text(
            f"Allowed traffic breakdown:\n"
            f"• VIP / Foreground Focus: {vip_s}\n"
            f"• Auto (Full Speed): {other_s}\n"
            f"• Capped / Slowed Apps: {cap_s}\n"
            f"• Protected Windows System: {sys_s}"
        )

        # 2. Data Blocked
        self._tile_blocked.configure(text=dropped_s)
        conn_word = "connection cut" if rst_cnt == 1 else "connections cut"
        self._tile_blocked_sub.configure(text=f"{rst_cnt} {conn_word}")
        self._blk_tip.set_text(
            f"Blocked / dropped packet bytes: {dropped_s}\n"
            f"Connections cut immediately (TCP RST): {rst_cnt}\n"
            "Cutting a blocked connection on the first 54-byte handshake stops megabytes from ever downloading."
        )

        # 3. Protection
        capped_n = int(snap.get("capped_app_count", 0))
        ps = snap.get("ping_shield", {})
        if snap["active_protection_mode"] == MODE_MOBILE_QUOTA:
            self._tile_caps.configure(
                text=f"{capped_n} capped" if capped_n > 0 else "Ready",
                fg=SKY if capped_n > 0 else TEXT_PRIMARY,
            )
            if snap.get("mobile_strict_mute") and delayed_b == 0:
                self._tile_caps_sub.configure(text="Strict mute · 0 KB/s")
            else:
                self._tile_caps_sub.configure(text=f"{shaped_s} slowed")
        else:
            if ps.get("braking"):
                self._tile_caps.configure(text="Braking", fg=AMBER)
                if ping_saves > 0:
                    s_lbl = "save" if ping_saves == 1 else "saves"
                    self._tile_caps_sub.configure(text=f"{ping_saves} {s_lbl} · {shaped_s}")
                else:
                    self._tile_caps_sub.configure(text=f"{shaped_s} slowed")
            elif ping_saves > 0:
                s_lbl = "ping save" if ping_saves == 1 else "ping saves"
                self._tile_caps.configure(text=f"{ping_saves} {s_lbl}", fg=EMERALD)
                self._tile_caps_sub.configure(text=f"{shaped_s} slowed" if delayed_b > 0 else "Line calm · ready")
            elif capped_n > 0:
                self._tile_caps.configure(text=f"{capped_n} capped", fg=AMBER)
                self._tile_caps_sub.configure(text=f"{shaped_s} slowed")
            else:
                self._tile_caps.configure(text="Standby", fg=TEXT_PRIMARY)
                self._tile_caps_sub.configure(text="Line calm · ready")

        self._cap_tip.set_text(
            f"Ping Shield interventions: {ping_saves}\n"
            f"Active capped / muted apps: {capped_n}\n"
            f"Traffic slowed (paced): {shaped_s}\n"
            f"TCP RWND smooth-shaped ACKs: {rwnd_cnt}\n"
            "RWND clamping + pacing slow background downloads at the source with minimal packet loss."
        )

        # 4. Trackers Blocked
        dom_cnt = int(sni["cache_size"])
        dom_word = "domain seen" if dom_cnt == 1 else "domains seen"
        self._tile_sni.configure(text=str(tel_cnt), fg=EMERALD if tel_cnt > 0 else TEXT_PRIMARY)
        self._tile_sni_sub.configure(text=f"{dom_cnt} {dom_word}")
        self._sni_tip.set_text(
            f"Telemetry trackers blocked automatically (TLS SNI): {tel_cnt}\n"
            f"Domains inspected in memory: {dom_cnt} (DNS: {sni.get('dns_learned', 0)}, TLS SNI: {sni.get('sni_learned', 0)})\n"
            "Zero-MITM: FlowCap never decrypts HTTPS or installs root certificates."
        )

        c = snap["counts"]
        n_vip = c[STATE_VIP]
        n_thr = c[STATE_THROTTLE]
        n_mute = c[STATE_MUTE]

        self._style_count_chip(self._chip_vip, f"VIP {n_vip}", n_vip, EMERALD_BG, EMERALD, EMERALD_BORDER)
        self._style_count_chip(self._chip_thr, f"Limit {n_thr}", n_thr, AMBER_BG, AMBER, AMBER_BORDER)
        self._style_count_chip(self._chip_mute, f"Mute {n_mute}", n_mute, ROSE_BG, ROSE, ROSE_BORDER)

        self._last_quota_state = snap["quota"]
        self._redraw_quota_bar()

        if snap["mute_warning"]:
            self._mute_warn.pack(fill="x", padx=sx(14), pady=(0, sx(8)))
        else:
            self._mute_warn.pack_forget()

    def _redraw_quota_bar(self) -> None:
        q = self._last_quota_state
        qc = self._quota_canvas
        try:
            qc.delete("all")
            w = max(sx(80), qc.winfo_width())
            if q and q.get("enabled"):
                pct = max(0.0, min(100.0, float(q["percent"])))
                self._quota_lbl.configure(text=f"Session Quota: {q['used_mb']:.1f} / {q['limit_mb']:.0f} MB")
                bar_color = ROSE if pct >= 100 else (AMBER if pct >= 80 else EMERALD)
                self._quota_pct_lbl.configure(text=f"{pct:.0f}%", fg=bar_color)
                fill_w = int((w * pct) / 100.0)
                if fill_w > 0:
                    qc.create_rectangle(0, 0, fill_w, sx(8), fill=bar_color, outline="")
            else:
                self._quota_lbl.configure(text="Session Quota: Disabled")
                self._quota_pct_lbl.configure(text="∞", fg=TEXT_DIM)
        except tk.TclError:
            pass

    @staticmethod
    def _fmt_short_bytes(num_bytes: int) -> str:
        """`Apps 247M · Sys 104M` biçiminde taşmayan kısa bayt etiketi üretir."""
        b = max(0, int(num_bytes))
        if b < 1024:
            return f"{b}B"
        kb = b / 1024.0
        if kb < 1024.0:
            return f"{kb:.0f}K" if kb >= 10 else f"{kb:.1f}K"
        mb = kb / 1024.0
        if mb < 1024.0:
            return f"{mb:.0f}M" if mb >= 10 else f"{mb:.1f}M"
        return f"{mb / 1024.0:.1f}G"

    @staticmethod
    def _style_count_chip(
        chip: tk.Label,
        text: str,
        count: int,
        bg: str,
        fg: str,
        border: str,
    ) -> None:
        if count > 0:
            chip.configure(text=text, bg=bg, fg=fg, highlightbackground=border)
        else:
            chip.configure(text=text, bg=BG_WELL, fg=TEXT_DIM, highlightbackground=BORDER)

    def _is_pointer_over_apps(self) -> bool:
        """
        Fare imlecinin GERÇEKTEN FlowCap uygulama listesi üzerinde olup olmadığını
        `winfo_containing` ile denetler (başka bir pencere üstünü kapatıyorsa dondurmaz!).
        """
        try:
            px, py = self.winfo_pointerxy()
            hit = self.winfo_containing(px, py)
            cur = hit
            while cur is not None:
                if cur is self._apps_scroll:
                    return True
                cur = getattr(cur, "master", None)
        except tk.TclError:
            pass
        return False

    def _refresh_apps(self, snap: dict[str, Any]) -> None:
        query = self._search_box.query()
        show_all = bool(self._show_all_var.get())
        active_mode = snap["active_protection_mode"]
        mobile_strict = bool(snap.get("mobile_strict_mute", False))
        rate_kbps = int(snap.get("rate_kbps", 10))

        flt = self._app_filter
        rows = [
            a
            for a in snap["apps"]
            if (
                not query
                or query in a["exe"]
                or query in str(a.get("display_name", "")).lower()
                or query in str(a.get("publisher", "")).lower()
            )
            and (
                (
                    flt == "active"
                    and (a["down_bps"] >= 512 or a["up_bps"] >= 512 or a["disk_write_bps"] >= 102_400)
                    and (show_all or not a["protected"])
                )
                or (
                    flt == "rules"
                    and not a["protected"]
                    and (a["state"] != STATE_AUTO or a.get("timer_remaining_s") is not None)
                )
                or (
                    flt == "all"
                    and (
                        show_all
                        or (
                            not a["protected"]
                            and (
                                a["down_bps"] > 0
                                or a["up_bps"] > 0
                                or a["used_bytes"] > 0
                                or a["blocked_bytes"] > 0
                                or a["disk_write_bps"] >= 10_240
                                or a["state"] != STATE_AUTO
                                or a.get("timer_remaining_s") is not None
                                or (a["port_count"] > 0 and a["exe"] not in IDLE_DAEMON_NOISE_EXES)
                            )
                        )
                    )
                )
            )
        ]

        rows.sort(
            key=lambda a: (
                0 if not a["protected"] else 1,
                -int((a["down_bps"] + a["up_bps"]) // 20_480),
                -a["used_bytes"],
                -int(a["disk_write_bps"] // 102_400),
                -a["blocked_bytes"],
                -a["port_count"],
                a["exe"],
            )
        )

        order_frozen = (
            self._freeze_order_override
            if self._freeze_order_override is not None
            else self._is_pointer_over_apps()
        )
        if order_frozen and self._displayed_order and rows:
            by_exe = {a["exe"]: a for a in rows}
            ordered = [by_exe[e] for e in self._displayed_order if e in by_exe]
            seen = {a["exe"] for a in ordered}
            for a in rows:
                if a["exe"] not in seen:
                    ordered.append(a)
            visible_rows = ordered[:MAX_VISIBLE_APP_ROWS]
            self._freeze_badge.pack(side="left", padx=(sx(10), 0))
        else:
            visible_rows = rows[:MAX_VISIBLE_APP_ROWS]
            self._freeze_badge.pack_forget()

        self._displayed_order = [a["exe"] for a in visible_rows]

        if not visible_rows:
            for slot in self._row_pool:
                slot.hide()
            self._empty_apps_lbl.pack(fill="x")
            return

        self._empty_apps_lbl.pack_forget()

        while len(self._row_pool) < len(visible_rows):
            self._row_pool.append(
                _AppRowWidget(
                    self._apps_scroll.inner,
                    on_set_state=self._on_row_set_state,
                    on_open_timer=self._on_row_open_timer,
                    on_right_click=self._on_row_right_click,
                )
            )

        for idx, entry in enumerate(visible_rows):
            slot = self._row_pool[idx]
            slot.show()
            slot.update_row(
                entry,
                active_mode=active_mode,
                mobile_strict=mobile_strict,
                rate_kbps=rate_kbps,
            )

        for idx in range(len(visible_rows), len(self._row_pool)):
            self._row_pool[idx].hide()

    # ------------------------------------------------------------------
    # Etkileşim İşleyicileri
    # ------------------------------------------------------------------
    def _on_reset_counters(self) -> None:
        self._app.reset_session_counters()
        self._on_action_applied()

    def _on_select_sensitivity(self, sensitivity: str) -> None:
        preset = PING_SHIELD_PRESETS.get(sensitivity)
        if preset is None:
            return
        self._app.store.update(
            {
                "ping_shield.sensitivity": sensitivity,
                "ping_shield.threshold_ms": int(preset["threshold_ms"]),
                "ping_shield.medium_threshold_ms": int(preset["medium_threshold_ms"]),
                "ping_shield.severe_threshold_ms": int(preset["severe_threshold_ms"]),
                "ping_shield.calm_ms": int(preset["calm_ms"]),
                "ping_shield.mild_factor": float(preset["mild_factor"]),
                "ping_shield.medium_factor": float(preset["medium_factor"]),
                "ping_shield.severe_factor": float(preset["severe_factor"]),
            }
        )
        self._app.store.flush()
        if callable(self._on_sensitivity_changed):
            self._on_sensitivity_changed(sensitivity)
        self._on_action_applied()

    def _set_app_filter(self, filter_key: str) -> None:
        if filter_key not in ("all", "active", "rules"):
            return
        self._app_filter = filter_key
        for k, btn in self._filter_btns.items():
            if k == filter_key:
                btn.configure(bg=BG_ELEVATED, fg=TEXT_PRIMARY)
            else:
                btn.configure(bg=BG_WELL, fg=TEXT_MUTED)
        self._on_filter_changed()

    def _on_filter_changed(self) -> None:
        self._displayed_order.clear()
        self._apps_scroll.reset_scroll()
        if self._last_snap is not None:
            self._refresh_apps(self._last_snap)

    def _on_show_all_toggled(self) -> None:
        self._displayed_order.clear()
        self._apps_scroll.reset_scroll()
        self._app.store.set("ui.show_all_processes", bool(self._show_all_var.get()))
        self._on_action_applied()

    def _on_row_set_state(self, exe: str, state: str) -> None:
        if self._app.set_app_state(exe, state):
            self._on_action_applied()

    def _on_row_open_timer(self, exe: str, anchor: tk.Widget) -> None:
        menu = self._timer_menu
        menu.delete(0, "end")
        for mins in (5, 15, 30, 60):
            menu.add_command(
                label=f"Temp VIP for {mins} min",
                command=lambda e=exe, m=mins: self._apply_timer(e, m),
            )
        menu.add_separator()
        menu.add_command(label="Cancel Timer", command=lambda e=exe: self._cancel_timer(e))
        x = anchor.winfo_rootx()
        y = anchor.winfo_rooty() + anchor.winfo_height() + sx(2)
        menu.tk_popup(x, y)

    def _on_row_right_click(self, exe: str, exe_path: str, protected: bool, event: tk.Event) -> None:
        menu = self._rclick_menu
        menu.delete(0, "end")
        menu.add_command(label=f"{exe}", state="disabled")
        if protected:
            menu.add_command(label="Protected Windows system process", state="disabled")
            if exe_path and os.path.isfile(exe_path):
                menu.add_separator()
                menu.add_command(label="Open File Location", command=lambda p=exe_path: self._open_file_location(p))
        else:
            menu.add_separator()
            menu.add_command(label="Set Auto (Default)", command=lambda e=exe: self._on_row_set_state(e, STATE_AUTO))
            menu.add_command(label="Set VIP (Unlimited)", command=lambda e=exe: self._on_row_set_state(e, STATE_VIP))
            menu.add_command(label="Set Limit (Fixed Throttle)", command=lambda e=exe: self._on_row_set_state(e, STATE_THROTTLE))
            menu.add_command(label="Set Mute (0 KB/s + TCP RST)", command=lambda e=exe: self._on_row_set_state(e, STATE_MUTE))
            menu.add_separator()
            for mins in (5, 15, 30, 60):
                menu.add_command(label=f"Temp VIP ({mins} min)", command=lambda e=exe, m=mins: self._apply_timer(e, m))
            menu.add_command(label="Cancel Timer", command=lambda e=exe: self._cancel_timer(e))
            if exe_path and os.path.isfile(exe_path):
                menu.add_separator()
                menu.add_command(label="Open File Location", command=lambda p=exe_path: self._open_file_location(p))
        menu.tk_popup(event.x_root, event.y_root)

    @staticmethod
    def _open_file_location(exe_path: str) -> None:
        """Dosya Gezgini'nde uygulamanın bulunduğu konumu seçili olarak açar (boşluk/virgül güvenli)."""
        try:
            if os.name == "nt" and os.path.isfile(exe_path):
                norm = os.path.normpath(exe_path)
                subprocess.Popen(["explorer.exe", "/select,", norm])
        except Exception:
            pass

    def _apply_timer(self, exe: str, minutes: int) -> None:
        if self._app.start_app_timer(exe, float(minutes)):
            self._on_action_applied()

    def _cancel_timer(self, exe: str) -> None:
        self._app.cancel_app_timer(exe)
        self._on_action_applied()

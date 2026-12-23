"""
FlowCap — Canlı Uygulama Tablosu Satır Bileşeni (ui/live_row.py)
================================================================
Tek Sorumluluk Prensibi (SRP) gereği `Live` sekmesindeki `Active Applications`
tablosunun tek bir yeniden kullanılabilir satır bileşenini (`_AppRowWidget`) ve
satır içi durum/stil yardımcıları içerir.

Önemli düzeltmeler:
- `exe_path` ve `hint` fark imzasına (`sig`) dahil edilir (gecikmeli çözülen
  dosya yolu ve açıklama anında balona yansır).
- `protected=True` satırlarda sağ tık eylem menüsü devre dışı bırakılır (yalnızca
  dosya konumunu açma izin verilir).
- Mobile Cap <-> Ping Shield geçişlerinde tüm durum hapı tooltip metinleri
  (Auto / VIP / Limit / Mute) eksiksiz sıfırlanır; eski metin asla kalmaz.
- Sıkı Mobile Cap otomatik susturması (`Muted (Auto)`) ile kullanıcının kalıcı
  `Mute` kuralı görsel olarak net biçimde ayrıştırılır.
- Satır gizlenirken (`hide`) açık tooltip hemen kapatılır.
"""

from __future__ import annotations

import tkinter as tk
from typing import Any, Callable

from config import (
    MODE_MOBILE_QUOTA,
    STATE_AUTO,
    STATE_MUTE,
    STATE_THROTTLE,
    STATE_VIP,
)
from core.classifier import CLASS_BULK, CLASS_REALTIME
from core.monitor import _format_bytes, _format_rate
from ui.theme import (
    AMBER,
    AMBER_BG,
    AMBER_BORDER,
    BG_CANVAS,
    BG_ELEVATED,
    BG_SURFACE,
    BG_WELL,
    BORDER,
    EMERALD,
    EMERALD_BG,
    EMERALD_BORDER,
    FONT_BODY_BOLD,
    FONT_LABEL,
    FONT_MONO_SM,
    FONT_SMALL,
    ROSE,
    ROSE_BG,
    ROSE_BORDER,
    SKY,
    SKY_BG,
    SKY_BORDER,
    TEXT_DIM,
    TEXT_MUTED,
    TEXT_PRIMARY,
    Tooltip,
    sx,
)

# Uygulama tablosu sütun ağırlıkları (1020 px dar pencerede dahi tüm 5 kontrol + Disk kırpılmadan sığar)
_APP_COL_WEIGHTS = (20, 12, 9, 9, 9, 9, 34)

# Varsayılan hap açıklamaları (mod geçişlerinde daima temiz sıfırlanır)
_DEFAULT_PILL_TIPS: dict[str, str] = {
    STATE_AUTO: "Autonomous mode: adapts automatically to Wi-Fi / Mobile Cap",
    STATE_VIP: "Always unlimited full speed (exempt from Ping Shield & Mobile Cap)",
    STATE_THROTTLE: "Pin to fixed low speed (5 / 10 / 20 KB/s per direction)",
    STATE_MUTE: "Block all traffic (0 KB/s + TCP RST)",
}


# Sıfır (boş) hız sütunlarını geri plana iten sessiz metin rengi ve aktif satır zemini
_IDLE_ZERO_FG = "#394353"
_ACTIVE_ROW_BG = "#161C28"


def _fmt_timer(seconds: float | None) -> str:
    if seconds is None or seconds <= 0:
        return ""
    total = int(seconds)
    mins, secs = divmod(total, 60)
    return f"{mins:02d}:{secs:02d}"


def _fmt_compact_rate(bps: float) -> str:
    """Sütunlarda taşma yapmadan kompakt hız metni üretir (`0.0 KB/s`, `4.2 MB/s`)."""
    if bps <= 0:
        return "0.0 KB/s"
    return _format_rate(bps).strip()


def _fmt_compact_bytes(num_bytes: int) -> str:
    if num_bytes <= 0:
        return "-"
    return _format_bytes(num_bytes).strip()


class _AppRowWidget:
    """`Active Applications` tablosunun tek satırı (yerinde fark-bazlı güncellenir)."""

    def __init__(
        self,
        parent: tk.Widget,
        *,
        on_set_state: Callable[[str, str], None],
        on_open_timer: Callable[[str, tk.Widget], None],
        on_right_click: Callable[[str, str, bool, tk.Event], None],
    ) -> None:
        self._on_set_state = on_set_state
        self._on_open_timer = on_open_timer
        self._on_right_click = on_right_click
        self._exe: str = ""
        self._exe_path: str = ""
        self._protected: bool = False
        self._last_sig: tuple | None = None
        self._visible: bool = False

        self.frame = tk.Frame(parent, bg=BG_SURFACE)
        for col_i, weight in enumerate(_APP_COL_WEIGHTS):
            self.frame.grid_columnconfigure(col_i, weight=weight, uniform="appcol")

        self._sep = tk.Frame(parent, bg=BORDER, height=1)

        # 0. Sade durum noktası + iki satırlı anlaşılır Uygulama adı (Görünen Ad / exe · Yayıncı)
        col0 = tk.Frame(self.frame, bg=BG_SURFACE)
        col0.grid(row=0, column=0, sticky="ew", padx=(sx(12), sx(4)), pady=sx(5))

        self._dot = tk.Label(col0, text="●", bg=BG_SURFACE, fg=TEXT_DIM, font=("Segoe UI", 7))
        self._dot.pack(side="left", padx=(0, sx(6)), anchor="n", pady=(sx(3), 0))

        name_stack = tk.Frame(col0, bg=BG_SURFACE)
        name_stack.pack(side="left", fill="x", expand=True)

        name_top = tk.Frame(name_stack, bg=BG_SURFACE)
        name_top.pack(fill="x")

        self._name_lbl = tk.Label(
            name_top,
            text="",
            bg=BG_SURFACE,
            fg=TEXT_PRIMARY,
            font=FONT_BODY_BOLD,
            anchor="w",
        )
        self._name_lbl.pack(side="left", fill="x", expand=True)

        self._timer_tag = tk.Label(
            name_top,
            text="",
            bg=EMERALD_BG,
            fg=EMERALD,
            font=FONT_MONO_SM,
            padx=sx(4),
        )

        self._sub_lbl = tk.Label(
            name_stack,
            text="",
            bg=BG_SURFACE,
            fg=TEXT_DIM,
            font=("Segoe UI", 7),
            anchor="w",
        )
        self._sub_lbl.pack(fill="x")

        # Fare ile uygulamanın üzerine gelince tek bir ortak bilgi kartı (üst üste binme sıfır)
        self._info_tip = Tooltip(
            name_stack,
            "",
            extra_widgets=(name_top, self._name_lbl, self._sub_lbl),
        )

        # 1. Etkin Durum / Trafik Etiketi
        col1 = tk.Frame(self.frame, bg=BG_SURFACE)
        col1.grid(row=0, column=1, sticky="w", padx=sx(3))
        self._label_pill = tk.Label(
            col1,
            text="Full Speed",
            bg=BG_WELL,
            fg=TEXT_MUTED,
            font=FONT_SMALL,
            padx=sx(6),
            pady=sx(1),
            highlightthickness=1,
            highlightbackground=BORDER,
        )
        self._label_pill.pack(side="left")
        self._label_tip = Tooltip(self._label_pill, "")

        # 2. Down / 3. Up / 4. Session Used / 5. Disk Write
        self._down_lbl = tk.Label(self.frame, text="0.0 KB/s", bg=BG_SURFACE, fg=TEXT_DIM, font=FONT_MONO_SM, anchor="e")
        self._down_lbl.grid(row=0, column=2, sticky="ew", padx=sx(3))

        self._up_lbl = tk.Label(self.frame, text="0.0 KB/s", bg=BG_SURFACE, fg=TEXT_DIM, font=FONT_MONO_SM, anchor="e")
        self._up_lbl.grid(row=0, column=3, sticky="ew", padx=sx(3))

        self._sess_lbl = tk.Label(self.frame, text="-", bg=BG_SURFACE, fg=TEXT_MUTED, font=FONT_MONO_SM, anchor="e")
        self._sess_lbl.grid(row=0, column=4, sticky="ew", padx=sx(3))

        self._disk_lbl = tk.Label(self.frame, text="0.0 KB/s", bg=BG_SURFACE, fg=TEXT_DIM, font=FONT_MONO_SM, anchor="e")
        self._disk_lbl.grid(row=0, column=5, sticky="ew", padx=(sx(3), sx(6)))

        # 6. Satır içi kontroller (`Auto | VIP | Limit | Mute` + Timer saat butonu)
        self._ctrl_wrap = tk.Frame(self.frame, bg=BG_SURFACE)
        self._ctrl_wrap.grid(row=0, column=6, sticky="e", padx=(0, sx(8)))

        self._seg_box = tk.Frame(
            self._ctrl_wrap,
            bg=BG_WELL,
            highlightthickness=1,
            highlightbackground=BORDER,
            padx=sx(1),
            pady=sx(1),
        )
        self._seg_box.pack(side="left")

        self._pills: dict[str, tk.Label] = {}
        self._pill_tips: dict[str, Tooltip] = {}
        pill_defs = [
            (STATE_AUTO, "Auto"),
            (STATE_VIP, "VIP"),
            (STATE_THROTTLE, "Limit"),
            (STATE_MUTE, "Mute"),
        ]
        for st_key, text in pill_defs:
            lbl = tk.Label(
                self._seg_box,
                text=text,
                bg=BG_WELL,
                fg=TEXT_MUTED,
                font=FONT_LABEL,
                padx=sx(3),
                pady=sx(1),
                cursor="hand2",
            )
            lbl.pack(side="left", padx=0)
            lbl.bind("<Button-1>", lambda _e, s=st_key: self._trigger_state(s))
            self._pill_tips[st_key] = Tooltip(lbl, _DEFAULT_PILL_TIPS[st_key])
            self._pills[st_key] = lbl

        self._timer_btn = tk.Label(
            self._ctrl_wrap,
            text="Temp",
            bg=BG_WELL,
            fg=TEXT_MUTED,
            font=FONT_SMALL,
            padx=sx(5),
            pady=sx(1),
            highlightthickness=1,
            highlightbackground=BORDER,
            cursor="hand2",
        )
        self._timer_btn.pack(side="left", padx=(sx(3), 0))
        self._timer_btn.bind("<Button-1>", lambda _e: self._trigger_timer())
        Tooltip(self._timer_btn, "Grant temporary VIP (5 / 15 / 30 / 60 min) without changing saved rules")

        # Aktif ağ trafiği çeken satırlara hafif vurgu uygulamak için zemin widget listesi
        self._row_bg_widgets: tuple[tk.Widget, ...] = (
            self.frame,
            col0,
            self._dot,
            name_stack,
            name_top,
            self._name_lbl,
            self._sub_lbl,
            col1,
            self._down_lbl,
            self._up_lbl,
            self._sess_lbl,
            self._disk_lbl,
            self._ctrl_wrap,
        )
        self._current_row_bg: str = BG_SURFACE

        self._protected_pill = tk.Label(
            self._ctrl_wrap,
            text="Protected",
            bg=BG_WELL,
            fg=TEXT_DIM,
            font=FONT_SMALL,
            padx=sx(9),
            pady=sx(1),
            highlightthickness=1,
            highlightbackground=BORDER,
        )
        Tooltip(self._protected_pill, "Protected Windows system process — never throttled or blocked")

        for w in (
            self.frame,
            col0,
            name_stack,
            name_top,
            self._dot,
            self._name_lbl,
            self._sub_lbl,
            self._label_pill,
            self._down_lbl,
            self._up_lbl,
            self._sess_lbl,
            self._disk_lbl,
        ):
            w.bind("<Button-3>", self._trigger_rclick)

    def _trigger_state(self, state: str) -> None:
        if self._exe and not self._protected:
            self._on_set_state(self._exe, state)

    def _trigger_timer(self) -> None:
        if self._exe and not self._protected:
            self._on_open_timer(self._exe, self._timer_btn)

    def _trigger_rclick(self, event: tk.Event) -> None:
        if self._exe:
            self._on_right_click(self._exe, self._exe_path, self._protected, event)

    def show(self) -> None:
        if not self._visible:
            self.frame.pack(fill="x")
            self._sep.pack(fill="x")
            self._visible = True

    def hide(self) -> None:
        if self._visible:
            Tooltip.hide_if_descendant(self.frame)
            self.frame.pack_forget()
            self._sep.pack_forget()
            self._visible = False
            self._exe = ""
            self._exe_path = ""
            self._protected = False
            self._last_sig = None

    def update_row(
        self,
        entry: dict[str, Any],
        *,
        active_mode: str,
        mobile_strict: bool,
        rate_kbps: int,
    ) -> None:
        exe = str(entry["exe"])
        display_name = str(entry.get("display_name") or exe)
        publisher = str(entry.get("publisher") or "")
        hint = str(entry.get("hint") or "")
        exe_path = str(entry.get("exe_path") or "")
        recent_doms = tuple(entry.get("recent_domains") or ())
        protected = bool(entry["protected"])
        state = str(entry["state"])
        action_lbl = str(entry["action_label"])
        t_class = str(entry["traffic_class"])
        t_label = str(entry["traffic_label"])
        down_bps = float(entry["down_bps"])
        up_bps = float(entry["up_bps"])
        used_bytes = int(entry["used_bytes"])
        disk_bps = float(entry["disk_write_bps"])
        timer_txt = _fmt_timer(entry.get("timer_remaining_s"))

        down_str = _fmt_compact_rate(down_bps)
        up_str = _fmt_compact_rate(up_bps)
        sess_str = _fmt_compact_bytes(used_bytes)
        disk_str = _fmt_compact_rate(disk_bps)
        is_idle_bulk = (down_bps + up_bps) < (50.0 * 1024.0)

        sig = (
            exe,
            display_name,
            publisher,
            hint,
            exe_path,
            recent_doms,
            protected,
            state,
            action_lbl,
            t_class,
            t_label,
            down_str,
            up_str,
            sess_str,
            disk_str,
            timer_txt,
            active_mode,
            mobile_strict,
            rate_kbps,
            is_idle_bulk,
        )
        if sig == self._last_sig:
            return
        self._last_sig = sig
        self._exe = exe
        self._exe_path = exe_path
        self._protected = protected

        dot_color = self._compute_dot_color(
            protected, state, action_lbl, t_class, active_mode, mobile_strict, is_idle_bulk
        )
        self._dot.configure(fg=dot_color)

        short_title = display_name if len(display_name) <= 22 else (display_name[:20] + "..")
        self._name_lbl.configure(text=short_title, fg=TEXT_MUTED if protected else TEXT_PRIMARY)

        sub_raw = f"{exe} · {publisher}" if publisher else exe
        short_sub = sub_raw if len(sub_raw) <= 27 else (sub_raw[:25] + "..")
        self._sub_lbl.configure(text=short_sub)

        tip_lines = [f"{display_name} ({exe})"]
        if publisher:
            tip_lines.append(f"Publisher: {publisher}")
        if hint:
            tip_lines.append(f"Role: {hint}")
        if recent_doms:
            tip_lines.append(f"Recent domains: {', '.join(recent_doms)}")
        if exe_path:
            tip_lines.append(f"Path: {exe_path}")
        self._info_tip.set_text("\n".join(tip_lines))

        if timer_txt:
            self._timer_tag.configure(text=timer_txt)
            # _name_lbl'den önce sağa paketle ki uzun uygulama adları geri sayımı asla ezmesin
            self._timer_tag.pack(side="right", padx=(sx(4), 0), before=self._name_lbl)
        else:
            self._timer_tag.pack_forget()

        pill_text, pill_bg, pill_fg, pill_bd, pill_tip = self._compute_label_style(
            protected,
            state,
            action_lbl,
            t_class,
            t_label,
            active_mode=active_mode,
            mobile_strict=mobile_strict,
            rate_kbps=rate_kbps,
            is_idle_bulk=is_idle_bulk,
        )
        self._label_pill.configure(text=pill_text, bg=pill_bg, fg=pill_fg, highlightbackground=pill_bd)
        self._label_tip.set_text(pill_tip)

        # Aktif veri çeken satırda gözü doğrudan çeken hafif vurgu + sıfır sütunları susturma
        is_active_row = (down_bps + up_bps) >= (32.0 * 1024.0)
        want_bg = _ACTIVE_ROW_BG if is_active_row else BG_SURFACE
        if want_bg != self._current_row_bg:
            self._current_row_bg = want_bg
            for w in self._row_bg_widgets:
                w.configure(bg=want_bg)

        if timer_txt:
            self._timer_btn.configure(bg=EMERALD_BG, fg=EMERALD, highlightbackground=EMERALD_BORDER)
        else:
            self._timer_btn.configure(bg=BG_WELL, fg=TEXT_MUTED, highlightbackground=BORDER)

        down_fg = SKY if down_bps >= 10_240 else (TEXT_PRIMARY if down_bps >= 512 else _IDLE_ZERO_FG)
        up_fg = EMERALD if up_bps >= 10_240 else (TEXT_PRIMARY if up_bps >= 512 else _IDLE_ZERO_FG)
        sess_fg = TEXT_PRIMARY if used_bytes >= 1_048_576 else (TEXT_MUTED if used_bytes > 0 else _IDLE_ZERO_FG)
        disk_fg = AMBER if disk_bps >= 1_048_576 else (TEXT_PRIMARY if disk_bps >= 65536 else _IDLE_ZERO_FG)

        self._down_lbl.configure(text=down_str, fg=down_fg)
        self._up_lbl.configure(text=up_str, fg=up_fg)
        self._sess_lbl.configure(text=sess_str, fg=sess_fg)
        self._disk_lbl.configure(text=disk_str, fg=disk_fg)

        if protected:
            self._seg_box.pack_forget()
            self._timer_btn.pack_forget()
            self._protected_pill.pack(side="right")
        else:
            self._protected_pill.pack_forget()
            self._seg_box.pack(side="left")
            self._timer_btn.pack(side="left", padx=(sx(3), 0))
            self._style_state_pills(
                state,
                action_lbl=action_lbl,
                t_class=t_class,
                active_mode=active_mode,
                mobile_strict=mobile_strict,
                rate_kbps=rate_kbps,
            )

    @staticmethod
    def _compute_dot_color(
        protected: bool,
        state: str,
        action_lbl: str,
        t_class: str,
        active_mode: str,
        mobile_strict: bool,
        is_idle_bulk: bool,
    ) -> str:
        if protected:
            return TEXT_DIM
        if state == STATE_MUTE or "Mute" in action_lbl:
            return ROSE
        if state == STATE_VIP or t_class == CLASS_REALTIME or "Focus" in action_lbl:
            return EMERALD
        if state == STATE_THROTTLE or "UpCap" in action_lbl or ("Brake" in action_lbl and not is_idle_bulk):
            return AMBER
        if active_mode == MODE_MOBILE_QUOTA and state == STATE_AUTO:
            return ROSE if mobile_strict else SKY
        return "#3B4454"

    @staticmethod
    def _compute_label_style(
        protected: bool,
        state: str,
        action_lbl: str,
        t_class: str,
        t_label: str,
        *,
        active_mode: str,
        mobile_strict: bool,
        rate_kbps: int,
        is_idle_bulk: bool,
    ) -> tuple[str, str, str, str, str]:
        if protected:
            return (
                "System",
                BG_WELL,
                TEXT_DIM,
                BORDER,
                "Protected Windows core process — never throttled or blocked so OS networking stays safe.",
            )
        if state == STATE_MUTE:
            return (
                "Muted",
                ROSE_BG,
                ROSE,
                ROSE_BORDER,
                "Manually muted — all network traffic blocked (0 KB/s + TCP RST).",
            )
        if state == STATE_VIP:
            return (
                "VIP",
                EMERALD_BG,
                EMERALD,
                EMERALD_BORDER,
                "Manually pinned VIP — always unlimited full speed in both Wi-Fi and Mobile Cap.",
            )
        if state == STATE_THROTTLE:
            return (
                f"Limit {rate_kbps}K",
                AMBER_BG,
                AMBER,
                AMBER_BORDER,
                f"Manually capped at {rate_kbps} KB/s per direction.",
            )

        if t_class == CLASS_REALTIME or "Auto·VIP" in action_lbl:
            return (
                "Real-Time",
                EMERALD_BG,
                EMERALD,
                EMERALD_BORDER,
                "Game or voice call detected — automatically prioritized at full speed.",
            )
        if "Focus" in action_lbl:
            return (
                "Focus · VIP",
                EMERALD_BG,
                EMERALD,
                EMERALD_BORDER,
                "Actively used foreground app (+ helper processes) — full speed allowed (+90s grace).",
            )
        if active_mode == MODE_MOBILE_QUOTA:
            if mobile_strict:
                return (
                    "Muted (Auto)",
                    ROSE_BG,
                    ROSE,
                    ROSE_BORDER,
                    "Strict Mobile Cap active — background app blocked at 0 KB/s until you focus it.",
                )
            return (
                f"Capped {rate_kbps}K",
                SKY_BG,
                SKY,
                SKY_BORDER,
                f"Mobile Cap active — background app throttled to {rate_kbps} KB/s per direction to save mobile data.",
            )
        if "UpCap" in action_lbl:
            return (
                "Up Capped",
                AMBER_BG,
                AMBER,
                AMBER_BORDER,
                "Background Upload Shield braked an unexpected hidden upload.",
            )
        if "Brake" in action_lbl:
            if is_idle_bulk:
                return (
                    "Bulk · Ready",
                    BG_WELL,
                    TEXT_MUTED,
                    BORDER,
                    "Heavy download paused/slowed — Ping Shield brake is ready if it bursts again.",
                )
            return (
                "Braking",
                AMBER_BG,
                AMBER,
                AMBER_BORDER,
                "Actively slowed by Ping Shield to eliminate bufferbloat and keep ping low.",
            )
        if t_class == CLASS_BULK:
            return (
                "Bulk · Open",
                BG_WELL,
                TEXT_MUTED,
                BORDER,
                "Heavy download detected (>200 KB/s) — full speed allowed while ping stays calm; brakes automatically if ping spikes.",
            )
        return (
            "Full Speed",
            BG_WELL,
            TEXT_MUTED,
            BORDER,
            "Auto (Ping Shield): Full speed allowed right now. On Wi-Fi, FlowCap only throttles heavy downloads (>200 KB/s) if they spike ping (+15 ms). Switch to Mobile Cap to cap background apps.",
        )

    def _style_state_pills(
        self,
        active_state: str,
        *,
        action_lbl: str,
        t_class: str,
        active_mode: str,
        mobile_strict: bool,
        rate_kbps: int,
    ) -> None:
        # Önce tüm hap tooltip'lerini varsayılana sıfırla (mod geçişinde bayat metin kalmasın!)
        for k, default_txt in _DEFAULT_PILL_TIPS.items():
            self._pill_tips[k].set_text(default_txt)

        auto_visual_target = STATE_AUTO
        if active_state == STATE_AUTO and active_mode == MODE_MOBILE_QUOTA:
            if t_class == CLASS_REALTIME or "Focus" in action_lbl:
                auto_visual_target = STATE_VIP
            elif mobile_strict:
                auto_visual_target = STATE_MUTE
            else:
                auto_visual_target = STATE_THROTTLE

        for st_key, lbl in self._pills.items():
            # Manuel kural (Auto dışı): belirgin dolu stil ile otomatik olandan net ayrılır
            if active_state != STATE_AUTO:
                if st_key == active_state:
                    if st_key == STATE_VIP:
                        lbl.configure(bg=EMERALD, fg=BG_CANVAS)
                    elif st_key == STATE_THROTTLE:
                        lbl.configure(bg=AMBER, fg=BG_CANVAS)
                    elif st_key == STATE_MUTE:
                        lbl.configure(bg=ROSE, fg=BG_CANVAS)
                else:
                    lbl.configure(bg=BG_WELL, fg=TEXT_DIM)
                continue

            # Mobile Cap altında Auto uygulamanın gerçek aktif eylemini ince vurgula
            if active_mode == MODE_MOBILE_QUOTA:
                if st_key == auto_visual_target:
                    if st_key == STATE_THROTTLE:
                        lbl.configure(bg=SKY_BG, fg=SKY)
                        self._pill_tips[STATE_THROTTLE].set_text(
                            f"Auto-capped at {rate_kbps} KB/s by Mobile Cap (auto-unlocks on Wi-Fi). Click to pin permanently."
                        )
                    elif st_key == STATE_MUTE:
                        lbl.configure(bg=ROSE_BG, fg=ROSE)
                        self._pill_tips[STATE_MUTE].set_text(
                            "Auto-muted by Strict Mobile Cap (auto-unlocks on Wi-Fi). Click to mute permanently."
                        )
                    elif st_key == STATE_VIP:
                        lbl.configure(bg=EMERALD_BG, fg=EMERALD)
                        self._pill_tips[STATE_VIP].set_text(
                            "Auto-VIP while in foreground focus (or Real-Time). Click to pin VIP permanently."
                        )
                else:
                    lbl.configure(bg=BG_WELL, fg=TEXT_DIM if st_key == STATE_AUTO else TEXT_MUTED)
                continue

            # Ping Shield (Wi-Fi) altında Auto görünümü
            if st_key == STATE_AUTO:
                lbl.configure(bg=BG_ELEVATED, fg=TEXT_PRIMARY)
            else:
                lbl.configure(bg=BG_WELL, fg=TEXT_DIM)

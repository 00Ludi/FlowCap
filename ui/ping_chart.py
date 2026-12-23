"""
FlowCap — Canlı Ping (Wi-Fi) & Canlı Bant Genişliği (Mobile Cap) Kartı (ui/ping_chart.py)
=========================================================================================
Tek Sorumluluk Prensibi (SRP) gereği üst sol kahraman kartını çizer:
- **Ping Shield (Wi-Fi) modunda:** `Live Ping & Bufferbloat` — pürüzsüz Catmull-Rom
  RTT eğrisi, eşik aşımı vurgusu ve arkası korumalı `MAX ... ms` çizgisi.
- **Mobile Cap modunda:** Sıfır ping paketi (0 bayt mobil veri maliyeti) ile
  **`Live Mobile Bandwidth`** — canlı toplam indirme (gök mavisi) ve yükleme
  (arduvaz) hız eğrisi!
- **Sleep modunda:** Temiz uyku bilgi ekranı.
"""

from __future__ import annotations

import math
import time
import tkinter as tk
from typing import Any

from config import (
    MODE_MOBILE_QUOTA,
    MODE_PING_SHIELD,
    PING_SHIELD_PRESETS,
    SENSITIVITY_BALANCED,
    SENSITIVITY_COMPETITIVE,
    SENSITIVITY_STRICT,
)
from core.monitor import _format_rate
from core.ping_shield import _fmt_bps
from ui.theme import (
    AMBER,
    AMBER_BG,
    AMBER_BORDER,
    BG_ELEVATED,
    BG_SURFACE,
    BG_WELL,
    BORDER,
    CardFrame,
    EMERALD,
    FONT_HEADLINE,
    FONT_LABEL,
    FONT_MONO_BOLD,
    FONT_MONO_SM,
    FONT_SMALL,
    ROSE,
    SKY,
    SKY_BG,
    SKY_BORDER,
    TEXT_DIM,
    TEXT_MUTED,
    TEXT_PRIMARY,
    Tooltip,
    make_dark_menu,
    sf,
    sx,
)


def _damp_series(values: list[float]) -> list[float]:
    """Tek örneklik gürültüyü uç noktaları koruyarak hafifçe yumuşatır."""
    n = len(values)
    if n < 3:
        return list(values)
    out = [values[0]]
    for i in range(1, n - 1):
        out.append(0.22 * values[i - 1] + 0.56 * values[i] + 0.22 * values[i + 1])
    out.append(values[-1])
    return out


def _build_smooth_points(
    raw_pts: list[tuple[float, float]],
    y_min_px: float,
    y_max_px: float,
    substeps: int = 4,
) -> list[tuple[float, float]]:
    """
    Verilen `(x, y)` noktaları arasında yerel aralığa sınırlandırılmış (overshoot
    yapmayan) pürüzsüz Catmull-Rom ara noktaları üretir. Hem çizgi hem alt
    poligon dolgusu bu aynı listeyi kullandığı için sıfır kayma olur.
    """
    n = len(raw_pts)
    if n <= 2:
        return list(raw_pts)

    smooth: list[tuple[float, float]] = [raw_pts[0]]
    for i in range(n - 1):
        p0 = raw_pts[max(0, i - 1)]
        p1 = raw_pts[i]
        p2 = raw_pts[i + 1]
        p3 = raw_pts[min(n - 1, i + 2)]

        lo_y = max(y_min_px, min(p1[1], p2[1]))
        hi_y = min(y_max_px, max(p1[1], p2[1]))

        for step in range(1, substeps + 1):
            t = step / substeps
            t2 = t * t
            t3 = t2 * t
            x = p1[0] + (p2[0] - p1[0]) * t
            y = 0.5 * (
                (2.0 * p1[1])
                + (-p0[1] + p2[1]) * t
                + (2.0 * p0[1] - 5.0 * p1[1] + 4.0 * p2[1] - p3[1]) * t2
                + (-p0[1] + 3.0 * p1[1] - 3.0 * p2[1] + p3[1]) * t3
            )
            y = max(lo_y, min(hi_y, y))
            smooth.append((x, y))
    return smooth


def _fmt_kbps_tick(kbps: float) -> str:
    if kbps >= 1024.0:
        return f"{kbps / 1024.0:.1f}M"
    return f"{int(round(kbps))}K"


def _fmt_live_speed(bps: float) -> str:
    """Toplam hızı yüksek akışta Mbps, düşük akışta KB/s olarak kompakt biçimler."""
    if bps <= 0.0:
        return "0 KB/s"
    if bps >= 125_000.0:  # >= 1.0 Mbps
        return f"{(bps * 8.0) / 1_000_000.0:.1f} Mbps"
    return f"{bps / 1024.0:.0f} KB/s"


def _blend_hex(fg_hex: str, bg_hex: str, alpha: float) -> str:
    """Tk Canvas üzerinde yumuşak yarı-saydam parıltı ve dolgu tonu üretir."""
    a = 0.0 if alpha <= 0.0 else (1.0 if alpha >= 1.0 else alpha)
    f = fg_hex.lstrip("#")
    b = bg_hex.lstrip("#")
    fr, fg, fb = int(f[0:2], 16), int(f[2:4], 16), int(f[4:6], 16)
    br, bg_, bb = int(b[0:2], 16), int(b[2:4], 16), int(b[4:6], 16)
    r = int(round(br + (fr - br) * a))
    g = int(round(bg_ + (fg - bg_) * a))
    bl = int(round(bb + (fb - bb) * a))
    return f"#{r:02x}{g:02x}{bl:02x}"


def _ping_severity_thresholds(baseline: float, eff_thr: float) -> tuple[float, float]:
    """
    Grafik çizgisi, başlık rakamı ve canlı nokta için tutarlı renk eşiklerini döndürür:
    - `warn_ms`: Eşik üstü hafif artış (Amber — normal Wi-Fi titremesini kırmızı/sarı yapmaz).
    - `sev_ms`: Gerçek lag / Bufferbloat sıçraması (Rose — en az +28 ms veya 2.5x eşik).
    """
    warn_ms = baseline + eff_thr + 2.0
    sev_ms = baseline + max(eff_thr * 2.5, 28.0)
    return warn_ms, sev_ms


class PingChartCard(CardFrame):
    """
    Wi-Fi modunda canlı 30fps yumuşak Ping & Bufferbloat grafiği, Mobile Cap
    modunda ise sıfır ping maliyetiyle canlı İndirme/Yükleme hız grafiği çizen kart.
    """

    def __init__(
        self,
        parent: tk.Widget,
        height: int = 92,
        *,
        on_select_sensitivity: Any = None,
    ) -> None:
        super().__init__(parent, bg=BG_SURFACE, border=BORDER)
        self._last_snap: dict[str, Any] | None = None
        self._resize_job: str | None = None
        self._anim_job: str | None = None
        self._anim_visible: bool = True
        self._anim_phase: float = 0.0
        self._anim_last_ts: float = time.monotonic()
        self._disp_ping_vals: list[float] = []
        self._disp_ping_ymax: float | None = None
        self._disp_bw_down: list[float] = []
        self._disp_bw_up: list[float] = []
        self._disp_bw_ymax: float | None = None
        self._on_select_sensitivity = on_select_sensitivity
        self._sens_clickable: bool = False
        self._sens_menu: tk.Menu | None = None

        # --- Satır 1: Başlık + Bilgi Hapı + Sağda Durum Hapı ---
        row1 = tk.Frame(self, bg=BG_SURFACE)
        row1.pack(fill="x", padx=sx(12), pady=(sx(7), sx(2)))

        left1 = tk.Frame(row1, bg=BG_SURFACE)
        left1.pack(side="left")
        self._title_lbl = tk.Label(
            left1,
            text="Live Ping & Bufferbloat",
            bg=BG_SURFACE,
            fg=TEXT_PRIMARY,
            font=FONT_HEADLINE,
        )
        self._title_lbl.pack(side="left")

        self._target_pill = tk.Label(
            left1,
            text="Strict · +10 ms ▾",
            bg=BG_WELL,
            fg=TEXT_MUTED,
            font=FONT_MONO_SM,
            padx=sx(7),
            pady=sx(1),
            highlightthickness=1,
            highlightbackground=BORDER,
            cursor="hand2" if on_select_sensitivity is not None else "arrow",
        )
        self._target_pill.pack(side="left", padx=(sx(8), 0))
        if on_select_sensitivity is not None:
            self._target_pill.bind("<Button-1>", self._open_sensitivity_menu)
            self._sens_menu = make_dark_menu(self)
            for key, label in (
                (SENSITIVITY_BALANCED, "Balanced (+15 ms · Max Speed)"),
                (SENSITIVITY_STRICT, "Strict (+10 ms · Recommended)"),
                (SENSITIVITY_COMPETITIVE, "Competitive (+7 ms · Ultra-Low Ping)"),
            ):
                self._sens_menu.add_command(
                    label=label,
                    command=lambda s=key: self._choose_sensitivity(s),
                )
        self._target_tip = Tooltip(
            self._target_pill,
            "Click to switch Ping Shield sensitivity (Balanced / Strict / Competitive).",
        )

        self._bulk_pill = tk.Label(
            row1,
            text="Line Calm · Full Speed",
            bg=BG_WELL,
            fg=TEXT_MUTED,
            font=FONT_MONO_SM,
            padx=sx(8),
            pady=sx(2),
            highlightthickness=1,
            highlightbackground=BORDER,
        )
        self._bulk_pill.pack(side="right")
        self._bulk_tip = Tooltip(
            self._bulk_pill,
            "Ping Shield watches latency and only brakes heavy downloads (>200 KB/s) if they spike ping.",
        )

        # --- Satır 2: Ferah ve Asla Çakışmayan Tabular Metrik Şeridi ---
        row2 = tk.Frame(self, bg=BG_SURFACE)
        row2.pack(fill="x", padx=sx(12), pady=(0, sx(2)))

        self._m1_lbl = tk.Label(row2, text="Ping", bg=BG_SURFACE, fg=TEXT_DIM, font=FONT_MONO_SM)
        self._m1_lbl.pack(side="left")
        self._m1_val = tk.Label(row2, text="-- ms", bg=BG_SURFACE, fg=EMERALD, font=FONT_MONO_BOLD)
        self._m1_val.pack(side="left", padx=(sx(5), sx(14)))

        self._m2_lbl = tk.Label(row2, text="Base", bg=BG_SURFACE, fg=TEXT_DIM, font=FONT_MONO_SM)
        self._m2_lbl.pack(side="left")
        self._m2_val = tk.Label(row2, text="-- ms", bg=BG_SURFACE, fg=TEXT_PRIMARY, font=FONT_MONO_SM)
        self._m2_val.pack(side="left", padx=(sx(5), sx(14)))

        self._m3_lbl = tk.Label(row2, text="Jitter", bg=BG_SURFACE, fg=TEXT_DIM, font=FONT_MONO_SM)
        self._m3_lbl.pack(side="left")
        self._m3_val = tk.Label(row2, text="0.0 ms", bg=BG_SURFACE, fg=TEXT_MUTED, font=FONT_MONO_SM)
        self._m3_val.pack(side="left", padx=(sx(5), 0))

        self._speed_lbl = tk.Label(
            row2,
            text="↓ 0 KB/s · ↑ 0 KB/s",
            bg=BG_SURFACE,
            fg=TEXT_DIM,
            font=FONT_MONO_SM,
        )
        self._speed_lbl.pack(side="right")
        Tooltip(self._speed_lbl, "Live total download and upload throughput across all applications.")

        # --- Çizim Alanı (`tk.Canvas`) ---
        self._canvas = tk.Canvas(
            self,
            height=sx(height),
            bg=BG_SURFACE,
            highlightthickness=0,
            bd=0,
        )
        self._canvas.pack(fill="both", expand=True, padx=sx(8), pady=(0, sx(5)))
        self._canvas.bind("<Configure>", self._schedule_resize_redraw)
        self.bind("<Unmap>", self._on_unmap, add="+")
        self.bind("<Map>", self._on_map, add="+")
        self.bind("<Destroy>", self._on_destroy, add="+")

    def _open_sensitivity_menu(self, _event=None) -> None:
        if not self._sens_clickable or self._sens_menu is None:
            return
        x = self._target_pill.winfo_rootx()
        y = self._target_pill.winfo_rooty() + self._target_pill.winfo_height() + sx(3)
        self._sens_menu.tk_popup(x, y)

    def _choose_sensitivity(self, sensitivity: str) -> None:
        if callable(self._on_select_sensitivity) and sensitivity in PING_SHIELD_PRESETS:
            self._on_select_sensitivity(sensitivity)

    def _stop_anim(self) -> None:
        if self._anim_job is not None:
            try:
                self.after_cancel(self._anim_job)
            except tk.TclError:
                pass
            self._anim_job = None

    def _ensure_anim(self) -> None:
        if self._anim_job is not None or not self._anim_visible:
            return
        if self._last_snap is None or bool(self._last_snap.get("sleeping")):
            return
        try:
            if not self.winfo_exists():
                return
            self._anim_last_ts = time.monotonic()
            self._anim_job = self.after(33, self._anim_tick)
        except tk.TclError:
            self._anim_job = None

    def _on_unmap(self, event=None) -> None:
        if event is not None and event.widget is not self:
            return
        self._anim_visible = False
        self._stop_anim()

    def _on_map(self, event=None) -> None:
        if event is not None and event.widget is not self:
            return
        self._anim_visible = True
        self._ensure_anim()

    def _on_destroy(self, event=None) -> None:
        if event is not None and event.widget is not self:
            return
        self._anim_visible = False
        self._stop_anim()
        if self._resize_job is not None:
            try:
                self.after_cancel(self._resize_job)
            except tk.TclError:
                pass
            self._resize_job = None

    def _anim_tick(self) -> None:
        self._anim_job = None
        if not self._anim_visible or self._last_snap is None or bool(self._last_snap.get("sleeping")):
            return
        try:
            if not self.winfo_exists() or not self._canvas.winfo_exists():
                return
        except tk.TclError:
            return

        now = time.monotonic()
        dt = max(0.01, min(0.12, now - self._anim_last_ts))
        self._anim_last_ts = now
        # Sakin 1.8 sn'lik canlı sonar nabız döngüsü
        self._anim_phase = (self._anim_phase + dt / 1.8) % 1.0
        self._redraw(dt=dt)
        try:
            if self._anim_visible and self.winfo_exists():
                self._anim_job = self.after(33, self._anim_tick)
        except tk.TclError:
            self._anim_job = None

    @staticmethod
    def _ease_series(prev: list[float], target: list[float], alpha: float) -> list[float]:
        """Hedef zaman serisine yumuşak interpolasyon uygular (sert sıçrama yerine akıcı kayma)."""
        if not target:
            return []
        if not prev or len(prev) != len(target):
            # Yeni nokta eklendiğinde önceki noktaları 1 sola kaydırıp son noktayı yumuşakça yükselt
            if prev and len(target) == len(prev) + 1:
                seed = list(prev) + [prev[-1]]
                return [s + (t - s) * alpha for s, t in zip(seed, target)]
            return list(target)
        return [p + (t - p) * alpha for p, t in zip(prev, target)]

    def _schedule_resize_redraw(self, _e=None) -> None:
        if self._resize_job is not None:
            try:
                self.after_cancel(self._resize_job)
            except tk.TclError:
                pass
        try:
            self._resize_job = self.after(25, self._run_resize_redraw)
        except tk.TclError:
            self._resize_job = None

    def _run_resize_redraw(self) -> None:
        self._resize_job = None
        try:
            if self._canvas.winfo_exists():
                self._redraw(dt=0.0)
        except tk.TclError:
            pass

    def render(self, snap: dict[str, Any]) -> None:
        self._last_snap = snap
        self._update_header(snap)
        self._redraw(dt=0.0)
        if bool(snap.get("sleeping")):
            self._stop_anim()
        else:
            self._ensure_anim()

    def _update_header(self, snap: dict[str, Any]) -> None:
        sleeping = bool(snap.get("sleeping"))
        active_mode = snap.get("active_protection_mode", MODE_PING_SHIELD)

        if sleeping:
            self._sens_clickable = False
            self._title_lbl.configure(text="Live Telemetry")
            self._target_pill.configure(text="Sleep Mode", cursor="arrow")
            self._target_tip.set_text(
                "Sleep Mode is active — WinDivert handles and latency probes are fully closed."
            )
            self._m1_lbl.configure(text="Status")
            self._m1_val.configure(text="Paused", fg=AMBER)
            self._m2_lbl.configure(text="WinDivert")
            self._m2_val.configure(text="Closed")
            self._m3_lbl.configure(text="Overhead")
            self._m3_val.configure(text="0%")
            self._speed_lbl.configure(text="")
            self._bulk_pill.configure(
                text="Paused",
                bg=BG_WELL,
                fg=AMBER,
                highlightbackground=AMBER_BORDER,
            )
            self._bulk_tip.set_text("Sleep Mode active — WinDivert is closed with 0% packet overhead.")
            return

        if active_mode == MODE_MOBILE_QUOTA:
            self._sens_clickable = False
            rate_k = int(snap.get("rate_kbps", 10))
            strict = bool(snap.get("mobile_strict_mute", False))
            down_bps = float(snap.get("total_down_bps", 0.0))
            up_bps = float(snap.get("total_up_bps", 0.0))
            capped_n = int(snap.get("capped_app_count", 0))

            self._title_lbl.configure(text="Live Mobile Bandwidth")
            self._target_pill.configure(text="0 Ping Overhead", cursor="arrow")
            self._target_tip.set_text(
                "Mobile Cap sends zero ICMP/UDP/TCP ping probes to save cellular data. "
                "Displays live total Download (solid blue) and Upload (dashed) throughput."
            )
            self._m1_lbl.configure(text="Down")
            self._m1_val.configure(text=_format_rate(down_bps).strip(), fg=SKY)
            self._m2_lbl.configure(text="Up")
            self._m2_val.configure(text=_format_rate(up_bps).strip())
            self._m3_lbl.configure(text="Capped")
            self._m3_val.configure(text=f"{capped_n} apps")
            self._speed_lbl.configure(text="")

            cap_lbl = "Mobile Strict: 0 KB/s" if strict else f"Mobile Cap: {rate_k} KB/s"
            self._bulk_pill.configure(
                text=cap_lbl,
                bg=SKY_BG,
                fg=SKY,
                highlightbackground=SKY_BORDER,
            )
            self._bulk_tip.set_text(
                "Idle background apps are capped per direction to save mobile data. "
                "Your active foreground app (+ helper processes) runs at full speed."
            )
            return

        # Ping Shield (Wi-Fi) başlığı
        ps = snap.get("ping_shield", {})
        target = str(ps.get("target") or "1.1.1.1")
        reflectors = ps.get("reflectors") or [target]
        probe_raw = str(ps.get("probe_method", "icmp")).lower()
        probe_lbl = {"icmp": "ICMP", "udp": "UDP:53", "tcp": "TCP:443"}.get(probe_raw, probe_raw.upper())
        eff_ms = int(ps.get("effective_interval_ms") or ps.get("interval_ms") or 1000)
        median_rtt = ps.get("median_rtt_ms")
        baseline = ps.get("baseline_rtt_ms")
        jitter = float(ps.get("jitter_ms", 0.0))
        threshold = float(ps.get("threshold_ms", 15.0))
        eff_thr = float(
            ps.get("effective_threshold_ms")
            or min(threshold * 1.4, max(threshold, jitter * 1.5))
        )
        lim_d = ps.get("bulk_limit_down_bps")
        lim_u = ps.get("bulk_limit_up_bps")

        self._sens_clickable = self._on_select_sensitivity is not None
        sens_raw = str(ps.get("sensitivity", "strict")).strip().lower()
        sens_title = {"balanced": "Balanced", "strict": "Strict", "competitive": "Competitive"}.get(
            sens_raw, sens_raw.title()
        )
        arrow = " ▾" if self._sens_clickable else ""
        self._title_lbl.configure(text="Live Ping & Bufferbloat")
        self._target_pill.configure(
            text=f"{sens_title} · +{threshold:.0f} ms{arrow}",
            cursor="hand2" if self._sens_clickable else "arrow",
        )
        self._target_tip.set_text(
            f"Sensitivity: {sens_title} (brakes at +{threshold:.0f} ms above baseline) — click to change\n"
            f"Servers: {', '.join(str(r) for r in reflectors)} · {probe_lbl} · {eff_ms} ms cadence"
        )
        self._m1_lbl.configure(text="Ping")
        self._m2_lbl.configure(text="Base")
        self._m3_lbl.configure(text="Jitter")

        down_bps = float(snap.get("total_down_bps", 0.0))
        up_bps = float(snap.get("total_up_bps", 0.0))
        self._speed_lbl.configure(
            text=f"↓ {_fmt_live_speed(down_bps)} · ↑ {_fmt_live_speed(up_bps)}",
            fg=TEXT_PRIMARY if max(down_bps, up_bps) >= 64_000.0 else TEXT_DIM,
        )

        ping_color = EMERALD
        if median_rtt is not None and baseline is not None:
            warn_ms, sev_ms = _ping_severity_thresholds(float(baseline), eff_thr)
            val_ms = float(median_rtt)
            if val_ms >= sev_ms:
                ping_color = ROSE
            elif val_ms >= warn_ms or bool(ps.get("braking")):
                ping_color = AMBER

        self._m1_val.configure(
            text=f"{median_rtt:.0f} ms" if median_rtt is not None else "-- ms",
            fg=ping_color,
        )
        self._m2_val.configure(text=f"{baseline:.0f} ms" if baseline is not None else "-- ms")
        self._m3_val.configure(text=f"{jitter:.1f} ms")

        if lim_d is not None or lim_u is not None:
            parts: list[str] = []
            if lim_d is not None:
                parts.append(f"↓{_fmt_bps(lim_d)}")
            if lim_u is not None:
                parts.append(f"↑{_fmt_bps(lim_u)}")
            self._bulk_pill.configure(
                text=f"Braking: {' · '.join(parts)}",
                bg=AMBER_BG,
                fg=AMBER,
                highlightbackground=AMBER_BORDER,
            )
            self._bulk_tip.set_text(
                "Ping Shield is actively throttling background bulk traffic to stabilize ping."
            )
        else:
            self._bulk_pill.configure(
                text="Line Calm · Full Speed",
                bg=BG_WELL,
                fg=TEXT_MUTED,
                highlightbackground=BORDER,
            )
            self._bulk_tip.set_text(
                "Ping is calm — all applications run at full speed right now. "
                "Ping Shield automatically brakes heavy background downloads if latency spikes."
            )

    def _redraw(self, *, dt: float = 0.0) -> None:
        c = self._canvas
        c.delete("all")
        w = max(sx(260), c.winfo_width())
        h = max(sx(74), c.winfo_height())

        snap = self._last_snap
        if snap is None:
            c.create_text(w // 2, h // 2, text="Waiting for telemetry...", fill=TEXT_MUTED, font=FONT_SMALL)
            return

        sleeping = bool(snap.get("sleeping"))
        active_mode = snap.get("active_protection_mode", MODE_PING_SHIELD)

        pad_left = sx(46)
        pad_right = sx(10)
        pad_top = sx(8)
        pad_bottom = sx(8)
        plot_w = max(sx(80), w - pad_left - pad_right)
        plot_h = max(sx(36), h - pad_top - pad_bottom)

        if sleeping:
            c.create_rectangle(pad_left, pad_top, w - pad_right, h - pad_bottom, outline=BORDER, fill=BG_WELL)
            c.create_text(
                w // 2,
                h // 2 - sx(7),
                text="SLEEP MODE — WinDivert & Ping Shield paused",
                fill=AMBER,
                font=FONT_LABEL,
            )
            c.create_text(
                w // 2,
                h // 2 + sx(9),
                text="Zero packet capture overhead until woken or timer expires.",
                fill=TEXT_MUTED,
                font=FONT_SMALL,
            )
            return

        if active_mode == MODE_MOBILE_QUOTA:
            self._draw_bandwidth_chart(c, snap, w, h, pad_left, pad_right, pad_top, pad_bottom, plot_w, plot_h, dt=dt)
            return

        self._draw_ping_chart(c, snap, w, h, pad_left, pad_right, pad_top, pad_bottom, plot_w, plot_h, dt=dt)

    def _draw_live_sonar_dot(self, c: tk.Canvas, x: float, y: float, color: str) -> None:
        """Sağdaki canlı ölçüm ucunda pürüzsüz nefes alan sonar halkası çizer."""
        p = self._anim_phase
        # Dış genişleyen sonar halkası (saydamlaşarak BG_SURFACE'e karışır)
        ease_p = 1.0 - (1.0 - p) ** 2
        r_pulse = sf(4.0 + 7.5 * ease_p)
        pulse_alpha = max(0.0, (1.0 - p) * 0.55)
        if pulse_alpha > 0.04:
            ring_col = _blend_hex(color, BG_SURFACE, pulse_alpha)
            c.create_oval(
                x - r_pulse,
                y - r_pulse,
                x + r_pulse,
                y + r_pulse,
                fill="",
                outline=ring_col,
                width=sf(1.3),
            )
        # Yumuşak sabit iç hale
        r_halo = sf(5.4)
        c.create_oval(
            x - r_halo,
            y - r_halo,
            x + r_halo,
            y + r_halo,
            fill=_blend_hex(color, BG_SURFACE, 0.22),
            outline="",
        )
        # Keskin parlak çekirdek nokta
        r_core = sf(3.2)
        c.create_oval(
            x - r_core,
            y - r_core,
            x + r_core,
            y + r_core,
            fill=color,
            outline=BG_SURFACE,
            width=sf(1.1),
        )

    def _draw_bandwidth_chart(
        self,
        c: tk.Canvas,
        snap: dict[str, Any],
        w: int,
        h: int,
        pad_left: int,
        pad_right: int,
        pad_top: int,
        pad_bottom: int,
        plot_w: int,
        plot_h: int,
        *,
        dt: float = 0.0,
    ) -> None:
        """Mobile Cap modunda sıfır ping maliyetiyle yumuşak canlı İndirme / Yükleme hız grafiği."""
        bw_hist: list[tuple[float, float]] = list(snap.get("bandwidth_history_kbps", []))
        down_vals = [
            float(pair[0])
            for pair in bw_hist
            if isinstance(pair, (tuple, list)) and len(pair) >= 2 and math.isfinite(float(pair[0])) and float(pair[0]) >= 0.0
        ]
        up_vals = [
            float(pair[1])
            for pair in bw_hist
            if isinstance(pair, (tuple, list)) and len(pair) >= 2 and math.isfinite(float(pair[1])) and float(pair[1]) >= 0.0
        ]

        alpha = min(1.0, 1.0 - math.exp(-dt * 11.0)) if dt > 0.0 else 0.35
        target_d = down_vals[-60:]
        target_u = up_vals[-60:]
        self._disp_bw_down = self._ease_series(self._disp_bw_down, target_d, alpha)
        self._disp_bw_up = self._ease_series(self._disp_bw_up, target_u, alpha)

        peak = max(self._disp_bw_down + self._disp_bw_up) if (self._disp_bw_down or self._disp_bw_up) else 20.0
        raw_top = max(30.0, peak * 1.25)
        step = max(10.0, math.ceil(raw_top / 3.0 / 10.0) * 10.0)
        target_ymax = step * 3.0
        if self._disp_bw_ymax is None:
            self._disp_bw_ymax = target_ymax
        else:
            self._disp_bw_ymax += (target_ymax - self._disp_bw_ymax) * min(1.0, alpha * 0.7)
        y_max = max(30.0, self._disp_bw_ymax)

        def _val_to_y(val: float) -> float:
            ratio = max(0.0, min(1.0, val / max(1.0, y_max)))
            return pad_top + plot_h - (ratio * plot_h)

        for idx in range(4):
            tick_val = (y_max / 3.0) * idx
            y = _val_to_y(tick_val)
            c.create_line(pad_left, y, w - pad_right, y, fill=BORDER, width=1)
            c.create_text(
                pad_left - sx(6),
                y,
                anchor="e",
                text=_fmt_kbps_tick(tick_val),
                fill=TEXT_DIM,
                font=FONT_MONO_SM,
            )

        if len(self._disp_bw_down) < 2:
            c.create_text(
                pad_left + plot_w // 2,
                pad_top + plot_h // 2,
                text="Sampling live mobile throughput (0 ping probes)...",
                fill=TEXT_MUTED,
                font=FONT_SMALL,
            )
            return

        y_base = _val_to_y(0.0)
        d_series = _damp_series(self._disp_bw_down)
        u_series = _damp_series(self._disp_bw_up)
        n = len(d_series)

        # İndirme (gök mavisi pürüzsüz alan + eğri)
        d_raw = [(pad_left + (i / max(1, n - 1)) * plot_w, _val_to_y(v)) for i, v in enumerate(d_series)]
        d_smooth = _build_smooth_points(d_raw, float(pad_top), float(pad_top + plot_h), substeps=4)
        d_flat = [coord for pt in d_smooth for coord in pt]

        poly = [pad_left, y_base] + d_flat + [d_smooth[-1][0], y_base]
        c.create_polygon(*poly, fill="#101D29", outline="")
        c.create_line(*d_flat, fill=SKY, width=sf(1.8), capstyle="round", joinstyle="round")

        # Yükleme (ince sakin çizgi)
        if len(u_series) == n:
            u_raw = [(pad_left + (i / max(1, n - 1)) * plot_w, _val_to_y(v)) for i, v in enumerate(u_series)]
            u_smooth = _build_smooth_points(u_raw, float(pad_top), float(pad_top + plot_h), substeps=4)
            u_flat = [coord for pt in u_smooth for coord in pt]
            c.create_line(*u_flat, fill=TEXT_MUTED, width=sf(1.2), dash=(sx(3), sx(2)))

        # Canlı sonar uç nokta
        end_x, end_y = d_smooth[-1]
        self._draw_live_sonar_dot(c, end_x, end_y, SKY)

    def _draw_ping_chart(
        self,
        c: tk.Canvas,
        snap: dict[str, Any],
        w: int,
        h: int,
        pad_left: int,
        pad_right: int,
        pad_top: int,
        pad_bottom: int,
        plot_w: int,
        plot_h: int,
        *,
        dt: float = 0.0,
    ) -> None:
        ps = snap.get("ping_shield", {})
        history: list[float] = [
            float(v)
            for v in ps.get("history_ms", [])
            if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(float(v)) and float(v) >= 0.0
        ]
        visible_history = history[-80:]
        raw_base = ps.get("baseline_rtt_ms")
        baseline = (
            float(raw_base)
            if isinstance(raw_base, (int, float)) and not isinstance(raw_base, bool) and math.isfinite(float(raw_base))
            else None
        )
        raw_jitter = float(ps.get("jitter_ms", 0.0))
        jitter = raw_jitter if math.isfinite(raw_jitter) else 0.0
        raw_thr = float(ps.get("threshold_ms", 15.0))
        threshold = raw_thr if math.isfinite(raw_thr) else 15.0
        raw_eff = ps.get("effective_threshold_ms")
        if isinstance(raw_eff, (int, float)) and not isinstance(raw_eff, bool) and math.isfinite(float(raw_eff)) and float(raw_eff) > 0:
            eff_thr = float(raw_eff)
        else:
            eff_thr = min(threshold * 1.4, max(threshold, jitter * 1.5))
        max_thr_ms = (baseline + eff_thr) if baseline is not None else 60.0

        alpha = min(1.0, 1.0 - math.exp(-dt * 10.5)) if dt > 0.0 else 0.40
        self._disp_ping_vals = self._ease_series(self._disp_ping_vals, visible_history, alpha)

        # Y eksenini yumuşak geçişle ölçekle (sıçrama geldiğinde grafik küt diye atlamaz)
        peak = max(self._disp_ping_vals) if self._disp_ping_vals else 45.0
        raw_top = max(90.0, peak * 1.18, max_thr_ms * 1.30)
        step = max(30.0, math.ceil(raw_top / 3.0 / 10.0) * 10.0)
        target_ymax = step * 3.0
        if self._disp_ping_ymax is None:
            self._disp_ping_ymax = target_ymax
        else:
            self._disp_ping_ymax += (target_ymax - self._disp_ping_ymax) * min(1.0, alpha * 0.65)
        y_max = max(90.0, self._disp_ping_ymax)

        def _val_to_y(val: float) -> float:
            ratio = max(0.0, min(1.0, val / max(1.0, y_max)))
            return pad_top + plot_h - (ratio * plot_h)

        for idx in range(4):
            tick_val = (y_max / 3.0) * idx
            y = _val_to_y(tick_val)
            c.create_line(pad_left, y, w - pad_right, y, fill=BORDER, width=1)
            c.create_text(
                pad_left - sx(6),
                y,
                anchor="e",
                text=f"{int(round(tick_val))}ms",
                fill=TEXT_DIM,
                font=FONT_MONO_SM,
            )

        if len(self._disp_ping_vals) < 2:
            c.create_text(
                pad_left + plot_w // 2,
                pad_top + plot_h // 2,
                text="Measuring baseline RTT...",
                fill=TEXT_MUTED,
                font=FONT_SMALL,
            )
            return

        pts_data = _damp_series(self._disp_ping_vals)
        n = len(pts_data)
        raw_pts = [
            (pad_left + (idx / max(1, n - 1)) * plot_w, _val_to_y(val))
            for idx, val in enumerate(pts_data)
        ]
        smooth_pts = _build_smooth_points(raw_pts, float(pad_top), float(pad_top + plot_h), substeps=4)
        flat_coords: list[float] = [coord for pt in smooth_pts for coord in pt]

        y_base = _val_to_y(0.0)
        poly_coords = [pad_left, y_base] + flat_coords + [smooth_pts[-1][0], y_base]
        c.create_polygon(*poly_coords, fill="#0E1C1A", outline="")

        # Gerçek sıçrama tepelerinin (Trigger üstü) altını sıcak kırmızı-amber tonla vurgula
        if baseline is not None:
            warn_ms, sev_ms = _ping_severity_thresholds(baseline, eff_thr)
            y_thr = _val_to_y(max_thr_ms)
            y_warn = _val_to_y(warn_ms)
            y_sev = _val_to_y(sev_ms)

            # Sakin taban (Base) ince referans kılavuzu
            y_floor = _val_to_y(baseline)
            c.create_line(
                pad_left,
                y_floor,
                w - pad_right,
                y_floor,
                fill="#1D2A29",
                dash=(sx(2), sx(4)),
                width=1,
            )

            # Eşiği gerçekten aşan tepeler için yumuşak dolgu vurgusu
            spike_poly: list[float] = []
            for sx_p, sy_p in smooth_pts:
                if sy_p < y_warn:
                    if not spike_poly:
                        spike_poly.extend((sx_p, y_warn))
                    spike_poly.extend((sx_p, sy_p))
                elif spike_poly:
                    spike_poly.extend((sx_p, y_warn))
                    if len(spike_poly) >= 6:
                        c.create_polygon(*spike_poly, fill="#24161A", outline="")
                    spike_poly = []
            if spike_poly:
                spike_poly.extend((smooth_pts[-1][0], y_warn))
                if len(spike_poly) >= 6:
                    c.create_polygon(*spike_poly, fill="#24161A", outline="")

        lw = sf(1.85)
        c.create_line(*flat_coords, fill=EMERALD, width=lw, capstyle="round", joinstyle="round")

        if baseline is not None:
            warn_ms, sev_ms = _ping_severity_thresholds(baseline, eff_thr)
            y_thr = _val_to_y(max_thr_ms)
            y_warn = _val_to_y(warn_ms)
            y_sev = _val_to_y(sev_ms)

            # Yalnızca eşiği belirgin aşan (warn_ms üstü) parçalar Amber, gerçek lag (sev_ms üstü) Rose olur
            run_col: str | None = None
            run_coords: list[float] = []
            for i in range(len(smooth_pts) - 1):
                x1, y1 = smooth_pts[i]
                x2, y2 = smooth_pts[i + 1]
                seg_col: str | None = None
                if min(y1, y2) < y_warn:
                    seg_col = ROSE if (min(y1, y2) < y_sev) else AMBER
                if seg_col == run_col and seg_col is not None:
                    run_coords.extend((x2, y2))
                else:
                    if run_col is not None and len(run_coords) >= 4:
                        c.create_line(*run_coords, fill=run_col, width=lw, capstyle="round", joinstyle="round")
                    run_col = seg_col
                    run_coords = [x1, y1, x2, y2] if seg_col is not None else []
            if run_col is not None and len(run_coords) >= 4:
                c.create_line(*run_coords, fill=run_col, width=lw, capstyle="round", joinstyle="round")

            c.create_line(
                pad_left,
                y_thr,
                w - pad_right,
                y_thr,
                fill="#7D5C22",
                dash=(sx(4), sx(3)),
                width=sf(1.0),
            )
            lbl_txt = f"Trigger {max_thr_ms:.0f} ms"
            # Etiketi canlı uç noktanın üstüne binmemesi için sol-üste değil sağdan güvenli içeriye al
            lbl_x = w - pad_right - sx(18)
            lbl_y = max(pad_top + sx(8), y_thr - sx(9))
            tid = c.create_text(lbl_x, lbl_y, anchor="e", text=lbl_txt, fill=AMBER, font=FONT_MONO_SM)
            bbox = c.bbox(tid)
            if bbox:
                bg_id = c.create_rectangle(
                    bbox[0] - sx(4),
                    bbox[1] - sx(1),
                    bbox[2] + sx(4),
                    bbox[3] + sx(1),
                    fill=BG_SURFACE,
                    outline="",
                )
                c.tag_lower(bg_id, tid)

        end_x, end_y = smooth_pts[-1]
        dot_col = EMERALD
        if baseline is not None:
            warn_ms, sev_ms = _ping_severity_thresholds(baseline, eff_thr)
            last_v = float(pts_data[-1])
            if last_v >= sev_ms:
                dot_col = ROSE
            elif last_v >= warn_ms or bool(ps.get("braking")):
                dot_col = AMBER
        self._draw_live_sonar_dot(c, end_x, end_y, dot_col)

"""
FlowCap — Canlı Olay Günlüğü Kartı (ui/live_events.py)
======================================================
Tek Sorumluluk Prensibi (SRP) gereği `Live` sekmesindeki sağ alt 3 sekmeli
`Event Log` (`Ping Shield` / `Upload / SNI` / `Disk Write`) kartını yönetir.

Performans ve dayanıklılık iyileştirmeleri:
- Her yeni olay geldiğinde 400 Tk widget'ını yok edip baştan oluşturmak yerine
  sabit satır havuzu (`_EventLogRow`) yerinde güncellenir (sıfır titreme, düşük RAM).
- `100/tab` etiketi gerçekten görüntülenen 100 olay sınırıyla tutarlıdır.
- Satır içi `wraplength` pencere genişlediğinde / daraldığında canlı uyarlanır.
- Toast `after()` zamanlayıcısı üst üste binmeye ve pencere kapanışına karşı iptal edilir.
"""

from __future__ import annotations

import tkinter as tk
from typing import Callable

from config import DOMAIN_ACTION_BLOCK, DOMAIN_ACTION_THROTTLE
from core.app import FlowCapApp
from core.event_log import CAT_DISK, CAT_PING, CAT_UPLOAD, LogEvent
from ui.theme import (
    AMBER,
    BG_ELEVATED,
    BG_SURFACE,
    BG_WELL,
    BORDER,
    CardFrame,
    EMERALD,
    EMERALD_BG,
    EMERALD_BORDER,
    FONT_HEADLINE,
    FONT_LABEL,
    FONT_MONO_SM,
    FONT_SMALL,
    ROSE,
    ROSE_BG,
    ROSE_BORDER,
    SKY,
    ScrollableFrame,
    StitchButton,
    TEXT_DIM,
    TEXT_MUTED,
    TEXT_PRIMARY,
    Tooltip,
    sx,
)

MAX_DISPLAYED_EVENTS = 100


class _EventLogRow:
    """Havuzda yeniden kullanılan tek olay günlüğü satırı."""

    def __init__(
        self,
        parent: tk.Widget,
        *,
        on_quick_rule: Callable[[str, str, str], None],
    ) -> None:
        self._on_quick_rule = on_quick_rule
        self._domain: str = ""
        self._scope: str = "*"
        self._last_sig: tuple | None = None
        self._visible: bool = False

        self.frame = tk.Frame(parent, bg=BG_SURFACE, padx=sx(12), pady=sx(7))
        self._sep = tk.Frame(parent, bg=BORDER, height=1)

        top = tk.Frame(self.frame, bg=BG_SURFACE)
        top.pack(fill="x")

        self._dot_lbl = tk.Label(
            top,
            text="●",
            bg=BG_SURFACE,
            fg=TEXT_DIM,
            font=("Segoe UI", 6),
            anchor="n",
        )
        self._dot_lbl.pack(side="left", anchor="n", padx=(0, sx(5)), pady=(sx(2), 0))

        self._time_lbl = tk.Label(
            top,
            text="",
            bg=BG_SURFACE,
            fg=TEXT_DIM,
            font=FONT_MONO_SM,
            width=8,
            anchor="nw",
        )
        self._time_lbl.pack(side="left", anchor="n")

        self._msg_lbl = tk.Label(
            top,
            text="",
            bg=BG_SURFACE,
            fg=TEXT_PRIMARY,
            font=FONT_SMALL,
            justify="left",
            anchor="w",
            wraplength=sx(235),
        )
        self._msg_lbl.pack(side="left", fill="x", expand=True, padx=(sx(5), 0))

        # İsteğe bağlı alt eylem / durum çubuğu (yalnızca Upload / SNI domain olaylarında görünür)
        self._act_row = tk.Frame(self.frame, bg=BG_SURFACE)

        self._tag_lbl = tk.Label(
            self._act_row,
            text="",
            bg=BG_WELL,
            fg=EMERALD,
            font=("Segoe UI", 7),
            padx=sx(6),
            pady=sx(1),
            highlightthickness=1,
            highlightbackground=EMERALD_BORDER,
        )
        self._tag_tip = Tooltip(self._tag_lbl, "")

        self._btn_limit = StitchButton(
            self._act_row,
            text="Limit Domain",
            command=lambda: self._apply_rule(DOMAIN_ACTION_THROTTLE),
            variant="neutral_amber",
            font=FONT_SMALL,
            padx=7,
            pady=1,
        )
        self._btn_block = StitchButton(
            self._act_row,
            text="Block (RST)",
            command=lambda: self._apply_rule(DOMAIN_ACTION_BLOCK),
            variant="neutral_rose",
            font=FONT_SMALL,
            padx=7,
            pady=1,
        )

    def _apply_rule(self, action: str) -> None:
        if self._domain:
            self._on_quick_rule(self._domain, self._scope, action)

    def set_wraplength(self, wrap_px: int) -> None:
        try:
            self._msg_lbl.configure(wraplength=wrap_px)
        except tk.TclError:
            pass

    def show(self) -> None:
        if not self._visible:
            self.frame.pack(fill="x")
            self._sep.pack(fill="x", padx=sx(10))
            self._visible = True

    def hide(self) -> None:
        if self._visible:
            self.frame.pack_forget()
            self._sep.pack_forget()
            self._visible = False
            self._last_sig = None

    def update_event(self, ev: LogEvent, *, active_tab: str, wrap_px: int) -> None:
        sig = (ev.event_id, active_tab, ev.message, ev.domain, ev.exe)
        if sig == self._last_sig:
            return
        self._last_sig = sig
        self._domain = ev.domain or ""
        self._scope = ev.exe or "*"

        self._time_lbl.configure(text=ev.time_str)
        msg = ev.message
        if msg.startswith("Blacklist"):
            dot_fg, msg_fg = ROSE, ROSE
        elif msg.startswith("Telemetry blocked") or "braked to" in msg or "calibrated" in msg:
            dot_fg, msg_fg = EMERALD, TEXT_PRIMARY
        elif msg.startswith("Mode switched"):
            dot_fg, msg_fg = SKY, TEXT_PRIMARY
        elif msg.startswith("Silent upload") or msg.startswith("High disk"):
            dot_fg, msg_fg = AMBER, TEXT_PRIMARY
        else:
            dot_fg, msg_fg = TEXT_DIM, TEXT_PRIMARY
        self._dot_lbl.configure(fg=dot_fg)
        self._msg_lbl.configure(text=msg, fg=msg_fg, wraplength=wrap_px)

        self._tag_lbl.pack_forget()
        self._btn_limit.pack_forget()
        self._btn_block.pack_forget()
        self._act_row.pack_forget()

        if active_tab == CAT_UPLOAD and ev.domain:
            self._act_row.pack(fill="x", padx=(sx(68), 0), pady=(sx(4), 0))
            if ev.message.startswith("Telemetry blocked"):
                self._tag_lbl.configure(
                    text="Auto-Blocked (SNI)",
                    bg=BG_WELL,
                    fg=EMERALD,
                    highlightbackground=EMERALD_BORDER,
                )
                self._tag_tip.set_text(
                    "Automatically blocked via TLS SNI without affecting shared CDN IPs. Toggle in Settings."
                )
                self._tag_lbl.pack(side="left")
            elif ev.message.startswith("Blacklist blocked"):
                self._tag_lbl.configure(
                    text="Blocked (Rule)",
                    bg=ROSE_BG,
                    fg=ROSE,
                    highlightbackground=ROSE_BORDER,
                )
                self._tag_tip.set_text("Blocked by your saved Domain / IP rule.")
                self._tag_lbl.pack(side="left")
            else:
                self._btn_limit.pack(side="left", padx=(0, sx(6)))
                self._btn_block.pack(side="left")


class EventLogCard(CardFrame):
    """3 sekmeli (`Ping Shield`, `Upload / SNI`, `Disk Write`) canlı olay günlüğü kartı."""

    def __init__(
        self,
        parent: tk.Widget,
        app: FlowCapApp,
        *,
        on_action_applied: Callable[[], None],
    ) -> None:
        super().__init__(parent, bg=BG_SURFACE, border=BORDER)
        self._app = app
        self._on_action_applied = on_action_applied
        self._active_tab: str = CAT_PING
        self._last_sig: tuple[str, tuple[int, ...]] | None = None
        self._pool: list[_EventLogRow] = []
        self._wrap_px: int = sx(245)
        self._toast_job: str | None = None

        self._build_ui()
        self.bind("<Destroy>", self._on_destroy, add="+")

    def _on_destroy(self, event=None) -> None:
        if event is not None and event.widget is not self:
            return
        if self._toast_job is not None:
            try:
                self.after_cancel(self._toast_job)
            except tk.TclError:
                pass
            self._toast_job = None

    def _build_ui(self) -> None:
        hdr = tk.Frame(self, bg=BG_SURFACE)
        hdr.pack(fill="x", padx=sx(14), pady=sx(9))
        tk.Label(hdr, text="Event Log", bg=BG_SURFACE, fg=TEXT_PRIMARY, font=FONT_HEADLINE).pack(side="left")
        clear_btn = StitchButton(
            hdr,
            text="Clear",
            command=self._on_clear_tab,
            variant="subtle",
            font=FONT_SMALL,
            padx=6,
            pady=1,
        )
        clear_btn.pack(side="right")
        Tooltip(clear_btn, "Clear events in the currently selected tab")

        tk.Frame(self, bg=BORDER, height=1).pack(fill="x")
        tab_strip = tk.Frame(self, bg=BG_WELL, padx=sx(10), pady=sx(6))
        tab_strip.pack(fill="x")

        tab_box = tk.Frame(
            tab_strip,
            bg=BG_SURFACE,
            highlightthickness=1,
            highlightbackground=BORDER,
            padx=sx(2),
            pady=sx(2),
        )
        tab_box.pack(fill="x")
        for col in range(3):
            tab_box.grid_columnconfigure(col, weight=1, uniform="logtab")

        self._tab_btns: dict[str, tk.Label] = {}
        for col, (cat, title) in enumerate(
            [(CAT_PING, "Ping Shield"), (CAT_UPLOAD, "Blocks & Uploads"), (CAT_DISK, "Disk Write")]
        ):
            btn = tk.Label(
                tab_box,
                text=title,
                bg=BG_ELEVATED if cat == self._active_tab else BG_SURFACE,
                fg=TEXT_PRIMARY if cat == self._active_tab else TEXT_MUTED,
                font=FONT_LABEL,
                pady=sx(4),
                cursor="hand2",
            )
            btn.grid(row=0, column=col, sticky="ew", padx=1)
            btn.bind("<Button-1>", lambda _e, c=cat: self.switch_tab(c))
            self._tab_btns[cat] = btn

        tk.Frame(self, bg=BORDER, height=1).pack(fill="x")

        self._scroll = ScrollableFrame(self, bg=BG_SURFACE)
        self._scroll.pack(fill="both", expand=True)
        self._scroll.bind_canvas_configure(self._on_canvas_resize)

        self._empty_lbl = tk.Label(
            self._scroll.inner,
            text="",
            bg=BG_SURFACE,
            fg=TEXT_MUTED,
            font=FONT_SMALL,
            wraplength=sx(270),
            justify="center",
            pady=sx(24),
        )

        self._toast_lbl = tk.Label(
            self,
            text="",
            bg=EMERALD_BG,
            fg=EMERALD,
            font=FONT_SMALL,
            padx=sx(10),
            pady=sx(4),
            anchor="w",
        )

    def _on_clear_tab(self) -> None:
        self._app.event_log.clear(category=self._active_tab)
        self.refresh(force=True)

    def _on_canvas_resize(self, event: tk.Event) -> None:
        new_wrap = max(sx(140), int(event.width) - sx(108))
        if abs(new_wrap - self._wrap_px) >= sx(10):
            self._wrap_px = new_wrap
            try:
                self._empty_lbl.configure(wraplength=max(sx(180), int(event.width) - sx(32)))
            except tk.TclError:
                pass
            for row in self._pool:
                row.set_wraplength(new_wrap)

    def switch_tab(self, cat: str) -> None:
        self._active_tab = cat
        for key, btn in self._tab_btns.items():
            if key == cat:
                btn.configure(bg=BG_ELEVATED, fg=TEXT_PRIMARY)
            else:
                btn.configure(bg=BG_SURFACE, fg=TEXT_MUTED)
        self._scroll.reset_scroll()
        self.refresh(force=True)

    def refresh(self, force: bool = False) -> None:
        events = self._app.event_log.recent(self._active_tab, MAX_DISPLAYED_EVENTS)
        sig = (self._active_tab, tuple(e.event_id for e in events))
        if not force and sig == self._last_sig:
            return
        self._last_sig = sig

        if not events:
            for slot in self._pool:
                slot.hide()
            empty_msg = {
                CAT_PING: "Line is calm. Ping Shield events and calibrations appear here.",
                CAT_UPLOAD: "No background upload brakes or blacklist hits yet.",
                CAT_DISK: "No high background disk writes (>5 MB/s) yet.",
            }.get(self._active_tab, "No events yet.")
            self._empty_lbl.configure(text=empty_msg)
            self._empty_lbl.pack(fill="x", padx=sx(12))
            return

        self._empty_lbl.pack_forget()
        while len(self._pool) < len(events):
            self._pool.append(
                _EventLogRow(self._scroll.inner, on_quick_rule=self._quick_domain_rule)
            )

        for idx, ev in enumerate(events):
            slot = self._pool[idx]
            slot.show()
            slot.update_event(ev, active_tab=self._active_tab, wrap_px=self._wrap_px)

        for idx in range(len(events), len(self._pool)):
            self._pool[idx].hide()

    def _quick_domain_rule(self, domain: str, scope: str, action: str) -> None:
        ok = self._app.add_domain_rule(domain, action, exe=scope, wait_resolve=False)
        if ok:
            verb = "Blocked (RST)" if action == DOMAIN_ACTION_BLOCK else "Throttled"
            self._show_toast(f"{verb}: {scope} -> {domain}", is_error=False)
            self._on_action_applied()
        else:
            self._show_toast(f"Could not add rule for {domain}", is_error=True)

    def _show_toast(self, msg: str, *, is_error: bool = False) -> None:
        if self._toast_job is not None:
            try:
                self.after_cancel(self._toast_job)
            except tk.TclError:
                pass
            self._toast_job = None
        self._toast_lbl.configure(
            text=msg,
            bg=ROSE_BG if is_error else EMERALD_BG,
            fg=ROSE if is_error else EMERALD,
        )
        self._toast_lbl.pack(fill="x", padx=sx(10), pady=(0, sx(8)))
        self._toast_job = self.after(3000, self._hide_toast)

    def _hide_toast(self) -> None:
        self._toast_job = None
        try:
            self._toast_lbl.pack_forget()
        except tk.TclError:
            pass

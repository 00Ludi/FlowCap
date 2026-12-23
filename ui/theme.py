"""
FlowCap — Olgun Koyu Tasarım Sistemi ve DPI-Duyarlı Bileşenler (ui/theme.py)
============================================================================
Tek Sorumluluk Prensibi (SRP) gereği tüm renk belirteçleri, Windows DPI
ölçekleme yardımcıları (`init_dpi_scale`, `sx`, `sf`), Tk 9.0 uyumlu koyu tema
ayarları ve yeniden kullanılabilir arayüz parçaları bu modülde toplanmıştır.

Tasarım felsefesi ("Az ve Anlamlı Renk"):
- %90 nötr koyu grafit/arduvaz yüzeyler + yüksek kontrastlı kırık beyaz tipografi.
- Renk (Emerald / Sky / Amber / Rose) YALNIZCA gerçek bir eylem, aktif kısıt,
  aktif engel veya fare üstü (hover) anında görünür; ekranı neon kalabalığına boğmaz.
- Windows %125 / %150 / %175 / 4K ekranlarda `Per-Monitor DPI Aware v2` ile
  birlikte piksel sabitlerini `sx()` üzerinden ölçekleyerek jilet keskinliğinde
  görüntü sağlar.
"""

from __future__ import annotations

from pathlib import Path
import sys
import tkinter as tk
from tkinter import ttk
from typing import Callable

# ---------------------------------------------------------------------------
# DPI Ölçekleme Durumu (96 DPI = 1.0, 144 DPI = 1.5, 168 DPI = 1.75)
# ---------------------------------------------------------------------------
_DPI_SCALE: float = 1.0


def init_dpi_scale(root: tk.Tk) -> float:
    """Tk kök penceresinden geçerli ekran DPI değerini okuyup ölçeği sabitler."""
    global _DPI_SCALE
    try:
        dpi = float(root.winfo_fpixels("1i"))
        _DPI_SCALE = max(1.0, min(2.25, dpi / 96.0))
    except Exception:
        _DPI_SCALE = 1.0
    return _DPI_SCALE


def dpi_scale() -> float:
    """Aktif ekran DPI çarpanını döndürür."""
    return _DPI_SCALE


def sx(px: float) -> int:
    """96 DPI mantıksal piksel değerini aktif ekran DPI'ına ölçekler."""
    if px == 0:
        return 0
    val = int(round(px * _DPI_SCALE))
    return max(1, val) if px > 0 else min(-1, val)


def sf(px: float) -> float:
    """Canvas çizgi kalınlığı / yarıçap gibi ondalıklı boyutları ölçekler."""
    return max(0.5, float(px) * _DPI_SCALE)


# ---------------------------------------------------------------------------
# Olgun Koyu Renk Paleti (Nötr Ağırlıklı + Az ve Anlamlı Semantik Renkler)
# ---------------------------------------------------------------------------
BG_CANVAS = "#0B0E14"       # Ana çalışma alanı zemini
BG_SURFACE = "#12161F"      # Kartlar, sol gezinme çubuğu ve üst başlık
BG_WELL = "#0E1219"         # Gömülü metrik kutuları, arama ve tablo başlıkları
BG_ELEVATED = "#1B212D"     # Seçili sekme ve sakin düğme zemini
BG_HIGHEST = "#242C3B"      # Fare üstü (hover) yüzeyi
BORDER = "#1F2633"          # İnce 1px yapısal kenarlık
BORDER_STRONG = "#2D3646"   # Girdi / düğme kenarlığı

TEXT_PRIMARY = "#E6EDF3"    # Yüksek kontrastlı kırık beyaz metin
TEXT_MUTED = "#8B949E"      # İkincil etiket / ölçüm başlığı
TEXT_DIM = "#5A6473"        # Düşük vurgulu sistem bilgisi

# Semantik vurgular (yalnızca aktif eylem/durumlarda kullanılır)
EMERALD = "#10B981"
EMERALD_BG = "#112420"
EMERALD_BORDER = "#1B463B"

SKY = "#38BDF8"
SKY_BG = "#12212E"
SKY_BORDER = "#1E415B"

AMBER = "#E5A00D"
AMBER_BG = "#251E13"
AMBER_BORDER = "#4C3B1A"

ROSE = "#E5534B"
ROSE_BG = "#26171A"
ROSE_BORDER = "#52252A"

# ---------------------------------------------------------------------------
# Tipografi (Tk puan birimi DPI-aware modda otomatik keskin ölçeklenir)
# ---------------------------------------------------------------------------
FONT_HEADLINE = ("Segoe UI", 10, "bold")
FONT_SUBHEAD = ("Segoe UI", 9, "bold")
FONT_BODY = ("Segoe UI", 9)
FONT_BODY_BOLD = ("Segoe UI", 9, "bold")
FONT_LABEL = ("Segoe UI", 8, "bold")
FONT_SMALL = ("Segoe UI", 8)

FONT_MONO_LG = ("Consolas", 11, "bold")
FONT_MONO_MD = ("Consolas", 10, "bold")
FONT_MONO = ("Consolas", 9)
FONT_MONO_BOLD = ("Consolas", 9, "bold")
FONT_MONO_SM = ("Consolas", 8)


# ---------------------------------------------------------------------------
# Tk 9.0 Uyumlu Koyu Tema Uygulayıcı (`sv_ttk` KULLANILMAZ)
# ---------------------------------------------------------------------------
def apply_stitch_theme(root: tk.Tk) -> None:
    """DPI ölçeğini ölçer ve tüm Tk / ttk bileşenlerine koyu tema uygular."""
    init_dpi_scale(root)
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass

    root.configure(background=BG_CANVAS)

    # Karanlık açılır menüler
    root.option_add("*Menu.background", BG_SURFACE)
    root.option_add("*Menu.foreground", TEXT_PRIMARY)
    root.option_add("*Menu.activeBackground", BG_ELEVATED)
    root.option_add("*Menu.activeForeground", TEXT_PRIMARY)
    root.option_add("*Menu.disabledForeground", TEXT_DIM)
    root.option_add("*Menu.relief", "flat")
    root.option_add("*Menu.borderWidth", 1)

    style.configure(".", background=BG_CANVAS, foreground=TEXT_PRIMARY, font=FONT_BODY)
    style.configure("TFrame", background=BG_CANVAS)
    style.configure("TLabel", background=BG_CANVAS, foreground=TEXT_PRIMARY)

    try:
        style.layout(
            "Stitch.Vertical.TScrollbar",
            [
                (
                    "Vertical.Scrollbar.trough",
                    {
                        "sticky": "ns",
                        "children": [
                            ("Vertical.Scrollbar.thumb", {"expand": "1", "sticky": "nswe"}),
                        ],
                    },
                )
            ],
        )
    except tk.TclError:
        pass
    style.configure(
        "Stitch.Vertical.TScrollbar",
        background=BORDER_STRONG,
        darkcolor=BORDER_STRONG,
        lightcolor=BORDER_STRONG,
        troughcolor=BG_SURFACE,
        bordercolor=BG_SURFACE,
        arrowcolor=BG_SURFACE,
        arrowsize=0,
        width=sx(8),
    )
    style.map(
        "Stitch.Vertical.TScrollbar",
        background=[("active", TEXT_MUTED), ("pressed", EMERALD)],
    )


def _hex_to_colorref(hex_color: str) -> int:
    """`#RRGGBB` rengini Win32 `COLORREF` (`0x00BBGGRR`) tamsayısına çevirir."""
    h = hex_color.lstrip("#")
    r = int(h[0:2], 16)
    g = int(h[2:4], 16)
    b = int(h[4:6], 16)
    return (b << 16) | (g << 8) | r


def apply_dark_titlebar(
    window: tk.Misc,
    *,
    caption_hex: str = BG_SURFACE,
    text_hex: str = TEXT_PRIMARY,
    border_hex: str = BORDER,
) -> bool:
    """
    Windows 10/11 pencere üst başlık çubuğunu (title bar) Win32 DWM API ile
    yerel koyu temaya geçirir; Windows 11'de doğrudan `BG_SURFACE` (`#12161F`)
    rengine boyayarak pencere tepesindeki beyaz şeridi tamamen kaldırır.
    """
    if sys.platform != "win32":
        return False
    try:
        import ctypes

        window.update_idletasks()
        wid = int(window.winfo_id())
        hwnd = ctypes.windll.user32.GetParent(wid) or wid
        if not hwnd:
            return False

        dwm = ctypes.windll.dwmapi
        dark_val = ctypes.c_int(1)
        # Windows 10 2004+ / Windows 11 (20); eski Windows 10 (19) yedeği
        res = dwm.DwmSetWindowAttribute(
            ctypes.c_void_p(hwnd), 20, ctypes.byref(dark_val), ctypes.sizeof(dark_val)
        )
        if res != 0:
            dwm.DwmSetWindowAttribute(
                ctypes.c_void_p(hwnd), 19, ctypes.byref(dark_val), ctypes.sizeof(dark_val)
            )

        # Windows 11 (Build 22000+): başlık çubuğu arka plan, metin ve kenarlık rengi
        for attr, color_hex in ((35, caption_hex), (36, text_hex), (34, border_hex)):
            cref = ctypes.c_uint32(_hex_to_colorref(color_hex))
            dwm.DwmSetWindowAttribute(
                ctypes.c_void_p(hwnd), attr, ctypes.byref(cref), ctypes.sizeof(cref)
            )
        return True
    except Exception:
        return False


def make_dark_menu(parent: tk.Widget) -> tk.Menu:
    """Koyu temaya uyumlu açılır menü üretir."""
    return tk.Menu(
        parent,
        tearoff=False,
        bg=BG_SURFACE,
        fg=TEXT_PRIMARY,
        activebackground=BG_ELEVATED,
        activeforeground=TEXT_PRIMARY,
        disabledforeground=TEXT_DIM,
        bd=1,
        relief="solid",
        font=FONT_BODY,
    )


# ---------------------------------------------------------------------------
# Yeniden Kullanılabilir Mikro Bileşenler
# ---------------------------------------------------------------------------
class Tooltip:
    """
    Fare üzerine gelindiğinde karanlık bilgi balonu gösterir.
    Sınıf düzeyinde tekil (`_active`) takip ile ekranda aynı anda ASLA iki
    bilgi balonunun üst üste binmesine izin vermez; `extra_widgets` ile
    kapsayıcı + alt etiketler tek bir sarsıntısız balonu paylaşır.
    """

    _active: "Tooltip | None" = None

    def __init__(
        self,
        widget: tk.Widget,
        text: str,
        *,
        extra_widgets: tuple[tk.Widget, ...] = (),
    ) -> None:
        self._widget = widget
        self._text = text
        self._tip: tk.Toplevel | None = None
        self._tip_lbl: tk.Label | None = None
        self._hide_job: str | None = None
        self._bind_target(widget)
        for extra in extra_widgets:
            self._bind_target(extra)

    def _bind_target(self, target: tk.Widget) -> None:
        target.bind("<Enter>", self._on_enter, add="+")
        target.bind("<Leave>", self._on_leave, add="+")
        target.bind("<ButtonPress>", self._hide_now, add="+")
        target.bind("<Unmap>", self._hide_now, add="+")
        target.bind("<Destroy>", self._hide_now, add="+")

    def set_text(self, text: str) -> None:
        self._text = text
        if not text:
            self._hide_now()
            return
        if self._tip_lbl is not None:
            try:
                self._tip_lbl.configure(text=text)
            except tk.TclError:
                self._tip_lbl = None

    def _cancel_hide_job(self) -> None:
        if self._hide_job is not None:
            try:
                self._widget.after_cancel(self._hide_job)
            except tk.TclError:
                pass
            self._hide_job = None

    def _on_enter(self, _event=None) -> None:
        self._cancel_hide_job()
        self._show()

    def _on_leave(self, _event=None) -> None:
        self._cancel_hide_job()
        try:
            # Alt etiketler arası geçişte titremeyi önlemek için kısa 40ms gecikme
            self._hide_job = self._widget.after(40, self._hide_now)
        except tk.TclError:
            self._hide_now()

    @classmethod
    def hide_active(cls) -> None:
        active = cls._active
        if active is not None:
            active._hide_now()

    @classmethod
    def hide_if_descendant(cls, container: tk.Widget) -> None:
        """Yalnızca aktif tooltip `container` veya onun alt bileşenine aitse kapatır."""
        active = cls._active
        if active is None:
            return
        cur: tk.Misc | None = active._widget
        while cur is not None:
            if cur is container:
                active._hide_now()
                return
            cur = getattr(cur, "master", None)

    def _show(self, _event=None) -> None:
        if not self._text:
            return
        # Ekranda başka bir Tooltip açıksa önce onu kapat (çift üst üste binme imkânsız!)
        if Tooltip._active is not None and Tooltip._active is not self:
            Tooltip._active._hide_now()
        if self._tip is not None:
            Tooltip._active = self
            return
        tip: tk.Toplevel | None = None
        try:
            anchor_x = self._widget.winfo_rootx() + sx(8)
            anchor_y = self._widget.winfo_rooty() + self._widget.winfo_height() + sx(5)
            tip = tk.Toplevel(self._widget)
            tip.wm_overrideredirect(True)
            tip.configure(background=BORDER_STRONG)
            lbl = tk.Label(
                tip,
                text=self._text,
                justify="left",
                bg=BG_SURFACE,
                fg=TEXT_PRIMARY,
                padx=sx(8),
                pady=sx(4),
                font=FONT_SMALL,
            )
            lbl.pack(padx=1, pady=1)

            # Yeniden girişte (update_idletasks sırasında <Leave>/<Destroy>) yetim pencere kalmasın
            self._tip = tip
            self._tip_lbl = lbl
            Tooltip._active = self

            tip.update_idletasks()
            if self._tip is not tip:
                return

            # Çoklu monitör uyumlu kenar koruması: ikincil ekrandaki balonu ana ekrana zıplatma!
            tw = max(tip.winfo_reqwidth(), 1)
            th = max(tip.winfo_reqheight(), 1)
            sw = max(tip.winfo_screenwidth(), 640)
            sh = max(tip.winfo_screenheight(), 480)
            if 0 <= anchor_x < sw:
                x = min(anchor_x, max(sx(8), sw - tw - sx(8)))
            else:
                top = self._widget.winfo_toplevel()
                right_edge = top.winfo_rootx() + max(top.winfo_width(), tw + sx(16))
                x = min(anchor_x, right_edge - tw - sx(8))
            y = anchor_y
            if 0 <= anchor_y < sh and (y + th + sx(8) > sh):
                y = max(sx(8), self._widget.winfo_rooty() - th - sx(5))
            tip.wm_geometry(f"+{x}+{y}")
        except tk.TclError:
            if tip is not None:
                try:
                    tip.destroy()
                except tk.TclError:
                    pass
            if self._tip is tip:
                self._tip = None
                self._tip_lbl = None
            if Tooltip._active is self:
                Tooltip._active = None

    def _hide_now(self, _event=None) -> None:
        self._cancel_hide_job()
        if self._tip is not None:
            try:
                self._tip.destroy()
            except tk.TclError:
                pass
            self._tip = None
            self._tip_lbl = None
        if Tooltip._active is self:
            Tooltip._active = None

    def _hide(self, _event=None) -> None:
        self._hide_now()


class CardFrame(tk.Frame):
    """1px `#1F2633` kenarlıklı `#12161F` koyu kart."""

    def __init__(
        self,
        parent: tk.Widget,
        *,
        bg: str = BG_SURFACE,
        border: str = BORDER,
        **kwargs,
    ) -> None:
        super().__init__(
            parent,
            bg=bg,
            highlightthickness=1,
            highlightbackground=border,
            highlightcolor=border,
            bd=0,
            **kwargs,
        )


class StitchButton(tk.Label):
    """
    Sakin nötr + hover-semantik düğme bileşeni.
    `neutral_amber` ve `neutral_rose` varyantları dinlenme halinde nötr koyu
    grafit kalır, yalnızca fare üstüne gelince amber/kırmızı vurgusunu açar.
    """

    _VARIANTS: dict[str, tuple[str, str, str, str, str, str]] = {
        # variant: (bg, fg, border, hover_bg, hover_fg, hover_border)
        "primary": (EMERALD, BG_CANVAS, EMERALD, "#16CC90", BG_CANVAS, "#16CC90"),
        "secondary": (BG_ELEVATED, TEXT_PRIMARY, BORDER_STRONG, BG_HIGHEST, TEXT_PRIMARY, TEXT_DIM),
        "subtle": (BG_WELL, TEXT_MUTED, BORDER, BG_ELEVATED, TEXT_PRIMARY, BORDER_STRONG),
        "neutral_amber": (BG_WELL, TEXT_MUTED, BORDER_STRONG, AMBER_BG, AMBER, AMBER_BORDER),
        "neutral_rose": (BG_WELL, TEXT_MUTED, BORDER_STRONG, ROSE_BG, ROSE, ROSE_BORDER),
        "emerald": (EMERALD_BG, EMERALD, EMERALD_BORDER, "#16332D", EMERALD, EMERALD),
        "sky": (SKY_BG, SKY, SKY_BORDER, "#193044", SKY, SKY),
        "amber": (AMBER_BG, AMBER, AMBER_BORDER, "#352A18", AMBER, AMBER),
        "rose": (ROSE_BG, ROSE, ROSE_BORDER, "#381E22", ROSE, ROSE),
    }

    def __init__(
        self,
        parent: tk.Widget,
        text: str,
        command: Callable[[], None] | None = None,
        *,
        variant: str = "secondary",
        font: tuple = FONT_LABEL,
        padx: int = 10,
        pady: int = 4,
        **kwargs,
    ) -> None:
        self._command = command
        self._disabled = False
        self._variant = variant
        self._colors = self._VARIANTS.get(variant, self._VARIANTS["secondary"])
        bg, fg, border, _, _, _ = self._colors

        super().__init__(
            parent,
            text=text,
            bg=bg,
            fg=fg,
            font=font,
            padx=sx(padx),
            pady=sx(pady),
            cursor="hand2",
            highlightthickness=1,
            highlightbackground=border,
            highlightcolor=border,
            bd=0,
            **kwargs,
        )
        self._pressed = False
        self.bind("<Enter>", self._on_enter)
        self.bind("<Leave>", self._on_leave)
        self.bind("<ButtonPress-1>", self._on_press)
        self.bind("<ButtonRelease-1>", self._on_release)

    def set_variant(self, variant: str) -> None:
        self._variant = variant
        self._colors = self._VARIANTS.get(variant, self._VARIANTS["secondary"])
        if not self._disabled:
            bg, fg, border, _, _, _ = self._colors
            self.configure(bg=bg, fg=fg, highlightbackground=border, highlightcolor=border)

    def set_disabled(self, disabled: bool) -> None:
        self._disabled = bool(disabled)
        if self._disabled:
            self.configure(
                bg=BG_WELL,
                fg=TEXT_DIM,
                highlightbackground=BORDER,
                cursor="arrow",
            )
        else:
            self.configure(cursor="hand2")
            self.set_variant(self._variant)

    def _on_enter(self, _e=None) -> None:
        if not self._disabled:
            _, _, _, hbg, hfg, hbd = self._colors
            self.configure(bg=hbg, fg=hfg, highlightbackground=hbd, highlightcolor=hbd)

    def _on_leave(self, _e=None) -> None:
        if not self._disabled:
            bg, fg, border, _, _, _ = self._colors
            self.configure(bg=bg, fg=fg, highlightbackground=border, highlightcolor=border)

    def _on_press(self, _e=None) -> None:
        if not self._disabled:
            self._pressed = True

    def _on_release(self, event=None) -> None:
        was_pressed = self._pressed
        self._pressed = False
        if not was_pressed or self._disabled or self._command is None:
            return
        if event is not None:
            try:
                w = self.winfo_width()
                h = self.winfo_height()
                if w > 1 and h > 1 and not (0 <= event.x <= w and 0 <= event.y <= h):
                    return
            except tk.TclError:
                return
        self._command()

    def _on_click(self, _e=None) -> None:
        if not self._disabled and self._command is not None:
            self._command()


class ToggleSwitch(tk.Frame):
    """DPI-ölçekli hap biçimli açma/kapama anahtarı (`tk.Canvas`)."""

    def __init__(
        self,
        parent: tk.Widget,
        variable: tk.BooleanVar,
        *,
        label: str = "",
        command: Callable[[], None] | None = None,
        bg: str = BG_SURFACE,
        fg: str = TEXT_MUTED,
        font: tuple = FONT_BODY,
    ) -> None:
        super().__init__(parent, bg=bg, cursor="hand2")
        self._var = variable
        self._command = command
        self._sw_w = sx(34)
        self._sw_h = sx(18)

        self._canvas = tk.Canvas(
            self,
            width=self._sw_w,
            height=self._sw_h,
            bg=bg,
            highlightthickness=0,
            bd=0,
            cursor="hand2",
        )
        self._canvas.pack(side="left")

        if label:
            lbl = tk.Label(self, text=label, bg=bg, fg=fg, font=font, cursor="hand2")
            lbl.pack(side="left", padx=(sx(7), 0))
            lbl.bind("<Button-1>", self._toggle)

        self._canvas.bind("<Button-1>", self._toggle)
        self.bind("<Button-1>", self._toggle)
        self._trace_id: str | None = self._var.trace_add("write", lambda *_: self.redraw())
        self.bind("<Destroy>", self._on_destroy, add="+")
        self.redraw()

    def _on_destroy(self, event=None) -> None:
        if event is not None and event.widget is not self:
            return
        if self._trace_id is not None:
            try:
                self._var.trace_remove("write", self._trace_id)
            except Exception:
                pass
            self._trace_id = None

    def _toggle(self, _e=None) -> None:
        self._var.set(not bool(self._var.get()))
        if self._command is not None:
            self._command()

    def redraw(self) -> None:
        c = self._canvas
        try:
            if not c.winfo_exists():
                return
            c.delete("all")
            on = bool(self._var.get())
            track = EMERALD if on else BG_ELEVATED
            outline = EMERALD if on else BORDER_STRONG

            w, h = self._sw_w, self._sw_h
            r = h - 2
            pad = 1
            c.create_oval(pad, pad, pad + r, pad + r, fill=track, outline=outline)
            c.create_oval(w - pad - r, pad, w - pad, pad + r, fill=track, outline=outline)
            c.create_rectangle(pad + r / 2, pad, w - pad - r / 2, pad + r, fill=track, outline="")
            c.create_line(pad + r / 2, pad, w - pad - r / 2, pad, fill=outline)
            c.create_line(pad + r / 2, pad + r, w - pad - r / 2, pad + r, fill=outline)

            margin = max(2, sx(3))
            knob_d = h - margin * 2
            knob_x = (w - margin - knob_d) if on else margin
            knob_fill = BG_CANVAS if on else TEXT_MUTED
            c.create_oval(knob_x, margin, knob_x + knob_d, margin + knob_d, fill=knob_fill, outline="")
        except tk.TclError:
            pass


class ScrollableFrame(tk.Frame):
    """
    Kart içi fare tekerleği destekli hafif kaydırılabilir kapsayıcı.
    Tüm `ScrollableFrame` örnekleri kök pencere başına TEK merkezi `<MouseWheel>`
    dağıtıcısını paylaşır; böylece birden fazla kaydırılabilir kart birbirinin
    tekerlek bağını asla çalmaz veya bozmaz.
    """

    _bound_roots: set[int] = set()

    def __init__(self, parent: tk.Widget, *, bg: str = BG_SURFACE) -> None:
        super().__init__(parent, bg=bg, bd=0, highlightthickness=0)
        self._canvas = tk.Canvas(self, bg=bg, bd=0, highlightthickness=0)
        self._vsb = ttk.Scrollbar(
            self,
            orient="vertical",
            command=self._canvas.yview,
            style="Stitch.Vertical.TScrollbar",
        )
        self._canvas.configure(yscrollcommand=self._vsb.set)

        self.inner = tk.Frame(self._canvas, bg=bg, bd=0, highlightthickness=0)
        self._win_id = self._canvas.create_window((0, 0), window=self.inner, anchor="nw")

        self._canvas.pack(side="left", fill="both", expand=True)
        self._vsb.pack(side="right", fill="y")

        self.inner.bind("<Configure>", self._on_inner_configure)
        self._canvas.bind("<Configure>", self._on_canvas_configure)
        self._ensure_global_wheel()

    def _ensure_global_wheel(self) -> None:
        """
        Tk yorumlayıcısı (`tk.Tk`) başına YALNIZCA BİR KEZ `bind_all("<MouseWheel>")`
        kaydeder; `DashboardWindow` (`Toplevel`) kaç kez kapatılıp açılırsa açılsın
        tekerlek hızı 1x kalır ve Tcl bağlamı sızmaz!
        """
        try:
            interp_root = self.nametowidget(".")
            rid = id(interp_root)
            if rid not in ScrollableFrame._bound_roots:
                ScrollableFrame._bound_roots.add(rid)
                interp_root.bind_all("<MouseWheel>", ScrollableFrame._dispatch_mousewheel, add="+")
                interp_root.bind(
                    "<Destroy>",
                    lambda e, r_id=rid, r_w=interp_root: ScrollableFrame._bound_roots.discard(r_id)
                    if e.widget is r_w
                    else None,
                    add="+",
                )
        except tk.TclError:
            pass

    @staticmethod
    def _dispatch_mousewheel(event: tk.Event) -> None:
        try:
            w = event.widget.winfo_containing(event.x_root, event.y_root)
        except tk.TclError:
            return
        cur = w
        while cur is not None:
            if isinstance(cur, ScrollableFrame):
                cur._on_mousewheel(event)
                return
            cur = getattr(cur, "master", None)

    def bind_canvas_configure(self, callback: Callable[[tk.Event], None]) -> None:
        """İç genişlik değişimlerini dinlemek için güvenli genel API."""
        self._canvas.bind("<Configure>", callback, add="+")

    def _on_inner_configure(self, _e=None) -> None:
        try:
            bbox = self._canvas.bbox("all")
            self._canvas.configure(scrollregion=bbox)
            if bbox is not None and (bbox[3] - bbox[1]) <= max(1, self._canvas.winfo_height()):
                self._canvas.yview_moveto(0.0)
        except tk.TclError:
            pass

    def _on_canvas_configure(self, event: tk.Event) -> None:
        try:
            self._canvas.itemconfigure(self._win_id, width=event.width)
        except tk.TclError:
            pass

    def _on_mousewheel(self, event: tk.Event) -> None:
        try:
            Tooltip.hide_active()
            bbox = self._canvas.bbox("all")
            if bbox is None or (bbox[3] - bbox[1]) <= self._canvas.winfo_height():
                return
            delta = int(getattr(event, "delta", 0))
            if delta == 0:
                return
            # Hassas touchpad küçük adımlarını ve klasik tekerlek 120-birim adımlarını doğal ölçekle
            mag = max(1, int(round(abs(delta) / 60.0)))
            step = -mag if delta > 0 else mag
            self._canvas.yview_scroll(step, "units")
        except tk.TclError:
            pass

    def reset_scroll(self) -> None:
        try:
            self._canvas.yview_moveto(0.0)
        except tk.TclError:
            pass


class PlaceholderEntry(tk.Frame):
    """
    Silik örnek metinli (placeholder) tek satırlık koyu giriş kutusu.
    Odaklanınca kenarlık vurgulanır; `value()` placeholder aktifken `""` döner.
    """

    def __init__(
        self,
        parent: tk.Widget,
        *,
        placeholder: str = "",
        width: int = 24,
        font: tuple = FONT_BODY,
        leading_icon: str = "",
        on_change: Callable[[], None] | None = None,
    ) -> None:
        super().__init__(
            parent,
            bg=BG_WELL,
            highlightthickness=1,
            highlightbackground=BORDER_STRONG,
            highlightcolor=BORDER_STRONG,
            padx=sx(8),
            pady=sx(3),
        )
        self._placeholder = placeholder
        self._has_placeholder = bool(placeholder)
        self._on_change = on_change
        self._suppress_trace = False

        if leading_icon:
            tk.Label(self, text=leading_icon, bg=BG_WELL, fg=TEXT_DIM, font=FONT_BODY).pack(
                side="left", padx=(0, sx(5))
            )

        self._var = tk.StringVar(master=self, value=placeholder)
        self._entry = tk.Entry(
            self,
            textvariable=self._var,
            bg=BG_WELL,
            fg=TEXT_DIM if self._has_placeholder else TEXT_PRIMARY,
            insertbackground=TEXT_PRIMARY,
            relief="flat",
            bd=0,
            width=width,
            font=font,
        )
        self._entry.pack(side="left", fill="x", expand=True)
        self._entry.bind("<FocusIn>", self._on_focus_in)
        self._entry.bind("<FocusOut>", self._on_focus_out)
        self._trace_id: str | None = self._var.trace_add("write", self._on_write)
        self.bind("<Destroy>", self._on_destroy, add="+")

    def _on_destroy(self, event=None) -> None:
        if event is not None and event.widget is not self:
            return
        if self._trace_id is not None:
            try:
                self._var.trace_remove("write", self._trace_id)
            except tk.TclError:
                pass
            self._trace_id = None
        self._on_change = None

    def value(self) -> str:
        if self._has_placeholder:
            return ""
        return self._var.get().strip()

    def query(self) -> str:
        return self.value().lower()

    def set_value(self, text: str) -> None:
        self._suppress_trace = True
        try:
            clean = text.strip()
            if clean:
                self._has_placeholder = False
                self._var.set(clean)
                self._entry.configure(fg=TEXT_PRIMARY)
            else:
                # Kutu odak altındayken temizlenirse yer tutucu metni içine enjekte etme!
                focused = False
                try:
                    focused = self._entry.focus_get() == self._entry
                except Exception:
                    focused = False
                if focused:
                    self._has_placeholder = False
                    self._var.set("")
                    self._entry.configure(fg=TEXT_PRIMARY)
                else:
                    self._has_placeholder = bool(self._placeholder)
                    self._var.set(self._placeholder)
                    self._entry.configure(fg=TEXT_DIM)
        finally:
            self._suppress_trace = False

    def set_enabled(self, enabled: bool) -> None:
        state = "normal" if enabled else "disabled"
        self._entry.configure(
            state=state,
            disabledbackground=BG_WELL,
            disabledforeground=TEXT_DIM,
        )
        self.configure(highlightbackground=BORDER_STRONG if enabled else BORDER)

    def _on_focus_in(self, _e=None) -> None:
        self.configure(highlightbackground=TEXT_MUTED)
        if self._has_placeholder:
            self._suppress_trace = True
            self._has_placeholder = False
            self._var.set("")
            self._entry.configure(fg=TEXT_PRIMARY)
            self._suppress_trace = False

    def _on_focus_out(self, _e=None) -> None:
        self.configure(highlightbackground=BORDER_STRONG)
        if not self._var.get().strip() and self._placeholder:
            self._suppress_trace = True
            self._has_placeholder = True
            self._var.set(self._placeholder)
            self._entry.configure(fg=TEXT_DIM)
            self._suppress_trace = False

    def _on_write(self, *_args) -> None:
        if not self._suppress_trace and not self._has_placeholder and self._on_change is not None:
            self._on_change()


class SearchEntry(PlaceholderEntry):
    """Arama ikonu ile önceden yapılandırılmış `PlaceholderEntry`."""

    def __init__(
        self,
        parent: tk.Widget,
        *,
        placeholder: str = "Search...",
        width: int = 24,
        on_change: Callable[[], None] | None = None,
    ) -> None:
        super().__init__(
            parent,
            placeholder=placeholder,
            width=width,
            font=FONT_BODY,
            leading_icon="⌕",
            on_change=on_change,
        )


def _sample_cubic_bezier(
    p0: tuple[float, float],
    p1: tuple[float, float],
    p2: tuple[float, float],
    p3: tuple[float, float],
    steps: int = 48,
) -> list[tuple[float, float]]:
    """Kübik Bezier eğrisinden `steps + 1` adet yoğun pürüzsüz nokta örnekler."""
    pts: list[tuple[float, float]] = []
    for i in range(steps + 1):
        t = i / steps
        mt = 1.0 - t
        mt2 = mt * mt
        t2 = t * t
        x = (mt2 * mt) * p0[0] + 3.0 * mt2 * t * p1[0] + 3.0 * mt * t2 * p2[0] + (t2 * t) * p3[0]
        y = (mt2 * mt) * p0[1] + 3.0 * mt2 * t * p1[1] + 3.0 * mt * t2 * p2[1] + (t2 * t) * p3[1]
        pts.append((x, y))
    return pts


def build_flowcap_icon_image(
    size: int = 256,
    *,
    accent_rgb: tuple[int, int, int] = (16, 185, 129),
    bg_rgb: tuple[int, int, int] = (18, 23, 28),
    cap_rgb: tuple[int, int, int] = (248, 250, 252),
):
    """
    FlowCap yeni minimalist "Cap + Flow" logosunu 4x süper-örneklemeli Pillow
    `RGBA` görseli olarak üretir (üstte yuvarlak uçlu beyaz tavan çubuğu,
    altta tavan altında yumuşakça dengelenen akış eğrisi).

    Tek kaynak (SRP): Sol menü logosu, Windows `.ico` dosyası ve Sistem Tepsisi
    durum ikonlarının tamamı bu vektörel üreticiyi paylaşır.
    """
    from PIL import Image, ImageDraw

    hi = max(128, int(size) * 4)
    img = Image.new("RGBA", (hi, hi), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    # 1. Koyu yuvarlatılmış kare zemin + ince çerçeve (hem açık hem koyu görev çubuğunda net görünür)
    rad = int(hi * 0.22)
    rim_w = max(2, int(round(hi * 0.018)))
    d.rounded_rectangle(
        (0, 0, hi - 1, hi - 1),
        radius=rad,
        fill=(*bg_rgb, 255),
        outline=(38, 50, 64, 255),
        width=rim_w,
    )

    # 2. Üst beyaz tavan çubuğu ("Cap") — tam yuvarlak uçlu hap
    bar_x0 = hi * 0.16
    bar_x1 = hi * 0.84
    bar_y0 = hi * 0.255
    bar_y1 = hi * 0.355
    bar_rad = (bar_y1 - bar_y0) * 0.5
    d.rounded_rectangle(
        (bar_x0, bar_y0, bar_x1, bar_y1),
        radius=bar_rad,
        fill=(*cap_rgb, 255),
    )

    # 3. Alt akış eğrisi ("Flow") — sabit kalınlıklı kübik Bezier + yuvarlak uçlar
    seg1 = _sample_cubic_bezier((0.185, 0.725), (0.255, 0.70), (0.315, 0.475), (0.405, 0.475), steps=64)
    seg2 = _sample_cubic_bezier((0.405, 0.475), (0.495, 0.475), (0.53, 0.595), (0.625, 0.595), steps=56)
    seg3 = [(0.625 + (0.815 - 0.625) * (i / 24.0), 0.595) for i in range(1, 25)]
    curve = seg1 + seg2[1:] + seg3

    stroke_r = hi * 0.050
    fill_rgba = (*accent_rgb, 255)
    for nx, ny in curve:
        cx = nx * hi
        cy = ny * hi
        d.ellipse((cx - stroke_r, cy - stroke_r, cx + stroke_r, cy + stroke_r), fill=fill_rgba)

    return img.resize((size, size), Image.Resampling.LANCZOS)


def ensure_flowcap_ico(ico_path: Path | None = None, *, force: bool = False) -> Path | None:
    """
    Windows pencere başlığı, görev çubuğu ve Masaüstü/Başlat Menüsü kısayolları
    için çoklu çözünürlüklü (`16..256 px`) `assets/flowcap.ico` üretir.
    """
    if ico_path is not None:
        target = ico_path
    elif getattr(sys, "frozen", False):
        from config import BASE_DIR
        target = BASE_DIR / "assets" / "flowcap.ico"
    else:
        target = Path(__file__).resolve().parent.parent / "assets" / "flowcap.ico"
    try:
        if (not force) and target.exists() and target.stat().st_size > 1024:
            return target
        target.parent.mkdir(parents=True, exist_ok=True)
        base = build_flowcap_icon_image(256)
        base.save(
            target,
            format="ICO",
            sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
        )
        return target
    except Exception:
        return None


def draw_flowcap_logo(canvas: tk.Canvas, size: int = 36) -> None:
    """
    FlowCap Cap+Flow logosunu 4x süper-örneklemeli Pillow ile pürüzsüz
    (anti-aliased) olarak çizer; Pillow ImageTk yoksa temiz Canvas yedeğine düşer.
    """
    canvas.delete("all")
    try:
        from PIL import ImageTk

        final = build_flowcap_icon_image(size)
        photo = ImageTk.PhotoImage(final)
        canvas._logo_photo = photo  # type: ignore[attr-defined]
        canvas.create_image(0, 0, anchor="nw", image=photo)
        return
    except Exception:
        pass

    # Saf Canvas yedeği
    canvas.create_rectangle(0, 0, size, size, fill="#12171c", outline="#263240")
    s = float(size)
    canvas.create_line(
        0.18 * s, 0.305 * s, 0.82 * s, 0.305 * s,
        fill="#f8fafc", width=max(2.0, s * 0.10), capstyle="round",
    )
    canvas.create_line(
        0.19 * s, 0.74 * s, 0.33 * s, 0.54 * s, 0.41 * s, 0.485 * s,
        0.54 * s, 0.595 * s, 0.81 * s, 0.595 * s,
        fill=EMERALD, width=max(2.0, s * 0.10), capstyle="round", smooth=True,
    )


def draw_nav_icon(
    canvas: tk.Canvas,
    kind: str,
    color: str,
    *,
    bg: str = BG_SURFACE,
    size: int = 20,
) -> None:
    """
    Sol gezinme çubuğu (`live`, `rules`, `settings`, `exit`) için Windows sistem
    emojileri yerine DPI-duyarlı, keskin, tek renkli minimalist vektör ikonlar çizer.
    """
    canvas.configure(bg=bg)
    canvas.delete("all")
    s = float(size)
    w = max(1.4, sf(1.6))

    if kind == "live":
        # Canlı nabız / ağ etkinliği eğrisi
        canvas.create_line(
            0.08 * s, 0.56 * s,
            0.27 * s, 0.56 * s,
            0.39 * s, 0.22 * s,
            0.57 * s, 0.78 * s,
            0.70 * s, 0.44 * s,
            0.92 * s, 0.44 * s,
            fill=color,
            width=w,
            capstyle="round",
            joinstyle="round",
        )
    elif kind == "rules":
        # Minimalist kalkan çerçevesi + iç onay işareti
        canvas.create_polygon(
            0.50 * s, 0.11 * s,
            0.84 * s, 0.23 * s,
            0.84 * s, 0.51 * s,
            0.72 * s, 0.74 * s,
            0.50 * s, 0.89 * s,
            0.28 * s, 0.74 * s,
            0.16 * s, 0.51 * s,
            0.16 * s, 0.23 * s,
            fill="",
            outline=color,
            width=w,
            joinstyle="round",
        )
        canvas.create_line(
            0.36 * s, 0.50 * s,
            0.46 * s, 0.61 * s,
            0.66 * s, 0.39 * s,
            fill=color,
            width=w,
            capstyle="round",
            joinstyle="round",
        )
    elif kind == "settings":
        # 3 modern yatay ayar sürgüsü (küçük boyutta dişliden çok daha net)
        r = 0.105 * s
        for ny, nx in ((0.25, 0.35), (0.50, 0.67), (0.75, 0.42)):
            cy = ny * s
            cx = nx * s
            canvas.create_line(0.13 * s, cy, 0.87 * s, cy, fill=color, width=w, capstyle="round")
            canvas.create_oval(
                cx - r, cy - r, cx + r, cy + r,
                fill=bg,
                outline=color,
                width=w,
            )
    elif kind == "exit":
        # Temiz güç / çıkış ikonu
        canvas.create_arc(
            0.18 * s, 0.22 * s, 0.82 * s, 0.86 * s,
            start=128,
            extent=284,
            style="arc",
            outline=color,
            width=w,
        )
        canvas.create_line(
            0.50 * s, 0.12 * s, 0.50 * s, 0.49 * s,
            fill=color,
            width=w,
            capstyle="round",
        )

"""
FlowCap — Gruplu Canlı Alan Adı Keşfi ve Kural Yönetimi (ui/view_rules.py)
==========================================================================
Tek Sorumluluk Prensibi (SRP) gereği `Rules` sekmesinin tüm görünümünü yönetir.

Yenilenen özellikler:
1. **Kök Alan Adı (eTLD+1) Gruplaması:** Varsayılan açık olan `Group by root`
   anahtarı sayesinde `rr1...googlevideo.com` ve `rr3...googlevideo.com` tek
   bir `googlevideo.com (+2 hosts)` satırında toplanır; antivirüs / sistem
   gürültüsü ve paylaşımlı CDN yanlış eşleşmeleri filtrelenir.
2. **Sakin Nötr Renk Disiplini:** Dinlenme halindeki `Limit` ve `Block`
   düğmeleri koyu grafit görünür; yalnızca fare üstüne gelince (hover) veya
   kural gerçekten aktif olduğunda amber / kırmızı renk alır.
3. **İsteğe Bağlı Manuel Ekleme:** En alttaki daraltılabilir çekmecede saklıdır.
"""

from __future__ import annotations

import tkinter as tk
from typing import Any, Callable

from config import (
    DOMAIN_ACTION_BLOCK,
    DOMAIN_ACTION_THROTTLE,
    STATE_AUTO,
    STATE_THROTTLE,
    STATE_VIP,
    SYSTEM_NOISE_PROCESS_NAMES,
)
from core.app import FlowCapApp
from core.domain_info import describe_domain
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
    ROSE,
    ROSE_BG,
    ROSE_BORDER,
    SKY,
    SKY_BG,
    SKY_BORDER,
    ScrollableFrame,
    SearchEntry,
    StitchButton,
    TEXT_DIM,
    TEXT_MUTED,
    TEXT_PRIMARY,
    ToggleSwitch,
    Tooltip,
    sx,
)

MAX_DISCOVERED_ROWS = 56
_DOM_COL_WEIGHTS = (44, 21, 7, 28)


def _match_existing_rule(
    rules: list[dict[str, str]],
    exe: str,
    domain: str,
) -> dict[str, str] | None:
    """
    Verilen `(exe, domain)` çiftini kapsayan aktif bir kural varsa döndürür.
    Tam uygulama + tam alan adı eşleşmesi her zaman global (`*`) veya üst
    kök alan adı kuralından öncelikli seçilir.
    """
    dom_low = domain.strip().lower()
    exe_low = exe.strip().lower() if exe else "*"
    best: dict[str, str] | None = None
    best_rank = -1
    for r in rules:
        r_dom = r["domain"].strip().lower()
        r_exe = r["exe"].strip().lower()
        dom_exact = dom_low == r_dom
        dom_hit = dom_exact or dom_low.endswith("." + r_dom)
        scope_exact = r_exe == exe_low
        scope_hit = scope_exact or r_exe == "*"
        if dom_hit and scope_hit:
            rank = (2 if scope_exact else 0) + (1 if dom_exact else 0)
            if rank > best_rank:
                best = r
                best_rank = rank
    return best


class _DiscoveredDomainRow:
    """Canlı keşfedilen tek bir alan adı / grup satırı (yerinde güncellenir)."""

    def __init__(
        self,
        parent: tk.Widget,
        *,
        on_limit: Callable[[str, str], None],
        on_block: Callable[[str, str], None],
        on_clear: Callable[[str, str], None],
    ) -> None:
        self._on_limit = on_limit
        self._on_block = on_block
        self._on_clear = on_clear
        self._exe: str = "*"
        self._domain: str = ""
        self._rule_action: str = ""
        self._rule_domain: str = ""
        self._rule_exe: str = "*"
        self._rule_is_exact: bool = False
        self._last_sig: tuple | None = None
        self._visible: bool = False

        self.frame = tk.Frame(parent, bg=BG_SURFACE)
        for col_i, weight in enumerate(_DOM_COL_WEIGHTS):
            self.frame.grid_columnconfigure(col_i, weight=weight, uniform="domcol")
        self._sep = tk.Frame(parent, bg=BORDER, height=1)

        # 0. Alan adı + kategori etiketi + insan-dostu 2. satır rol açıklaması
        dom_col = tk.Frame(self.frame, bg=BG_SURFACE)
        dom_col.grid(row=0, column=0, sticky="ew", padx=(sx(12), sx(6)), pady=sx(6))

        dom_top = tk.Frame(dom_col, bg=BG_SURFACE)
        dom_top.pack(fill="x")

        self._dom_lbl = tk.Label(
            dom_top,
            text="",
            bg=BG_SURFACE,
            fg=TEXT_PRIMARY,
            font=FONT_MONO_SM,
            anchor="w",
        )
        self._dom_lbl.pack(side="left")

        self._cat_badge = tk.Label(
            dom_top,
            text="",
            bg=BG_WELL,
            fg=TEXT_MUTED,
            font=("Segoe UI", 7),
            padx=sx(5),
            pady=0,
            highlightthickness=1,
            highlightbackground=BORDER,
        )
        self._cat_badge.pack(side="left", padx=(sx(6), 0))

        self._hosts_badge = tk.Label(
            dom_top,
            text="",
            bg=BG_WELL,
            fg=TEXT_DIM,
            font=("Segoe UI", 7),
            padx=sx(4),
        )

        self._scope_badge = tk.Label(
            dom_top,
            text="",
            bg=SKY_BG,
            fg=SKY,
            font=("Segoe UI", 7),
            padx=sx(4),
            highlightthickness=1,
            highlightbackground=SKY_BORDER,
        )

        self._desc_lbl = tk.Label(
            dom_col,
            text="",
            bg=BG_SURFACE,
            fg=TEXT_DIM,
            font=("Segoe UI", 7),
            anchor="w",
        )
        self._desc_lbl.pack(fill="x", pady=(sx(1), 0))

        # Tüm domain hücresi tek bir ortak Tooltip paylaşır (üst üste binme sıfır)
        self._dom_tip = Tooltip(
            dom_col,
            "",
            extra_widgets=(
                dom_top,
                self._dom_lbl,
                self._cat_badge,
                self._hosts_badge,
                self._scope_badge,
                self._desc_lbl,
            ),
        )

        # 1. Uygulamalar
        self._app_lbl = tk.Label(
            self.frame,
            text="",
            bg=BG_SURFACE,
            fg=TEXT_MUTED,
            font=FONT_BODY,
            anchor="w",
        )
        self._app_lbl.grid(row=0, column=1, sticky="ew", padx=sx(4))
        self._app_tip = Tooltip(self._app_lbl, "")

        # 2. Kaynak (sade metin — neon kutu yok!)
        self._src_lbl = tk.Label(
            self.frame,
            text="SNI",
            bg=BG_SURFACE,
            fg=TEXT_DIM,
            font=FONT_MONO_SM,
            anchor="w",
        )
        self._src_lbl.grid(row=0, column=2, sticky="w", padx=sx(4))

        # 3. İkili Toggle Aksiyonlar (`Limit` <-> `Limited`, `Block` <-> `Blocked`)
        # Clear tuşuna gerek yok: aktif tuşa tekrar basınca kural kalkar, diğer tuşa
        # basınca tek tıkla doğrudan Limited <-> Blocked geçişi yapılır!
        act_wrap = tk.Frame(self.frame, bg=BG_SURFACE)
        act_wrap.grid(row=0, column=3, sticky="e", padx=(sx(4), sx(12)))

        self._btn_limit = StitchButton(
            act_wrap,
            text="Limit",
            command=self._click_limit,
            variant="neutral_amber",
            font=FONT_LABEL,
            padx=8,
            pady=2,
        )
        self._btn_limit.pack(side="left", padx=(0, sx(6)))

        self._btn_block = StitchButton(
            act_wrap,
            text="Block",
            command=self._click_block,
            variant="neutral_rose",
            font=FONT_LABEL,
            padx=8,
            pady=2,
        )
        self._btn_block.pack(side="left")

        self._limit_tip = Tooltip(
            self._btn_limit,
            "Throttle traffic to this domain (including subdomains) at fixed low speed",
        )
        self._block_tip = Tooltip(
            self._btn_block,
            "Block traffic to this domain immediately with 0 ms TCP RST",
        )

    def _click_limit(self) -> None:
        dom, exe = self._domain, self._exe
        if not dom:
            return
        # YALNIZCA geçerli kapsam+alan adıyla birebir eşleşen aktif Limited kuralı kaldır!
        # Miras alınan Global (*) veya üst kök kuralı "This App" modunda sessizce silinmez.
        if self._rule_is_exact and self._rule_action == DOMAIN_ACTION_THROTTLE and self._rule_domain:
            self._on_clear(self._rule_domain, self._rule_exe)
            return
        # Birebir eşleşen Blocked kuralı varsa add_domain_rule tek seferde atomik değiştirir
        self._on_limit(exe, dom)

    def _click_block(self) -> None:
        dom, exe = self._domain, self._exe
        if not dom:
            return
        if self._rule_is_exact and self._rule_action == DOMAIN_ACTION_BLOCK and self._rule_domain:
            self._on_clear(self._rule_domain, self._rule_exe)
            return
        self._on_block(exe, dom)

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
            self._last_sig = None

    def update_row(
        self,
        *,
        domain: str,
        primary_exe: str,
        apps_list: list[str],
        app_display_names: list[str],
        hosts_list: list[str],
        source: str,
        matched_rule: dict[str, str] | None,
        scope_mode: str = "app",
    ) -> None:
        r_act = matched_rule["action"] if matched_rule else ""
        r_dom = matched_rule["domain"] if matched_rule else ""
        r_exe = matched_rule["exe"] if matched_rule else ""

        target_scope = "*" if scope_mode == "all" or not primary_exe or primary_exe == "*" else primary_exe
        is_exact = bool(
            matched_rule is not None
            and r_dom.strip().lower() == domain.strip().lower()
            and r_exe.strip().lower() == target_scope.strip().lower()
        )

        sig = (
            domain,
            primary_exe,
            tuple(apps_list),
            len(hosts_list),
            tuple(hosts_list[:5]),
            source,
            r_act,
            r_dom,
            r_exe,
            scope_mode,
            is_exact,
        )
        if sig == self._last_sig:
            return
        self._last_sig = sig
        self._exe = primary_exe
        self._domain = domain
        self._rule_action = r_act
        self._rule_domain = r_dom
        self._rule_exe = r_exe
        self._rule_is_exact = is_exact

        info = describe_domain(domain, hosts_list)
        cat = info["category"]
        tone = info["tone"]
        summary = info["summary"]
        advice = info["advice"]

        dom_disp = domain if len(domain) <= 26 else (domain[:24] + "..")
        self._dom_lbl.configure(text=dom_disp)

        tone_styles = {
            "amber": (AMBER_BG, AMBER, AMBER_BORDER),
            "rose": (ROSE_BG, ROSE, ROSE_BORDER),
            "emerald": (EMERALD_BG, EMERALD, EMERALD_BORDER),
            "sky": (SKY_BG, SKY, SKY_BORDER),
        }
        c_bg, c_fg, c_bd = tone_styles.get(tone, (BG_WELL, TEXT_MUTED, BORDER))
        self._cat_badge.configure(text=cat, bg=c_bg, fg=c_fg, highlightbackground=c_bd)

        if len(hosts_list) > 1:
            self._hosts_badge.configure(text=f"+{len(hosts_list) - 1}")
            self._hosts_badge.pack(side="left", padx=(sx(4), 0))
        else:
            self._hosts_badge.pack_forget()

        if matched_rule is not None and not is_exact:
            inh_tag = "Global" if r_exe == "*" else "Root"
            self._scope_badge.configure(text=inh_tag)
            self._scope_badge.pack(side="left", padx=(sx(4), 0))
        else:
            self._scope_badge.pack_forget()

        desc_short = summary if len(summary) <= 46 else (summary[:44] + "..")
        self._desc_lbl.configure(text=desc_short)

        tip_lines = [
            f"{domain}  [{cat}]",
            f"What it is: {summary}",
            f"Guidance: {advice}",
        ]
        if matched_rule is not None and not is_exact:
            tip_lines.append(
                f"Inherited rule: {r_act.upper()} on {r_dom} (scope: {r_exe}) — remove from Active Domain Rules on the right."
            )
        if hosts_list:
            shown = ", ".join(hosts_list[:6])
            more = f" (+{len(hosts_list) - 6} more)" if len(hosts_list) > 6 else ""
            tip_lines.append(f"Observed hosts: {shown}{more}")
        self._dom_tip.set_text("\n".join(tip_lines))

        if not apps_list:
            self._app_lbl.configure(text="Any app", fg=TEXT_DIM)
            self._app_tip.set_text("Learned via DNS cache (not yet linked to a specific app)")
        elif len(apps_list) == 1:
            label_a0 = app_display_names[0] if app_display_names else apps_list[0]
            self._app_lbl.configure(text=label_a0 if len(label_a0) <= 20 else label_a0[:18] + "..", fg=TEXT_MUTED)
            self._app_tip.set_text(f"{label_a0} ({apps_list[0]})")
        else:
            label_a0 = app_display_names[0] if app_display_names else apps_list[0]
            short_a0 = label_a0 if len(label_a0) <= 15 else label_a0[:13] + ".."
            self._app_lbl.configure(text=f"{short_a0} +{len(apps_list) - 1}", fg=TEXT_MUTED)
            pairs = [
                f"{app_display_names[i]} ({apps_list[i]})" if i < len(app_display_names) else apps_list[i]
                for i in range(len(apps_list))
            ]
            self._app_tip.set_text("Apps using this domain:\n" + "\n".join(pairs))

        self._src_lbl.configure(text=source, fg=TEXT_MUTED if source == "SNI" else TEXT_DIM)

        if r_act == DOMAIN_ACTION_BLOCK:
            self._btn_limit.configure(text="Limit")
            self._btn_limit.set_variant("neutral_amber")
            self._limit_tip.set_text(
                "Switch directly from Blocked to Limited (fixed low speed)"
                if is_exact
                else f"Add app-specific Limit override for {target_scope} (keeps inherited {r_exe} rule)"
            )

            self._btn_block.configure(text="Blocked")
            self._btn_block.set_variant("rose")
            self._block_tip.set_text(
                "Active block rule — click again to remove"
                if is_exact
                else f"Inherited from {r_exe} ({r_dom}) — click to add app-specific rule, or remove on the right"
            )
        elif r_act == DOMAIN_ACTION_THROTTLE:
            self._btn_limit.configure(text="Limited")
            self._btn_limit.set_variant("amber")
            self._limit_tip.set_text(
                "Active throttle rule — click again to remove"
                if is_exact
                else f"Inherited from {r_exe} ({r_dom}) — click to add app-specific rule, or remove on the right"
            )

            self._btn_block.configure(text="Block")
            self._btn_block.set_variant("neutral_rose")
            self._block_tip.set_text(
                "Switch directly from Limited to Blocked (0 ms TCP RST)"
                if is_exact
                else f"Add app-specific Block override for {target_scope} (keeps inherited {r_exe} rule)"
            )
        else:
            self._btn_limit.configure(text="Limit")
            self._btn_limit.set_variant("neutral_amber")
            self._limit_tip.set_text("Throttle traffic to this domain (including subdomains) at fixed low speed")

            self._btn_block.configure(text="Block")
            self._btn_block.set_variant("neutral_rose")
            self._block_tip.set_text("Block traffic to this domain immediately with 0 ms TCP RST")


class RulesView(tk.Frame):
    """Gruplu canlı keşif ve tek tık kural yönetimi ekranı."""

    def __init__(
        self,
        parent: tk.Widget,
        app: FlowCapApp,
        *,
        on_rules_changed: Callable[[], None],
    ) -> None:
        super().__init__(parent, bg=BG_CANVAS)
        self._app = app
        self._on_rules_changed = on_rules_changed

        self._scope_mode: str = "app"  # Varsayılan This App: yanlışlıkla tüm uygulamaları bozmayı önler
        self._group_var = tk.BooleanVar(master=self, value=True)
        self._manual_open: bool = False
        self._disc_pool: list[_DiscoveredDomainRow] = []
        self._last_saved_sig: tuple | None = None
        self._last_app_rules_sig: tuple | None = None
        self._displayed_disc_keys: list[tuple[str, str]] = []
        self._toast_job: str | None = None

        self._build_layout()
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

    def _build_layout(self) -> None:
        self.grid_rowconfigure(0, weight=0)
        self.grid_rowconfigure(1, weight=1)
        self.grid_columnconfigure(0, weight=62, uniform="rulecol")
        self.grid_columnconfigure(1, weight=38, uniform="rulecol")

        # === ÜST BAŞLIK ŞERİDİ ===
        top_bar = tk.Frame(self, bg=BG_CANVAS)
        top_bar.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, sx(12)))

        title_col = tk.Frame(top_bar, bg=BG_CANVAS)
        title_col.pack(side="left")
        tk.Label(title_col, text="Domain & App Rules", bg=BG_CANVAS, fg=TEXT_PRIMARY, font=FONT_HEADLINE).pack(anchor="w")
        tk.Label(
            title_col,
            text="Live servers your apps contacted via DNS / TLS SNI — hover any row to inspect hosts & safety before limiting or blocking.",
            bg=BG_CANVAS,
            fg=TEXT_MUTED,
            font=FONT_SMALL,
        ).pack(anchor="w", pady=(sx(1), 0))

        # Sağ: Varsayılan kapsam seçici (`This App` | `All Apps`)
        scope_wrap = tk.Frame(top_bar, bg=BG_CANVAS)
        scope_wrap.pack(side="right", anchor="center")
        tk.Label(scope_wrap, text="Rule Scope:", bg=BG_CANVAS, fg=TEXT_MUTED, font=FONT_SMALL).pack(
            side="left", padx=(0, sx(6))
        )

        seg = tk.Frame(
            scope_wrap,
            bg=BG_SURFACE,
            highlightthickness=1,
            highlightbackground=BORDER,
            padx=sx(2),
            pady=sx(2),
        )
        seg.pack(side="left")
        self._scope_btns: dict[str, tk.Label] = {}
        scope_defs = (
            ("app", "This App", "Safer: rule applies ONLY to the app shown on that row"),
            ("all", "All Apps (*)", "Global: rule blocks or limits this domain for every app on the PC"),
        )
        for key, label, tip_txt in scope_defs:
            b = tk.Label(
                seg,
                text=label,
                bg=BG_ELEVATED if key == self._scope_mode else BG_SURFACE,
                fg=TEXT_PRIMARY if key == self._scope_mode else TEXT_MUTED,
                font=FONT_LABEL,
                padx=sx(9),
                pady=sx(3),
                cursor="hand2",
            )
            b.pack(side="left", padx=1)
            b.bind("<Button-1>", lambda _e, k=key: self._set_scope_mode(k))
            Tooltip(b, tip_txt)
            self._scope_btns[key] = b

        # === SOL KART: Discovered Domains ===
        self._build_discovered_card()

        # === SAĞ KOLON ===
        right_col = tk.Frame(self, bg=BG_CANVAS)
        right_col.grid(row=1, column=1, sticky="nsew")
        right_col.grid_rowconfigure(0, weight=58)
        right_col.grid_rowconfigure(1, weight=42)
        right_col.grid_columnconfigure(0, weight=1)

        self._build_saved_domain_rules_card(right_col)
        self._build_manual_app_rules_card(right_col)

    def _build_discovered_card(self) -> None:
        card = CardFrame(self)
        card.grid(row=1, column=0, sticky="nsew", padx=(0, sx(12)))

        hdr = tk.Frame(card, bg=BG_SURFACE)
        hdr.pack(fill="x", padx=sx(14), pady=(sx(10), sx(8)))

        left_h = tk.Frame(hdr, bg=BG_SURFACE)
        left_h.pack(side="left")
        tk.Label(left_h, text="Discovered Domains", bg=BG_SURFACE, fg=TEXT_PRIMARY, font=FONT_HEADLINE).pack(side="left")
        self._disc_count_pill = tk.Label(
            left_h,
            text="0 live",
            bg=BG_WELL,
            fg=TEXT_MUTED,
            font=FONT_MONO_SM,
            padx=sx(6),
            pady=sx(1),
            highlightthickness=1,
            highlightbackground=BORDER,
        )
        self._disc_count_pill.pack(side="left", padx=(sx(8), 0))

        self._disc_freeze_badge = tk.Label(
            left_h,
            text="Order paused",
            bg=BG_WELL,
            fg=TEXT_DIM,
            font=FONT_SMALL,
            padx=sx(6),
            pady=sx(1),
            highlightthickness=1,
            highlightbackground=BORDER,
        )
        Tooltip(self._disc_freeze_badge, "List order pauses while your mouse is over the table so clicks never miss.")

        # Araç çubuğu (Arama + Kök Gruplama anahtarı + Yenile)
        bar = tk.Frame(card, bg=BG_SURFACE)
        bar.pack(fill="x", padx=sx(14), pady=(0, sx(8)))

        self._search_box = SearchEntry(
            bar,
            placeholder="Filter app, domain or category...",
            width=26,
            on_change=self._on_filter_or_group_changed,
        )
        self._search_box.pack(side="left")

        right_bar = tk.Frame(bar, bg=BG_SURFACE)
        right_bar.pack(side="right")

        ToggleSwitch(
            right_bar,
            self._group_var,
            label="Group by root",
            command=self._on_filter_or_group_changed,
            bg=BG_SURFACE,
            fg=TEXT_MUTED,
            font=FONT_SMALL,
        ).pack(side="left", padx=(0, sx(10)))

        StitchButton(
            right_bar,
            text="Refresh",
            command=self.refresh,
            variant="subtle",
            font=FONT_LABEL,
            padx=8,
            pady=2,
        ).pack(side="left")

        # Sütun başlıkları
        tk.Frame(card, bg=BORDER, height=1).pack(fill="x")
        col_hdr = tk.Frame(card, bg=BG_WELL)
        col_hdr.pack(fill="x")
        for col_i, weight in enumerate(_DOM_COL_WEIGHTS):
            col_hdr.grid_columnconfigure(col_i, weight=weight, uniform="domcol")

        for idx, text, anchor, pad in (
            (0, "Domain (Live DNS / SNI)", "w", (sx(12), sx(6))),
            (1, "Apps", "w", sx(4)),
            (2, "Via", "w", sx(4)),
            (3, "Action", "e", (sx(4), sx(16))),
        ):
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

        self._disc_scroll = ScrollableFrame(card, bg=BG_SURFACE)
        self._disc_scroll.pack(fill="both", expand=True)

        self._disc_empty_lbl = tk.Label(
            self._disc_scroll.inner,
            text="Browse websites or open apps to automatically discover domains via DNS & TLS SNI.",
            bg=BG_SURFACE,
            fg=TEXT_MUTED,
            font=FONT_BODY,
            wraplength=sx(420),
            justify="center",
            pady=sx(30),
        )

        self._toast_lbl = tk.Label(
            card,
            text="",
            bg=EMERALD_BG,
            fg=EMERALD,
            font=FONT_SMALL,
            padx=sx(12),
            pady=sx(4),
            anchor="w",
        )

    def _build_saved_domain_rules_card(self, parent: tk.Widget) -> None:
        card = CardFrame(parent)
        card.grid(row=0, column=0, sticky="nsew", pady=(0, sx(12)))

        hdr = tk.Frame(card, bg=BG_SURFACE)
        hdr.pack(fill="x", padx=sx(14), pady=sx(9))
        tk.Label(hdr, text="Active Domain Rules", bg=BG_SURFACE, fg=TEXT_PRIMARY, font=FONT_HEADLINE).pack(side="left")
        self._saved_count_pill = tk.Label(
            hdr,
            text="0 active",
            bg=BG_WELL,
            fg=TEXT_MUTED,
            font=FONT_MONO_SM,
            padx=sx(6),
            pady=sx(1),
            highlightthickness=1,
            highlightbackground=BORDER,
        )
        self._saved_count_pill.pack(side="right")

        tk.Frame(card, bg=BORDER, height=1).pack(fill="x")
        self._saved_scroll = ScrollableFrame(card, bg=BG_SURFACE)
        self._saved_scroll.pack(fill="both", expand=True)

        # İsteğe bağlı manuel ekleme çekmecesi
        tk.Frame(card, bg=BORDER, height=1).pack(fill="x")
        manual_bar = tk.Frame(card, bg=BG_WELL, padx=sx(12), pady=sx(6))
        manual_bar.pack(fill="x")

        self._manual_toggle_lbl = tk.Label(
            manual_bar,
            text="+ Add custom domain / IP manually",
            bg=BG_WELL,
            fg=TEXT_MUTED,
            font=FONT_SMALL,
            cursor="hand2",
            anchor="w",
        )
        self._manual_toggle_lbl.pack(fill="x")
        self._manual_toggle_lbl.bind("<Button-1>", lambda _e: self._toggle_manual_drawer())

        self._manual_drawer = tk.Frame(card, bg=BG_WELL, padx=sx(12), pady=sx(8))
        self._m_dom_var = tk.StringVar(master=self)
        self._m_exe_var = tk.StringVar(master=self, value="*")
        self._m_act_var = tk.StringVar(master=self, value=DOMAIN_ACTION_BLOCK)

        r1 = tk.Frame(self._manual_drawer, bg=BG_WELL)
        r1.pack(fill="x", pady=(0, sx(6)))
        tk.Label(r1, text="Domain/IP:", bg=BG_WELL, fg=TEXT_MUTED, font=FONT_SMALL).pack(side="left", padx=(0, sx(6)))
        dom_entry = tk.Entry(
            r1,
            textvariable=self._m_dom_var,
            bg=BG_SURFACE,
            fg=TEXT_PRIMARY,
            insertbackground=TEXT_PRIMARY,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER_STRONG,
            font=FONT_MONO_SM,
        )
        dom_entry.pack(side="left", fill="x", expand=True)
        dom_entry.bind("<Return>", lambda _e: self._on_manual_add())

        r2 = tk.Frame(self._manual_drawer, bg=BG_WELL)
        r2.pack(fill="x")
        tk.Label(r2, text="App:", bg=BG_WELL, fg=TEXT_MUTED, font=FONT_SMALL).pack(side="left", padx=(0, sx(4)))
        exe_entry = tk.Entry(
            r2,
            textvariable=self._m_exe_var,
            bg=BG_SURFACE,
            fg=TEXT_PRIMARY,
            insertbackground=TEXT_PRIMARY,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER_STRONG,
            width=12,
            font=FONT_MONO_SM,
        )
        exe_entry.pack(side="left", padx=(0, sx(8)))
        exe_entry.bind("<Return>", lambda _e: self._on_manual_add())

        self._m_act_btns: dict[str, tk.Label] = {}
        act_seg = tk.Frame(r2, bg=BG_SURFACE, highlightthickness=1, highlightbackground=BORDER, padx=1, pady=1)
        act_seg.pack(side="left", padx=(0, sx(8)))
        for act_k, act_t in ((DOMAIN_ACTION_THROTTLE, "Limit"), (DOMAIN_ACTION_BLOCK, "Block")):
            ab = tk.Label(
                act_seg,
                text=act_t,
                bg=ROSE_BG if act_k == self._m_act_var.get() else BG_SURFACE,
                fg=ROSE if act_k == self._m_act_var.get() else TEXT_MUTED,
                font=FONT_LABEL,
                padx=sx(7),
                pady=sx(2),
                cursor="hand2",
            )
            ab.pack(side="left")
            ab.bind("<Button-1>", lambda _e, a=act_k: self._set_manual_action(a))
            self._m_act_btns[act_k] = ab

        StitchButton(
            r2,
            text="Add",
            command=self._on_manual_add,
            variant="primary",
            font=FONT_LABEL,
            padx=10,
            pady=2,
        ).pack(side="right")

    def _build_manual_app_rules_card(self, parent: tk.Widget) -> None:
        card = CardFrame(parent)
        card.grid(row=1, column=0, sticky="nsew")

        hdr = tk.Frame(card, bg=BG_SURFACE)
        hdr.pack(fill="x", padx=sx(14), pady=sx(9))
        tk.Label(hdr, text="Manual App Overrides", bg=BG_SURFACE, fg=TEXT_PRIMARY, font=FONT_HEADLINE).pack(side="left")
        self._app_rules_pill = tk.Label(
            hdr,
            text="0 pinned",
            bg=BG_WELL,
            fg=TEXT_MUTED,
            font=FONT_MONO_SM,
            padx=sx(6),
            pady=sx(1),
            highlightthickness=1,
            highlightbackground=BORDER,
        )
        self._app_rules_pill.pack(side="right")

        tk.Frame(card, bg=BORDER, height=1).pack(fill="x")
        self._app_rules_scroll = ScrollableFrame(card, bg=BG_SURFACE)
        self._app_rules_scroll.pack(fill="both", expand=True)

    # ------------------------------------------------------------------
    # Yenileme
    # ------------------------------------------------------------------
    def refresh(self, _snap: dict[str, Any] | None = None) -> None:
        saved_rules = self._app.get_domain_rules()
        self._refresh_discovered(saved_rules)
        self._refresh_saved_domain_rules(saved_rules)
        self._refresh_manual_app_rules()

    def _on_filter_or_group_changed(self) -> None:
        self._displayed_disc_keys.clear()
        self._disc_scroll.reset_scroll()
        self.refresh()

    def _is_pointer_over_discovered(self) -> bool:
        try:
            px, py = self.winfo_pointerxy()
            hit = self.winfo_containing(px, py)
            cur = hit
            while cur is not None:
                if cur is self._disc_scroll:
                    return True
                cur = getattr(cur, "master", None)
        except tk.TclError:
            pass
        return False

    def _refresh_discovered(self, saved_rules: list[dict[str, str]]) -> None:
        query = self._search_box.query()
        grouped = bool(self._group_var.get())

        normalized: list[dict[str, Any]] = []
        if grouped:
            for grp in self._app.observed_domain_groups(limit=100, include_system=False):
                root = grp["root_domain"]
                apps = grp["apps"]
                hosts = grp["hosts"]
                app_names = [self._app.app_info.resolve(exe)["display_name"] for exe in apps]
                if query:
                    cat = describe_domain(root, hosts)["category"].lower()
                    hit = (
                        query in root.lower()
                        or query in cat
                        or any(query in a.lower() for a in apps)
                        or any(query in n.lower() for n in app_names)
                        or any(query in h.lower() for h in hosts)
                    )
                    if not hit:
                        continue
                normalized.append(
                    {
                        "domain": root,
                        "primary_exe": grp["primary_exe"],
                        "apps": apps,
                        "app_names": app_names,
                        "hosts": hosts,
                        "source": grp["source"],
                    }
                )
        else:
            for item in self._app.observed_domains(limit=120):
                dom = item["domain"]
                exe = item["exe"]
                if exe != "*" and exe.lower() in SYSTEM_NOISE_PROCESS_NAMES:
                    continue
                apps = [] if exe == "*" else [exe]
                app_names = [self._app.app_info.resolve(e)["display_name"] for e in apps]
                if query:
                    cat = describe_domain(dom, [dom])["category"].lower()
                    hit = (
                        query in dom.lower()
                        or query in exe.lower()
                        or query in cat
                        or any(query in n.lower() for n in app_names)
                    )
                    if not hit:
                        continue
                normalized.append(
                    {
                        "domain": dom,
                        "primary_exe": exe,
                        "apps": apps,
                        "app_names": app_names,
                        "hosts": [dom],
                        "source": item["source"],
                    }
                )

        self._disc_count_pill.configure(text=f"{len(normalized)} live")

        # Fare keşif tablosunun üstündeyken satır sırasını dondur (yanlış tıklamayı önler)
        if self._is_pointer_over_discovered() and self._displayed_disc_keys and normalized:
            by_key = {(r["domain"], r["primary_exe"]): r for r in normalized}
            ordered = [by_key[k] for k in self._displayed_disc_keys if k in by_key]
            seen = {(r["domain"], r["primary_exe"]) for r in ordered}
            for r in normalized:
                k = (r["domain"], r["primary_exe"])
                if k not in seen:
                    ordered.append(r)
            visible = ordered[:MAX_DISCOVERED_ROWS]
            self._disc_freeze_badge.pack(side="left", padx=(sx(6), 0))
        else:
            visible = normalized[:MAX_DISCOVERED_ROWS]
            self._disc_freeze_badge.pack_forget()

        self._displayed_disc_keys = [(r["domain"], r["primary_exe"]) for r in visible]

        if not visible:
            for slot in self._disc_pool:
                slot.hide()
            self._disc_empty_lbl.pack(fill="x", padx=sx(16))
            return

        self._disc_empty_lbl.pack_forget()
        while len(self._disc_pool) < len(visible):
            self._disc_pool.append(
                _DiscoveredDomainRow(
                    self._disc_scroll.inner,
                    on_limit=lambda e, d: self._apply_quick_rule(e, d, DOMAIN_ACTION_THROTTLE),
                    on_block=lambda e, d: self._apply_quick_rule(e, d, DOMAIN_ACTION_BLOCK),
                    on_clear=self._remove_domain_rule,
                )
            )

        for idx, row_data in enumerate(visible):
            lookup_exe = "*" if self._scope_mode == "all" else row_data["primary_exe"]
            matched = _match_existing_rule(saved_rules, lookup_exe, row_data["domain"])
            slot = self._disc_pool[idx]
            slot.show()
            slot.update_row(
                domain=row_data["domain"],
                primary_exe=row_data["primary_exe"],
                apps_list=row_data["apps"],
                app_display_names=row_data["app_names"],
                hosts_list=row_data["hosts"],
                source=row_data["source"],
                matched_rule=matched,
                scope_mode=self._scope_mode,
            )

        for idx in range(len(visible), len(self._disc_pool)):
            self._disc_pool[idx].hide()

    def _refresh_saved_domain_rules(self, rules: list[dict[str, str]]) -> None:
        sig = tuple((r["domain"], r["exe"], r["action"]) for r in rules)
        self._saved_count_pill.configure(text=f"{len(rules)} active")
        if sig == self._last_saved_sig:
            return
        self._last_saved_sig = sig

        inner = self._saved_scroll.inner
        for child in inner.winfo_children():
            child.destroy()

        if not rules:
            tk.Label(
                inner,
                text="No domain or IP rules yet.\nClick Limit or Block on any discovered domain on the left.",
                bg=BG_SURFACE,
                fg=TEXT_MUTED,
                font=FONT_SMALL,
                justify="center",
                wraplength=sx(280),
                pady=sx(22),
            ).pack(fill="x", padx=sx(12))
            return

        for r in rules:
            dom = r["domain"]
            exe = r["exe"]
            act = r["action"]

            row = tk.Frame(inner, bg=BG_SURFACE, padx=sx(12), pady=sx(7))
            row.pack(fill="x")

            # Sağ düğmeleri ÖNCE paketle ki uzun alan adları '✕' butonunu asla kırpmasın
            right = tk.Frame(row, bg=BG_SURFACE)
            right.pack(side="right", padx=(sx(6), 0))

            if act == DOMAIN_ACTION_BLOCK:
                pill_bg, pill_fg, pill_bd, pill_t = ROSE_BG, ROSE, ROSE_BORDER, "Block · RST"
            else:
                pill_bg, pill_fg, pill_bd, pill_t = AMBER_BG, AMBER, AMBER_BORDER, "Throttle"

            tk.Label(
                right,
                text=pill_t,
                bg=pill_bg,
                fg=pill_fg,
                font=FONT_LABEL,
                padx=sx(6),
                pady=sx(1),
                highlightthickness=1,
                highlightbackground=pill_bd,
            ).pack(side="left", padx=(0, sx(6)))

            StitchButton(
                right,
                text="✕",
                command=lambda d=dom, e=exe: self._remove_domain_rule(d, e),
                variant="subtle",
                font=FONT_LABEL,
                padx=6,
                pady=1,
            ).pack(side="left")

            left = tk.Frame(row, bg=BG_SURFACE)
            left.pack(side="left", fill="x", expand=True)
            dom_short = dom if len(dom) <= 28 else (dom[:26] + "..")
            dom_lbl = tk.Label(left, text=dom_short, bg=BG_SURFACE, fg=TEXT_PRIMARY, font=FONT_MONO_SM, anchor="w")
            dom_lbl.pack(anchor="w")
            if dom_short != dom:
                Tooltip(dom_lbl, dom)
            scope_txt = "All apps (*)" if exe == "*" else f"App: {exe}"
            tk.Label(left, text=scope_txt, bg=BG_SURFACE, fg=TEXT_DIM, font=FONT_SMALL, anchor="w").pack(anchor="w")

            tk.Frame(inner, bg=BORDER, height=1).pack(fill="x", padx=sx(10))

    def _refresh_manual_app_rules(self) -> None:
        app_rules = [r for r in self._app.get_manual_app_rules() if r["state"] != STATE_AUTO]
        sig = tuple((r["exe"], r["state"]) for r in app_rules)
        self._app_rules_pill.configure(text=f"{len(app_rules)} pinned")
        if sig == self._last_app_rules_sig:
            return
        self._last_app_rules_sig = sig

        inner = self._app_rules_scroll.inner
        for child in inner.winfo_children():
            child.destroy()

        if not app_rules:
            tk.Label(
                inner,
                text="All apps are currently managed autonomously (Auto).",
                bg=BG_SURFACE,
                fg=TEXT_MUTED,
                font=FONT_SMALL,
                wraplength=sx(280),
                justify="center",
                pady=sx(20),
            ).pack(fill="x", padx=sx(12))
            return

        for r in app_rules:
            exe = r["exe"]
            st = r["state"]
            row = tk.Frame(inner, bg=BG_SURFACE, padx=sx(12), pady=sx(6))
            row.pack(fill="x")

            # Sağ düğmeleri ÖNCE paketle ki uzun .exe adları Auto butonunu kırpmasın
            right = tk.Frame(row, bg=BG_SURFACE)
            right.pack(side="right", padx=(sx(6), 0))

            if st == STATE_VIP:
                pbg, pfg, pbd, pt = EMERALD_BG, EMERALD, EMERALD_BORDER, "VIP"
            elif st == STATE_THROTTLE:
                pbg, pfg, pbd, pt = AMBER_BG, AMBER, AMBER_BORDER, "Limit"
            else:
                pbg, pfg, pbd, pt = ROSE_BG, ROSE, ROSE_BORDER, "Mute"

            tk.Label(
                right,
                text=pt,
                bg=pbg,
                fg=pfg,
                font=FONT_LABEL,
                padx=sx(7),
                pady=sx(1),
                highlightthickness=1,
                highlightbackground=pbd,
            ).pack(side="left", padx=(0, sx(6)))

            StitchButton(
                right,
                text="Auto",
                command=lambda e=exe: self._reset_app_to_auto(e),
                variant="subtle",
                font=FONT_LABEL,
                padx=7,
                pady=1,
            ).pack(side="left")

            exe_short = exe if len(exe) <= 26 else (exe[:24] + "..")
            exe_lbl = tk.Label(row, text=exe_short, bg=BG_SURFACE, fg=TEXT_PRIMARY, font=FONT_BODY_BOLD, anchor="w")
            exe_lbl.pack(side="left", fill="x", expand=True)
            if exe_short != exe:
                Tooltip(exe_lbl, exe)

            tk.Frame(inner, bg=BORDER, height=1).pack(fill="x", padx=sx(10))

    # ------------------------------------------------------------------
    # Etkileşim İşleyicileri
    # ------------------------------------------------------------------
    def _set_scope_mode(self, mode: str) -> None:
        self._scope_mode = mode
        for key, btn in self._scope_btns.items():
            if key == mode:
                btn.configure(bg=BG_ELEVATED, fg=TEXT_PRIMARY)
            else:
                btn.configure(bg=BG_SURFACE, fg=TEXT_MUTED)
        self.refresh()

    def _apply_quick_rule(self, exe: str, domain: str, action: str) -> None:
        scope = "*" if self._scope_mode == "all" or not exe or exe == "*" else exe
        ok = self._app.add_domain_rule(domain, action, exe=scope, wait_resolve=False)
        if ok:
            verb = "Blocked (TCP RST)" if action == DOMAIN_ACTION_BLOCK else "Throttled"
            self._show_toast(f"{verb}: {scope} -> {domain}", is_error=False)
            self._last_saved_sig = None
            self.refresh()
            self._on_rules_changed()
        else:
            self._show_toast(f"Rule rejected for {scope} -> {domain}", is_error=True)

    def _remove_domain_rule(self, domain: str, exe: str) -> None:
        self._app.remove_domain_rule(domain, exe=exe)
        self._show_toast(f"Removed rule: {exe} -> {domain}", is_error=False)
        self._last_saved_sig = None
        self.refresh()
        self._on_rules_changed()

    def _reset_app_to_auto(self, exe: str) -> None:
        self._app.set_app_state(exe, STATE_AUTO)
        self._last_app_rules_sig = None
        self.refresh()
        self._on_rules_changed()

    def _toggle_manual_drawer(self) -> None:
        self._manual_open = not self._manual_open
        if self._manual_open:
            self._manual_toggle_lbl.configure(text="▾ Hide manual domain / IP entry", fg=TEXT_PRIMARY)
            self._manual_drawer.pack(fill="x")
        else:
            self._manual_toggle_lbl.configure(text="+ Add custom domain / IP manually", fg=TEXT_MUTED)
            self._manual_drawer.pack_forget()

    def _set_manual_action(self, act: str) -> None:
        self._m_act_var.set(act)
        for k, btn in self._m_act_btns.items():
            if k == act:
                if act == DOMAIN_ACTION_BLOCK:
                    btn.configure(bg=ROSE_BG, fg=ROSE)
                else:
                    btn.configure(bg=AMBER_BG, fg=AMBER)
            else:
                btn.configure(bg=BG_SURFACE, fg=TEXT_MUTED)

    def _on_manual_add(self) -> None:
        dom = self._m_dom_var.get().strip()
        exe = self._m_exe_var.get().strip().lower() or "*"
        if exe != "*" and "." not in exe and ":" not in exe:
            exe = f"{exe}.exe"
        act = self._m_act_var.get()
        if not dom:
            return
        if self._app.add_domain_rule(dom, act, exe=exe, wait_resolve=False):
            self._m_dom_var.set("")
            self._show_toast(f"Rule added: {exe} -> {dom}", is_error=False)
            self._last_saved_sig = None
            self.refresh()
            self._on_rules_changed()
        else:
            self._show_toast("Invalid domain/IP or protected process.", is_error=True)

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

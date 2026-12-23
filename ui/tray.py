"""
FlowCap — Sistem Tepsisi Kontrolcüsü (ui/tray.py)
=================================================
Uygulamanın görev çubuğunda (taskbar) yer kaplamadan sağ alt sistem tepsisinde
çalışmasını sağlar (PROJECT_SPEC §7):
- İkonlar dış görsel dosyası gerektirmeden `Pillow` ile çalışma anında çizilip
  önbelleklenir:
  * Yeşil (`ping_shield`): Dinamik Ping Kalkanı aktif
  * Mavi (`mobile_quota`): Mobil Kota Koruması aktif
  * Sarı (`sleeping`): Gerçek Uyku Modu (WinDivert kapalı)
- Sol tık (varsayılan öğe): Doğrudan kontrol panelini (`Dashboard`) açar.
- Sağ tık menüsü: Durum satırı, `Sleep Timer` (15/30/60/120 dk), `Wake Now`
  (yalnızca uykudayken) ve `Exit FlowCap`.
- Balon bildirim (`notify`): YALNIZCA kritik anlarda (Oturum kotası %80/%100
  veya >8 susturulan uygulama uyarısı) çağrılır.
"""

from __future__ import annotations

import logging
import threading
from typing import Callable

from PIL import Image
import pystray

from config import MODE_MOBILE_QUOTA
from core.app import FlowCapApp
from ui.theme import build_flowcap_icon_image

logger = logging.getLogger("flowcap.ui.tray")

# Durum renk paleti (RGB) — yeni FlowCap akış eğrisi rengi
_ICON_COLORS: dict[str, tuple[int, int, int]] = {
    "ping_shield": (16, 185, 129),   # Emerald Green
    "mobile_quota": (56, 189, 248),  # Sky Blue
    "sleeping": (148, 163, 184),     # Muted Slate (Uyku)
}


def _create_tray_icon_image(state_key: str, size: int = 64) -> Image.Image:
    """
    Yeni minimalist FlowCap (Cap + Flow) logosunu aktif koruma moduna göre
    renklendirilmiş 64x64 şeffaf köşeli tepsi ikonu olarak üretir.
    """
    accent = _ICON_COLORS.get(state_key, _ICON_COLORS["ping_shield"])
    cap_rgb = (180, 192, 206) if state_key == "sleeping" else (248, 250, 252)
    return build_flowcap_icon_image(size, accent_rgb=accent, cap_rgb=cap_rgb)


class TrayController:
    """
    `pystray.Icon` sarmalayıcısı. Kendi arka plan thread'inde (`run_detached`)
    çalışır; GUI gerektiren eylemleri (panel açma / çıkış) güvenli geri çağırım
    üzerinden Tk ana thread'ine iletir.
    """

    def __init__(
        self,
        app: FlowCapApp,
        *,
        on_open_dashboard: Callable[[], None],
        on_request_exit: Callable[[], None],
    ) -> None:
        self._app = app
        self._on_open_dashboard = on_open_dashboard
        self._on_request_exit = on_request_exit

        # 3 durum ikonunu bir kez çizip bellekte önbellekle
        self._images: dict[str, Image.Image] = {
            key: _create_tray_icon_image(key) for key in _ICON_COLORS
        }
        self._lock = threading.Lock()
        self._io_lock = threading.Lock()
        self._stopped: bool = False
        self._current_key: str = ""
        self._current_title: str = ""
        self._current_sleeping: bool | None = None
        self._icon: pystray.Icon | None = None

    def _compute_state_key(self) -> tuple[str, str]:
        """Mevcut uygulama durumuna göre `(ikon_anahtarı, tooltip_metni)` döndürür."""
        if self._app.is_sleeping:
            rem = self._app.timers.remaining_sleep_seconds()
            if rem is not None and rem > 0:
                mins = int(rem // 60)
                secs = int(rem % 60)
                return "sleeping", f"FlowCap — Sleeping ({mins:02d}:{secs:02d} left)"
            return "sleeping", "FlowCap — Sleeping (WinDivert Closed)"

        mode = self._app.policy.protection_mode
        if mode == MODE_MOBILE_QUOTA:
            return "mobile_quota", "FlowCap — Mobile Quota Protection"
        return "ping_shield", "FlowCap — Ping Shield Active"

    def _status_menu_label(self, _item=None) -> str:
        _, title = self._compute_state_key()
        return title

    def _build_menu(self) -> pystray.Menu:
        """İngilizce sistem tepsisi sağ tık menüsünü oluşturur."""
        sleep_submenu = pystray.Menu(
            pystray.MenuItem("15 minutes", lambda _ic, _it: self._sleep_for(15)),
            pystray.MenuItem("30 minutes", lambda _ic, _it: self._sleep_for(30)),
            pystray.MenuItem("60 minutes", lambda _ic, _it: self._sleep_for(60)),
            pystray.MenuItem("120 minutes", lambda _ic, _it: self._sleep_for(120)),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Sleep indefinitely", lambda _ic, _it: self._sleep_for(None)),
        )

        return pystray.Menu(
            pystray.MenuItem(self._status_menu_label, None, enabled=False),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(
                "Open Dashboard",
                lambda _ic, _it: self._on_open_dashboard(),
                default=True,  # Sol tıkta doğrudan Dashboard penceresini açar
            ),
            pystray.MenuItem("Sleep Timer", sleep_submenu),
            pystray.MenuItem(
                "Wake Now",
                lambda _ic, _it: self._wake_now(),
                visible=lambda _it: self._app.is_sleeping,
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Exit FlowCap", lambda _ic, _it: self._on_request_exit()),
        )

    def _sleep_for(self, minutes: int | None) -> None:
        # pystray Win32 mesaj döngüsünü WinDivert kapanışıyla bloklamamak için ayrı thread
        def _worker() -> None:
            try:
                self._app.sleep(minutes=float(minutes) if minutes is not None else None)
                self.refresh_state()
            except Exception as exc:
                logger.debug("Tepsi uyku eylemi hatası: %s", exc)

        threading.Thread(target=_worker, name="FlowCap-TraySleep", daemon=True).start()

    def _wake_now(self) -> None:
        def _worker() -> None:
            try:
                self._app.wake(reason="tray")
                self.refresh_state()
            except Exception as exc:
                logger.debug("Tepsi uyandırma eylemi hatası: %s", exc)

        threading.Thread(target=_worker, name="FlowCap-TrayWake", daemon=True).start()

    # ------------------------------------------------------------------
    # Yaşam Döngüsü ve Durum Güncelleme
    # ------------------------------------------------------------------
    def start(self) -> None:
        """Sistem tepsisi ikonunu arka plan thread'inde başlatır."""
        with self._lock:
            if self._icon is not None:
                return
            self._stopped = False
            key, title = self._compute_state_key()
            self._current_key = key
            self._current_title = title
            self._current_sleeping = self._app.is_sleeping
            self._icon = pystray.Icon(
                name="FlowCap",
                icon=self._images[key],
                title=title,
                menu=self._build_menu(),
            )
            icon = self._icon
        icon.run_detached()
        logger.info("Sistem tepsisi başlatıldı (%s).", key)

    def refresh_state(self) -> None:
        """Yalnızca ikon/başlık/uyku durumu değiştiyse Win32 tepsisini günceller (0 gereksiz HMENU)."""
        key, title = self._compute_state_key()
        sleeping = self._app.is_sleeping
        with self._lock:
            icon = self._icon
            if icon is None or self._stopped:
                return
            key_changed = key != self._current_key
            title_changed = title != self._current_title
            sleep_changed = sleeping != self._current_sleeping
            if not (key_changed or title_changed or sleep_changed):
                return
            self._current_key = key
            self._current_title = title
            self._current_sleeping = sleeping
        with self._io_lock:
            if self._stopped or self._icon is not icon:
                return
            try:
                if key_changed:
                    icon.icon = self._images[key]
                if title_changed:
                    icon.title = title
                # Uyku geri sayımı değişirken sağ tık menüsündeki kalan süre de canlı güncellenir
                if key_changed or sleep_changed or (sleeping and title_changed):
                    icon.update_menu()
            except Exception as exc:
                logger.debug("Tepsi güncelleme hatası: %s", exc)

    def notify(self, title: str, message: str) -> None:
        """Kritik uyarılar (kota %80/%100, >8 susturma) için Windows balon bildirimi."""
        with self._lock:
            icon = self._icon
            if icon is None or self._stopped:
                return
        safe_title = str(title or "FlowCap").strip()[:63]
        safe_msg = str(message or "").strip()[:255]
        with self._io_lock:
            if self._stopped or self._icon is not icon:
                return
            try:
                icon.notify(safe_msg, safe_title)
            except Exception as exc:
                logger.debug("Tepsi bildirimi gönderilemedi: %s", exc)

    def stop(self) -> None:
        """Sistem tepsisi ikonunu yarışsız şekilde kaldırır."""
        with self._lock:
            self._stopped = True
            icon = self._icon
            self._icon = None
        if icon is not None:
            with self._io_lock:
                try:
                    icon.stop()
                except Exception:
                    pass
        logger.info("Sistem tepsisi durduruldu.")

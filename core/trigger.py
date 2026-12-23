"""
FlowCap — Opsiyonel Uyandırıcı / Tetikleyici (core/trigger.py)
==============================================================
Kullanıcı isterse ayarlardan açabileceği isteğe bağlı otomatik uyandırıcı.
Varsayılan olarak KAPALIDIR (`trigger.enabled = False`) ve kapalıyken hiçbir
thread başlatmaz, sıfır kaynak tüketir.

Açık olduğunda ise **yalnızca FlowCap uyku modundayken** çalışır ve şu 3 olaydan
biri **yeni** gerçekleştiğinde (kenar-tetiklemeli / edge-triggered) korumayı
otomatik olarak uyandırır:
1. Telefon USB Tethering / mobil ağ adaptörü (`RNDIS`, `Mobile`, `USB` vb.)
   bağlandığında (aktif ve IPv4 adresi almışsa).
2. Kullanıcının belirttiği bir Wi-Fi ağına (telefon hotspot SSID'si) yeni
   bağlanıldığında (`netsh wlan show interfaces` ile, konsol açmadan).
3. Kullanıcının belirttiği bir hedef `.exe` yeni açıldığında.

Kenar-tetikleme (edge-triggered) neden önemlidir?
Kullanıcı örneğin telefonu bağlıyken korumayı bilerek 30 dk uykuya aldıysa,
mevcut takılı adaptör yüzünden 3 saniye sonra tekrar uyanmamalıdır; ancak yeni
bir bağlantı / ağ değişimi / yeni hedef uygulama açılışı olursa uyanır.
"""

from __future__ import annotations

import logging
import os
import re
import socket
import subprocess
import threading
import time
from typing import Any, Callable

import psutil

from config import MODE_MOBILE_QUOTA, MODE_PING_SHIELD
from core.winsys import get_default_gateway_ip, get_outbound_local_ip

logger = logging.getLogger("flowcap.trigger")

# Bilinen telefon hotspot varsayılan ağ geçidi adresleri ("Minimum Karar" sezgisi)
# Android Wi-Fi Hotspot (192.168.43.1), iPhone/iOS Hotspot (172.20.10.1),
# Android USB Tethering (192.168.42.129), Windows Mobil Hotspot (192.168.137.1)
KNOWN_HOTSPOT_GATEWAYS: frozenset[str] = frozenset({
    "192.168.43.1",
    "172.20.10.1",
    "192.168.42.129",
    "192.168.137.1",
})

# Windows'ta subprocess çağırırken siyah konsol penceresi açılmasını önler
_CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
_SSID_REGEX = re.compile(r"^\s*SSID\s*:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE)


def get_active_ipv4_adapters() -> set[str]:
    """
    Şu an açık (`isup=True`) ve geçerli bir IPv4 adresi olan ağ adaptörlerinin
    adlarını döndürür (loopback hariç).
    """
    result: set[str] = set()
    try:
        stats = psutil.net_if_stats()
        addrs = psutil.net_if_addrs()
    except Exception:
        return result

    for name, st in stats.items():
        if not st.isup:
            continue
        for addr in addrs.get(name, ()):
            if addr.family == socket.AF_INET and addr.address and not addr.address.startswith("127."):
                result.add(name)
                break
    return result


def _decode_console_bytes(raw: bytes | None) -> str:
    """Windows `netsh` OEM/UTF-8 çıktılarını tüm dillerde (TR/DE/FR/RU/JP vb.) çökmeden çözer."""
    if not raw:
        return ""
    for enc in ("utf-8", "oem", "mbcs"):
        try:
            return raw.decode(enc)
        except Exception:
            continue
    return raw.decode("utf-8", errors="replace")


def get_current_wifi_ssid() -> str | None:
    """
    Windows'ta bağlı olunan Wi-Fi ağının adını (SSID) `netsh wlan show interfaces`
    üzerinden okur (tüm Windows dilleri, Unicode SSID ve çoklu adaptör destekli).
    """
    if os.name != "nt":
        return None
    try:
        proc = subprocess.run(
            ["netsh", "wlan", "show", "interfaces"],
            capture_output=True,
            timeout=2.5,
            creationflags=_CREATE_NO_WINDOW,
        )
        if proc.returncode != 0:
            return None
        out = _decode_console_bytes(proc.stdout)
        # Birden fazla Wi-Fi adaptörü varsa bağlı ve gerçek bir SSID taşıyanı seç
        for m in _SSID_REGEX.finditer(out):
            ssid = m.group(1).strip()
            if ssid and ssid.lower() not in ("none", "-"):
                return ssid
    except Exception:
        pass
    return None


def get_running_exe_names() -> set[str]:
    """Şu an çalışan tüm süreçlerin küçük harfli `.exe` adlarını döndürür."""
    names: set[str] = set()
    for proc in psutil.process_iter(attrs=["name"]):
        try:
            raw = proc.info.get("name")
            if raw:
                names.add(raw.lower())
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return names


class TriggerWatcher:
    """
    Uyku modundayken yeni ağ adaptörü, Wi-Fi SSID veya hedef `.exe` olaylarını
    izleyip `on_trigger(reason)` geri çağırımını tetikleyen izleyici.
    """

    def __init__(
        self,
        on_trigger: Callable[[str], None],
        *,
        adapter_keywords: list[str] | None = None,
        wifi_ssids: list[str] | None = None,
        target_exes: list[str] | None = None,
        poll_interval_s: float = 3.0,
        adapter_provider: Callable[[], set[str]] = get_active_ipv4_adapters,
        ssid_provider: Callable[[], str | None] = get_current_wifi_ssid,
        exe_provider: Callable[[], set[str]] = get_running_exe_names,
    ) -> None:
        self._on_trigger = on_trigger
        self._poll_interval_s = max(1.0, float(poll_interval_s))
        self._adapter_provider = adapter_provider
        self._ssid_provider = ssid_provider
        self._exe_provider = exe_provider

        self._lock = threading.Lock()
        self._cfg_gen: int = 0
        self._adapter_keywords: list[str] = []
        self._wifi_ssids: set[str] = set()
        self._target_exes: set[str] = set()

        # Kenar-tetikleme için önceki durum (baseline — _lock altında korunur)
        self._baseline_ready: bool = False
        self._prev_adapters: set[str] = set()
        self._prev_ssid: str | None = None
        self._prev_exes: set[str] = set()

        self.configure(adapter_keywords or [], wifi_ssids or [], target_exes or [])

        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def configure(
        self,
        adapter_keywords: list[str],
        wifi_ssids: list[str],
        target_exes: list[str],
    ) -> None:
        """Tetikleyici filtre listelerini çalışma anında günceller ve uyku tabanını tazeler."""
        new_kw = [k.strip().lower() for k in adapter_keywords if k.strip()]
        new_ssids = {s.strip().lower() for s in wifi_ssids if s.strip()}
        new_targets = {e.strip().lower() for e in target_exes if e.strip()}
        with self._lock:
            changed = (
                new_kw != self._adapter_keywords
                or new_ssids != self._wifi_ssids
                or new_targets != self._target_exes
            )
            self._adapter_keywords = new_kw
            self._wifi_ssids = new_ssids
            self._target_exes = new_targets
            if changed:
                self._cfg_gen += 1
            # Uyku sırasında yeni hedef eklendiyse halihazırda açık olan uygulama yanlış uyandırma yapmasın
            if changed and self._baseline_ready:
                self._baseline_ready = False

    def start(self) -> None:
        """Uyku moduna geçerken izleyiciyi başlatır."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        with self._lock:
            self._baseline_ready = False
        # İlk durum görüntüsünü al (mevcut takılı adaptör anında tetiklemesin)
        self.check_once()
        self._thread = threading.Thread(
            target=self._run_loop,
            name="FlowCap-Trigger",
            daemon=True,
        )
        self._thread.start()
        logger.info("TriggerWatcher başlatıldı (uyku modu uyandırıcısı).")

    def stop(self, timeout: float = 2.0) -> None:
        """Uyanırken veya kapanırken izleyiciyi durdurur."""
        self._stop_event.set()
        thread = self._thread
        self._thread = None
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=timeout)
        with self._lock:
            self._baseline_ready = False

    def check_once(self) -> str | None:
        """
        Tek bir kontrol adımı yürütür. Yeni bir tetikleme koşulu oluştuysa
        neden metnini döndürür (ve `on_trigger` çağırır), yoksa None döner.
        """
        with self._lock:
            cfg_gen = self._cfg_gen
            keywords = list(self._adapter_keywords)
            ssids = set(self._wifi_ssids)
            targets = set(self._target_exes)

        current_adapters = self._adapter_provider() if keywords else set()
        current_ssid = self._ssid_provider() if ssids else None
        current_exes = self._exe_provider() if targets else set()

        reason: str | None = None
        with self._lock:
            # Sağlayıcılar çalışırken configure() kuralları değiştirdiyse eksik taban yazma!
            if self._cfg_gen != cfg_gen:
                return None
            # İlk tarama veya kural değişimi sonrası sadece taban (baseline) kurar
            if not self._baseline_ready:
                self._prev_adapters = current_adapters
                self._prev_ssid = current_ssid
                self._prev_exes = current_exes
                self._baseline_ready = True
                return None

            # 1. Yeni USB Tethering / Hotspot adaptörü
            new_adapters = current_adapters - self._prev_adapters
            for name in new_adapters:
                low = name.lower()
                if any(kw in low for kw in keywords):
                    reason = f"New mobile/USB adapter connected: {name}"
                    break

            # 2. Yeni Wi-Fi SSID (telefon hotspot'una Wi-Fi ile bağlanma)
            if reason is None and ssids and current_ssid and current_ssid != self._prev_ssid:
                if current_ssid.lower() in ssids:
                    reason = f"Connected to target Wi-Fi: {current_ssid}"

            # 3. Yeni açılan hedef .exe
            if reason is None and targets:
                new_exes = current_exes - self._prev_exes
                matched = new_exes & targets
                if matched:
                    reason = f"Target app launched: {sorted(matched)[0]}"

            # Durumu güncelle (aynı olay bir daha tetiklenmesin)
            self._prev_adapters = current_adapters
            self._prev_ssid = current_ssid
            self._prev_exes = current_exes

        if reason is not None:
            logger.info("Tetikleyici devreye girdi: %s", reason)
            try:
                self._on_trigger(reason)
            except Exception as exc:
                logger.warning("Tetikleyici geri çağırımı hata verdi: %s", exc)
        return reason

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            self._stop_event.wait(timeout=self._poll_interval_s)
            if self._stop_event.is_set():
                break
            try:
                if self.check_once() is not None:
                    # Uyandırma tetiklendi; artık döngüden çıkabiliriz
                    break
            except Exception as exc:
                logger.warning("TriggerWatcher kontrol hatası: %s", exc)


# ---------------------------------------------------------------------------
# Aktif Bağlantı Tipi Algılayıcısı (Wi-Fi Ping Kalkanı <-> Mobil Kota Koruması)
# ---------------------------------------------------------------------------
def _default_adapter_for_ip(local_ip: str | None) -> str | None:
    """Verilen yerel IPv4 adresinin bağlı olduğu Windows ağ adaptörü adını bulur."""
    if not local_ip:
        return None
    try:
        for name, addrs in psutil.net_if_addrs().items():
            for addr in addrs:
                if addr.family == socket.AF_INET and addr.address == local_ip:
                    return name
    except Exception:
        pass
    return None


class ConnectionModeDetector:
    """
    İnternete çıkılan aktif ağ arayüzünü izleyerek bağlantı tipini otomatik
    belirler (PROJECT_SPEC §4A):
    - USB Tethering / Mobil adaptör (`RNDIS`, `Mobile`, `USB`),
    - Kullanıcının kaydettiği Hotspot Wi-Fi SSID'si,
    - Veya (açıksa) Android/iPhone hotspot ağ geçidi adresi algılanırsa
      -> `MODE_MOBILE_QUOTA` (Sabit Kota Koruması).
    - Aksi halde -> `MODE_PING_SHIELD` (Dinamik Oransal Ping Kalkanı).

    Ayrıca aktif ağ arayüzü / ağ geçidi / SSID değiştiğinde `on_network_changed`
    çağrısını tetikleyerek Ping Kalkanı'nın `safe_ceiling` ve Taban RTT
    hafızasının temizce sıfırlanmasını sağlar (Şart #3).
    """

    def __init__(
        self,
        *,
        on_mode_detected: Callable[[str, str], None] | None = None,
        on_network_changed: Callable[[dict[str, Any]], None] | None = None,
        adapter_keywords: list[str] | None = None,
        hotspot_ssids: list[str] | None = None,
        gateway_heuristic: bool = True,
        poll_interval_s: float = 3.0,
        local_ip_provider: Callable[[], str | None] = get_outbound_local_ip,
        adapter_resolver: Callable[[str | None], str | None] = _default_adapter_for_ip,
        gateway_provider: Callable[[], str | None] = get_default_gateway_ip,
        ssid_provider: Callable[[], str | None] = get_current_wifi_ssid,
    ) -> None:
        self._on_mode_detected = on_mode_detected
        self._on_network_changed = on_network_changed
        self._poll_interval_s = max(1.0, float(poll_interval_s))
        self._local_ip_provider = local_ip_provider
        self._adapter_resolver = adapter_resolver
        self._gateway_provider = gateway_provider
        self._ssid_provider = ssid_provider

        self._lock = threading.Lock()
        self._keywords: list[str] = []
        self._ssids: set[str] = set()
        self._gateway_heuristic: bool = bool(gateway_heuristic)
        self.configure(adapter_keywords or ["RNDIS", "Mobile", "USB"], hotspot_ssids or [], gateway_heuristic)

        # Son gözlenen ağ parmak izi ve mod
        self._last_fingerprint: tuple[str | None, str | None, str | None, str | None] | None = None
        self._last_ssid_check: float = 0.0
        self._cached_ssid: str | None = None
        self._detected_mode: str = MODE_PING_SHIELD
        self._detected_reason: str = "Standart Wi-Fi / Ethernet"
        self._network_info: dict[str, Any] = {
            "adapter": None,
            "local_ip": None,
            "gateway": None,
            "ssid": None,
            "detected_mode": MODE_PING_SHIELD,
            "reason": self._detected_reason,
        }

        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def configure(
        self,
        adapter_keywords: list[str],
        hotspot_ssids: list[str],
        gateway_heuristic: bool,
    ) -> None:
        """Hotspot tanıma ayarlarını canlı günceller."""
        with self._lock:
            self._keywords = [k.strip().lower() for k in adapter_keywords if k.strip()]
            self._ssids = {s.strip().lower() for s in hotspot_ssids if s.strip()}
            self._gateway_heuristic = bool(gateway_heuristic)

    def start(self) -> None:
        """Periyodik bağlantı modu algılama thread'ini başlatır."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self.check_once(force_ssid=True)
        self._thread = threading.Thread(
            target=self._run_loop,
            name="FlowCap-ConnMode",
            daemon=True,
        )
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop_event.set()
        thread = self._thread
        self._thread = None
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=timeout)

    def info(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._network_info)

    def check_once(self, force_ssid: bool = False) -> dict[str, Any]:
        """
        Aktif ağ adaptörünü, ağ geçidini ve (gerektiğinde) Wi-Fi SSID'sini
        kontrol ederek önerilen koruma modunu belirler.
        """
        local_ip = self._local_ip_provider()
        adapter = self._adapter_resolver(local_ip)
        gateway = self._gateway_provider()

        # Kablolu Ethernet açıkça belliyse `netsh` atla; aksi halde tüm Windows dillerinde
        # (TR/EN/DE/FR/RU vb.) Wi-Fi SSID okumasını 15 sn'de bir güvenle yap!
        now = time.monotonic()
        adapter_low = (adapter or "").lower()
        is_explicit_wifi = any(
            w in adapter_low for w in ("wi-fi", "wifi", "wlan", "wireless", "kablosuz", "802.11")
        )
        is_clearly_wired = bool(
            adapter_low
            and not is_explicit_wifi
            and any(w in adapter_low for w in ("ethernet", "gigabit", "realtek", "lan ", " lan", "rndis"))
        )
        with self._lock:
            prev_adapter = self._last_fingerprint[0] if self._last_fingerprint else None
            prev_ip = self._last_fingerprint[1] if self._last_fingerprint else None
            last_ssid_check = self._last_ssid_check
            cached_ssid = self._cached_ssid

        can_query_ssid = (not is_clearly_wired) and (bool(adapter_low) or force_ssid)
        if can_query_ssid and (
            force_ssid or (adapter != prev_adapter) or (local_ip != prev_ip) or (now - last_ssid_check) >= 15.0
        ):
            ssid = self._ssid_provider()
            with self._lock:
                self._cached_ssid = ssid
                self._last_ssid_check = now
        elif is_clearly_wired:
            ssid = None
            with self._lock:
                self._cached_ssid = None
        else:
            ssid = cached_ssid

        with self._lock:
            keywords = list(self._keywords)
            ssids = set(self._ssids)
            gw_heur = self._gateway_heuristic

        # --- Mobil / Hotspot Karar Kuralları ---
        mode = MODE_PING_SHIELD
        reason = f"Unlimited network ({adapter or 'default'})"

        # USB-C Gigabit Ethernet adaptörünü yanlışlıkla mobil hotspot sanma!
        is_wired_usb_eth = (
            "usb" in adapter_low
            and any(w in adapter_low for w in ("gigabit", "lan", "realtek", "asix"))
            and not any(w in adapter_low for w in ("rndis", "mobile", "tether", "cellular"))
        )
        matched_adapter_kw = (
            bool(adapter_low)
            and not is_wired_usb_eth
            and any(kw in adapter_low for kw in keywords)
        )

        if matched_adapter_kw:
            mode = MODE_MOBILE_QUOTA
            reason = f"Mobile/USB adapter detected: {adapter}"
        elif ssid and ssid.lower() in ssids:
            mode = MODE_MOBILE_QUOTA
            reason = f"Saved Hotspot Wi-Fi detected: {ssid}"
        elif gw_heur and gateway and gateway in KNOWN_HOTSPOT_GATEWAYS:
            mode = MODE_MOBILE_QUOTA
            reason = f"Phone Hotspot gateway detected ({gateway})"

        fingerprint = (adapter, local_ip, gateway, ssid)
        info_dict = {
            "adapter": adapter,
            "local_ip": local_ip,
            "gateway": gateway,
            "ssid": ssid,
            "detected_mode": mode,
            "reason": reason,
        }

        net_changed = False
        mode_changed = False
        with self._lock:
            if self._last_fingerprint is not None and fingerprint != self._last_fingerprint:
                net_changed = True
            if self._last_fingerprint is None or mode != self._detected_mode:
                mode_changed = True
            self._last_fingerprint = fingerprint
            self._detected_mode = mode
            self._detected_reason = reason
            self._network_info = info_dict

        if net_changed and self._on_network_changed is not None:
            try:
                self._on_network_changed(dict(info_dict))
            except Exception as exc:
                logger.warning("Ağ değişikliği geri çağırımı hata verdi: %s", exc)

        if mode_changed and self._on_mode_detected is not None:
            try:
                self._on_mode_detected(mode, reason)
            except Exception as exc:
                logger.warning("Mod değişikliği geri çağırımı hata verdi: %s", exc)

        return info_dict

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            self._stop_event.wait(timeout=self._poll_interval_s)
            if self._stop_event.is_set():
                break
            try:
                self.check_once()
            except Exception as exc:
                logger.warning("ConnectionModeDetector hatası: %s", exc)

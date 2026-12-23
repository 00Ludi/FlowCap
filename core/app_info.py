"""
FlowCap — Uygulama Kimlik, Yayıncı ve Güvenlik İpucu Çözümleyici (core/app_info.py)
===================================================================================
Tek Sorumluluk Prensibi (SRP) gereği `esrv.exe`, `ipf_helper.exe`, `nvcontainer.exe`
gibi kriptik `.exe` adlarını son kullanıcının tek bakışta anlayabileceği insan-dostu
bilgilere dönüştürür:

1. **Yerel Windows `version.dll` Okuyucusu (`read_pe_version_info`):**
   - Harici kütüphane veya alt süreç açmadan, doğrudan `.exe` ikili dosyasının
     içindeki gömülü `FileDescription`, `ProductName` ve `CompanyName` alanlarını
     okur (<0.3 ms) ve sabit boyutlu önbellekte saklar.
2. **Yerleşik Süreç İpuçları (`_KNOWN_HINTS`):**
   - Sık karşılaşılan donanım/üretici arka plan servisleri (`esrv.exe`,
     `ipf_helper.exe`, `nvcontainer.exe`, `msedgewebview2.exe` vb.) için
     "ne işe yarar / susturmak güvenli mi?" bilgisini tek cümlede sunar.
3. **Dosya Yolu Sezgisi:**
   - Gömülü metadata eksikse kurulum yolundan (`C:\\Windows\\System32`,
     `Program Files\\<Üretici>`) yayıncı ve güvenlik ipucu çıkarır.
"""

from __future__ import annotations

from collections import OrderedDict
import ctypes
import os
from pathlib import Path
import threading
from typing import Any

# Sabit bellek sınırı (PROJECT_SPEC §8)
MAX_APP_INFO_CACHE: int = 512

# Sık karşılaşılan ve adı kafa karıştırabilen süreçler için (Görünen Ad, Yayıncı, İpucu)
_KNOWN_HINTS: dict[str, tuple[str, str, str]] = {
    "esrv.exe": (
        "Intel Energy Server",
        "Intel Corporation",
        "Intel hardware power & telemetry service — usually safe to cap or mute.",
    ),
    "esrv_svc.exe": (
        "Intel Energy Server Service",
        "Intel Corporation",
        "Intel hardware power & telemetry service — usually safe to cap or mute.",
    ),
    "ipf_helper.exe": (
        "Intel Innovation Platform Framework",
        "Intel Corporation",
        "Intel thermal & power management helper — local daemon, rarely needs internet.",
    ),
    "jhi_service.exe": (
        "Intel Dynamic Application Loader",
        "Intel Corporation",
        "Intel chipset background service — usually safe to cap or mute.",
    ),
    "nvcontainer.exe": (
        "NVIDIA Container",
        "NVIDIA Corporation",
        "NVIDIA driver overlay, updates & telemetry — safe to cap or mute (breaks GeForce Experience updates).",
    ),
    "nvidia web helper.exe": (
        "NVIDIA Web Helper",
        "NVIDIA Corporation",
        "GeForce Experience web/overlay helper — safe to cap or mute.",
    ),
    "msedgewebview2.exe": (
        "Microsoft Edge WebView2",
        "Microsoft Corporation",
        "Embedded browser engine used inside Windows & desktop apps — capping may slow embedded panels.",
    ),
    "onedrive.sync.service.exe": (
        "OneDrive Sync Service",
        "Microsoft Corporation",
        "Cloud file sync — safe to cap or mute on mobile data.",
    ),
    "onedrive.exe": (
        "Microsoft OneDrive",
        "Microsoft Corporation",
        "Cloud file sync — safe to cap or mute on mobile data.",
    ),
    "language_server.exe": (
        "IDE Language Server",
        "Developer Tool",
        "AI & code intelligence backend for your active editor — keep Auto/VIP while coding.",
    ),
    "antigravity.exe": (
        "Antigravity IDE",
        "Google",
        "AI coding environment — keep Auto (Focus VIP) while actively coding.",
    ),
    "code.exe": (
        "Visual Studio Code",
        "Microsoft Corporation",
        "Code editor — extensions and Copilot use network.",
    ),
    "zen.exe": (
        "Zen Browser",
        "Zen Team",
        "Web browser — video streaming & browsing.",
    ),
    "spotify.exe": (
        "Spotify",
        "Spotify AB",
        "Music streaming app.",
    ),
    "mpdefendercoreservice.exe": (
        "Microsoft Defender Antivirus",
        "Microsoft Corporation",
        "Windows security & malware definitions — avoid muting permanently.",
    ),
    "msmpeng.exe": (
        "Microsoft Defender Engine",
        "Microsoft Corporation",
        "Windows antivirus core service — avoid muting permanently.",
    ),
    "spoolsv.exe": (
        "Windows Print Spooler",
        "Microsoft Corporation",
        "Manages local/network printers — safe to leave on Auto.",
    ),
    "svchost.exe": (
        "Windows Service Host",
        "Microsoft Corporation",
        "Core Windows service container — protected so OS networking never breaks.",
    ),
    "svchost:dosvc": (
        "Windows Delivery Optimization",
        "Microsoft Corporation",
        "P2P Windows Update downloader & uploader — major mobile data and ping hog; safe to cap or mute.",
    ),
    "svchost:wuauserv": (
        "Windows Update",
        "Microsoft Corporation",
        "Downloads OS updates in the background — safe to cap on mobile data or during gaming.",
    ),
    "svchost:bits": (
        "Windows Background Transfer",
        "Microsoft Corporation",
        "BITS background downloads for Microsoft Store, Edge & Office — safe to cap on mobile data.",
    ),
    "svchost:diagtrack": (
        "Windows Telemetry",
        "Microsoft Corporation",
        "Microsoft Connected User Experiences & Telemetry — safe to cap or mute.",
    ),
    "compattelrunner.exe": (
        "Windows Compatibility Telemetry",
        "Microsoft Corporation",
        "Background Microsoft diagnostics collector — safe to cap or mute.",
    ),
    "usoclient.exe": (
        "Windows Update Orchestrator",
        "Microsoft Corporation",
        "Triggers background Windows updates — safe to cap on mobile data.",
    ),
    "mousocoreworker.exe": (
        "Windows Update Worker",
        "Microsoft Corporation",
        "Background Windows Update worker — safe to cap on mobile data.",
    ),
    "microsoftedgeupdate.exe": (
        "Microsoft Edge Updater",
        "Microsoft Corporation",
        "Checks & downloads Edge updates silently — safe to cap or mute.",
    ),
    "googleupdate.exe": (
        "Google Updater",
        "Google LLC",
        "Checks & downloads Chrome/Google updates silently — safe to cap or mute.",
    ),
    "officeclicktorun.exe": (
        "Microsoft Office Updater",
        "Microsoft Corporation",
        "Background Microsoft 365 / Office updates — safe to cap on mobile data.",
    ),
    "system": (
        "Windows Kernel (System)",
        "Microsoft Corporation",
        "Core Windows kernel process — protected.",
    ),
}

_TELEMETRY_KEYWORDS = (
    "telemetry",
    "diagtrack",
    "compattel",
    "updater",
    "update",
    "crashpad",
    "crashreport",
    "feedback",
)

_version_dll_handle = None


def _get_version_dll():
    """Windows `version.dll` 64-bit imzalarını bir kez yapılandırıp önbellekler."""
    global _version_dll_handle
    if _version_dll_handle is None:
        ver = ctypes.WinDLL("version")
        ver.GetFileVersionInfoSizeW.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)]
        ver.GetFileVersionInfoSizeW.restype = ctypes.c_uint32
        ver.GetFileVersionInfoW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
        ]
        ver.GetFileVersionInfoW.restype = ctypes.c_bool
        ver.VerQueryValueW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_uint),
        ]
        ver.VerQueryValueW.restype = ctypes.c_bool
        _version_dll_handle = ver
    return _version_dll_handle


def _clean_text(raw: str | None) -> str:
    """PE metadata dizelerindeki gereksiz boşluk ve ticari marka gürültüsünü temizler."""
    if not raw:
        return ""
    text = " ".join(raw.replace("\x00", "").split()).strip()
    for token in ("(R)", "(TM)", "®", "™"):
        text = text.replace(token, "")
    return " ".join(text.split()).strip()


def read_pe_version_info(exe_path: str | None) -> dict[str, str]:
    """
    Windows `version.dll` ile `.exe` dosyasının gömülü `FileDescription`,
    `ProductName` ve `CompanyName` alanlarını okur. Hata durumunda boş sözlük döner.
    """
    if os.name != "nt" or not exe_path:
        return {}
    try:
        if not os.path.isfile(exe_path):
            return {}
        ver = _get_version_dll()
        size = int(ver.GetFileVersionInfoSizeW(exe_path, None))
        if size <= 0 or size > 2_000_000:
            return {}

        buf = ctypes.create_string_buffer(size)
        if not ver.GetFileVersionInfoW(exe_path, 0, size, buf):
            return {}

        # Dil + kod sayfası tablosunu oku (yoksa yaygın İngilizce/Unicode yedekleri dene)
        lang_pairs: list[str] = []
        ptr = ctypes.c_void_p()
        length = ctypes.c_uint(0)
        if ver.VerQueryValueW(buf, r"\VarFileInfo\Translation", ctypes.byref(ptr), ctypes.byref(length)):
            if ptr.value and length.value >= 4:
                arr = ctypes.cast(ptr, ctypes.POINTER(ctypes.c_uint16))
                count = min(4, length.value // 4)
                for i in range(count):
                    lang_pairs.append(f"{arr[i * 2]:04x}{arr[i * 2 + 1]:04x}")

        for fallback in ("040904b0", "040904e4", "04090000", "000004b0"):
            if fallback not in lang_pairs:
                lang_pairs.append(fallback)

        result: dict[str, str] = {}
        for field in ("FileDescription", "ProductName", "CompanyName"):
            for lp in lang_pairs:
                q = f"\\StringFileInfo\\{lp}\\{field}"
                p_val = ctypes.c_void_p()
                v_len = ctypes.c_uint(0)
                if ver.VerQueryValueW(buf, q, ctypes.byref(p_val), ctypes.byref(v_len)):
                    if p_val.value and v_len.value > 0:
                        cleaned = _clean_text(ctypes.wstring_at(p_val, int(v_len.value)))
                        if cleaned:
                            result[field] = cleaned
                            break
        return result
    except Exception:
        return {}


def _infer_hint(exe: str, desc: str, company: str, exe_path: str | None) -> str:
    """Dosya yolu ve açıklama metninden tek satırlık kullanıcı rehberi üretir."""
    path_low = (exe_path or "").lower()
    joined = f"{exe} {desc}".lower()

    if "\\windows\\system32\\" in path_low or "\\windows\\syswow64\\" in path_low:
        return "Windows system component — avoid muting unless you know what it does."
    if any(k in joined for k in _TELEMETRY_KEYWORDS):
        return "Background helper, updater or telemetry service — usually safe to cap or mute."
    if desc and company:
        return f"{desc} by {company}."
    if desc:
        return f"{desc}."
    if company:
        return f"Application published by {company}."
    return "Background or desktop application."


def _prettify_exe_stem(exe_name: str) -> str:
    stem = exe_name[:-4] if exe_name.lower().endswith(".exe") else exe_name
    stem = stem.replace("_", " ").replace("-", " ").strip()
    return stem.title() if stem else exe_name


class AppInfoResolver:
    """
    Her benzersiz `(exe_name, exe_path)` çifti için insan-dostu ad, yayıncı ve
    güvenlik ipucunu tek sefer çözüp sabit boyutlu LRU önbelleğinde saklar.
    """

    def __init__(self, max_entries: int = MAX_APP_INFO_CACHE) -> None:
        self._max_entries = max(64, int(max_entries))
        self._lock = threading.Lock()
        self._cache: OrderedDict[tuple[str, str], dict[str, str]] = OrderedDict()

    def resolve(self, exe_name: str, exe_path: str | None = None) -> dict[str, str]:
        """
        Dönüş:
        `{"display_name": str, "publisher": str, "hint": str, "exe_path": str}`
        """
        exe_low = (exe_name or "").strip().lower()
        path_clean = (exe_path or "").strip()
        cache_key = (exe_low, path_clean)

        with self._lock:
            cached = self._cache.get(cache_key)
            if cached is not None:
                self._cache.move_to_end(cache_key)
                return dict(cached)

        info = self._compute(exe_low, path_clean)

        with self._lock:
            self._cache[cache_key] = info
            self._cache.move_to_end(cache_key)
            while len(self._cache) > self._max_entries:
                self._cache.popitem(last=False)
        return dict(info)

    @staticmethod
    def _compute(exe_low: str, exe_path: str) -> dict[str, str]:
        # 1. Bilinen kriptik / izole servisler için doğrulanmış İngilizce ad önceliği
        #    (Disk PE okumasını atlayarak sıfır I/O ile hızlı yanıt verir!)
        known = _KNOWN_HINTS.get(exe_low)
        if known is None and exe_low.startswith("language_server"):
            known = _KNOWN_HINTS.get("language_server.exe")
        if known is not None:
            k_name, k_pub, k_hint = known
            return {
                "display_name": k_name,
                "publisher": k_pub,
                "hint": k_hint,
                "exe_path": exe_path,
            }

        # 2. Yerel PE metadata oku (yalnızca bilinmeyen süreçlerde ilk karşılaşmada ~0.3 ms)
        pe = read_pe_version_info(exe_path) if exe_path else {}
        pe_desc = pe.get("FileDescription", "")
        pe_prod = pe.get("ProductName", "")
        pe_comp = pe.get("CompanyName", "")

        # 3. Genel PE metadata -> temiz görünen ad + yayıncı + ipucu
        display = pe_desc or pe_prod
        if not display or display.lower() == exe_low:
            display = _prettify_exe_stem(exe_low)

        publisher = pe_comp
        if not publisher and exe_path:
            p_low = exe_path.lower()
            if "\\windows\\" in p_low:
                publisher = "Microsoft Windows"
            else:
                # Program Files\<Üretici>\... klasöründen kibar yayıncı tahmini
                try:
                    parts = Path(exe_path).parts
                    for i, part in enumerate(parts):
                        if part.lower() in ("program files", "program files (x86)") and i + 1 < len(parts):
                            publisher = parts[i + 1]
                            break
                except Exception:
                    pass

        hint = _infer_hint(exe_low, pe_desc or pe_prod, publisher, exe_path)
        return {
            "display_name": display,
            "publisher": publisher,
            "hint": hint,
            "exe_path": exe_path,
        }

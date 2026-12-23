"""
FlowCap — 3 Katmanlı Aktif Uygulama & Yardımcı Aile Motoru (core/presence.py)
=============================================================================
Tek Sorumluluk Prensibi (SRP) gereği kullanıcının aktif kullandığı uygulamaları
ve onlara eşlik eden tüm yan süreçleri (ör. `antigravity.exe` → `language_server.exe`,
`node.exe`, `git.exe`, `msedgewebview2.exe`; `valorant` → `vgc.exe`) 3 katmanda
kesin doğrulukla tespit eder:

1. **Tam Süreç Ağacı (Sınırsız Alt Süreç):**
   Aynı `.exe` adına sahip kök sürece tırmanır ve 64 sınırı olmadan tüm alt
   süreçleri toplar (Electron / IDE / tarayıcı alt süreçleri kaçmaz).
2. **Ortak Uygulama Kurulum Klasörü:**
   Ayrık (detached / orphaned) başlatılan yardımcı süreçler aynı uygulama
   klasöründen (`...\\Programs\\Antigravity\\...` gibi) çalışıyorsa otomatik
   olarak aynı aileye bağlanır (`System32`, `Program Files` gibi genel klasörler
   ASLA eşleştirilmez).
3. **Doğrulanmış Eşlikçi Haritası (`_COMPANION_EXES`):**
   Farklı klasörde yaşayan kritik yardımcılar (`valorant` ↔ `vgc.exe`,
   `antigravity` ↔ `language_server*.exe`, `fortnite` ↔ `easyanticheat*`)
   otomatik bağlanır.

Mod Bazlı Akıllı Ayrım:
- **`Mobile Cap`:** Yalnızca şu an odaktaki veya son `90 sn` içinde etkileşim
  kurulan uygulamanın (+ 3 katmanlı ailesinin) kilidi açılır (`Focus · VIP`).
  Görev çubuğunda uzun süre dokunulmadan bekleyen (ör. oyun oynarken arkada
  unutulan `Epic Games Launcher`) otomatik arka plan kotasına düşer!
- **`Ping Shield`:** Yalnızca o anki tek aktif odak ailesi (ve yalnızca aktif
  `Game/Call` yokken) Yığın freninden muaf tutulur.
- **`SilentUploadShield`:** Görev çubuğunda görünür penceresi olan tüm masaüstü
  uygulamaları (+ 3 katmanlı aileleri) muaf tutulur; yalnızca penceresiz gerçek
  arka plan servisleri sessiz upload frenine girer.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import threading
import time
from typing import Any, Callable

import psutil

from config import PROTECTED_PROCESS_NAMES

# Üst kök kabul edilmeyecek Windows kabuk süreçleri
_SHELL_STOP_EXES: frozenset[str] = PROTECTED_PROCESS_NAMES | frozenset({
    "explorer.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "windowsterminal.exe",
    "conhost.exe",
    "system",
    "system idle process",
    "applicationframehost.exe",
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
    "searchhost.exe",
    "textinputhost.exe",
})

# Odak değişimini görmezden geleceğimiz geçici sistem katmanları
_TRANSIENT_OVERLAY_EXES: frozenset[str] = frozenset({
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "searchhost.exe",
    "textinputhost.exe",
})

LOCK_SCREEN_SENTINEL: str = "__locked__"

# Ortak klasör eşlemesinde ASLA "uygulama kökü" sayılmayacak genel sistem/kullanıcı klasörleri
_GENERIC_ROOT_DIRS: frozenset[str] = frozenset({
    "windows",
    "system32",
    "syswow64",
    "program files",
    "program files (x86)",
    "programdata",
    "users",
    "appdata",
    "local",
    "roaming",
    "programs",
    "temp",
    "bin",
    "common files",
    "windowsapps",
    "downloads",
    "desktop",
    "documents",
})

# Ortak klasör eşlemesinde tek bir uygulama kökü sayılmayacak üretici çatı klasörleri
# (örn. `Program Files\Epic Games\Fortnite` -> `epic games` değil `epic games\fortnite` alınır;
# böylece Fortnite oynarken Epic Games Launcher yanlışlıkla aileye dahil olmaz!)
_VENDOR_CONTAINER_DIRS: frozenset[str] = frozenset({
    "microsoft",
    "google",
    "adobe",
    "nvidia corporation",
    "intel",
    "riot games",
    "epic games",
    "valve",
    "steam",
    "steamapps",
    "common",
    "jetbrains",
    "mozilla",
})

# Farklı klasörlerde yaşayabilen doğrulanmış kritik eşlikçi süreçler
_COMPANION_PREFIXES: dict[str, tuple[str, ...]] = {
    "antigravity.exe": ("language_server",),
    "code.exe": ("code-tunnel",),
    "valorant-win64-shipping.exe": ("vgc.exe", "vgtray.exe"),
    "riotclientservices.exe": ("vgc.exe", "vgtray.exe"),
    "fortniteclient-win64-shipping.exe": ("easyanticheat", "beservice", "battleye"),
    "steam.exe": ("steamwebhelper.exe", "steamservice.exe"),
}

# Win32 pencere sabitleri (Görev Yöneticisi "Apps" ayrımıyla birebir aynı)
_GW_OWNER = 4
_GWL_EXSTYLE = -20
_WS_EX_TOOLWINDOW = 0x00000080
_WS_EX_APPWINDOW = 0x00040000
_DWMWA_CLOAKED = 14
_LOCK_EXES: frozenset[str] = frozenset({"lockapp.exe", "logonui.exe"})

# 64-bit Windows güvenli User32 / DWM ctypes imzaları (HANDLE/HWND kesilmesini önler)
_WIN_APIS_READY: bool = False
_WNDENUMPROC = (
    ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    if os.name == "nt"
    else None
)


def _get_win32_apis() -> tuple[Any, Any]:
    global _WIN_APIS_READY
    user32 = ctypes.windll.user32
    dwmapi = None
    try:
        dwmapi = ctypes.windll.dwmapi
    except Exception:
        pass
    if not _WIN_APIS_READY:
        try:
            user32.GetForegroundWindow.argtypes = []
            user32.GetForegroundWindow.restype = wintypes.HWND
            user32.IsWindowVisible.argtypes = [wintypes.HWND]
            user32.IsWindowVisible.restype = wintypes.BOOL
            user32.GetWindow.argtypes = [wintypes.HWND, wintypes.UINT]
            user32.GetWindow.restype = wintypes.HWND
            user32.GetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int]
            user32.GetWindowLongW.restype = ctypes.c_long
            user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
            user32.GetWindowTextLengthW.restype = ctypes.c_int
            user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
            user32.GetWindowThreadProcessId.restype = wintypes.DWORD
            if _WNDENUMPROC is not None:
                user32.EnumWindows.argtypes = [_WNDENUMPROC, wintypes.LPARAM]
                user32.EnumWindows.restype = wintypes.BOOL
                user32.EnumChildWindows.argtypes = [wintypes.HWND, _WNDENUMPROC, wintypes.LPARAM]
                user32.EnumChildWindows.restype = wintypes.BOOL
            if dwmapi is not None:
                dwmapi.DwmGetWindowAttribute.argtypes = [
                    wintypes.HWND,
                    wintypes.DWORD,
                    ctypes.c_void_p,
                    wintypes.DWORD,
                ]
                dwmapi.DwmGetWindowAttribute.restype = ctypes.c_long
        except Exception:
            pass
        _WIN_APIS_READY = True
    return user32, dwmapi


def _resolve_uwp_child_pid(user32: Any, hwnd: int, host_pid: int) -> int:
    """
    UWP / Microsoft Store uygulamaları (`ApplicationFrameHost.exe`) için alt
    `Windows.UI.Core.CoreWindow` penceresini tarayarak gerçek uygulama PID'ini çözer.
    """
    resolved = host_pid
    if _WNDENUMPROC is None:
        return resolved

    def _child_cb(child_hwnd: int, _lp: int) -> bool:
        nonlocal resolved
        try:
            pid_val = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(child_hwnd, ctypes.byref(pid_val))
            c_pid = int(pid_val.value)
            if c_pid and c_pid != host_pid:
                resolved = c_pid
                return False
        except Exception:
            pass
        return True

    try:
        user32.EnumChildWindows(hwnd, _WNDENUMPROC(_child_cb), 0)
    except Exception:
        pass
    return resolved


def extract_app_install_root(exe_path: str | None) -> str | None:
    """
    Verilen `.exe` yolundan güvenli, uygulamaya özgü kurulum kök klasörünü
    çıkarır (küçük harf, normalize edilmiş).

    Örnek:
    - `C:\\Users\\X\\AppData\\Local\\Programs\\Antigravity\\Antigravity.exe`
      -> `c:\\users\\x\\appdata\\local\\programs\\antigravity`
    - `C:\\Users\\X\\AppData\\Local\\Programs\\Antigravity\\resources\\bin\\language_server.exe`
      -> üst klasör olarak yukarıdaki kökle eşleşir!
    - `C:\\Windows\\System32\\svchost.exe` -> `None` (genel sistem klasörü)
    """
    if not exe_path:
        return None
    try:
        p = Path(os.path.normpath(exe_path))
        if not p.is_absolute():
            return None
        parent = p.parent
    except Exception:
        return None

    parts = parent.parts
    # Çok sığ (örn. C:\) veya son klasör adı genel sistem klasörü ise eşleme yapma
    if len(parts) < 3:
        return None

    low_parts = [part.lower().rstrip("\\/") for part in parts]
    # C:\Windows\... altındaki hiçbir şeyi klasör bazlı gruplama
    if len(low_parts) >= 2 and low_parts[1] == "windows":
        return None

    # Program Files\<App>, AppData\Local\Programs\<App> veya AppData\Local\<App>
    # Üretici/kütüphane çatı klasörlerinde (`Epic Games`, `Steam\steamapps\common`, `Riot Games`)
    # içteki gerçek oyun/uygulama klasörüne inilir ki launcher indirmesi oyunla birleşmesin.
    for anchor_idx, seg in enumerate(low_parts):
        if seg in ("program files", "program files (x86)", "programs", "local", "roaming") and anchor_idx + 1 < len(parts):
            idx = anchor_idx + 1
            if not low_parts[idx] or low_parts[idx] in _GENERIC_ROOT_DIRS:
                continue
            if low_parts[idx] in _VENDOR_CONTAINER_DIRS:
                while idx < len(parts) and low_parts[idx] in _VENDOR_CONTAINER_DIRS:
                    idx += 1
                if idx < len(parts) and low_parts[idx] and low_parts[idx] not in _GENERIC_ROOT_DIRS:
                    return str(Path(*parts[: idx + 1])).lower()
                return None
            return str(Path(*parts[: idx + 1])).lower()

    # Kök dizinde doğrudan `<Vendor>\<App>` kurulumu (örn. `C:\Riot Games\VALORANT\...` veya `D:\Steam\steamapps\common\CS2\...`)
    if len(low_parts) >= 2 and low_parts[1] in _VENDOR_CONTAINER_DIRS:
        idx = 1
        while idx < len(parts) and low_parts[idx] in _VENDOR_CONTAINER_DIRS:
            idx += 1
        if idx < len(parts) and low_parts[idx] and low_parts[idx] not in _GENERIC_ROOT_DIRS:
            return str(Path(*parts[: idx + 1])).lower()
        return None

    if parent.name.lower() in _GENERIC_ROOT_DIRS or parent.name.lower() in _VENDOR_CONTAINER_DIRS:
        return None
    return str(parent).lower()


def expand_process_family(
    seed_pids: set[int] | list[int],
    *,
    all_procs_snapshot: list[tuple[int, int, str, str | None]] | None = None,
) -> frozenset[str]:
    """
    Verilen başlangıç PID'leri için 3 katmanlı yardımcı süreç ailesini döndürür:
    1. Aynı `.exe` adına sahip kök sürece tırman + TÜM alt süreçleri topla
    2. Aynı uygulama kurulum klasöründen çalışan ayrık süreçleri ekle
    3. Doğrulanmış eşlikçi süreçleri (`_COMPANION_PREFIXES`) ekle

    `all_procs_snapshot` birim testleri için enjekte edilebilir:
    `[(pid, ppid, exe_lower, exe_path_or_none), ...]`.
    """
    if not seed_pids:
        return frozenset()

    # Süreç tablosunu tek seferde hafifçe oku
    if all_procs_snapshot is None:
        proc_rows: list[tuple[int, int, str, str | None]] = []
        for proc in psutil.process_iter(attrs=["pid", "ppid", "name", "exe"]):
            try:
                info = proc.info
                p_pid = int(info["pid"])
                p_ppid = int(info.get("ppid") or 0)
                p_name = (info.get("name") or "").strip().lower()
                p_exe = info.get("exe")
                if p_name:
                    proc_rows.append((p_pid, p_ppid, p_name, p_exe))
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
    else:
        proc_rows = list(all_procs_snapshot)

    by_pid: dict[int, tuple[int, str, str | None]] = {}
    children_map: dict[int, list[int]] = {}
    all_running_exes: set[str] = set()

    for pid, ppid, name, exe_path in proc_rows:
        by_pid[pid] = (ppid, name, exe_path)
        children_map.setdefault(ppid, []).append(pid)
        all_running_exes.add(name)

    family_exes: set[str] = set()
    root_dirs: set[str] = set()
    root_pids: set[int] = set()

    # Katman 1A: Her çekirdek PID için aynı `.exe` adına sahip en üst köke tırman
    for spid in seed_pids:
        entry = by_pid.get(int(spid))
        if entry is None:
            continue
        ppid, name, exe_path = entry
        if not name or name in _TRANSIENT_OVERLAY_EXES:
            continue
        family_exes.add(name)
        if name in _SHELL_STOP_EXES:
            continue

        cur_pid = int(spid)
        cur_path = exe_path
        for _ in range(8):
            parent_entry = by_pid.get(ppid)
            if parent_entry is None:
                break
            p_ppid, p_name, p_path = parent_entry
            if p_name == name and p_name not in _SHELL_STOP_EXES:
                cur_pid = ppid
                ppid = p_ppid
                cur_path = p_path or cur_path
            else:
                break

        root_pids.add(cur_pid)
        app_root = extract_app_install_root(cur_path)
        if app_root:
            root_dirs.add(app_root)

    # Katman 1B: Kök PID'lerin TÜM alt süreçlerini BFS ile topla (sınır yok!)
    visited: set[int] = set(root_pids)
    queue_pids: list[int] = list(root_pids)
    while queue_pids:
        cur = queue_pids.pop()
        for child_pid in children_map.get(cur, ()):
            if child_pid in visited:
                continue
            visited.add(child_pid)
            c_entry = by_pid.get(child_pid)
            if c_entry is None:
                continue
            _, c_name, _ = c_entry
            if c_name and c_name not in PROTECTED_PROCESS_NAMES:
                family_exes.add(c_name)
                queue_pids.append(child_pid)

    # Katman 2: Aynı uygulama kurulum klasöründen çalışan ayrık/bağımsız yardımcılar
    # Bu süreçlerin PID'leri de BFS köklerine eklenir ki onların başlattığı alt
    # süreçler (`language_server.exe` -> `node.exe` / `git.exe`) de korunsun!
    extra_bfs_pids: list[int] = []
    if root_dirs:
        dir_prefixes = tuple(d.replace("/", "\\") + "\\" for d in root_dirs)
        for p_pid, _ppid, name, exe_path in proc_rows:
            if not exe_path or name in PROTECTED_PROCESS_NAMES:
                continue
            p_low = exe_path.replace("/", "\\").lower()
            if p_low.startswith(dir_prefixes):
                family_exes.add(name)
                if p_pid not in visited:
                    visited.add(p_pid)
                    extra_bfs_pids.append(p_pid)

    # Katman 3: Farklı klasörde yaşayabilen doğrulanmış kritik eşlikçiler
    for primary_exe in list(family_exes):
        prefixes = _COMPANION_PREFIXES.get(primary_exe)
        if not prefixes:
            continue
        for p_pid, _ppid, running_exe, _p_exe in proc_rows:
            if running_exe in PROTECTED_PROCESS_NAMES:
                continue
            if any(running_exe == pref or running_exe.startswith(pref) for pref in prefixes):
                family_exes.add(running_exe)
                if p_pid not in visited:
                    visited.add(p_pid)
                    extra_bfs_pids.append(p_pid)

    # Katman 2 & 3 ile bulunan yardımcıların alt süreçlerini de (örn. MCP/node) topla
    while extra_bfs_pids:
        cur = extra_bfs_pids.pop()
        for child_pid in children_map.get(cur, ()):
            if child_pid in visited:
                continue
            visited.add(child_pid)
            c_entry = by_pid.get(child_pid)
            if c_entry is None:
                continue
            _, c_name, _ = c_entry
            if c_name and c_name not in PROTECTED_PROCESS_NAMES:
                family_exes.add(c_name)
                extra_bfs_pids.append(child_pid)

    return frozenset(family_exes)


def _list_visible_taskbar_pids(own_pid: int, by_pid_name: dict[int, str] | None = None) -> set[int]:
    """
    Windows Görev Yöneticisi'ndeki "Apps" kriterleriyle (görünür, başlıklı,
    sahipsiz veya `WS_EX_APPWINDOW`, ToolWindow olmayan ve DWM tarafından
    gizlenmemiş) görev çubuğu penceresine sahip tüm kullanıcı PID'lerini döndürür.
    UWP (`ApplicationFrameHost.exe`) pencerelerinin gerçek çocuk PID'ini çözer.
    """
    if os.name != "nt":
        return set()

    user32, dwmapi = _get_win32_apis()
    pids: set[int] = set()
    if _WNDENUMPROC is None:
        return pids

    def _callback(hwnd: int, _lparam: int) -> bool:
        try:
            if not user32.IsWindowVisible(hwnd):
                return True
            ex_style = int(user32.GetWindowLongW(hwnd, _GWL_EXSTYLE))
            if ex_style & _WS_EX_TOOLWINDOW:
                return True
            has_owner = bool(user32.GetWindow(hwnd, _GW_OWNER))
            if has_owner and not (ex_style & _WS_EX_APPWINDOW):
                return True
            if user32.GetWindowTextLengthW(hwnd) <= 0:
                return True
            if dwmapi is not None:
                cloaked = ctypes.c_int(0)
                hr = dwmapi.DwmGetWindowAttribute(
                    hwnd,
                    _DWMWA_CLOAKED,
                    ctypes.byref(cloaked),
                    ctypes.sizeof(cloaked),
                )
                if hr == 0 and cloaked.value != 0:
                    return True
            pid_val = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid_val))
            pid = int(pid_val.value)
            if pid and pid != own_pid:
                if by_pid_name is not None and by_pid_name.get(pid) == "applicationframehost.exe":
                    pid = _resolve_uwp_child_pid(user32, hwnd, pid)
                if pid and pid != own_pid:
                    pids.add(pid)
        except Exception:
            pass
        return True

    try:
        user32.EnumWindows(_WNDENUMPROC(_callback), 0)
    except Exception:
        pass
    return pids


def detect_presence_windows(
    self_pid: int | None = None,
) -> tuple[str | None, frozenset[str], frozenset[str]]:
    """
    Tek bir hafif geçişte 3 bilgiyi birden döndürür:
    1. `fg_primary`: Şu an odaktaki ana `.exe`:
       - FlowCap kendi penceresi odaktaysa `None` (son odak ailesi korunur),
       - Kilit ekranı (`LockApp.exe`) veya boş masaüstündeyse `"__locked__"`
         (Mobile Cap'te eski uygulama süresiz Focus VIP KALMAZ!).
    2. `fg_family`: Odaktaki uygulamanın 3 katmanlı yardımcı ailesi (UWP dahil).
    3. `desktop_family`: Görev çubuğunda görünür tüm kullanıcı uygulamalarının
       3 katmanlı yardımcı aileleri (UploadShield yanlış pozitiflerini sıfırlar).
    """
    if os.name != "nt":
        return None, frozenset(), frozenset()

    own_pid = os.getpid() if self_pid is None else int(self_pid)

    # Süreç listesini tek seferde oku (hem foreground hem desktop ailesi paylaşsın)
    proc_rows: list[tuple[int, int, str, str | None]] = []
    by_pid_name: dict[int, str] = {}
    for proc in psutil.process_iter(attrs=["pid", "ppid", "name", "exe"]):
        try:
            info = proc.info
            p_pid = int(info["pid"])
            p_ppid = int(info.get("ppid") or 0)
            p_name = (info.get("name") or "").strip().lower()
            if p_name:
                proc_rows.append((p_pid, p_ppid, p_name, info.get("exe")))
                by_pid_name[p_pid] = p_name
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    # 1. Ön plandaki pencere (UWP ApplicationFrameHost çözümü + Kilit Ekranı ayrımı)
    fg_primary: str | None = None
    fg_family: frozenset[str] = frozenset()
    try:
        user32, _dwm = _get_win32_apis()
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            fg_primary = "__locked__"
        else:
            pid_val = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid_val))
            fg_pid = int(pid_val.value)
            if fg_pid and fg_pid != own_pid:
                cand_name = by_pid_name.get(fg_pid)
                if cand_name is None:
                    # Süreç taramasından milisaniyeler sonra yeni açılan ön plan penceresini kaçırma
                    try:
                        fg_proc = psutil.Process(fg_pid)
                        raw_n = (fg_proc.name() or "").strip().lower()
                        if raw_n:
                            try:
                                fg_ppid = int(fg_proc.ppid() or 0)
                            except Exception:
                                fg_ppid = 0
                            try:
                                fg_exe = fg_proc.exe()
                            except Exception:
                                fg_exe = None
                            proc_rows.append((fg_pid, fg_ppid, raw_n, fg_exe))
                            by_pid_name[fg_pid] = raw_n
                            cand_name = raw_n
                    except Exception:
                        cand_name = None
                if cand_name == "applicationframehost.exe":
                    fg_pid = _resolve_uwp_child_pid(user32, hwnd, fg_pid)
                    cand_name = by_pid_name.get(fg_pid)
                    if cand_name is None and fg_pid:
                        try:
                            uwp_proc = psutil.Process(fg_pid)
                            raw_n = (uwp_proc.name() or "").strip().lower()
                            if raw_n:
                                try:
                                    uwp_exe = uwp_proc.exe()
                                except Exception:
                                    uwp_exe = None
                                proc_rows.append((fg_pid, 0, raw_n, uwp_exe))
                                by_pid_name[fg_pid] = raw_n
                                cand_name = raw_n
                        except Exception:
                            cand_name = None
                if cand_name in _LOCK_EXES:
                    fg_primary = "__locked__"
                elif cand_name and cand_name not in _TRANSIENT_OVERLAY_EXES:
                    fg_primary = cand_name
                    fg_family = expand_process_family({fg_pid}, all_procs_snapshot=proc_rows)
    except Exception:
        pass

    # 2. Görev çubuğundaki tüm görünür masaüstü pencereleri (+ 3 katmanlı aileleri)
    visible_pids = _list_visible_taskbar_pids(own_pid, by_pid_name=by_pid_name)
    user_visible_pids = {
        pid for pid in visible_pids if by_pid_name.get(pid, "") not in _SHELL_STOP_EXES
    }
    desktop_family = expand_process_family(user_visible_pids, all_procs_snapshot=proc_rows)

    return fg_primary, fg_family, desktop_family


class ActivePresenceTracker:
    """
    Odak uygulaması (+ 3 katmanlı yardımcı ailesi) ile görünür masaüstü
    uygulamalarını periyodik olarak takip edip tüm çekirdek modülleri besler:

    - `active_focus_exes()` (Mobile Cap için): O anki odak ailesi + son
      `grace_s` (varsayılan **90 sn**) içinde etkileşim kurulan uygulama aileleri.
      *(Görev çubuğunda uzun süre dokunulmadan bekleyen Epic/Steam gibi araçlar
      90 sn sonra otomatik Mobile Cap kotasına döner; aktif kullanılan Antigravity
      + `language_server.exe` + `node.exe` ise kısa pencere geçişlerinde asla kesilmez!)*
    - `immediate_focus_exes()` (Ping Shield için): Yalnızca o anki tek aktif
      odak ailesi (arkada indirme yapan başka bir pencere pingi bozmasın diye).
    - `upload_exempt_exes()` (SilentUploadShield için): Tüm görünür masaüstü
      uygulamaları (+ 3 katmanlı aileleri) + `active_focus_exes()`.
    """

    def __init__(
        self,
        *,
        on_focus_changed: Callable[[frozenset[str]], None] | None = None,
        detector: Callable[[], tuple[str | None, frozenset[str], frozenset[str]]] | None = None,
        clock: Callable[[], float] = time.monotonic,
        poll_interval_s: float = 1.0,
        grace_s: float = 90.0,
    ) -> None:
        self._on_focus_changed = on_focus_changed
        self._custom_detector = detector is not None
        self._detector = detector or detect_presence_windows
        self._clock = clock
        self._poll_interval_s = max(0.3, float(poll_interval_s))
        self._grace_s = max(0.0, float(grace_s))

        self._lock = threading.Lock()
        self._current_primary: str | None = None
        self._current_family: frozenset[str] = frozenset()
        self._desktop_family: frozenset[str] = frozenset()
        self._recent_seen: dict[str, float] = {}
        self._active_focus: frozenset[str] = frozenset()
        self._last_hwnd: int | None = None
        self._last_full_scan: float = -1e9

        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self.poll_once()
        self._thread = threading.Thread(
            target=self._run_loop,
            name="FlowCap-Presence",
            daemon=True,
        )
        self._thread.start()

    def stop(self, timeout: float = 1.5) -> None:
        self._stop_event.set()
        t = self._thread
        self._thread = None
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=timeout)
        with self._lock:
            self._active_focus = frozenset()
            self._current_primary = None
            self._current_family = frozenset()
            self._desktop_family = frozenset()
            self._recent_seen.clear()
            self._last_hwnd = None
            self._last_full_scan = -1e9
        if self._on_focus_changed is not None:
            self._on_focus_changed(frozenset())

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.poll_once()
            except Exception:
                pass
            self._stop_event.wait(timeout=self._poll_interval_s)

    def poll_once(self) -> frozenset[str]:
        now = self._clock()

        # CPU Optimizasyonu: Varsayılan Windows dedektöründe ön plan HWND değişmediyse
        # ve son tam süreç taraması < 4.0 sn önceyse 300 süreçlik psutil taramasını atla!
        skip_full = False
        if not self._custom_detector and os.name == "nt":
            try:
                user32, _ = _get_win32_apis()
                cur_hwnd = int(user32.GetForegroundWindow() or 0)
                if cur_hwnd == self._last_hwnd and (now - self._last_full_scan) < 4.0:
                    skip_full = True
                else:
                    self._last_hwnd = cur_hwnd
            except Exception:
                pass

        if skip_full:
            changed = False
            with self._lock:
                if self._current_family:
                    for exe in self._current_family:
                        self._recent_seen[exe] = now
                cutoff = now - self._grace_s
                new_active = frozenset(exe for exe, ts in self._recent_seen.items() if ts >= cutoff)
                if new_active != self._active_focus:
                    self._active_focus = new_active
                    changed = True
                snapshot_set = self._active_focus
            if changed and self._on_focus_changed is not None:
                try:
                    self._on_focus_changed(snapshot_set)
                except Exception:
                    pass
            return snapshot_set

        self._last_full_scan = now
        try:
            primary, fg_fam, desk_fam = self._detector()
        except Exception:
            primary, fg_fam, desk_fam = None, frozenset(), frozenset()

        changed = False
        with self._lock:
            self._desktop_family = frozenset(e.strip().lower() for e in desk_fam if e and e.strip())

            if primary == "__locked__":
                # Kilit ekranı (Win+L) veya boş masaüstü: aktif odak bırakılır ki
                # önceki uygulama ekran kilitliyken süresiz Focus VIP kalmasın!
                self._current_primary = None
                self._current_family = frozenset()
            elif primary:
                norm_p = primary.strip().lower()
                norm_fam = frozenset(e.strip().lower() for e in fg_fam if e and e.strip()) | {norm_p}
                self._current_primary = norm_p
                self._current_family = norm_fam
                for exe in norm_fam:
                    self._recent_seen[exe] = now
            elif self._current_family:
                # Yalnızca FlowCap kendi penceresi odaktayken son gerçek odak ailesini taze tut
                for exe in self._current_family:
                    self._recent_seen[exe] = now

            cutoff = now - self._grace_s
            active = {exe for exe, ts in self._recent_seen.items() if ts >= cutoff}
            if len(self._recent_seen) > 256:
                for k in [k for k, ts in self._recent_seen.items() if ts < cutoff]:
                    self._recent_seen.pop(k, None)

            new_active = frozenset(active)
            if new_active != self._active_focus:
                self._active_focus = new_active
                changed = True
            snapshot_set = self._active_focus

        if changed and self._on_focus_changed is not None:
            try:
                self._on_focus_changed(snapshot_set)
            except Exception:
                pass
        return snapshot_set

    def active_focus_exes(self) -> frozenset[str]:
        """Mobile Cap için: mevcut odak ailesi + son 90 sn etkileşimli uygulamalar."""
        with self._lock:
            return self._active_focus

    def immediate_focus_exes(self) -> frozenset[str]:
        """Ping Shield için: yalnızca şu an odaktaki tek uygulama ailesi."""
        with self._lock:
            return self._current_family

    def upload_exempt_exes(self) -> frozenset[str]:
        """SilentUploadShield için: tüm açık masaüstü pencereleri (+ 3 katmanlı aileleri)."""
        with self._lock:
            return self._desktop_family | self._active_focus

    def current_primary(self) -> str | None:
        with self._lock:
            return self._current_primary

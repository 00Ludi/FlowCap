"""
FlowCap — Windows Sistem Yardımcıları (core/winsys.py)
======================================================
Windows'a özgü düşük seviyeli işletim sistemi etkileşimlerini tek bir modülde
toplar:
- Yönetici (Administrator) yetkisi kontrolü (`is_admin`)
- UAC penceresi ile yönetici olarak yeniden başlatma (`relaunch_as_admin`)
- Konsolsuz (`pythonw.exe`) çalışırken kullanıcıya uyarı göstermek için
  yerel Windows iletişim kutusu (`show_message_box`)
- Aynı anda birden fazla FlowCap örneğinin açılmasını engelleyen adlandırılmış
  Win32 Mutex (`SingleInstanceMutex`)

Not: Task Scheduler (Windows ile başlatma) ve yerel ICMP Ping fonksiyonları
Faz 3'te bu modüle eklenecektir.
"""

from __future__ import annotations

import ctypes
import logging
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape

logger = logging.getLogger("flowcap.winsys")

_CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
TASK_NAME = "FlowCap"

# Windows MessageBox sabitleri
MB_OK = 0x00000000
MB_YESNO = 0x00000004
MB_ICONERROR = 0x00000010
MB_ICONQUESTION = 0x00000020
MB_ICONWARNING = 0x00000030
MB_ICONINFORMATION = 0x00000040
IDYES = 6

# Win32 hata kodu: aynı isimde mutex zaten mevcut
ERROR_ALREADY_EXISTS = 183

# 64-bit Windows'ta WinDLL sarmalayıcılarını tek sefer yükle ve imzalarını kilitle
_kernel32_handle = None
_iphlpapi_handle = None


def _get_kernel32():
    global _kernel32_handle
    if _kernel32_handle is None:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
        k32.CreateMutexW.restype = ctypes.c_void_p
        k32.OpenMutexW.argtypes = [ctypes.c_uint32, ctypes.c_bool, ctypes.c_wchar_p]
        k32.OpenMutexW.restype = ctypes.c_void_p
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        k32.CloseHandle.restype = ctypes.c_bool
        _kernel32_handle = k32
    return _kernel32_handle


def is_instance_already_running(name: str = "Global\\FlowCap_SingleInstance") -> bool:
    """
    UAC yükseltme penceresi göstermeden önce başka bir FlowCap örneğinin
    halihazırda çalışıp çalışmadığını hızlıca kontrol eder.
    """
    if os.name != "nt":
        return False
    SYNCHRONIZE = 0x00100000
    ERROR_ACCESS_DENIED = 5
    try:
        k32 = _get_kernel32()
        for candidate in (name, "Local\\" + name[len("Global\\"):] if name.startswith("Global\\") else ""):
            if not candidate:
                continue
            handle = k32.OpenMutexW(SYNCHRONIZE, False, candidate)
            if handle:
                k32.CloseHandle(ctypes.c_void_p(handle))
                return True
            if ctypes.get_last_error() == ERROR_ACCESS_DENIED:
                # Yükseltilmiş (Admin) bir FlowCap örneği bu mutex'i zaten elinde tutuyor
                return True
    except Exception:
        pass
    return False


def _get_iphlpapi():
    global _iphlpapi_handle
    if _iphlpapi_handle is None:
        dll = ctypes.WinDLL("iphlpapi")
        dll.IcmpCreateFile.argtypes = []
        dll.IcmpCreateFile.restype = ctypes.c_void_p
        dll.IcmpCloseHandle.argtypes = [ctypes.c_void_p]
        dll.IcmpCloseHandle.restype = ctypes.c_bool
        dll.IcmpSendEcho.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_char_p,
            ctypes.c_uint16,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
        ]
        dll.IcmpSendEcho.restype = ctypes.c_uint32
        dll.GetBestRoute.argtypes = [
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.POINTER(_MibIpForwardRow),
        ]
        dll.GetBestRoute.restype = ctypes.c_uint32
        _iphlpapi_handle = dll
    return _iphlpapi_handle


def _decode_console_bytes(raw: bytes | None) -> str:
    """Windows `schtasks` OEM/UTF-16/UTF-8 çıktılarını tüm dillerde çökmeden çözer."""
    if not raw:
        return ""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    for enc in ("utf-8", "oem", "mbcs"):
        try:
            return raw.decode(enc)
        except Exception:
            continue
    return raw.decode("utf-8", errors="replace")


def is_admin() -> bool:
    """
    Mevcut sürecin Windows Yönetici (Administrator) ayrıcalıklarına sahip olup
    olmadığını döndürür.

    `shell32.IsUserAnAdmin()` çağrısı başarısız olursa güvenli tarafta kalıp
    False döner.
    """
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def show_message_box(title: str, text: str, flags: int = MB_OK | MB_ICONINFORMATION) -> int:
    """
    Windows'un yerel `MessageBoxW` iletişim kutusunu gösterir.
    `pythonw.exe` ile konsol olmadan çalışırken kritik uyarıları (örneğin
    yönetici yetkisi eksikliği) kullanıcıya iletmek için kullanılır.
    """
    try:
        return int(ctypes.windll.user32.MessageBoxW(None, str(text), str(title), int(flags)))
    except Exception as exc:
        logger.warning("MessageBoxW gösterilemedi: %s", exc)
        return 0


def _is_frozen_exe() -> bool:
    return bool(getattr(sys, "frozen", False))


def relaunch_as_admin(script_path: Path | str, extra_args: list[str] | None = None) -> bool:
    """
    Mevcut Python yorumlayıcısı veya derlenmiş FlowCap.exe ile Windows UAC
    ("runas") üzerinden yönetici yetkisiyle yeniden başlatır.

    Başlatma isteği Windows tarafından kabul edilirse True (dönüş değeri > 32),
    kullanıcı UAC penceresini reddederse veya hata olursa False döner.
    """
    frozen = _is_frozen_exe()
    exe_path = Path(sys.executable).resolve()
    args: list[str] = [] if frozen else [f'"{Path(script_path).resolve()}"']
    if extra_args:
        for arg in extra_args:
            # Boşluk içeren argümanları güvenli şekilde tırnakla
            if " " in arg and not (arg.startswith('"') and arg.endswith('"')):
                args.append(f'"{arg}"')
            else:
                args.append(arg)
    params = " ".join(args)
    workdir = str(exe_path.parent if frozen else Path(script_path).resolve().parent)

    try:
        shell32 = ctypes.windll.shell32
        shell32.ShellExecuteW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_int,
        ]
        shell32.ShellExecuteW.restype = ctypes.c_void_p
        # ShellExecuteW: dönüş değeri > 32 ise başarılı kabul edilir
        ret = shell32.ShellExecuteW(
            None,
            "runas",
            str(exe_path),
            params,
            workdir,
            1,  # SW_SHOWNORMAL
        )
        return int(ret or 0) > 32
    except Exception as exc:
        logger.error("Yönetici olarak yeniden başlatma başarısız: %s", exc)
        return False


class SingleInstanceMutex:
    """
    Aynı anda yalnızca tek bir FlowCap örneğinin çalışmasını garanti eden
    Win32 adlandırılmış mutex sarmalayıcısı.

    İkinci bir örnek başlatıldığında (örneğin hem Task Scheduler hem kullanıcı
    manuel açtığında) iki ayrı WinDivert oturumunun çakışmasını önler.
    """

    def __init__(self, name: str = "Global\\FlowCap_SingleInstance") -> None:
        self.name = name
        self._handle: int | None = None
        self.already_running: bool = False

    def acquire(self) -> bool:
        """
        Mutex'i almaya çalışır.
        - İlk örnek ise True döner.
        - Zaten çalışan bir örnek varsa False döner ve `already_running = True` olur.
        """
        kernel32 = _get_kernel32()
        handle = kernel32.CreateMutexW(None, False, self.name)
        last_err = ctypes.get_last_error()

        if not handle:
            # ERROR_ACCESS_DENIED (5): Yükseltilmiş (Admin) bir FlowCap örneği Global mutex'i
            # zaten tutuyor -> Local'e düşüp ikinci örnek başlatma!
            if last_err == 5 and self.name.startswith("Global\\"):
                self.already_running = True
                return False
            # Diğer yetki durumlarında Local isim alanına düş
            if self.name.startswith("Global\\"):
                local_name = "Local\\" + self.name[len("Global\\"):]
                handle = kernel32.CreateMutexW(None, False, local_name)
                last_err = ctypes.get_last_error()

        if not handle:
            logger.warning("Tek-örnek mutex oluşturulamadı (err=%s); devam ediliyor.", last_err)
            return True

        self._handle = int(handle)
        if last_err == ERROR_ALREADY_EXISTS:
            self.already_running = True
            self.release()
            return False

        self.already_running = False
        return True

    def release(self) -> None:
        """Alınmış mutex tutamacını temiz şekilde serbest bırakır."""
        if self._handle is not None:
            try:
                _get_kernel32().CloseHandle(ctypes.c_void_p(self._handle))
            except Exception:
                pass
            self._handle = None

    def __enter__(self) -> "SingleInstanceMutex":
        self.acquire()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.release()


# ---------------------------------------------------------------------------
# Task Scheduler ile Admin Yetkili Otomatik Başlatma (Kullanıcı Seçimli)
# ---------------------------------------------------------------------------
def _resolve_pythonw_path(pythonw_path: Path | str | None = None) -> Path:
    """
    Mevcut Python yorumlayıcısının yanındaki konsolsuz `pythonw.exe` yolunu
    bulur; derlenmiş FlowCap.exe modunda doğrudan `sys.executable` döndürür.
    """
    if pythonw_path is not None:
        return Path(pythonw_path).resolve()
    exe = Path(sys.executable).resolve()
    if _is_frozen_exe():
        return exe
    candidate = exe.with_name("pythonw.exe")
    return candidate if candidate.exists() else exe


def _build_task_xml(pythonw: Path, script_path: Path) -> str:
    """
    Windows Task Scheduler XML şablonunu üretir:
    - Yalnızca mevcut kullanıcı oturum açtığında, 10 saniye gecikmeyle başlar.
    - HighestAvailable + InteractiveToken: UAC sormadan admin, tepsi ikonu görünür.
    - Pil kısıtı kapalı (laptopta pille açılırken de çalışır).
    - ExecutionTimeLimit = PT0S (72 saat sonra kesilmez).
    - MultipleInstancesPolicy = IgnoreNew (çift örnek engeli).
    """
    domain = os.environ.get("USERDOMAIN", "")
    user = os.environ.get("USERNAME", "")
    user_id = f"{domain}\\{user}" if domain and user else user

    frozen_direct = _is_frozen_exe() and pythonw.resolve() == Path(sys.executable).resolve()
    cmd = xml_escape(str(pythonw))
    args = xml_escape("--autostart" if frozen_direct else f'"{script_path.resolve()}" --autostart')
    workdir = xml_escape(str(pythonw.parent if frozen_direct else script_path.resolve().parent))
    user_xml = f"<UserId>{xml_escape(user_id)}</UserId>" if user_id else ""

    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>FlowCap — Uygulama bazlı ağ hızı sınırlayıcı ve Disk I/O izleyicisi</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <Delay>PT10S</Delay>
      {user_xml}
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      {user_xml}
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{cmd}</Command>
      <Arguments>{args}</Arguments>
      <WorkingDirectory>{workdir}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""


def install_autostart(
    script_path: Path | str,
    pythonw_path: Path | str | None = None,
) -> tuple[bool, str]:
    """
    Windows Görev Zamanlayıcı'da `FlowCap` görevini oluşturur/günceller.
    Yönetici yetkisi gerektirir. `(başarılı_mı, mesaj)` döndürür.
    """
    if os.name != "nt":
        return False, "Yalnızca Windows üzerinde desteklenir."

    pythonw = _resolve_pythonw_path(pythonw_path)
    script = Path(script_path).resolve()
    xml_content = _build_task_xml(pythonw, script)

    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-16",
            suffix=".xml",
            delete=False,
        ) as tmp:
            tmp.write(xml_content)
            tmp_path = tmp.name

        proc = subprocess.run(
            ["schtasks", "/Create", "/TN", TASK_NAME, "/XML", tmp_path, "/F"],
            capture_output=True,
            timeout=10,
            creationflags=_CREATE_NO_WINDOW,
        )
        if proc.returncode == 0:
            logger.info("Task Scheduler otomatik başlatma görevi kuruldu: %s", script)
            return True, "Windows startup task enabled."
        err = (_decode_console_bytes(proc.stderr) or _decode_console_bytes(proc.stdout)).strip()
        logger.error("Task Scheduler görevi kurulamadı: %s", err)
        return False, f"Failed to create startup task: {err}"
    except Exception as exc:
        logger.error("Task Scheduler kurulum hatası: %s", exc)
        return False, str(exc)
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def remove_autostart() -> tuple[bool, str]:
    """Windows Görev Zamanlayıcı'daki `FlowCap` görevini kaldırır."""
    if os.name != "nt":
        return False, "Supported on Windows only."
    try:
        proc = subprocess.run(
            ["schtasks", "/Delete", "/TN", TASK_NAME, "/F"],
            capture_output=True,
            timeout=10,
            creationflags=_CREATE_NO_WINDOW,
        )
        if proc.returncode == 0:
            logger.info("Task Scheduler otomatik başlatma görevi kaldırıldı.")
            return True, "Windows startup task disabled."
        # Görev zaten yoksa (dilden bağımsız Query kontrolüyle doğrula) başarı say
        err_str = (_decode_console_bytes(proc.stderr) or _decode_console_bytes(proc.stdout)).strip()
        out = err_str.lower()
        if (
            "cannot find" in out
            or "bulunamıyor" in out
            or "sistem belirtilen" in out
            or not autostart_status().get("installed", True)
        ):
            return True, "Startup task was not installed."
        return False, err_str or "Failed to remove startup task."
    except Exception as exc:
        logger.error("Task Scheduler kaldırma hatası: %s", exc)
        return False, str(exc)


def autostart_status() -> dict[str, object]:
    """`FlowCap` görevinin kurulu olup olmadığını ve içindeki komut yolunu döndürür."""
    if os.name != "nt":
        return {"installed": False, "xml": ""}
    try:
        proc = subprocess.run(
            ["schtasks", "/Query", "/TN", TASK_NAME, "/XML"],
            capture_output=True,
            timeout=8,
            creationflags=_CREATE_NO_WINDOW,
        )
        if proc.returncode == 0:
            return {"installed": True, "xml": _decode_console_bytes(proc.stdout)}
    except Exception:
        pass
    return {"installed": False, "xml": ""}


def reconcile_autostart(enabled: bool, script_path: Path | str) -> None:
    """
    `config.json` içindeki `autostart.enabled` ayarı ile Windows Task Scheduler
    arasındaki tutarsızlığı giderir (ör. proje veya Python venv klasörü taşındıysa yeniler).
    """
    status = autostart_status()
    installed = bool(status["installed"])
    if enabled:
        xml_txt = str(status["xml"])
        expected_python = xml_escape(str(_resolve_pythonw_path()))
        if _is_frozen_exe():
            needs_update = (not installed) or (expected_python not in xml_txt)
        else:
            expected_script = xml_escape(str(Path(script_path).resolve()))
            needs_update = (not installed) or (expected_script not in xml_txt) or (expected_python not in xml_txt)
        if needs_update:
            install_autostart(script_path)
    else:
        if installed:
            remove_autostart()


# ---------------------------------------------------------------------------
# Yerel Windows ICMP Ping (iphlpapi.dll — Harici ping.exe Süreci Açmaz)
# ---------------------------------------------------------------------------
class _IcmpEchoReply(ctypes.Structure):
    """Windows 64-bit `ICMP_ECHO_REPLY` yapısı (iphlpapi.dll)."""

    _fields_ = [
        ("Address", ctypes.c_uint32),
        ("Status", ctypes.c_uint32),
        ("RoundTripTime", ctypes.c_uint32),
        ("DataSize", ctypes.c_uint16),
        ("Reserved", ctypes.c_uint16),
        ("Data", ctypes.c_void_p),
        ("Options_Ttl", ctypes.c_ubyte),
        ("Options_Tos", ctypes.c_ubyte),
        ("Options_Flags", ctypes.c_ubyte),
        ("Options_OptionsSize", ctypes.c_ubyte),
        ("Options_OptionsData", ctypes.c_void_p),
    ]


def icmp_ping(host: str = "8.8.8.8", timeout_ms: int = 1000) -> float | None:
    """
    Windows `iphlpapi.dll` (`IcmpSendEcho`) üzerinden tek bir ICMP Echo paketi
    gönderip gidiş-dönüş süresini (milisaniye) döndürür.

    Alt süreç (`ping.exe`) başlatmadığı için neredeyse sıfır CPU maliyeti vardır.
    Ulaşılamazsa veya zaman aşımına uğrarsa None döner.
    """
    if os.name != "nt":
        return None
    try:
        ip_str = socket.gethostbyname(host)
        ip_int = struct.unpack("<I", socket.inet_aton(ip_str))[0]
    except OSError:
        return None

    try:
        iphlpapi = _get_iphlpapi()
        handle = iphlpapi.IcmpCreateFile()
        if not handle or handle == ctypes.c_void_p(-1).value:
            return None
        try:
            payload = b"FlowCapPing12345"
            reply_size = ctypes.sizeof(_IcmpEchoReply) + len(payload) + 16
            reply_buf = ctypes.create_string_buffer(reply_size)
            count = iphlpapi.IcmpSendEcho(
                handle,
                ip_int,
                payload,
                len(payload),
                None,
                reply_buf,
                reply_size,
                int(timeout_ms),
            )
            if count > 0:
                reply = _IcmpEchoReply.from_buffer_copy(reply_buf)
                if reply.Status == 0:  # IP_SUCCESS
                    return float(reply.RoundTripTime)
            return None
        finally:
            iphlpapi.IcmpCloseHandle(handle)
    except Exception:
        return None


def udp_dns_ping(host: str = "1.1.1.1", port: int = 53, timeout_ms: int = 900) -> float | None:
    """
    ICMP engelli ağlarda (ör. eduroam / kampüs Wi-Fi) TCP:443 SYN tarpitine
    yakalanmadan gerçek 1-RTT ağ gecikmesini ölçmek için durumsuz `UDP:53`
    DNS sorgusu gönderir.

    Teknik avantajlar:
    - Oyunlarla birebir aynı taşıma protokolünü (**durumsuz UDP**) kullanır.
    - Sıfır TCP el sıkışması, sıfır `TIME_WAIT` soket birikimi, sıfır SYN-flood cezası.
    - 17 baytlık özyinelemesiz (`RD=0`) kök `.` NS sorgusu tüm DNS sunucuları
      (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`) tarafından doğrudan RAM'den `<0.1 ms`'de yanıtlanır.
    - Port 53 `VITAL_PORTS` içinde olduğundan FlowCap kendi paketini asla geciktirmez.
    """
    timeout_s = max(0.1, float(timeout_ms) / 1000.0)
    sock: socket.socket | None = None
    try:
        txid = os.urandom(2)
        # RFC 1035: [TXID:2][Flags=0x0000 (RD=0):2][QD=1:2][AN=0][NS=0][AR=0] + QNAME="." QTYPE=NS(2) QCLASS=IN(1)
        query = txid + b"\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01"
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout_s)
        start = time.monotonic()
        sock.sendto(query, (host, int(port)))
        resp, _addr = sock.recvfrom(512)
        rtt_ms = (time.monotonic() - start) * 1000.0
        if len(resp) >= 12 and resp[:2] == txid:
            return round(rtt_ms, 2)
        return None
    except OSError:
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def tcp_ping(host: str = "1.1.1.1", port: int = 443, timeout_ms: int = 1000) -> float | None:
    """
    Hem ICMP hem UDP:53 engelliyse son çare olarak kullanılan hafif TCP el
    sıkışma RTT ölçümü (ms).

    `SO_LINGER(1, 0)` ile kapatıldığında `TIME_WAIT` soket yığılmasını önler;
    FlowCap'in kendi PID'sinden çıktığı için `SafetyFilter` Katman 2 tarafından
    her zaman dokunulmaz (`PASS_SAFE`) olarak geçirilir.
    """
    timeout_s = max(0.1, float(timeout_ms) / 1000.0)
    sock: socket.socket | None = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout_s)
        # TIME_WAIT birikimini önlemek için kapanışta temiz RST gönder
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("hh", 1, 0))
        except OSError:
            pass
        start = time.monotonic()
        sock.connect((host, int(port)))
        rtt_ms = (time.monotonic() - start) * 1000.0
        return round(rtt_ms, 2)
    except OSError:
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Aktif Ağ Arayüzü & Varsayılan Ağ Geçidi Tespiti (Sıfır Alt Süreç)
# ---------------------------------------------------------------------------
class _MibIpForwardRow(ctypes.Structure):
    """Windows `MIB_IPFORWARDROW` yapısı (`iphlpapi.GetBestRoute`, 14 x DWORD)."""

    _fields_ = [
        ("dwForwardDest", ctypes.c_uint32),
        ("dwForwardMask", ctypes.c_uint32),
        ("dwForwardPolicy", ctypes.c_uint32),
        ("dwForwardNextHop", ctypes.c_uint32),
        ("dwForwardIfIndex", ctypes.c_uint32),
        ("dwForwardType", ctypes.c_uint32),
        ("dwForwardProto", ctypes.c_uint32),
        ("dwForwardAge", ctypes.c_uint32),
        ("dwForwardNextHopAS", ctypes.c_uint32),
        ("dwForwardMetric1", ctypes.c_uint32),
        ("dwForwardMetric2", ctypes.c_uint32),
        ("dwForwardMetric3", ctypes.c_uint32),
        ("dwForwardMetric4", ctypes.c_uint32),
        ("dwForwardMetric5", ctypes.c_uint32),
    ]


def get_outbound_local_ip(target_ip: str = "1.1.1.1") -> str | None:
    """
    Ağa HİÇBİR paket göndermeden, işletim sisteminin dış internete çıkmak için
    seçtiği aktif yerel IPv4 adresini döndürür (< 0.1 ms).
    """
    sock: socket.socket | None = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect((target_ip, 80))
        local_ip = sock.getsockname()[0]
        return str(local_ip) if local_ip and not str(local_ip).startswith("127.") else None
    except OSError:
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def get_default_gateway_ip(target_ip: str = "1.1.1.1") -> str | None:
    """
    Windows `iphlpapi.dll` (`GetBestRoute`) ile harici alt süreç açmadan
    aktif IPv4 varsayılan ağ geçidini (örn. `192.168.43.1` veya `172.20.10.1`)
    döndürür. Mobil hotspot ağ geçidi sezgisi için kullanılır.
    """
    if os.name != "nt":
        return None
    try:
        dest_int = struct.unpack("<I", socket.inet_aton(target_ip))[0]
        iphlpapi = _get_iphlpapi()
        row = _MibIpForwardRow()
        ret = iphlpapi.GetBestRoute(dest_int, 0, ctypes.byref(row))
        if ret != 0:
            return None
        gw = socket.inet_ntoa(struct.pack("<I", row.dwForwardNextHop))
        return None if gw == "0.0.0.0" else gw
    except Exception:
        return None


def get_foreground_exe_name() -> str | None:
    """
    Windows'ta kullanıcının şu an aktif olarak baktığı (ön plandaki) pencerenin
    `.exe` adını küçük harfle döndürür (`user32.GetForegroundWindow`).

    Kullanım amacı: `SilentUploadShield` kullanıcının ön planda bizzat yaptığı
    Speedtest / Drive / YouTube yüklemelerini yanlışlıkla frenlemesin; yalnızca
    gerçekten arka planda çalışan süreçleri yakalasın. Ekran kilitliyse veya
    masaüstü odaklanmışsa `None` döner.
    """
    if os.name != "nt":
        return None
    try:
        user32 = ctypes.windll.user32
        user32.GetForegroundWindow.argtypes = []
        user32.GetForegroundWindow.restype = ctypes.c_void_p
        user32.GetWindowThreadProcessId.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        user32.GetWindowThreadProcessId.restype = ctypes.c_uint32
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return None
        pid = ctypes.c_uint32(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if not pid.value:
            return None
        import psutil

        name = psutil.Process(int(pid.value)).name()
        return name.lower() if name else None
    except Exception:
        return None


def enable_dpi_awareness() -> bool:
    """
    Windows 10/11 yüksek DPI ekranlarda (125% / 150% / 175% / 4K) Tkinter
    penceresinin işletim sistemi tarafından bulanıklaştırılmasını önlemek için
    süreci `Per-Monitor DPI Aware v2` olarak işaretler.
    `tk.Tk()` oluşturulmadan hemen önce çağrılmalıdır.
    """
    if os.name != "nt":
        return False
    # 1. Windows 10 1703+ Per-Monitor Aware v2 (DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4)
    try:
        user32 = ctypes.windll.user32
        user32.SetProcessDpiAwarenessContext.argtypes = [ctypes.c_void_p]
        user32.SetProcessDpiAwarenessContext.restype = ctypes.c_bool
        if user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4)):
            return True
    except Exception:
        pass
    # 2. Yedek: Windows 8.1+ Shcore Per-Monitor DPI Aware (2)
    try:
        shcore = ctypes.windll.shcore
        if shcore.SetProcessDpiAwareness(2) == 0:
            return True
    except Exception:
        pass
    # 3. Son yedek: System DPI Aware
    try:
        return bool(ctypes.windll.user32.SetProcessDPIAware())
    except Exception:
        return False


def set_windows_app_user_model_id(app_id: str = "FlowCap.NetworkGuard") -> None:
    """
    Windows görev çubuğunda FlowCap'in genel Python ikonu yerine kendi kalkan
    ikonu ve bağımsız kimliğiyle gruplanmasını sağlar.
    """
    if os.name != "nt":
        return
    try:
        shell32 = ctypes.windll.shell32
        shell32.SetCurrentProcessExplicitAppUserModelID.argtypes = [ctypes.c_wchar_p]
        shell32.SetCurrentProcessExplicitAppUserModelID.restype = ctypes.c_long
        shell32.SetCurrentProcessExplicitAppUserModelID(app_id)
    except Exception:
        pass


def _ps_single_quote(text: str) -> str:
    """PowerShell tek tırnak kaçışı (`'` -> `''`)."""
    return "'" + text.replace("'", "''") + "'"


def create_windows_shortcut(
    shortcut_path: Path | str,
    script_path: Path | str,
    *,
    icon_path: Path | str | None = None,
    pythonw_path: Path | str | None = None,
    run_as_admin: bool = True,
) -> tuple[bool, str]:
    """
    Siyah konsol penceresi açmayan (`pythonw.exe`), FlowCap kalkan ikonlu ve
    yerel Windows "Yönetici olarak çalıştır" bayraklı (`SLDF_RUNAS_USER`)
    `.lnk` kısayolu oluşturur.
    """
    if os.name != "nt":
        return False, "Supported on Windows only."

    lnk = Path(shortcut_path).resolve()
    script = Path(script_path).resolve()
    pythonw = _resolve_pythonw_path(pythonw_path)
    frozen_direct = _is_frozen_exe() and pythonw_path is None
    ico = Path(icon_path).resolve() if icon_path else None

    try:
        lnk.parent.mkdir(parents=True, exist_ok=True)
        ps_lines = [
            "$ws = New-Object -ComObject WScript.Shell",
            f"$sc = $ws.CreateShortcut({_ps_single_quote(str(lnk))})",
            f"$sc.TargetPath = {_ps_single_quote(str(pythonw))}",
            f"$sc.Arguments = {_ps_single_quote('' if frozen_direct else f'\"{script}\"')}",
            f"$sc.WorkingDirectory = {_ps_single_quote(str(pythonw.parent if frozen_direct else script.parent))}",
            "$sc.Description = 'FlowCap — Autonomous Network Guard'",
            "$sc.WindowStyle = 1",
        ]
        if ico is not None and ico.exists():
            ps_lines.append(f"$sc.IconLocation = {_ps_single_quote(f'{ico},0')}")
        elif frozen_direct:
            ps_lines.append(f"$sc.IconLocation = {_ps_single_quote(f'{pythonw},0')}")
        ps_lines.append("$sc.Save()")

        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "; ".join(ps_lines)],
            capture_output=True,
            timeout=10,
            creationflags=_CREATE_NO_WINDOW,
        )
        if proc.returncode != 0 or not lnk.exists():
            err = (_decode_console_bytes(proc.stderr) or _decode_console_bytes(proc.stdout)).strip()
            return False, err or "Failed to create shortcut."

        # MS-SHLLINK §2.1.1: LinkFlags bit 13 (offset 0x15 |= 0x20) -> "Run as Administrator"
        if run_as_admin:
            raw = bytearray(lnk.read_bytes())
            if len(raw) > 0x15:
                raw[0x15] |= 0x20
                lnk.write_bytes(bytes(raw))

        return True, str(lnk)
    except Exception as exc:
        logger.warning("Kısayol oluşturulamadı (%s): %s", lnk, exc)
        return False, str(exc)


def install_launch_shortcuts(
    script_path: Path | str,
    *,
    icon_path: Path | str | None = None,
    include_desktop: bool = True,
    include_start_menu: bool = True,
    include_project_dir: bool = True,
) -> tuple[bool, list[Path], str]:
    """
    Masaüstü, Windows Başlat Menüsü (`Win` -> "FlowCap") ve proje klasörüne
    tek tıkla açılan Yönetici yetkili `.lnk` kısayolları oluşturur.
    """
    if os.name != "nt":
        return False, [], "Supported on Windows only."

    script = Path(script_path).resolve()
    proj_dir = Path(sys.executable).resolve().parent if _is_frozen_exe() else script.parent
    targets: list[Path] = []
    if include_project_dir:
        targets.append(proj_dir / "FlowCap.lnk")
    if include_desktop:
        desktop = Path(os.environ.get("USERPROFILE", str(Path.home()))) / "Desktop"
        if desktop.exists():
            targets.append(desktop / "FlowCap.lnk")
    if include_start_menu:
        appdata = os.environ.get("APPDATA")
        if appdata:
            programs = Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs"
            if programs.exists():
                targets.append(programs / "FlowCap.lnk")

    created: list[Path] = []
    errors: list[str] = []
    for target in targets:
        ok, msg = create_windows_shortcut(target, script, icon_path=icon_path, run_as_admin=True)
        if ok:
            created.append(target)
        else:
            errors.append(f"{target.name}: {msg}")

    if created:
        return True, created, f"Created {len(created)} shortcut(s)."
    return False, [], "; ".join(errors) or "No shortcuts created."



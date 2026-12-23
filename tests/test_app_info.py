"""
FlowCap — Uygulama Kimlik ve PE Metadata Çözümleyici Testleri (tests/test_app_info.py)
======================================================================================
`AppInfoResolver`'ın:
1. Kriptik üretici süreçlerini (`esrv.exe`, `nvcontainer.exe`, `ipf_helper.exe`)
   insan-dostu ad + yayıncı + susturma ipucuyla çözdüğünü,
2. Gerçek bir Windows `.exe` dosyasından (`sys.executable`) `version.dll` ile
   gömülü metadata okuyup önbelleklediğini,
3. Bilinmeyen bir süreçte dosya yolundan (`Program Files\\Vendor` / `System32`)
   güvenli ipucu ürettiğini doğrular.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

_FLOWCAP_DIR = Path(__file__).resolve().parent.parent
if str(_FLOWCAP_DIR) not in sys.path:
    sys.path.insert(0, str(_FLOWCAP_DIR))

from core.app_info import AppInfoResolver, read_pe_version_info  # noqa: E402


def test_known_cryptic_daemons_resolve_with_clear_hints() -> None:
    resolver = AppInfoResolver()

    esrv = resolver.resolve("esrv.exe")
    assert "Intel" in esrv["display_name"]
    assert "Intel" in esrv["publisher"]
    assert "safe" in esrv["hint"].lower()

    nv = resolver.resolve("nvcontainer.exe")
    assert "NVIDIA" in nv["display_name"]
    assert "NVIDIA" in nv["publisher"]

    ipf = resolver.resolve("ipf_helper.exe")
    assert "Intel" in ipf["display_name"]


def test_real_windows_pe_version_info_and_path_heuristics() -> None:
    resolver = AppInfoResolver()

    if os.name == "nt":
        pe = read_pe_version_info(sys.executable)
        assert pe.get("FileDescription") or pe.get("ProductName")

    # Bilinmeyen süreç için dosya yolu sezgisi
    unknown = resolver.resolve("acme_updater.exe", r"C:\Program Files\AcmeCorp\acme_updater.exe")
    assert unknown["display_name"] == "Acme Updater"
    assert unknown["publisher"] == "AcmeCorp"
    assert "safe" in unknown["hint"].lower()

    # System32 uyarısı
    sys_bin = resolver.resolve("weirdsys.exe", r"C:\Windows\System32\weirdsys.exe")
    assert "avoid muting" in sys_bin["hint"].lower()


def test_isolated_svchost_services_keep_curated_english_names() -> None:
    """
    `svchost:dosvc` vb. sanal servis adları, `C:\\Windows\\System32\\svchost.exe`
    dosyasının yerel dildeki genel PE açıklamasını (`Windows Hizmetleri...`)
    değil, kendi doğrulanmış İngilizce adını göstermelidir!
    """
    resolver = AppInfoResolver()
    svchost_path = r"C:\Windows\System32\svchost.exe"

    dosvc = resolver.resolve("svchost:dosvc", svchost_path)
    assert dosvc["display_name"] == "Windows Delivery Optimization"
    assert "safe to cap" in dosvc["hint"].lower()

    wu = resolver.resolve("svchost:wuauserv", svchost_path)
    assert wu["display_name"] == "Windows Update"

    bits = resolver.resolve("svchost:bits", svchost_path)
    assert bits["display_name"] == "Windows Background Transfer"

    diag = resolver.resolve("svchost:diagtrack", svchost_path)
    assert diag["display_name"] == "Windows Telemetry"

    ls_x64 = resolver.resolve("language_server_windows_x64.exe")
    assert ls_x64["display_name"] == "IDE Language Server"

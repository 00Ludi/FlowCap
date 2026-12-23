"""
FlowCap — Masaüstü & Başlat Menüsü Kısayol Kurucusu (create_shortcuts.py)
=========================================================================
Tek tıkla (siyah konsol penceresi olmadan, FlowCap ikonu ve Yönetici yetkisiyle)
çalıştırma kısayollarını oluşturur.

Kullanım:
  python FlowCap/create_shortcuts.py                # Proje klasörü + Masaüstü + Başlat Menüsü
  python FlowCap/create_shortcuts.py --local-only   # Yalnızca FlowCap/FlowCap.lnk üretir
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

_APP_DIR = Path(__file__).resolve().parent
if str(_APP_DIR) not in sys.path:
    sys.path.insert(0, str(_APP_DIR))

from core.winsys import install_launch_shortcuts  # noqa: E402
from ui.theme import ensure_flowcap_ico  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create Windows launch shortcuts for FlowCap.")
    parser.add_argument("--local-only", action="store_true", help="Create only FlowCap/FlowCap.lnk.")
    args = parser.parse_args(argv)

    ico = ensure_flowcap_ico()
    ok, created, msg = install_launch_shortcuts(
        _APP_DIR / "main.py",
        icon_path=ico,
        include_desktop=not args.local_only,
        include_start_menu=not args.local_only,
        include_project_dir=True,
    )
    if ok:
        print(f"OK: {msg}")
        for path in created:
            print(f"  - {path}")
        return 0
    print(f"ERROR: {msg}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

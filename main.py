"""
FlowCap — Ana Giriş Noktası ve CLI Başlatıcı (main.py)
======================================================
Tek Sorumluluk Prensibi (SRP) gereği `main.py` yalnızca şu işleri üstlenir:
1. Komut satırı argümanlarının ayrıştırılması (`parse_args`)
2. Windows Yönetici (Administrator) yetkisi kontrolü ve UAC yükseltmesi
3. Tek-örnek (Single Instance) mutex koruması ve sınırlı boyutlu log kurulumu
4. Seçilen arayüzün (`--console`, `--monitor`, `--target` ve Faz E'de GUI/Tray)
   başlatılması ve temiz kapanış garantisi

Çekirdek uygulama orkestrasyonu `core/app.py` (`FlowCapApp`) içindedir.
"""

from __future__ import annotations

import argparse
import ctypes
import logging
from logging.handlers import RotatingFileHandler
import math
import os
import queue
import shlex
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Any

# `FlowCap` klasörünü modül arama yoluna ekle
_APP_DIR = Path(__file__).resolve().parent
if str(_APP_DIR) not in sys.path:
    sys.path.insert(0, str(_APP_DIR))


def _stage_frozen_windivert() -> None:
    """
    PyInstaller --onefile modunda `WinDivert64.dll` ve `WinDivert64.sys`
    dosyalarını geçici `_MEI` dizini yerine kalıcı `%LOCALAPPDATA%\\FlowCap\\driver`
    klasörüne kopyalayıp `pydivert.windivert_dll.DLL_PATH` adresini oraya yönlendirir.
    Böylece Windows çekirdek sürücüsü kapanışta kilit hatası veya yeniden açılışta
    eksik dosya hatası vermez.
    """
    if not getattr(sys, "frozen", False):
        return
    try:
        import shutil
        from pydivert import windivert_dll
        from config import BASE_DIR

        src_dir = Path(windivert_dll.DLL_PATH).resolve().parent
        dst_dir = BASE_DIR / "driver"
        dst_dir.mkdir(parents=True, exist_ok=True)
        for fname in ("WinDivert64.dll", "WinDivert64.sys"):
            src = src_dir / fname
            dst = dst_dir / fname
            if src.exists() and ((not dst.exists()) or dst.stat().st_size != src.stat().st_size):
                shutil.copy2(src, dst)
        staged_dll = dst_dir / "WinDivert64.dll"
        if staged_dll.exists():
            windivert_dll.DLL_PATH = str(staged_dll)
    except Exception:
        pass


_stage_frozen_windivert()

from config import (  # noqa: E402
    ALLOWED_RATES_KBPS,
    ConfigStore,
    DEFAULT_LOG_PATH,
    DOMAIN_ACTION_BLOCK,
    DOMAIN_ACTION_THROTTLE,
    LOGS_DIR,
    MODE_AUTO,
    MODE_PING_SHIELD,
    STATE_AUTO,
    STATE_MUTE,
    STATE_THROTTLE,
    STATE_VIP,
    VALID_PROTECTION_MODES,
    VALID_STATES,
)
from core.app import FlowCapApp  # noqa: E402
from core.event_log import VALID_CATEGORIES  # noqa: E402
from core.monitor import (  # noqa: E402
    SystemMonitor,
    _format_bytes,
    _format_rate,
    run_cli_monitor,
)
from core.packet_engine import PacketEngine  # noqa: E402
from core.ping_shield import _fmt_bps  # noqa: E402
from core.safety_filter import SafetyFilter, is_protected_process  # noqa: E402
from core.throttler import PolicyEngine, SessionCounters  # noqa: E402
from core.winsys import (  # noqa: E402
    IDYES,
    MB_ICONWARNING,
    MB_OK,
    MB_YESNO,
    SingleInstanceMutex,
    autostart_status,
    is_admin,
    is_instance_already_running,
    relaunch_as_admin,
    show_message_box,
)

logger = logging.getLogger("flowcap.main")


def _clear_console() -> None:
    """`cmd.exe` alt süreci açmadan ANSI kaçış dizisiyle konsol ekranını temizler."""
    try:
        sys.stdout.write("\033[2J\033[H")
        sys.stdout.flush()
    except Exception:
        pass


def setup_logging(verbose: bool = False) -> logging.Logger:
    """`FlowCap/logs/flowcap.log` sınırlı boyutlu (1 MB x 2) loglama kurar."""
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    root_logger = logging.getLogger("flowcap")
    root_logger.setLevel(logging.DEBUG if verbose else logging.INFO)

    if not root_logger.handlers:
        file_handler = RotatingFileHandler(
            DEFAULT_LOG_PATH,
            maxBytes=1_048_576,
            backupCount=2,
            encoding="utf-8",
        )
        formatter = logging.Formatter(
            "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        file_handler.setFormatter(formatter)
        root_logger.addHandler(file_handler)

    return root_logger


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Komut satırı argümanlarını ayrıştırır."""
    parser = argparse.ArgumentParser(
        prog="FlowCap",
        description="FlowCap — Autonomous network guard, dynamic Ping Shield and Disk I/O monitor",
    )
    parser.add_argument("--monitor", action="store_true", help="Run read-only process/port/disk monitor.")
    parser.add_argument("--console", action="store_true", help="Run interactive control console (REPL).")
    parser.add_argument("--tray", action="store_true", help="Start silently in system tray without opening dashboard.")
    parser.add_argument("--autostart", action="store_true", help="Launched by Windows Task Scheduler.")
    parser.add_argument("--target", type=str, default=None, help="Single-target CLI test executable.")
    parser.add_argument("--mode", type=str, choices=sorted(VALID_STATES), default=STATE_THROTTLE)
    parser.add_argument("--rate", type=int, choices=list(ALLOWED_RATES_KBPS), default=None)
    parser.add_argument("--only-target", action="store_true", help="Apply rule only to --target.")
    parser.add_argument("--all", action="store_true", help="Show all running processes.")
    parser.add_argument("--config", type=str, default=None, help="Custom config.json path.")
    parser.add_argument("--no-prompt", action="store_true", help="Exit without showing MessageBox.")
    parser.add_argument("--verbose", action="store_true", help="Enable DEBUG logging.")
    return parser.parse_args(argv)


def ensure_admin_or_exit(args: argparse.Namespace) -> None:
    """Windows Yönetici (Administrator) yetkisini doğrular; yoksa çökmeden uyarır."""
    if is_admin():
        return

    warning_msg = (
        "FlowCap requires Administrator privileges to access the WinDivert "
        "network driver and system process sockets.\n\n"
        "Please run PowerShell / Terminal as Administrator, or confirm UAC "
        "elevation below."
    )
    print("\n[WARNING] Administrator privileges required!", file=sys.stderr)
    print(warning_msg, file=sys.stderr)

    if not args.no_prompt:
        # Penceresiz pythonw.exe (kısayol/çift tık) ile açıldıysa çift onay sormadan doğrudan UAC'ye geç
        is_windowless = (sys.stdout is None) or (Path(sys.executable).name.lower() == "pythonw.exe")
        if is_windowless:
            if relaunch_as_admin(Path(__file__), sys.argv[1:]):
                sys.exit(0)
            show_message_box(
                "FlowCap — Administrator Required",
                "Administrator approval (UAC) is required to run FlowCap.",
                MB_OK | MB_ICONWARNING,
            )
            sys.exit(1)

        choice = show_message_box(
            "FlowCap — Administrator Required",
            warning_msg + "\n\nRelaunch as Administrator now?",
            MB_YESNO | MB_ICONWARNING,
        )
        if choice == IDYES:
            if relaunch_as_admin(Path(__file__), sys.argv[1:]):
                sys.exit(0)
            print("[ERROR] Elevation was cancelled or failed.", file=sys.stderr)

    sys.exit(1)


def _install_console_close_handler(
    stop_event: threading.Event,
    on_close: Any = None,
    *,
    handle_ctrl_c: bool = True,
):
    """
    Konsol penceresi X ile kapatıldığında / oturum kapanırken temiz kapanışı tetikler.
    `handle_ctrl_c=False` etkileşimli REPL'de `watch` sırasında Ctrl+C'nin uygulamayı
    kapatmak yerine Python `KeyboardInterrupt` ile konsola dönmesini sağlar.
    """
    if os.name != "nt":
        return None
    try:
        handler_type = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_uint)
        handled_events = (0, 1, 2, 5, 6) if handle_ctrl_c else (2, 5, 6)

        def _handler(ctrl_type: int) -> bool:
            if ctrl_type in handled_events:
                stop_event.set()
                if callable(on_close):
                    try:
                        on_close()
                    except Exception:
                        pass
                return True
            return False

        cb = handler_type(_handler)
        ctypes.windll.kernel32.SetConsoleCtrlHandler(cb, True)
        return cb
    except Exception:
        return None


def _uninstall_console_close_handler(cb: Any) -> None:
    """Önceki `_install_console_close_handler` kaydını Win32 tablosundan temizler."""
    if os.name != "nt" or cb is None:
        return
    try:
        ctypes.windll.kernel32.SetConsoleCtrlHandler(cb, False)
    except Exception:
        pass


def _split_console_command(raw: str) -> list[str]:
    """Tırnaklı boşluk içeren uygulama adlarını (örn. `\"nvidia web helper.exe\"`) destekler."""
    try:
        return shlex.split(raw)
    except ValueError:
        return raw.split()


# ---------------------------------------------------------------------------
# Tek-Hedef Test Modu (--target ... --only-target)
# ---------------------------------------------------------------------------
def run_target_test_cli(args: argparse.Namespace, store: ConfigStore) -> int:
    stop_event = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop_event.set())
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, lambda *_: stop_event.set())
    _cb = _install_console_close_handler(stop_event)

    # Tek-hedef CLI testi geçicidir; asla kullanıcının kalıcı config.json dosyasına yazmaz!
    rate_kbps = args.rate if args.rate is not None else int(store.get("throttle_rate_kbps", 10))
    policy = PolicyEngine(
        config=None,
        throttle_rate_kbps=rate_kbps,
        only_target_exe=args.target if args.only_target else None,
    )
    if args.target:
        policy.set_rule(args.target, args.mode)

    counters = SessionCounters()
    safety = SafetyFilter()
    monitor = SystemMonitor()
    engine = PacketEngine(monitor=monitor, safety_filter=safety, policy=policy, counters=counters)

    try:
        monitor.start()
        engine.open()
        while not stop_event.is_set():
            stop_event.wait(timeout=1.5)
            if stop_event.is_set():
                break
            proc_snap = monitor.process_snapshot()
            net_rates = counters.sample_rates()
            totals = counters.totals()
            self_stats = monitor.self_stats()
            all_exes = set(proc_snap.keys()) | set(net_rates.keys())
            rows = []
            for exe in all_exes:
                p_info = proc_snap.get(exe, {})
                n_info = net_rates.get(exe, {})
                pids = p_info.get("pids", [])
                down_bps = float(n_info.get("down_bps", 0.0))
                up_bps = float(n_info.get("up_bps", 0.0))
                blocked_b = int(n_info.get("blocked_bytes", 0))
                used_b = int(n_info.get("down_bytes", 0)) + int(n_info.get("up_bytes", 0))
                disk_bps = float(p_info.get("write_bps", 0.0))
                ports = int(p_info.get("port_count", 0))
                is_target = bool(args.target and exe == args.target.strip().lower())
                if not args.all and not is_target and down_bps <= 0 and up_bps <= 0 and used_b == 0 and blocked_b == 0 and ports == 0:
                    continue
                protected = any(is_protected_process(pid, exe) for pid in pids) or is_protected_process(None, exe)
                st_label = "Protected" if protected else policy.effective_state(exe).upper()
                rows.append((exe, st_label, down_bps, up_bps, used_b, blocked_b, disk_bps))

            target_norm = args.target.strip().lower() if args.target else ""
            rows.sort(key=lambda r: (r[0] == target_norm, r[2] + r[3], r[5], r[4], r[6]), reverse=True)
            _clear_console()
            print("=" * 104)
            print(f" FlowCap — TARGET TEST: {args.target} -> {args.mode.upper()} ({rate_kbps} KB/s)   [Exit: Ctrl+C]")
            print("=" * 104)
            print(f"{'Application (.exe)':<24} {'Status':<10} {'Down':>12} {'Up':>12} {'Used':>12} {'Blocked':>12} {'Disk Write':>12}")
            print("-" * 104)
            for exe, st, down_bps, up_bps, used_b, blocked_b, disk_bps in rows[:22]:
                print(f"{exe[:23]:<24} {st:<10} {_format_rate(down_bps):>12} {_format_rate(up_bps):>12} {_format_bytes(used_b):>12} {_format_bytes(blocked_b):>12} {_format_rate(disk_bps):>12}")
            print("-" * 104)
            print(
                f"Used: {_format_bytes(totals['allowed_bytes']).strip()} | "
                f"Blocked: {_format_bytes(totals['blocked_bytes']).strip()} | "
                f"WinDivert: {'OPEN' if engine.is_open else 'CLOSED'} | "
                f"CPU: {self_stats['cpu_percent']:.2f}% | RAM: {self_stats['ram_mb']:.1f} MB"
            )
        return 0
    finally:
        _uninstall_console_close_handler(_cb)
        engine.close()
        monitor.stop()
        print("\nWinDivert closed. Network restored to normal.")


# ---------------------------------------------------------------------------
# Etkileşimli Kontrol Konsolu (--console — Tamamı İngilizce Arayüz)
# ---------------------------------------------------------------------------
_CONSOLE_HELP = """
Commands:
  status                               System status, Ping Shield, SNI cache, quota & CPU/RAM
  list [all]                           Apps with Action (Auto·Open/Brake/VIP/UpCap), Label & speed
  watch [sec]                          Live auto-refreshing table + Ping Shield banner (default 20s)
  mode auto|ping_shield|mobile_quota   Select protection strategy (default: auto)
  set <exe> auto|vip|throttle|mute     Set persistent app rule (config.json)
  block <domain|ip> [exe]              Add 0 ms blacklist rule (TCP RST + UDP Drop)
  limitdomain <domain|ip> [exe]        Add persistent domain throttle rule
  unblock <domain|ip> [exe]            Remove domain/IP rule
  domains <exe>                        Show recent domains seen via DNS/TLS SNI for an app
  sni                                  Show DNS/SNI cache stats & active silent upload brakes
  rules                                List saved manual app rules and domain rules
  log [ping|upload|disk]               Show recent bounded EventLog entries
  rate 5|10|20                         Set fixed throttle limit (KB/s per direction)
  timer <exe> <min>                    Grant temporary VIP (e.g. timer zen.exe 0.5)
  sleep [min|forever]                  Enter True Sleep Mode (closes WinDivert + PingShield)
  wake                                 Resume protection immediately
  strict on|off                        Toggle Strict Mobile Cap (0 KB/s background mute)
  focusvip on|off                      Toggle foreground Focus Auto-VIP
  telemetry on|off                     Toggle SNI-only automatic telemetry blocker
  reset                                Reset session counters, quota triggers & RST counts
  quota <MB>|off                       Set or disable session data quota
  autostart on|off|status              Manage Windows Task Scheduler autostart
  trigger on|off                       Toggle optional wake trigger
  ping                                 Run one-shot native ICMP / UDP:53 ping
  help                                 Show this help menu
  quit                                 Clean shutdown (closes WinDivert immediately)
"""


def _format_ping_banner(snap: dict[str, Any]) -> str:
    """Üst durum şeridi için Ping Kalkanı + aktif koruma modu özeti (İngilizce)."""
    act_mode = snap["active_protection_mode"]
    set_mode = snap["protection_mode_setting"]
    mode_en = "Ping Shield (Wi-Fi)" if act_mode == MODE_PING_SHIELD else "Mobile Quota"
    if set_mode == MODE_AUTO:
        mode_en += " [Auto]"

    ps = snap["ping_shield"]
    if act_mode != MODE_PING_SHIELD or not ps["running"]:
        net = snap["network_info"]
        return f"Mode: {mode_en} | Adapter: {net.get('adapter') or '-'} (GW: {net.get('gateway') or '-'})"

    med = f"{ps['median_rtt_ms']:.0f}ms" if ps["median_rtt_ms"] is not None else "..."
    base = f"{ps['baseline_rtt_ms']:.0f}ms" if ps["baseline_rtt_ms"] is not None else "..."
    jit = f"{ps['jitter_ms']:.1f}ms"
    probe = ps["probe_method"].upper()
    lim_d = _fmt_bps(ps["bulk_limit_down_bps"])
    lim_u = _fmt_bps(ps["bulk_limit_up_bps"]) if ps.get("bulk_limit_up_bps") else "Unlimited"
    ceil_d = _fmt_bps(ps["safe_ceiling_down_bps"]) if ps["safe_ceiling_down_bps"] else "-"
    return (
        f"Mode: {mode_en} | Ping({probe}): {med} (Base:{base}, Jitter:{jit}) | "
        f"Shared Bulk Limit: v{lim_d} / ^{lim_u} (Ceil:{ceil_d})"
    )


def _print_app_table(snap: dict[str, Any], show_all: bool = False) -> None:
    """Konsol `list` ve `watch` komutları için ortak uygulama tablosu (İngilizce)."""
    rows = [
        a for a in snap["apps"]
        if show_all
        or a["port_count"] > 0
        or a["down_bps"] > 0
        or a["up_bps"] > 0
        or a["used_bytes"] > 0
        or a["blocked_bytes"] > 0
    ]
    rows.sort(
        key=lambda a: (
            a["down_bps"] + a["up_bps"],
            a["blocked_bytes"],
            a["used_bytes"],
            a["port_count"],
        ),
        reverse=True,
    )
    print(
        f"{'Application (.exe)':<22} {'Action':<11} {'Auto Label':<11} "
        f"{'Download':>11} {'Upload':>11} {'AvgPkt':>7} {'PPS':>6} {'Used':>10} {'Disk':>10} {'Timer':>6}"
    )
    print("-" * 114)
    for a in rows[:22]:
        act_lbl = a.get("action_label") or ("Protected" if a["protected"] else a["state"].upper())
        lbl = a["traffic_label"]
        avg_b = f"{a['avg_bytes']:.0f}B" if a["avg_bytes"] > 0 else "-"
        pps_s = f"{a['pps']:.0f}" if a["pps"] > 0 else "-"
        t_str = f"{a['timer_remaining_s']:.0f}s" if a["timer_remaining_s"] is not None else "-"
        print(
            f"{a['exe'][:21]:<22} {act_lbl:<11} {lbl:<11} "
            f"{_format_rate(a['down_bps']):>11} {_format_rate(a['up_bps']):>11} "
            f"{avg_b:>7} {pps_s:>6} {_format_bytes(a['used_bytes']):>10} "
            f"{_format_rate(a['disk_write_bps']):>10} {t_str:>6}"
        )


def run_console_repl(args: argparse.Namespace, store: ConfigStore) -> int:
    """Etkileşimli kontrol konsolunu çalıştırır."""
    def _on_event(kind: str, msg: str) -> None:
        print(f"\n[EVENT:{kind.upper()}] {msg}", flush=True)

    app = FlowCapApp(store, script_path=Path(__file__), on_event=_on_event)
    stop_event = threading.Event()
    # Etkileşimli REPL'de yalnızca pencere kapatma / oturum kapanışı yakalanır;
    # Ctrl+C Python KeyboardInterrupt üretir ki `watch` -> konsola temiz dönsün!
    _console_cb = _install_console_close_handler(
        stop_event,
        on_close=app.shutdown,
        handle_ctrl_c=False,
    )
    start_sleeping = bool(
        args.autostart
        and store.get("autostart.start_mode") == "wait_for_trigger"
        and store.get("trigger.enabled", False)
    )
    tray_ctrl: Any = None
    stdin_q: queue.Queue[str | None] | None = None

    try:
        app.start(start_sleeping=start_sleeping)
        if args.tray:
            # `--tray --console`: gerçek Sistem Tepsisi ikonuyla dış siyah-kutu kontrolü;
            # stdin bloklamasını ayır ki Tepsi'den Exit tıklandığında anında temiz çıkılsın!
            stdin_q = queue.Queue()

            def _stdin_reader() -> None:
                try:
                    while not stop_event.is_set():
                        line = sys.stdin.readline()
                        if not line:
                            stdin_q.put(None)
                            return
                        stdin_q.put(line)
                except Exception:
                    stdin_q.put(None)

            threading.Thread(
                target=_stdin_reader,
                name="FlowCap-StdinReader",
                daemon=True,
            ).start()

            try:
                from ui.tray import TrayController

                tray_ctrl = TrayController(
                    app,
                    on_open_dashboard=lambda: None,
                    on_request_exit=lambda: stop_event.set(),
                )
                tray_ctrl.start()
            except Exception as exc:
                logger.warning("Konsol+tepsi ikonu başlatılamadı: %s", exc)

        print("=" * 84, flush=True)
        print(" FlowCap v2 — Interactive Control Console  (Type 'help' for commands)", flush=True)
        print("=" * 84, flush=True)
        if not args.tray:
            print(_CONSOLE_HELP.strip())

        while not stop_event.is_set():
            try:
                if args.tray and stdin_q is not None:
                    try:
                        line = stdin_q.get(timeout=0.2)
                    except queue.Empty:
                        continue
                    if line is None:
                        break
                    raw = line.strip()
                else:
                    raw = input("\nflowcap> ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                break

            if not raw:
                continue
            parts = _split_console_command(raw)
            if not parts:
                continue
            cmd = parts[0].lower()

            if cmd in ("quit", "exit", "q"):
                break
            elif cmd == "help":
                print(_CONSOLE_HELP.strip())
            elif cmd == "status":
                snap = app.snapshot()
                mode = "SLEEPING" if snap["sleeping"] else "ACTIVE"
                rem = f" ({snap['sleep_remaining_s']:.0f}s left)" if snap["sleep_remaining_s"] is not None else ""
                q = snap["quota"]
                q_str = f"{q['used_mb']:.1f}/{q['limit_mb']:.0f} MB ({q['percent']:.0f}%)" if q["enabled"] else "Off"
                sni = snap["sni_inspector"]
                print(_format_ping_banner(snap))
                print(
                    f"State: {mode}{rem} | WinDivert: {'OPEN' if snap['windivert_open'] else 'CLOSED'} | "
                    f"Fixed Limit: {snap['rate_kbps']} KB/s\n"
                    f"Used: {_format_bytes(snap['totals']['allowed_bytes']).strip()} | "
                    f"Blocked: {_format_bytes(snap['totals']['blocked_bytes']).strip()} | "
                    f"TCP RST: {snap['rst_sent_count']} | Blacklist IPs: {snap['mapped_blacklist_ips']} | Quota: {q_str}\n"
                    f"DNS/SNI Cache: {sni['cache_size']} (DNS:{sni['dns_learned']} SNI:{sni['sni_learned']}) | "
                    f"Upload-Braked: {', '.join(sni['upload_braked_exes']) or 'None'}\n"
                    f"Auto: {snap['counts'][STATE_AUTO]} | VIP: {snap['counts'][STATE_VIP]} | "
                    f"Throttle: {snap['counts'][STATE_THROTTLE]} | Mute: {snap['counts'][STATE_MUTE]} | "
                    f"FlowCap CPU: {snap['self_stats']['cpu_percent']:.2f}% | RAM: {snap['self_stats']['ram_mb']:.1f} MB"
                )
            elif cmd == "mode" and len(parts) == 2:
                if not app.set_protection_mode(parts[1]):
                    print(f"Error: valid modes are {sorted(VALID_PROTECTION_MODES)}", flush=True)
                else:
                    if tray_ctrl is not None:
                        try:
                            tray_ctrl.refresh_state()
                        except Exception:
                            pass
                    print(_format_ping_banner(app.snapshot()), flush=True)
            elif cmd == "list":
                show_all = len(parts) > 1 and parts[1].lower() == "all"
                snap = app.snapshot()
                print(_format_ping_banner(snap))
                _print_app_table(snap, show_all=show_all)
            elif cmd == "watch":
                try:
                    dur_s = float(parts[1]) if len(parts) >= 2 else 20.0
                    if not math.isfinite(dur_s):
                        dur_s = 20.0
                except ValueError:
                    dur_s = 20.0
                end_at = time.monotonic() + min(3600.0, max(3.0, dur_s))
                try:
                    while time.monotonic() < end_at:
                        snap = app.snapshot()
                        _clear_console()
                        print("=" * 114)
                        print(
                            f" FlowCap Live Monitor ({max(0.0, end_at - time.monotonic()):.0f}s left) "
                            f"[Press Ctrl+C to return to console]"
                        )
                        print(" " + _format_ping_banner(snap))
                        print("=" * 114)
                        _print_app_table(snap, show_all=False)
                        print("-" * 114)
                        sni = snap["sni_inspector"]
                        print(
                            f"Used: {_format_bytes(snap['totals']['allowed_bytes']).strip()} | "
                            f"Blocked: {_format_bytes(snap['totals']['blocked_bytes']).strip()} | "
                            f"TCP RST: {snap['rst_sent_count']} | "
                            f"DNS/SNI Cache: {sni['cache_size']} | "
                            f"FlowCap CPU: {snap['self_stats']['cpu_percent']:.2f}% | "
                            f"RAM: {snap['self_stats']['ram_mb']:.1f} MB"
                        )
                        time.sleep(1.5)
                except KeyboardInterrupt:
                    print("\nReturned to console.")
            elif cmd == "set" and len(parts) == 3:
                exe, st = parts[1], parts[2].lower()
                if not app.set_app_state(exe, st):
                    print("Error: invalid state (auto/vip/throttle/mute) or protected system process.")
            elif cmd == "block" and len(parts) in (2, 3):
                target_dom = parts[1]
                target_exe = parts[2] if len(parts) == 3 else "*"
                if app.add_domain_rule(target_dom, DOMAIN_ACTION_BLOCK, exe=target_exe, wait_resolve=True):
                    print(
                        f"Blacklisted: {target_dom} (scope={target_exe}) | "
                        f"Active rule IPs: {app.domain_table.mapped_ip_count()}"
                    )
                else:
                    print("Error: invalid domain/IP or protected system process.")
            elif cmd == "limitdomain" and len(parts) in (2, 3):
                target_dom = parts[1]
                target_exe = parts[2] if len(parts) == 3 else "*"
                if app.add_domain_rule(target_dom, DOMAIN_ACTION_THROTTLE, exe=target_exe, wait_resolve=True):
                    print(
                        f"Domain throttle added: {target_dom} (scope={target_exe}) | "
                        f"Active rule IPs: {app.domain_table.mapped_ip_count()}"
                    )
                else:
                    print("Error: invalid domain/IP or protected system process.")
            elif cmd == "unblock" and len(parts) in (2, 3):
                target_dom = parts[1]
                target_exe = parts[2] if len(parts) == 3 else None
                removed = app.remove_domain_rule(target_dom, exe=target_exe)
                print(f"Removed {removed} domain/IP rule(s).")
            elif cmd == "domains" and len(parts) == 2:
                doms = app.sni_inspector.upload_shield.recent_domains_for_exe(parts[1], limit=10)
                if not doms:
                    print(f"No resolved domains recorded yet for {parts[1]}.")
                else:
                    print(f"Recent domains for {parts[1]}:")
                    for d in doms:
                        print(f"  - {d}")
            elif cmd == "sni":
                sni = app.sni_inspector.snapshot()
                print(
                    f"SNI Inspector: {'RUNNING' if sni['running'] else 'STOPPED'} | "
                    f"DNS Sniffer: {'OPEN' if sni['dns_sniffer_open'] else 'CLOSED'}\n"
                    f"Domain Cache: {sni['cache_size']}/1000 "
                    f"(DNS learned: {sni['dns_learned']}, TLS SNI learned: {sni['sni_learned']})\n"
                    f"Active Silent Upload Brakes: {', '.join(sni['upload_braked_exes']) or 'None'}"
                )
            elif cmd == "rules":
                app_rules = store.get("app_rules", {})
                dom_rules = app.get_domain_rules()
                print(f"Default app state: {store.get('default_state').upper()}")
                print(f"Manual app rules ({len(app_rules)}):")
                for exe_k, st_v in sorted(app_rules.items()):
                    print(f"  - {exe_k:<24} -> {st_v.upper()}")
                print(f"Domain / IP rules ({len(dom_rules)}) [Mapped IPs: {app.domain_table.mapped_ip_count()}]:")
                for r in dom_rules:
                    print(f"  - {r['domain']:<28} [{r['action'].upper()}] (app: {r['exe']})")
            elif cmd == "log":
                cat = parts[1].lower() if len(parts) >= 2 else None
                if cat is not None and cat not in VALID_CATEGORIES:
                    print(f"Invalid category. Options: {sorted(VALID_CATEGORIES)}")
                else:
                    events = app.event_log.recent(category=cat, limit=20)
                    if not events:
                        print("No events recorded yet.")
                    else:
                        for ev in events:
                            print(f"[{ev.time_str}] [{ev.category.upper():<6}] {ev.message}")
            elif cmd == "rate" and len(parts) == 2:
                try:
                    val = int(parts[1])
                except ValueError:
                    val = -1
                if not app.set_rate_kbps(val):
                    print(f"Error: allowed rates are {ALLOWED_RATES_KBPS} KB/s.")
            elif cmd == "timer" and len(parts) == 3:
                try:
                    mins = float(parts[2])
                    if not math.isfinite(mins) or mins <= 0 or mins > 1440.0:
                        mins = -1.0
                except ValueError:
                    mins = -1.0
                if not app.start_app_timer(parts[1], mins):
                    print("Error: invalid duration (0..1440 min) or protected process.")
            elif cmd == "sleep":
                if len(parts) >= 2 and parts[1].lower() in ("forever", "indefinite", "0"):
                    app.sleep(minutes=None)
                else:
                    try:
                        mins = float(parts[1]) if len(parts) >= 2 else float(store.get("sleep_timer_default_min", 30))
                        if not math.isfinite(mins) or not (0.5 <= mins <= 1440.0):
                            raise ValueError
                        app.sleep(minutes=mins)
                    except ValueError:
                        print("Usage: sleep [0.5..1440 | forever]")
            elif cmd == "wake":
                try:
                    app.wake(reason="manual")
                except Exception as exc:
                    print(f"Error: could not resume protection: {exc}")
            elif cmd == "strict" and len(parts) == 2 and parts[1].lower() in ("on", "off"):
                val = parts[1].lower() == "on"
                app.set_mobile_strict_mute(val)
                print(f"Strict Mobile Cap: {'ON (0 KB/s)' if val else 'OFF'}")
            elif cmd == "focusvip" and len(parts) == 2 and parts[1].lower() in ("on", "off"):
                val = parts[1].lower() == "on"
                app.set_foreground_auto_vip(val)
                print(f"Foreground Focus Auto-VIP: {'ON' if val else 'OFF'}")
            elif cmd == "telemetry" and len(parts) == 2 and parts[1].lower() in ("on", "off"):
                val = parts[1].lower() == "on"
                store.set("telemetry_shield.enabled", val)
                print(f"SNI Telemetry Blocker: {'ON' if val else 'OFF'}")
            elif cmd == "reset":
                app.reset_session_counters()
                print("Session counters, quota triggers and RST counts reset.")
            elif cmd == "quota" and len(parts) == 2:
                if parts[1].lower() == "off":
                    app.set_quota(False)
                    print("Session quota disabled.")
                else:
                    try:
                        mb = int(parts[1])
                        if not (1 <= mb <= 10_000_000):
                            raise ValueError
                        app.set_quota(True, mb)
                        print(f"Session quota set to {mb} MB.")
                    except ValueError:
                        print("Usage: quota <1..10000000 MB> or quota off")
            elif cmd == "autostart" and len(parts) == 2:
                sub = parts[1].lower()
                if sub == "on":
                    ok, msg = app.set_autostart(True)
                    print(f"{'OK' if ok else 'ERROR'}: {msg}")
                elif sub == "off":
                    ok, msg = app.set_autostart(False)
                    print(f"{'OK' if ok else 'ERROR'}: {msg}")
                elif sub == "status":
                    st = autostart_status()
                    print(f"Task Scheduler job: {'INSTALLED' if st['installed'] else 'NOT INSTALLED'} | config={store.get('autostart.enabled')}")
                else:
                    print("Usage: autostart on|off|status")
            elif cmd == "trigger" and len(parts) == 2:
                sub = parts[1].lower()
                if sub in ("on", "off"):
                    app.set_trigger_enabled(sub == "on")
                    print(f"Wake trigger: {'ON' if sub == 'on' else 'OFF'}")
                else:
                    print("Usage: trigger on|off")
            elif cmd == "ping":
                ms = app.measure_ping()
                print(f"Ping ({store.get('ping_host')}): {ms:.0f} ms" if ms is not None else "Ping timed out.")
            else:
                print("Unknown command or missing argument. Type 'help'.")
        return 0
    finally:
        _uninstall_console_close_handler(_console_cb)
        if tray_ctrl is not None:
            try:
                tray_ctrl.stop()
            except Exception:
                pass
        app.shutdown()
        print("FlowCap shut down cleanly. Network restored to normal.", flush=True)


def main(argv: list[str] | None = None) -> int:
    """Ana uygulama giriş noktası."""
    args = parse_args(argv)

    # UAC yükseltme penceresi açmadan önce çalışan başka bir örnek varsa erken çık!
    if is_instance_already_running():
        msg = "FlowCap is already running. Only one instance can run at a time."
        print(f"[WARNING] {msg}", file=sys.stderr)
        if not args.no_prompt:
            show_message_box("FlowCap", msg, MB_OK | MB_ICONWARNING)
        return 1

    ensure_admin_or_exit(args)
    setup_logging(verbose=args.verbose)
    logger.info("FlowCap başlatılıyor...")

    mutex = SingleInstanceMutex()
    if not mutex.acquire():
        msg = "FlowCap is already running. Only one instance can run at a time."
        logger.warning(msg)
        print(f"[WARNING] {msg}", file=sys.stderr)
        if not args.no_prompt:
            show_message_box("FlowCap", msg, MB_OK | MB_ICONWARNING)
        return 1

    store = ConfigStore(path=args.config)
    try:
        store.load()
        if store.corrupt_recovered:
            print(
                f"[WARNING] Corrupt config.json backed up ({store.backup_path}); defaults restored.",
                file=sys.stderr,
            )

        if args.monitor:
            run_cli_monitor(interval_s=2.0, show_all=args.all)
            return 0

        if args.target and not args.console:
            return run_target_test_cli(args, store)

        if args.console:
            return run_console_repl(args, store)

        # Varsayılan mod: Sistem Tepsisi + Hafif Yerel Kontrol Paneli (Faz E)
        from core.winsys import enable_dpi_awareness
        from ui.dashboard import GuiRunner

        enable_dpi_awareness()
        app = FlowCapApp(store, script_path=Path(__file__))
        start_sleeping = bool(
            args.autostart
            and store.get("autostart.start_mode") == "wait_for_trigger"
            and store.get("trigger.enabled", False)
        )
        open_on_start = not (args.autostart or args.tray)
        runner = GuiRunner(app, open_on_start=open_on_start)
        return runner.run(start_sleeping=start_sleeping)
    finally:
        store.flush()
        mutex.release()
        logger.info("FlowCap süreci sonlandı.")


if __name__ == "__main__":
    raise SystemExit(main())

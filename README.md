# FlowCap — Autonomous Windows Network Guard

FlowCap is a lightweight Windows desktop and system-tray utility that stops bufferbloat lag, protects mobile hotspot data quotas, and blocks unwanted outbound trackers at the DNS and TLS handshake layer without decrypting HTTPS traffic or touching router settings.

## Features

- **Ping Shield (Autonomous Bufferbloat Protection):** Continuously tracks UDP RTT against a calibrated calm-line baseline. When background apps saturate the connection and push latency upward, FlowCap applies adaptive AIMD rate limiting and TCP Receive Window (RWND) clamping to keep foreground games and video calls smooth while background transfers keep flowing near the line's sweet spot.
- **Mobile Cap (Hotspot Quota Guard):** Detects Android/iPhone Wi-Fi hotspots and USB tethering via gateway/SSID heuristics and tightly caps background apps (or optionally mutes them to `0 KB/s`) while keeping the active foreground application at full speed.
- **Zero-MITM Outbound Privacy:** Reads plaintext DNS queries and TLS `ClientHello` SNI headers (no proxy, no HTTPS decryption, no root certificates). View live domains contacted by each app and limit or block specific domains/trackers per-app via instant TCP RST.
- **Live Event Log & Process Attribution:** Separates shared `svchost.exe` Windows services, tracks background disk write spikes, and records every Ping Shield brake, upload cap, and domain block in a live 3-tab Event Log.
- **Sleep Mode & Auto-Wake:** Closes WinDivert completely for zero capture overhead when paused, with optional automatic wake when selected applications launch or a mobile hotspot connects.

## Download (Windows 64-bit — No Python Required)

Download the latest standalone **`FlowCap.exe`** from the [Releases](https://github.com/00Ludi/FlowCap/releases) page and double-click to run (Administrator UAC approval is required for the bundled Microsoft-signed WinDivert driver). Settings and logs are saved cleanly in `%LOCALAPPDATA%\FlowCap`.

## Running From Source

- Windows 10 / 11 (64-bit)
- Python 3.11+
- Administrator privileges (required by the Microsoft-signed WinDivert driver bundled with `pydivert`)

```powershell
# 1. Create and activate a virtual environment
python -m venv venv
.\venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run FlowCap (prompts for Administrator elevation via UAC if needed)
python main.py
```

You can also launch FlowCap via `Start_FlowCap.bat`, or create Desktop / Start Menu shortcuts with:

```powershell
python create_shortcuts.py
```

## Running Tests

Core packet logic, AIMD Ping Shield, safety filters, TLS SNI parsing, presence detection, and UI state transitions can be tested without Administrator privileges:

```powershell
pytest tests/
```

## Architecture Overview

```text
FlowCap/
├── main.py                  # Entry point, UAC elevation, single-instance guard
├── config.py                # Schema, defaults, atomic config persistence
├── core/
│   ├── fast_batch.py        # Batched WinDivert RecvEx/SendEx ctypes hot path (<1% CPU)
│   ├── packet_engine.py     # Layer 3/4 packet routing, throttling, and TCP RST injection
│   ├── ping_shield.py       # UDP RTT monitor & AIMD bufferbloat controller
│   ├── tcp_window.py        # In-flight TCP Receive Window (RWND) clamping
│   ├── throttler.py         # Per-app / per-direction token-bucket shaping & PolicyEngine
│   ├── sni_inspector.py     # Zero-MITM TLS ClientHello SNI & DNS parser
│   ├── presence.py          # 3-layer active foreground app & companion family tracker
│   ├── monitor.py           # Process-to-socket attribution, svchost service & disk I/O monitor
│   ├── safety_filter.py     # Hard exemptions for loopback, gateway, DNS, and core OS services
│   ├── trigger.py           # ConnectionModeDetector (hotspot) & Sleep Auto-Wake TriggerWatcher
│   └── app.py               # Central lifecycle orchestrator (Sleep / Wake / Live telemetry)
├── ui/                      # Dark-theme Tkinter dashboard, canvas ping graph, system tray
└── tests/                   # 138 automated pytest unit and edge-case tests
```

## License

MIT — see [LICENSE](LICENSE).

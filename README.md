# netwatch

A zero-dependency C11 systems & network telemetry monitor for Windows and Linux. Inspects Wi-Fi link telemetry, ICMP latency, and active IPv4/IPv6 TCP & UDP sockets mapped to owning PIDs, with a non-blocking async DNS pipeline, Windows ETW DNS capture, and a Radix Trie + Aho-Corasick tracker matching engine.

> **Terminal Demo:** Record a live GIF locally with [VHS](https://github.com/charmbracelet/vhs) using the included [`demo.tape`](demo.tape):
> ```sh
> vhs demo.tape
> ```

---

## Architecture

```text
+-----------------------------------------------------------------------------+
|                               CLI / TUI Layer                               |
|        src/main.c  (--watch, --json, --wifi, --conns, --dns, --trackers)    |
+--------------------------------------+--------------------------------------+
                                       |
                                       v
+-----------------------------------------------------------------------------+
|                        Core Engine (C11, Thread-Safe)                       |
|                                                                             |
|  +-----------------------+    +---------------------+    +---------------+  |
|  |   ConnScanner Core    |--->|  Async DNS Pool     |--->|  O(1) LRU +   |  |
|  |  conn_scanner_common  |    |  4 Worker Threads   |    |  TTL Cache    |  |
|  +-----------+-----------+    +---------------------+    +-------^-------+  |
|              |                                                   |          |
|              |                +---------------------+            |          |
|              +--------------->|  Tracker Matcher    |            |          |
|                               |  Reversed-Domain    |            |          |
|                               |  Radix Trie + AC    |            |          |
|                               +---------------------+            |          |
+--------------------------------------+---------------------------+----------+
                                       |                           |
            +--------------------------+-------------+             |
            |                                        |             |
            v (Windows PAL)                          v (Linux PAL) |
+------------------------------------+  +-------------------------------+
|  Win32 / Kernel Telemetry          |  |  Linux /proc & Netlink        |
|  - conn_scanner_win.c (iphlpapi    |  |  - conn_scanner_linux.c       |
|    TCP/TCP6 + UDP/UDP6 tables)     |  |    (/proc/net/{tcp,udp}{,6})  |
|  - dns_etw_win.c (ETW session on   |  |  - wifi_monitor_linux.c       |
|    Microsoft-Windows-DNS-Client)   |  |    (nl80211 netlink + /proc)  |
|  - wifi_monitor_win.c (wlanapi)    |  |  - ping_probe_linux.c         |
|  - ping_probe_win.c (icmpapi)      |  |    (ICMP socket probe)        |
+------------------------------------+  +-------------------------------+
```

---

## Key Systems Upgrades

- **60 FPS Double-Buffered TUI Dashboard (`--tui` / `--watch`)**:
  - **Model-View Thread Separation (`src/tui_app.c`)**: Background 1 Hz worker thread scans Wi-Fi, ICMP Ping, and sockets into a double-buffered `AppSnapshot` struct; the UI render loop runs independently at ~60 FPS (`16 ms` frame pacing) with zero network stalls.
  - **Dual TUI Backends**:
    - **Notcurses (`src/tui_notcurses.c`)**: Uses `libnotcurses-core` (`ncuplot` braille sparklines, 24-bit RGB planes, mouse click/scroll) when Notcurses is installed (Linux/WSL/MSYS2).
    - **Zero-Dependency 24-bit VT/Console (`src/tui_native.c`)**: Built natively into MSVC `netwatch.exe` with TrueColor ANSI rendering, Win32 Console mouse/keyboard input, and Unicode sparklines.
  - **Interactive Controls**: Live filter bar (`/`), Trackers-Only toggle (`t`), sortable columns (`s` / `1-4` / `r`), Process & Socket Inspector drawer (`i` / `Enter`) with full executable path, Clipboard Copy (`c`), Process Termination (`x`), Windows Firewall IP Block (`b`), JSON Snapshot Export (`e`), and a live Threat/Telemetry Alert Feed ticker.
- **Non-Blocking Async DNS Pipeline + O(1) TTL LRU Cache (`src/dns_cache.c`, `src/dns_pool.c`)**:
  - Hash table + doubly-linked list LRU cache with configurable positive/negative TTLs and `PENDING` request deduplication so `--watch` refreshes never stall on `getnameinfo()`.
  - Fixed-size 4-worker thread pool backed by a bounded ring buffer and condition variables (`src/pal_thread.c`).
- **Real Domain Detection via Windows ETW (`src/dns_etw_win.c`)**:
  - Subscribes to `Microsoft-Windows-DNS-Client` (`StartTraceW` / `OpenTraceW` / `TdhGetProperty`) to capture live DNS query-to-IP mappings before CDN reverse-DNS obscures them with generic hostnames.
  - Gracefully falls back to async PTR resolution when running without Administrator / `Performance Log Users` privileges.
- **Radix Trie + Aho-Corasick Tracker Matcher (`src/tracker_matcher.c`)**:
  - Arena-allocated reversed-domain Radix Trie (`16 bytes/node` with `uint32_t` indices) for O(L) exact + subdomain matching with dot-boundary enforcement (e.g., `doubleclick.net` matches `stats.doubleclick.net` without false-matching `notdoubleclick.net`).
  - Aho-Corasick multi-pattern automaton for single-pass keyword matching on reverse-DNS hostnames.
  - Supports external blocklists via `--blocklist <path>` (`hosts` format, plain domain lists, and EasyList `||domain^` rules).
- **IPv4 + IPv6 TCP & UDP Coverage**:
  - Enumerates `TCP`, `TCP6`, `UDP`, and `UDP6` (QUIC/HTTP3) sockets via `GetExtendedTcpTable` / `GetExtendedUdpTable` on Windows and `/proc/net/{tcp,tcp6,udp,udp6}` on Linux.
- **Cross-Platform PAL & Composable CLI**:
  - Identical `wifi_monitor.h`, `conn_scanner.h`, and `ping_probe.h` interfaces across Windows and Linux.
  - `--json` outputs structured JSON (or NDJSON per tick with `--watch`) ready for `jq`.

---

## Measured Performance

Measured on Windows x64 (MSVC Release build) with `bench_netwatch`:

| Benchmark | Measured Result |
| :--- | :--- |
| Radix Trie build (`80,033` domains) | **18.76 ms** (`92,606` nodes, `2.03 MB` arena) |
| Radix Trie lookup (`100,000` queries) | **21.61 ms** (**216.1 ns/lookup**) |
| O(1) LRU Cache (`100,000` lookups) | **78.0 ns/lookup** |
| Live OS socket scan (`372` TCP/TCP6/UDP/UDP6 sockets) | **1.23 ms** avg |
| Process RSS (with `80,033`-domain Trie loaded) | **7.96 MB** |

---

## Building & Testing

### Windows (MSVC)

```powershell
cmake -B build
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
.\build\Release\bench_netwatch.exe
```

With AddressSanitizer (`/W4 /WX /fsanitize=address`):

```powershell
cmake -B build-asan -DNETWATCH_ENABLE_ASAN=ON
cmake --build build-asan --config RelWithDebInfo
ctest --test-dir build-asan -C RelWithDebInfo --output-on-failure
```

### Linux (GCC / Clang)

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release -DNETWATCH_ENABLE_ASAN=ON
cmake --build build -j
ctest --test-dir build --output-on-failure
./build/bench_netwatch
```

---

## Usage

```text
Usage: netwatch [options]
  --tui [ms]           Launch 60 FPS interactive dashboard (Notcurses / VT)
  --wifi               Show connected Wi-Fi details
  --conns              Show active TCP/UDP (IPv4 & IPv6) connections
  --dns                Resolve hostnames via async pool + ETW & flag trackers
  --trackers           Show only suspected telemetry/tracker connections
  --watch [ms]         Live monitor (interactive TUI if TTY, plain with --plain/--json)
  --plain              Force classic plain-text streaming output in --watch mode
  --json               Output machine-readable JSON to stdout
  --blocklist <path>   Load hosts/EasyList blocklist into Radix Trie matcher
  --ping <ip>          Ping a target IPv4 address (default: 1.1.1.1)
  --no-etw             Disable Windows ETW DNS client subscriber
  --help               Show this help message
```

### Examples

```bash
# Live 1 Hz TUI monitor with external hosts blocklist
netwatch --watch 1000 --blocklist ./hosts.txt

# Pipe active tracker connections into jq
netwatch --trackers --json | jq '.connections[] | {process, proto, remote_host}'
```

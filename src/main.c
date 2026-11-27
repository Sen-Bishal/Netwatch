#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <io.h>
#include <winsock2.h>
#include <windows.h>
#define isatty_stdout() _isatty(_fileno(stdout))
#else
#include <unistd.h>
#define isatty_stdout() isatty(STDOUT_FILENO)
#endif

#include "conn_scanner.h"
#include "conn_scanner_internal.h"
#include "pal_thread.h"
#include "ping_probe.h"
#include "tui_app.h"
#include "wifi_monitor.h"

static volatile sig_atomic_t g_running = 1;

static void handle_sigint(int sig) {
    (void)sig;
    g_running = 0;
}

#ifdef _WIN32
static BOOL WINAPI win_ctrl_handler(DWORD ctrl_type) {
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT) {
        g_running = 0;
        return TRUE;
    }
    return FALSE;
}

static void enable_virtual_terminal(void) {
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut == INVALID_HANDLE_VALUE) return;
    DWORD mode = 0;
    if (GetConsoleMode(hOut, &mode)) {
        SetConsoleMode(hOut, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    }
}
#endif

static void print_usage(void) {
    printf("Usage: netwatch [options]\n");
    printf("  --tui [ms]           Launch 60 FPS interactive dashboard (Notcurses / VT)\n");
    printf("  --wifi               Show connected Wi-Fi details\n");
    printf("  --conns              Show active TCP/UDP (IPv4 & IPv6) connections\n");
    printf("  --dns                Resolve hostnames via async pool + ETW & flag trackers\n");
    printf("  --trackers           Show only suspected telemetry/tracker connections\n");
    printf("  --watch [ms]         Live monitor (interactive TUI if TTY, plain with --plain/--json)\n");
    printf("  --plain              Force classic plain-text streaming output in --watch mode\n");
    printf("  --json               Output machine-readable JSON to stdout\n");
    printf("  --blocklist <path>   Load hosts/EasyList blocklist into Radix Trie matcher\n");
    printf("  --ping <ip>          Ping a target IPv4 address (default: 1.1.1.1)\n");
    printf("  --no-etw             Disable Windows ETW DNS client subscriber\n");
    printf("  --help               Show this help message\n");
}

static void print_stats_bar(const ConnScannerStats* st, double rss_mb) {
    printf("[Stats] Scan: %.2f ms | Conns: %zu | Trackers: %zu | "
           "DNS Cache: %zu/%zu (hits=%llu, misses=%llu) | Trie Domains: %zu | "
           "RSS: %.2f MB | ETW: %s\n",
           (double)st->last_scan_us / 1000.0,
           st->total_connections,
           st->tracker_count,
           st->dns_cache.entries,
           st->dns_cache.capacity,
           (unsigned long long)st->dns_cache.hits,
           (unsigned long long)st->dns_cache.misses,
           st->matcher.domain_count,
           rss_mb,
           st->dns_etw.status_msg);
}

static void print_full_json(
    bool show_wifi,
    const WifiDetails* wifi,
    bool show_ping,
    const PingResult* ping,
    const ConnScanner* scanner,
    bool trackers_only
) {
    putchar('{');
    bool need_comma = false;

    if (show_wifi && wifi) {
        fputs("\"wifi\":{", stdout);
        printf("\"connected\":%s,", wifi->is_connected ? "true" : "false");
        fputs("\"ssid\":", stdout);
        conn_scanner_json_escape(wifi->ssid);
        fputs(",\"bssid\":", stdout);
        conn_scanner_json_escape(wifi->bssid);
        fputs(",\"auth\":", stdout);
        conn_scanner_json_escape(wifi->auth_algo);
        printf(",\"signal_quality\":%u,\"rssi_dbm\":%d,\"rx_kbps\":%u,\"tx_kbps\":%u}",
               wifi->signal_quality, wifi->rssi, wifi->rx_rate_kbps, wifi->tx_rate_kbps);
        need_comma = true;
    }

    if (show_ping && ping) {
        if (need_comma) putchar(',');
        fputs("\"ping\":{\"target\":", stdout);
        conn_scanner_json_escape(ping->target_ip);
        printf(",\"reachable\":%s,\"rtt_ms\":%u}",
               ping->success ? "true" : "false", ping->rtt_ms);
        need_comma = true;
    }

    if (scanner) {
        ConnScannerStats st = conn_scanner_stats(scanner);
        double rss_mb = (double)pal_get_rss_bytes() / (1024.0 * 1024.0);
        if (need_comma) putchar(',');
        printf("\"stats\":{\"scan_us\":%llu,\"total_connections\":%zu,\"tracker_count\":%zu,"
               "\"cache_entries\":%zu,\"cache_hits\":%llu,\"cache_misses\":%llu,"
               "\"trie_domains\":%zu,\"rss_mb\":%.2f,\"etw_active\":%s},",
               (unsigned long long)st.last_scan_us,
               st.total_connections,
               st.tracker_count,
               st.dns_cache.entries,
               (unsigned long long)st.dns_cache.hits,
               (unsigned long long)st.dns_cache.misses,
               st.matcher.domain_count,
               rss_mb,
               st.dns_etw.active ? "true" : "false");
        fputs("\"connections\":", stdout);
        conn_scanner_print_json(scanner, trackers_only);
    }

    puts("}");
    fflush(stdout);
}

int main(int argc, char* argv[]) {
#ifdef _WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif

    bool show_wifi = (argc == 1);
    bool show_conns = (argc == 1);
    bool show_ping = (argc == 1);
    bool resolve_dns = false;
    bool trackers_only = false;
    bool watch_mode = false;
    bool tui_mode = false;
    bool plain_mode = false;
    bool json_mode = false;
    bool enable_etw = true;
    uint32_t watch_interval_ms = 1000;
    const char* ping_target = "1.1.1.1";
    const char* blocklist_path = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--wifi") == 0) show_wifi = true;
        else if (strcmp(argv[i], "--conns") == 0) show_conns = true;
        else if (strcmp(argv[i], "--dns") == 0) { show_conns = true; resolve_dns = true; }
        else if (strcmp(argv[i], "--trackers") == 0) { show_conns = true; resolve_dns = true; trackers_only = true; }
        else if (strcmp(argv[i], "--json") == 0) { json_mode = true; show_conns = true; }
        else if (strcmp(argv[i], "--plain") == 0) plain_mode = true;
        else if (strcmp(argv[i], "--no-etw") == 0) enable_etw = false;
        else if (strcmp(argv[i], "--ping") == 0 && i + 1 < argc) { show_ping = true; ping_target = argv[++i]; }
        else if (strcmp(argv[i], "--blocklist") == 0 && i + 1 < argc) blocklist_path = argv[++i];
        else if (strcmp(argv[i], "--tui") == 0) {
            tui_mode = true;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                unsigned long val = strtoul(argv[++i], NULL, 10);
                if (val >= 100 && val <= 60000) watch_interval_ms = (uint32_t)val;
            }
        } else if (strcmp(argv[i], "--watch") == 0) {
            watch_mode = true;
            show_conns = true;
            resolve_dns = true;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                unsigned long val = strtoul(argv[++i], NULL, 10);
                if (val >= 50 && val <= 60000) watch_interval_ms = (uint32_t)val;
            }
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage();
#ifdef _WIN32
            WSACleanup();
#endif
            return 0;
        }
    }

    if (tui_mode || (watch_mode && !json_mode && !plain_mode && isatty_stdout())) {
        ConnScannerConfig cfg = {
            .blocklist_path = blocklist_path,
            .enable_etw = enable_etw,
            .dns_workers = 4,
            .dns_cache_capacity = 2048
        };
        int rc = tui_run(&cfg, ping_target, watch_interval_ms);
#ifdef _WIN32
        WSACleanup();
#endif
        return rc;
    }

#ifdef _WIN32
    enable_virtual_terminal();
    SetConsoleCtrlHandler(win_ctrl_handler, TRUE);
#endif
    signal(SIGINT, handle_sigint);

    WifiMonitor* wifi = show_wifi ? wifi_monitor_create() : NULL;
    ConnScanner* scanner = NULL;
    if (show_conns) {
        ConnScannerConfig cfg = {
            .blocklist_path = blocklist_path,
            .enable_etw = enable_etw,
            .dns_workers = 4,
            .dns_cache_capacity = 2048
        };
        scanner = conn_scanner_create_with_config(&cfg);
    }

    do {
        uint64_t tick_start = pal_monotonic_ms();

        WifiDetails details;
        memset(&details, 0, sizeof(details));
        bool wifi_ok = (wifi && wifi_monitor_query(wifi, &details));

        PingResult pr;
        memset(&pr, 0, sizeof(pr));
        if (show_ping) {
            pr = ping_host(ping_target, watch_mode ? 500 : 1500);
        }

        if (scanner) {
            conn_scanner_scan_ex(scanner, resolve_dns, !watch_mode);
        }

        if (json_mode) {
            print_full_json(show_wifi, wifi ? &details : NULL, show_ping, show_ping ? &pr : NULL, scanner, trackers_only);
        } else {
            if (watch_mode) {
                printf("\x1b[2J\x1b[H");
                printf("netwatch --watch (%u ms tick | Ctrl+C to exit)\n", watch_interval_ms);
            }

            if (show_wifi) {
                if (wifi_ok) wifi_details_print(&details);
                else printf("[Wi-Fi] No active wireless connection found.\n");
            }

            if (show_ping) {
                printf("\n=== Ping Probe (%s) ===\n", pr.target_ip);
                if (pr.success) printf("  Status: Reachable | RTT: %u ms\n", pr.rtt_ms);
                else printf("  Status: Timed out / Unreachable\n");
            }

            if (scanner) {
                ConnScannerStats st = conn_scanner_stats(scanner);
                double rss_mb = (double)pal_get_rss_bytes() / (1024.0 * 1024.0);
                conn_scanner_print(scanner, trackers_only);
                putchar('\n');
                print_stats_bar(&st, rss_mb);
            }
            fflush(stdout);
        }

        if (watch_mode && g_running) {
            uint64_t elapsed = pal_monotonic_ms() - tick_start;
            if (elapsed < watch_interval_ms) {
                pal_sleep_ms((uint32_t)(watch_interval_ms - elapsed));
            }
        }
    } while (watch_mode && g_running);

    if (scanner) conn_scanner_destroy(scanner);
    if (wifi) wifi_monitor_destroy(wifi);
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}

#include <stdio.h>
#include <string.h>
#include <winsock2.h>
#include "wifi_monitor.h"
#include "conn_scanner.h"
#include "ping_probe.h"

static void print_usage(void) {
    printf("Usage: netwatch [options]\n");
    printf("  --wifi          Show connected Wi-Fi details\n");
    printf("  --conns         Show active connections and services\n");
    printf("  --dns           Resolve remote hostnames & flag trackers (slower)\n");
    printf("  --trackers      Show only suspected telemetry/tracker connections\n");
    printf("  --ping <ip>     Ping a target IPv4 address (default: 1.1.1.1)\n");
}

int main(int argc, char* argv[]) {
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    bool show_wifi = (argc == 1);
    bool show_conns = (argc == 1);
    bool resolve_dns = false;
    bool trackers_only = false;
    const char* ping_target = "1.1.1.1";

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--wifi") == 0) show_wifi = true;
        else if (strcmp(argv[i], "--conns") == 0) show_conns = true;
        else if (strcmp(argv[i], "--dns") == 0) { show_conns = true; resolve_dns = true; }
        else if (strcmp(argv[i], "--trackers") == 0) { show_conns = true; resolve_dns = true; trackers_only = true; }
        else if (strcmp(argv[i], "--ping") == 0 && i + 1 < argc) ping_target = argv[++i];
        else if (strcmp(argv[i], "--help") == 0) { print_usage(); WSACleanup(); return 0; }
    }

    if (show_wifi) {
        WifiMonitor* wifi = wifi_monitor_create();
        if (wifi) {
            WifiDetails details;
            if (wifi_monitor_query(wifi, &details)) {
                wifi_details_print(&details);
            } else {
                printf("[Wi-Fi] No active wireless connection found.\n");
            }
            wifi_monitor_destroy(wifi);
        }
    }

    PingResult pr = ping_host(ping_target, 1500);
    printf("\n=== Ping Probe (%s) ===\n", pr.target_ip);
    if (pr.success) printf("  Status: Reachable | RTT: %u ms\n", pr.rtt_ms);
    else printf("  Status: Timed out / Unreachable\n");

    if (show_conns) {
        ConnScanner* scanner = conn_scanner_create();
        if (scanner) {
            conn_scanner_scan(scanner, resolve_dns);
            conn_scanner_print(scanner, trackers_only);
            conn_scanner_destroy(scanner);
        }
    }

    WSACleanup();
    return 0;
}
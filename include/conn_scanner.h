#ifndef CONN_SCANNER_H
#define CONN_SCANNER_H

#include "dns_cache.h"
#include "dns_etw.h"
#include "tracker_matcher.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t pid;
    char process_name[64];
    char proto[8];           // TCP, TCP6, UDP, UDP6
    char local_ip[46];
    uint16_t local_port;
    char remote_ip[46];
    uint16_t remote_port;
    char remote_host[128];
    char domain_source[16];  // ETW, PTR, PENDING, -
    char state[24];
    bool is_suspected_tracker;
} ConnectionEntry;

typedef struct {
    size_t total_connections;
    size_t tracker_count;
    uint64_t last_scan_us;
    DnsCacheStats dns_cache;
    DnsEtwStats dns_etw;
    TrackerMatcherStats matcher;
} ConnScannerStats;

typedef struct {
    const char* blocklist_path;
    bool enable_etw;
    size_t dns_workers;
    size_t dns_cache_capacity;
} ConnScannerConfig;

// Opaque "Class" handle
typedef struct ConnScanner ConnScanner;

// Constructor & Destructor
ConnScanner* conn_scanner_create(void);
ConnScanner* conn_scanner_create_with_config(const ConnScannerConfig* config);
void conn_scanner_destroy(ConnScanner* self);

// Methods
// If blocking_dns is true (one-shot CLI mode), drains the DNS worker pool up to a short budget.
// In --watch mode, pass resolve_dns=true and blocking_dns=false for 0-stall non-blocking frames.
size_t conn_scanner_scan(ConnScanner* self, bool resolve_dns);
size_t conn_scanner_scan_ex(ConnScanner* self, bool resolve_dns, bool blocking_dns);

void conn_scanner_print(const ConnScanner* self, bool trackers_only);
void conn_scanner_print_json(const ConnScanner* self, bool trackers_only);

size_t conn_scanner_count(const ConnScanner* self);
const ConnectionEntry* conn_scanner_entries(const ConnScanner* self);
ConnScannerStats conn_scanner_stats(const ConnScanner* self);

#endif // CONN_SCANNER_H

#ifndef CONN_SCANNER_INTERNAL_H
#define CONN_SCANNER_INTERNAL_H

#include "conn_scanner.h"
#include "dns_cache.h"
#include "dns_etw.h"
#include "dns_pool.h"
#include "tracker_matcher.h"

struct ConnScanner {
    ConnectionEntry* entries;
    size_t count;
    size_t capacity;
    uint64_t last_scan_us;

    DnsCache* dns_cache;
    DnsPool* dns_pool;
    DnsEtw* dns_etw;
    TrackerMatcher* matcher;
};

ConnectionEntry* conn_scanner_push_entry(ConnScanner* self);
bool conn_scanner_os_collect(ConnScanner* self);
void conn_scanner_json_escape(const char* s);

#endif // CONN_SCANNER_INTERNAL_H

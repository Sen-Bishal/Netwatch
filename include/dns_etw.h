#ifndef DNS_ETW_H
#define DNS_ETW_H

#include "dns_cache.h"
#include <stdbool.h>
#include <stdint.h>

typedef struct DnsEtw DnsEtw;

typedef struct {
    bool active;
    uint64_t events_captured;
    uint64_t mappings_added;
    char status_msg[96];
} DnsEtwStats;

// Starts a background ETW listener for Microsoft-Windows-DNS-Client (on Windows).
// If privileges are insufficient or OS is unsupported, returns a non-NULL handle
// with active == false so callers gracefully fall back to async PTR DNS.
DnsEtw* dns_etw_create(DnsCache* cache);
void dns_etw_destroy(DnsEtw* etw);

DnsEtwStats dns_etw_stats(DnsEtw* etw);

#endif // DNS_ETW_H

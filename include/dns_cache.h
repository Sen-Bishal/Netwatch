#ifndef DNS_CACHE_H
#define DNS_CACHE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    DNS_STATUS_MISS = 0,
    DNS_STATUS_PENDING,
    DNS_STATUS_RESOLVED,
    DNS_STATUS_FAILED
} DnsCacheStatus;

typedef enum {
    DNS_SOURCE_NONE = 0,
    DNS_SOURCE_PTR,
    DNS_SOURCE_ETW
} DnsDomainSource;

typedef struct {
    uint64_t hits;
    uint64_t misses;
    uint64_t evictions;
    uint64_t expirations;
    size_t entries;
    size_t capacity;
} DnsCacheStats;

typedef struct DnsCache DnsCache;

DnsCache* dns_cache_create(size_t capacity, uint64_t default_ttl_ms, uint64_t negative_ttl_ms);
void dns_cache_destroy(DnsCache* cache);

// Looks up an IP address. Promotes MRU on hit.
// If expired, removes the stale entry and returns DNS_STATUS_MISS.
DnsCacheStatus dns_cache_get(
    DnsCache* cache,
    const char* ip,
    char* out_host,
    size_t out_host_len,
    DnsDomainSource* out_source
);

// Atomically checks cache and, if miss/expired, inserts a PENDING placeholder.
// Returns DNS_STATUS_MISS if caller should enqueue the lookup (and entry is now PENDING),
// or the existing status (PENDING/RESOLVED/FAILED) if no new lookup is needed.
DnsCacheStatus dns_cache_get_or_mark_pending(
    DnsCache* cache,
    const char* ip,
    char* out_host,
    size_t out_host_len,
    DnsDomainSource* out_source
);

// Stores a resolved or failed result. ETW entries are not overwritten by PTR entries
// while the ETW entry is still fresh.
void dns_cache_put(
    DnsCache* cache,
    const char* ip,
    const char* host,
    DnsCacheStatus status,
    DnsDomainSource source
);

DnsCacheStats dns_cache_stats(DnsCache* cache);

#endif // DNS_CACHE_H

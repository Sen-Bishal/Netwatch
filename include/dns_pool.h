#ifndef DNS_POOL_H
#define DNS_POOL_H

#include "dns_cache.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct DnsPool DnsPool;

DnsPool* dns_pool_create(size_t num_workers, size_t queue_capacity, DnsCache* cache);
void dns_pool_destroy(DnsPool* pool);

// Non-blocking lookup: checks cache first; on miss, marks pending and enqueues for workers.
// Returns the cache status at call time (if DNS_STATUS_RESOLVED, out_host is populated).
DnsCacheStatus dns_pool_resolve_async(
    DnsPool* pool,
    const char* ip,
    char* out_host,
    size_t out_host_len,
    DnsDomainSource* out_source
);

// Waits up to timeout_ms for queued work to drain (useful in one-shot --dns CLI mode).
void dns_pool_drain(DnsPool* pool, uint32_t timeout_ms);

size_t dns_pool_pending_count(DnsPool* pool);

#endif // DNS_POOL_H

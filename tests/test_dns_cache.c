#include "dns_cache.h"
#include "pal_thread.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

static void test_lru_eviction_order(void) {
    DnsCache* c = dns_cache_create(3, 60000ULL, 10000ULL);
    CHECK(c != NULL);

    dns_cache_put(c, "1.1.1.1", "one.one.one.one", DNS_STATUS_RESOLVED, DNS_SOURCE_PTR);
    dns_cache_put(c, "8.8.8.8", "dns.google", DNS_STATUS_RESOLVED, DNS_SOURCE_PTR);
    dns_cache_put(c, "9.9.9.9", "dns.quad9.net", DNS_STATUS_RESOLVED, DNS_SOURCE_PTR);

    // Access 1.1.1.1 so it becomes MRU; 8.8.8.8 becomes LRU
    char host[128];
    DnsDomainSource src = DNS_SOURCE_NONE;
    CHECK(dns_cache_get(c, "1.1.1.1", host, sizeof(host), &src) == DNS_STATUS_RESOLVED);
    CHECK(strcmp(host, "one.one.one.one") == 0);

    // Insert 4th entry; 8.8.8.8 must be evicted
    dns_cache_put(c, "4.2.2.1", "a.resolvers.level3.net", DNS_STATUS_RESOLVED, DNS_SOURCE_PTR);

    CHECK(dns_cache_get(c, "8.8.8.8", host, sizeof(host), &src) == DNS_STATUS_MISS);
    CHECK(dns_cache_get(c, "1.1.1.1", host, sizeof(host), &src) == DNS_STATUS_RESOLVED);
    CHECK(dns_cache_get(c, "9.9.9.9", host, sizeof(host), &src) == DNS_STATUS_RESOLVED);
    CHECK(dns_cache_get(c, "4.2.2.1", host, sizeof(host), &src) == DNS_STATUS_RESOLVED);

    DnsCacheStats st = dns_cache_stats(c);
    CHECK(st.evictions == 1);
    CHECK(st.entries == 3);
    dns_cache_destroy(c);
}

static void test_ttl_expiration(void) {
    DnsCache* c = dns_cache_create(16, 40ULL, 25ULL);
    CHECK(c != NULL);

    dns_cache_put(c, "192.0.2.10", "ephemeral.example.com", DNS_STATUS_RESOLVED, DNS_SOURCE_PTR);
    char host[128];
    CHECK(dns_cache_get(c, "192.0.2.10", host, sizeof(host), NULL) == DNS_STATUS_RESOLVED);

    pal_sleep_ms(70);
    CHECK(dns_cache_get(c, "192.0.2.10", host, sizeof(host), NULL) == DNS_STATUS_MISS);

    DnsCacheStats st = dns_cache_stats(c);
    CHECK(st.expirations >= 1);
    dns_cache_destroy(c);
}

static void test_pending_and_etw_priority(void) {
    DnsCache* c = dns_cache_create(16, 60000ULL, 10000ULL);
    CHECK(c != NULL);

    char host[128];
    DnsDomainSource src = DNS_SOURCE_NONE;

    // First call marks pending and returns MISS so caller enqueues
    CHECK(dns_cache_get_or_mark_pending(c, "203.0.113.5", host, sizeof(host), &src) == DNS_STATUS_MISS);
    // Second call sees PENDING and avoids duplicate work
    CHECK(dns_cache_get_or_mark_pending(c, "203.0.113.5", host, sizeof(host), &src) == DNS_STATUS_PENDING);

    // ETW domain should not be overwritten by generic PTR domain
    dns_cache_put(c, "203.0.113.5", "analytics.tracker.example", DNS_STATUS_RESOLVED, DNS_SOURCE_ETW);
    dns_cache_put(c, "203.0.113.5", "ec2-203-0-113-5.amazonaws.com", DNS_STATUS_RESOLVED, DNS_SOURCE_PTR);

    CHECK(dns_cache_get(c, "203.0.113.5", host, sizeof(host), &src) == DNS_STATUS_RESOLVED);
    CHECK(src == DNS_SOURCE_ETW);
    CHECK(strcmp(host, "analytics.tracker.example") == 0);

    dns_cache_destroy(c);
}

typedef struct {
    DnsCache* cache;
    int worker_id;
} StressCtx;

static void* stress_worker(void* arg) {
    StressCtx* ctx = (StressCtx*)arg;
    char ip[32];
    char host[128];
    for (int i = 0; i < 500; i++) {
        int key = (ctx->worker_id * 37 + i) % 128;
        snprintf(ip, sizeof(ip), "10.0.%d.%d", key / 64, key % 64);
        dns_cache_put(ctx->cache, ip, "host.example.net", DNS_STATUS_RESOLVED, DNS_SOURCE_PTR);
        (void)dns_cache_get(ctx->cache, ip, host, sizeof(host), NULL);
    }
    return NULL;
}

static void test_concurrent_stress(void) {
    DnsCache* c = dns_cache_create(64, 60000ULL, 10000ULL);
    CHECK(c != NULL);

    PalThread threads[4];
    StressCtx ctx[4];
    for (int i = 0; i < 4; i++) {
        ctx[i].cache = c;
        ctx[i].worker_id = i;
        CHECK(pal_thread_create(&threads[i], stress_worker, &ctx[i]));
    }
    for (int i = 0; i < 4; i++) {
        pal_thread_join(threads[i]);
    }

    DnsCacheStats st = dns_cache_stats(c);
    CHECK(st.entries <= 64);
    dns_cache_destroy(c);
}

int main(void) {
    test_lru_eviction_order();
    test_ttl_expiration();
    test_pending_and_etw_priority();
    test_concurrent_stress();
    printf("[PASS] test_dns_cache\n");
    return 0;
}

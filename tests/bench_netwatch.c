#include "conn_scanner.h"
#include "dns_cache.h"
#include "pal_thread.h"
#include "tracker_matcher.h"
#include <stdio.h>
#include <stdlib.h>

#ifdef _WIN32
#include <winsock2.h>
#endif

int main(void) {
#ifdef _WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif

    const size_t N_DOMAINS = 80000;
    const size_t N_QUERIES = 100000;

    TrackerMatcher* tm = tracker_matcher_create();
    tracker_matcher_load_defaults(tm);

    uint64_t t0 = pal_monotonic_us();
    char dom[64];
    for (size_t i = 0; i < N_DOMAINS; i++) {
        snprintf(dom, sizeof(dom), "node-%zu.grp%zu.tracker-net.com", i, i % 113);
        tracker_matcher_add_domain(tm, dom);
    }
    uint64_t t1 = pal_monotonic_us();

    volatile size_t hits = 0;
    uint64_t t2 = pal_monotonic_us();
    for (size_t i = 0; i < N_QUERIES; i++) {
        if ((i & 1U) == 0) {
            snprintf(dom, sizeof(dom), "sub.node-%zu.grp%zu.tracker-net.com",
                     i % N_DOMAINS, (i % N_DOMAINS) % 113);
        } else {
            snprintf(dom, sizeof(dom), "api-%zu.benign-service.org", i);
        }
        if (tracker_matcher_match(tm, dom)) hits++;
    }
    uint64_t t3 = pal_monotonic_us();

    TrackerMatcherStats tm_st = tracker_matcher_stats(tm);
    double build_ms = (double)(t1 - t0) / 1000.0;
    double query_ms = (double)(t3 - t2) / 1000.0;
    double ns_per_lookup = ((double)(t3 - t2) * 1000.0) / (double)N_QUERIES;

    // Benchmark LRU Cache
    DnsCache* cache = dns_cache_create(2048, 300000ULL, 60000ULL);
    for (size_t i = 0; i < 2048; i++) {
        char ip[32];
        snprintf(ip, sizeof(ip), "198.51.%zu.%zu", i / 256, i % 256);
        dns_cache_put(cache, ip, "cdn.example.net", DNS_STATUS_RESOLVED, DNS_SOURCE_PTR);
    }
    uint64_t c0 = pal_monotonic_us();
    char host_out[128];
    for (size_t i = 0; i < N_QUERIES; i++) {
        char ip[32];
        size_t k = i % 2048;
        snprintf(ip, sizeof(ip), "198.51.%zu.%zu", k / 256, k % 256);
        (void)dns_cache_get(cache, ip, host_out, sizeof(host_out), NULL);
    }
    uint64_t c1 = pal_monotonic_us();
    double cache_ns = ((double)(c1 - c0) * 1000.0) / (double)N_QUERIES;
    dns_cache_destroy(cache);

    // Benchmark live OS socket enumeration
    ConnScannerConfig cfg = {
        .blocklist_path = NULL,
        .enable_etw = false,
        .dns_workers = 4,
        .dns_cache_capacity = 2048
    };
    ConnScanner* scanner = conn_scanner_create_with_config(&cfg);
    // Warm up once, then average 10 scans
    conn_scanner_scan_ex(scanner, false, false);
    uint64_t s0 = pal_monotonic_us();
    size_t total_socks = 0;
    for (int r = 0; r < 10; r++) {
        total_socks = conn_scanner_scan_ex(scanner, false, false);
    }
    uint64_t s1 = pal_monotonic_us();
    double avg_scan_ms = ((double)(s1 - s0) / 1000.0) / 10.0;
    double rss_mb = (double)pal_get_rss_bytes() / (1024.0 * 1024.0);

    printf("=== netwatch Benchmark Results ===\n");
    printf("Trie build (%zu domains) : %.2f ms (nodes=%zu, arena=%.2f MB)\n",
           tm_st.domain_count, build_ms, tm_st.trie_nodes,
           (double)tm_st.arena_bytes / (1024.0 * 1024.0));
    printf("Trie lookup (%zu queries): %.2f ms (%.1f ns/lookup, hits=%zu)\n",
           N_QUERIES, query_ms, ns_per_lookup, (size_t)hits);
    printf("LRU cache (%zu lookups)  : %.1f ns/lookup\n", N_QUERIES, cache_ns);
    printf("Live OS socket scan      : %.2f ms avg (%zu sockets)\n", avg_scan_ms, total_socks);
    printf("Process RSS (with 80k Trie): %.2f MB\n", rss_mb);

    conn_scanner_destroy(scanner);
    tracker_matcher_destroy(tm);
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}

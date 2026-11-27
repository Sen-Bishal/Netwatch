#include "dns_cache.h"
#include "pal_thread.h"
#include <stdlib.h>
#include <string.h>

#define DNS_CACHE_IP_LEN 46
#define DNS_CACHE_HOST_LEN 128

typedef struct DnsNode {
    char ip[DNS_CACHE_IP_LEN];
    char host[DNS_CACHE_HOST_LEN];
    DnsCacheStatus status;
    DnsDomainSource source;
    uint64_t expires_at_ms;
    struct DnsNode* prev;
    struct DnsNode* next;
    struct DnsNode* bucket_next;
} DnsNode;

struct DnsCache {
    PalMutex lock;
    size_t capacity;
    size_t count;
    size_t bucket_count;
    uint64_t default_ttl_ms;
    uint64_t negative_ttl_ms;
    DnsNode** buckets;
    DnsNode* head; // MRU
    DnsNode* tail; // LRU
    DnsCacheStats stats;
};

static uint64_t fnv1a_hash(const char* s) {
    uint64_t h = 14695981039346656037ULL;
    while (*s) {
        h ^= (unsigned char)(*s++);
        h *= 1099511628211ULL;
    }
    return h;
}

static size_t next_pow2(size_t v) {
    size_t p = 16;
    while (p < v) p <<= 1;
    return p;
}

static void lru_unlink(DnsCache* c, DnsNode* n) {
    if (n->prev) n->prev->next = n->next;
    else c->head = n->next;

    if (n->next) n->next->prev = n->prev;
    else c->tail = n->prev;

    n->prev = NULL;
    n->next = NULL;
}

static void lru_push_front(DnsCache* c, DnsNode* n) {
    n->prev = NULL;
    n->next = c->head;
    if (c->head) c->head->prev = n;
    c->head = n;
    if (!c->tail) c->tail = n;
}

static void bucket_remove(DnsCache* c, DnsNode* target) {
    size_t idx = (size_t)(fnv1a_hash(target->ip) & (c->bucket_count - 1));
    DnsNode** pp = &c->buckets[idx];
    while (*pp) {
        if (*pp == target) {
            *pp = target->bucket_next;
            target->bucket_next = NULL;
            return;
        }
        pp = &(*pp)->bucket_next;
    }
}

static void bucket_insert(DnsCache* c, DnsNode* node) {
    size_t idx = (size_t)(fnv1a_hash(node->ip) & (c->bucket_count - 1));
    node->bucket_next = c->buckets[idx];
    c->buckets[idx] = node;
}

static DnsNode* bucket_find(const DnsCache* c, const char* ip) {
    size_t idx = (size_t)(fnv1a_hash(ip) & (c->bucket_count - 1));
    DnsNode* cur = c->buckets[idx];
    while (cur) {
        if (strcmp(cur->ip, ip) == 0) return cur;
        cur = cur->bucket_next;
    }
    return NULL;
}

static void remove_and_free_node(DnsCache* c, DnsNode* n) {
    bucket_remove(c, n);
    lru_unlink(c, n);
    c->count--;
    free(n);
}

static void copy_str(char* dst, size_t dst_len, const char* src) {
    if (!dst || dst_len == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= dst_len) n = dst_len - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

DnsCache* dns_cache_create(size_t capacity, uint64_t default_ttl_ms, uint64_t negative_ttl_ms) {
    if (capacity == 0) capacity = 1024;
    DnsCache* c = calloc(1, sizeof(DnsCache));
    if (!c) return NULL;

    c->capacity = capacity;
    c->bucket_count = next_pow2(capacity * 2);
    c->default_ttl_ms = default_ttl_ms;
    c->negative_ttl_ms = negative_ttl_ms;
    c->buckets = calloc(c->bucket_count, sizeof(DnsNode*));
    if (!c->buckets) {
        free(c);
        return NULL;
    }

    pal_mutex_init(&c->lock);
    return c;
}

void dns_cache_destroy(DnsCache* cache) {
    if (!cache) return;
    pal_mutex_lock(&cache->lock);
    DnsNode* cur = cache->head;
    while (cur) {
        DnsNode* next = cur->next;
        free(cur);
        cur = next;
    }
    free(cache->buckets);
    cache->buckets = NULL;
    cache->head = NULL;
    cache->tail = NULL;
    pal_mutex_unlock(&cache->lock);
    pal_mutex_destroy(&cache->lock);
    free(cache);
}

static DnsCacheStatus lookup_locked(
    DnsCache* c,
    const char* ip,
    char* out_host,
    size_t out_host_len,
    DnsDomainSource* out_source,
    bool mark_pending_on_miss
) {
    if (out_host && out_host_len > 0) out_host[0] = '\0';
    if (out_source) *out_source = DNS_SOURCE_NONE;

    uint64_t now = pal_monotonic_ms();
    DnsNode* node = bucket_find(c, ip);
    if (node) {
        if (node->expires_at_ms > 0 && now >= node->expires_at_ms) {
            remove_and_free_node(c, node);
            c->stats.expirations++;
            node = NULL;
        } else {
            lru_unlink(c, node);
            lru_push_front(c, node);
            c->stats.hits++;
            if (node->status == DNS_STATUS_RESOLVED && out_host && out_host_len > 0) {
                copy_str(out_host, out_host_len, node->host);
            }
            if (out_source) *out_source = node->source;
            return node->status;
        }
    }

    c->stats.misses++;
    if (!mark_pending_on_miss) {
        return DNS_STATUS_MISS;
    }

    if (c->count >= c->capacity && c->tail) {
        remove_and_free_node(c, c->tail);
        c->stats.evictions++;
    }

    DnsNode* pending = calloc(1, sizeof(DnsNode));
    if (!pending) return DNS_STATUS_MISS;

    copy_str(pending->ip, sizeof(pending->ip), ip);
    pending->status = DNS_STATUS_PENDING;
    pending->source = DNS_SOURCE_NONE;
    // Pending entries auto-expire after 10 seconds so failed workers never wedge an IP
    pending->expires_at_ms = now + 10000ULL;
    bucket_insert(c, pending);
    lru_push_front(c, pending);
    c->count++;
    return DNS_STATUS_MISS;
}

DnsCacheStatus dns_cache_get(
    DnsCache* cache,
    const char* ip,
    char* out_host,
    size_t out_host_len,
    DnsDomainSource* out_source
) {
    if (!cache || !ip || !ip[0]) return DNS_STATUS_MISS;
    pal_mutex_lock(&cache->lock);
    DnsCacheStatus st = lookup_locked(cache, ip, out_host, out_host_len, out_source, false);
    pal_mutex_unlock(&cache->lock);
    return st;
}

DnsCacheStatus dns_cache_get_or_mark_pending(
    DnsCache* cache,
    const char* ip,
    char* out_host,
    size_t out_host_len,
    DnsDomainSource* out_source
) {
    if (!cache || !ip || !ip[0]) return DNS_STATUS_MISS;
    pal_mutex_lock(&cache->lock);
    DnsCacheStatus st = lookup_locked(cache, ip, out_host, out_host_len, out_source, true);
    pal_mutex_unlock(&cache->lock);
    return st;
}

void dns_cache_put(
    DnsCache* cache,
    const char* ip,
    const char* host,
    DnsCacheStatus status,
    DnsDomainSource source
) {
    if (!cache || !ip || !ip[0]) return;

    pal_mutex_lock(&cache->lock);
    uint64_t now = pal_monotonic_ms();
    DnsNode* node = bucket_find(cache, ip);

    if (node) {
        // Never overwrite a fresh ETW-captured real domain with a generic PTR reverse DNS result
        bool existing_fresh_etw = (node->source == DNS_SOURCE_ETW &&
                                   node->status == DNS_STATUS_RESOLVED &&
                                   (node->expires_at_ms == 0 || now < node->expires_at_ms));
        if (existing_fresh_etw && source == DNS_SOURCE_PTR) {
            pal_mutex_unlock(&cache->lock);
            return;
        }
        lru_unlink(cache, node);
    } else {
        if (cache->count >= cache->capacity && cache->tail) {
            remove_and_free_node(cache, cache->tail);
            cache->stats.evictions++;
        }
        node = calloc(1, sizeof(DnsNode));
        if (!node) {
            pal_mutex_unlock(&cache->lock);
            return;
        }
        copy_str(node->ip, sizeof(node->ip), ip);
        bucket_insert(cache, node);
        cache->count++;
    }

    node->status = status;
    node->source = source;
    if (status == DNS_STATUS_RESOLVED && host && host[0]) {
        copy_str(node->host, sizeof(node->host), host);
        node->expires_at_ms = cache->default_ttl_ms > 0 ? (now + cache->default_ttl_ms) : 0;
    } else {
        node->host[0] = '\0';
        node->expires_at_ms = cache->negative_ttl_ms > 0 ? (now + cache->negative_ttl_ms) : 0;
    }

    lru_push_front(cache, node);
    pal_mutex_unlock(&cache->lock);
}

DnsCacheStats dns_cache_stats(DnsCache* cache) {
    DnsCacheStats s = {0};
    if (!cache) return s;
    pal_mutex_lock(&cache->lock);
    s = cache->stats;
    s.entries = cache->count;
    s.capacity = cache->capacity;
    pal_mutex_unlock(&cache->lock);
    return s;
}

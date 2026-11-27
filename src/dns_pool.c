#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "dns_pool.h"
#include "pal_thread.h"
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#endif

#define DNS_TASK_IP_LEN 46

typedef struct {
    char ip[DNS_TASK_IP_LEN];
} DnsTask;

struct DnsPool {
    DnsCache* cache;
    PalThread* workers;
    size_t num_workers;

    DnsTask* queue;
    size_t queue_cap;
    size_t head;
    size_t tail;
    size_t count;
    size_t in_flight;
    bool stopping;

    PalMutex lock;
    PalCond not_empty;
    PalCond drained;
};

static bool reverse_dns_blocking(const char* ip, char* out_host, size_t out_len) {
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    socklen_t ss_len = 0;

    struct sockaddr_in* sa4 = (struct sockaddr_in*)&ss;
    struct sockaddr_in6* sa6 = (struct sockaddr_in6*)&ss;

    if (inet_pton(AF_INET, ip, &sa4->sin_addr) == 1) {
        sa4->sin_family = AF_INET;
        ss_len = sizeof(struct sockaddr_in);
    } else if (inet_pton(AF_INET6, ip, &sa6->sin6_addr) == 1) {
        sa6->sin6_family = AF_INET6;
        ss_len = sizeof(struct sockaddr_in6);
    } else {
        return false;
    }

    char host[128] = {0};
#ifdef _WIN32
    int rc = getnameinfo((const struct sockaddr*)&ss, (int)ss_len,
                         host, (DWORD)sizeof(host), NULL, 0, NI_NAMEREQD);
#else
    int rc = getnameinfo((const struct sockaddr*)&ss, ss_len,
                         host, sizeof(host), NULL, 0, NI_NAMEREQD);
#endif
    if (rc != 0 || host[0] == '\0') {
        return false;
    }

    size_t n = strlen(host);
    if (n >= out_len) n = out_len - 1;
    memcpy(out_host, host, n);
    out_host[n] = '\0';
    return true;
}

static void* dns_worker_main(void* arg) {
    DnsPool* pool = (DnsPool*)arg;

    for (;;) {
        pal_mutex_lock(&pool->lock);
        while (pool->count == 0 && !pool->stopping) {
            pal_cond_wait(&pool->not_empty, &pool->lock);
        }

        if (pool->stopping && pool->count == 0) {
            pal_mutex_unlock(&pool->lock);
            break;
        }

        DnsTask task = pool->queue[pool->head];
        pool->head = (pool->head + 1) % pool->queue_cap;
        pool->count--;
        pool->in_flight++;
        pal_mutex_unlock(&pool->lock);

        char resolved[128] = {0};
        if (reverse_dns_blocking(task.ip, resolved, sizeof(resolved))) {
            dns_cache_put(pool->cache, task.ip, resolved, DNS_STATUS_RESOLVED, DNS_SOURCE_PTR);
        } else {
            dns_cache_put(pool->cache, task.ip, "", DNS_STATUS_FAILED, DNS_SOURCE_PTR);
        }

        pal_mutex_lock(&pool->lock);
        pool->in_flight--;
        if (pool->count == 0 && pool->in_flight == 0) {
            pal_cond_broadcast(&pool->drained);
        }
        pal_mutex_unlock(&pool->lock);
    }

    return NULL;
}

DnsPool* dns_pool_create(size_t num_workers, size_t queue_capacity, DnsCache* cache) {
    if (!cache) return NULL;
    if (num_workers == 0) num_workers = 4;
    if (queue_capacity == 0) queue_capacity = 512;

    DnsPool* pool = calloc(1, sizeof(DnsPool));
    if (!pool) return NULL;

    pool->cache = cache;
    pool->num_workers = num_workers;
    pool->queue_cap = queue_capacity;
    pool->workers = calloc(num_workers, sizeof(PalThread));
    pool->queue = calloc(queue_capacity, sizeof(DnsTask));
    if (!pool->workers || !pool->queue) {
        free(pool->workers);
        free(pool->queue);
        free(pool);
        return NULL;
    }

    pal_mutex_init(&pool->lock);
    pal_cond_init(&pool->not_empty);
    pal_cond_init(&pool->drained);

    size_t started = 0;
    for (size_t i = 0; i < num_workers; i++) {
        if (!pal_thread_create(&pool->workers[i], dns_worker_main, pool)) {
            break;
        }
        started++;
    }
    pool->num_workers = started;

    if (started == 0) {
        dns_pool_destroy(pool);
        return NULL;
    }

    return pool;
}

void dns_pool_destroy(DnsPool* pool) {
    if (!pool) return;

    pal_mutex_lock(&pool->lock);
    pool->stopping = true;
    pal_cond_broadcast(&pool->not_empty);
    pal_mutex_unlock(&pool->lock);

    for (size_t i = 0; i < pool->num_workers; i++) {
        pal_thread_join(pool->workers[i]);
    }

    pal_cond_destroy(&pool->drained);
    pal_cond_destroy(&pool->not_empty);
    pal_mutex_destroy(&pool->lock);
    free(pool->workers);
    free(pool->queue);
    free(pool);
}

DnsCacheStatus dns_pool_resolve_async(
    DnsPool* pool,
    const char* ip,
    char* out_host,
    size_t out_host_len,
    DnsDomainSource* out_source
) {
    if (!pool || !ip || !ip[0]) return DNS_STATUS_MISS;

    DnsCacheStatus st = dns_cache_get_or_mark_pending(
        pool->cache, ip, out_host, out_host_len, out_source
    );
    if (st != DNS_STATUS_MISS) {
        return st;
    }

    pal_mutex_lock(&pool->lock);
    if (!pool->stopping && pool->count < pool->queue_cap) {
        size_t n = strlen(ip);
        if (n >= DNS_TASK_IP_LEN) n = DNS_TASK_IP_LEN - 1;
        memcpy(pool->queue[pool->tail].ip, ip, n);
        pool->queue[pool->tail].ip[n] = '\0';
        pool->tail = (pool->tail + 1) % pool->queue_cap;
        pool->count++;
        pal_cond_signal(&pool->not_empty);
    } else {
        // Queue full or stopping: revert pending status so future ticks can retry
        dns_cache_put(pool->cache, ip, "", DNS_STATUS_FAILED, DNS_SOURCE_NONE);
    }
    pal_mutex_unlock(&pool->lock);

    return DNS_STATUS_PENDING;
}

void dns_pool_drain(DnsPool* pool, uint32_t timeout_ms) {
    if (!pool) return;
    uint64_t deadline = pal_monotonic_ms() + timeout_ms;

    pal_mutex_lock(&pool->lock);
    while (pool->count > 0 || pool->in_flight > 0) {
        uint64_t now = pal_monotonic_ms();
        if (now >= deadline) break;
        uint32_t remaining = (uint32_t)(deadline - now);
        pal_cond_timedwait_ms(&pool->drained, &pool->lock, remaining);
    }
    pal_mutex_unlock(&pool->lock);
}

size_t dns_pool_pending_count(DnsPool* pool) {
    if (!pool) return 0;
    pal_mutex_lock(&pool->lock);
    size_t total = pool->count + pool->in_flight;
    pal_mutex_unlock(&pool->lock);
    return total;
}

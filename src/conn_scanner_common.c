#include "conn_scanner_internal.h"
#include "pal_thread.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

ConnScanner* conn_scanner_create(void) {
    ConnScannerConfig cfg = {
        .blocklist_path = NULL,
        .enable_etw = true,
        .dns_workers = 4,
        .dns_cache_capacity = 2048
    };
    return conn_scanner_create_with_config(&cfg);
}

ConnScanner* conn_scanner_create_with_config(const ConnScannerConfig* config) {
    ConnScanner* self = calloc(1, sizeof(ConnScanner));
    if (!self) return NULL;

    size_t cache_cap = (config && config->dns_cache_capacity > 0) ? config->dns_cache_capacity : 2048;
    size_t workers = (config && config->dns_workers > 0) ? config->dns_workers : 4;

    self->dns_cache = dns_cache_create(cache_cap, 300000ULL, 60000ULL);
    self->dns_pool = dns_pool_create(workers, 1024, self->dns_cache);
    self->matcher = tracker_matcher_create();
    if (!self->dns_cache || !self->dns_pool || !self->matcher) {
        conn_scanner_destroy(self);
        return NULL;
    }

    tracker_matcher_load_defaults(self->matcher);
    if (config && config->blocklist_path && config->blocklist_path[0]) {
        tracker_matcher_load_file(self->matcher, config->blocklist_path);
    }

    if (!config || config->enable_etw) {
        self->dns_etw = dns_etw_create(self->dns_cache);
    }

    return self;
}

void conn_scanner_destroy(ConnScanner* self) {
    if (!self) return;
    dns_etw_destroy(self->dns_etw);
    dns_pool_destroy(self->dns_pool);
    dns_cache_destroy(self->dns_cache);
    tracker_matcher_destroy(self->matcher);
    free(self->entries);
    free(self);
}

ConnectionEntry* conn_scanner_push_entry(ConnScanner* self) {
    if (self->count >= self->capacity) {
        size_t new_cap = self->capacity ? self->capacity * 2 : 128;
        ConnectionEntry* p = realloc(self->entries, new_cap * sizeof(ConnectionEntry));
        if (!p) return NULL;
        self->entries = p;
        self->capacity = new_cap;
    }
    ConnectionEntry* e = &self->entries[self->count++];
    memset(e, 0, sizeof(ConnectionEntry));
    return e;
}

static bool is_unspecified_or_loopback(const char* ip) {
    if (!ip || !ip[0]) return true;
    return strcmp(ip, "0.0.0.0") == 0 ||
           strcmp(ip, "::") == 0 ||
           strcmp(ip, "127.0.0.1") == 0 ||
           strcmp(ip, "::1") == 0 ||
           strcmp(ip, "*") == 0;
}

static void resolve_entries_pass(ConnScanner* self) {
    for (size_t i = 0; i < self->count; i++) {
        ConnectionEntry* e = &self->entries[i];
        if (is_unspecified_or_loopback(e->remote_ip)) {
            snprintf(e->domain_source, sizeof(e->domain_source), "-");
            continue;
        }

        DnsDomainSource src = DNS_SOURCE_NONE;
        DnsCacheStatus st = dns_pool_resolve_async(
            self->dns_pool, e->remote_ip, e->remote_host, sizeof(e->remote_host), &src
        );

        if (st == DNS_STATUS_RESOLVED && e->remote_host[0]) {
            snprintf(e->domain_source, sizeof(e->domain_source), "%s",
                     src == DNS_SOURCE_ETW ? "ETW" : "PTR");
            e->is_suspected_tracker = tracker_matcher_match(self->matcher, e->remote_host);
        } else if (st == DNS_STATUS_PENDING || st == DNS_STATUS_MISS) {
            snprintf(e->domain_source, sizeof(e->domain_source), "PENDING");
        } else {
            snprintf(e->domain_source, sizeof(e->domain_source), "-");
        }
    }
}

size_t conn_scanner_scan(ConnScanner* self, bool resolve_dns) {
    return conn_scanner_scan_ex(self, resolve_dns, resolve_dns);
}

size_t conn_scanner_scan_ex(ConnScanner* self, bool resolve_dns, bool blocking_dns) {
    if (!self) return 0;

    uint64_t start_us = pal_monotonic_us();
    self->count = 0;

    if (!conn_scanner_os_collect(self)) {
        self->last_scan_us = pal_monotonic_us() - start_us;
        return 0;
    }

    if (resolve_dns) {
        resolve_entries_pass(self);
        if (blocking_dns && dns_pool_pending_count(self->dns_pool) > 0) {
            dns_pool_drain(self->dns_pool, 1500);
            resolve_entries_pass(self);
        }
    }

    self->last_scan_us = pal_monotonic_us() - start_us;
    return self->count;
}

size_t conn_scanner_count(const ConnScanner* self) {
    return self ? self->count : 0;
}

const ConnectionEntry* conn_scanner_entries(const ConnScanner* self) {
    return self ? self->entries : NULL;
}

ConnScannerStats conn_scanner_stats(const ConnScanner* self) {
    ConnScannerStats st;
    memset(&st, 0, sizeof(st));
    if (!self) return st;

    st.total_connections = self->count;
    for (size_t i = 0; i < self->count; i++) {
        if (self->entries[i].is_suspected_tracker) st.tracker_count++;
    }
    st.last_scan_us = self->last_scan_us;
    st.dns_cache = dns_cache_stats(self->dns_cache);
    st.dns_etw = dns_etw_stats(self->dns_etw);
    st.matcher = tracker_matcher_stats(self->matcher);
    return st;
}

void conn_scanner_print(const ConnScanner* self, bool trackers_only) {
    if (!self) return;

    printf("\n=== Active Services & Connections ===\n");
    printf("%-20s %-7s %-5s %-11s %-27s %-32s %s\n",
           "PROCESS", "PID", "PROTO", "STATE", "REMOTE", "HOST / FLAG", "SRC");
    printf("------------------------------------------------------------------------------------------------------------\n");

    for (size_t i = 0; i < self->count; i++) {
        const ConnectionEntry* e = &self->entries[i];
        if (trackers_only && !e->is_suspected_tracker) continue;

        char remote_buf[64];
        if (strchr(e->remote_ip, ':') != NULL) {
            snprintf(remote_buf, sizeof(remote_buf), "[%s]:%u", e->remote_ip, e->remote_port);
        } else {
            snprintf(remote_buf, sizeof(remote_buf), "%s:%u", e->remote_ip, e->remote_port);
        }

        const char* host_display = e->remote_host[0]
            ? e->remote_host
            : (strcmp(e->domain_source, "PENDING") == 0 ? "(resolving...)" : "-");

        printf("%-20.20s %-7u %-5s %-11s %-27.27s %-32.32s %s%s\n",
               e->process_name, e->pid, e->proto, e->state, remote_buf,
               host_display,
               e->domain_source[0] ? e->domain_source : "-",
               e->is_suspected_tracker ? " [! TRACKER]" : "");
    }
}

void conn_scanner_json_escape(const char* s) {
    putchar('"');
    if (s) {
        for (; *s; s++) {
            unsigned char c = (unsigned char)*s;
            switch (c) {
                case '"':  fputs("\\\"", stdout); break;
                case '\\': fputs("\\\\", stdout); break;
                case '\b': fputs("\\b", stdout); break;
                case '\f': fputs("\\f", stdout); break;
                case '\n': fputs("\\n", stdout); break;
                case '\r': fputs("\\r", stdout); break;
                case '\t': fputs("\\t", stdout); break;
                default:
                    if (c < 0x20) printf("\\u%04x", c);
                    else putchar(c);
                    break;
            }
        }
    }
    putchar('"');
}

void conn_scanner_print_json(const ConnScanner* self, bool trackers_only) {
    if (!self) {
        puts("[]");
        return;
    }

    putchar('[');
    bool first = true;
    for (size_t i = 0; i < self->count; i++) {
        const ConnectionEntry* e = &self->entries[i];
        if (trackers_only && !e->is_suspected_tracker) continue;

        if (!first) putchar(',');
        first = false;

        printf("{\"pid\":%u,\"process\":", e->pid);
        conn_scanner_json_escape(e->process_name);
        fputs(",\"proto\":", stdout);
        conn_scanner_json_escape(e->proto);
        fputs(",\"state\":", stdout);
        conn_scanner_json_escape(e->state);
        fputs(",\"local_ip\":", stdout);
        conn_scanner_json_escape(e->local_ip);
        printf(",\"local_port\":%u,\"remote_ip\":", e->local_port);
        conn_scanner_json_escape(e->remote_ip);
        printf(",\"remote_port\":%u,\"remote_host\":", e->remote_port);
        conn_scanner_json_escape(e->remote_host);
        fputs(",\"domain_source\":", stdout);
        conn_scanner_json_escape(e->domain_source);
        printf(",\"is_suspected_tracker\":%s}", e->is_suspected_tracker ? "true" : "false");
    }
    putchar(']');
}

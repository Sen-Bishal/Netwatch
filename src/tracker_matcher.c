#include "tracker_matcher.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TRIE_INVALID_IDX UINT32_MAX
#define MAX_DOMAIN_LEN 255
#define AC_ALPHABET 39

typedef struct {
    uint32_t edge_offset;
    uint16_t edge_len;
    uint8_t is_terminal;
    uint8_t reserved;
    uint32_t first_child;
    uint32_t next_sibling;
} RadixNode;

typedef struct {
    int32_t next[AC_ALPHABET];
    int32_t fail;
    bool is_match;
} AcState;

struct TrackerMatcher {
    // Reversed-domain Radix Trie arena
    RadixNode* nodes;
    size_t node_count;
    size_t node_cap;

    char* str_arena;
    size_t str_used;
    size_t str_cap;

    size_t domain_count;

    // Aho-Corasick keyword automaton
    AcState* ac_states;
    size_t ac_count;
    size_t ac_cap;
    bool ac_dirty;
};

static int ac_char_index(unsigned char c) {
    if (c >= 'a' && c <= 'z') return (int)(c - 'a');
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= '0' && c <= '9') return 26 + (int)(c - '0');
    if (c == '.') return 36;
    if (c == '-') return 37;
    if (c == '_') return 38;
    return -1;
}

static char to_lower_ascii(char c) {
    if (c >= 'A' && c <= 'Z') return (char)(c + ('a' - 'A'));
    return c;
}

static bool ensure_nodes(TrackerMatcher* tm, size_t extra) {
    if (tm->node_count + extra <= tm->node_cap) return true;
    size_t new_cap = tm->node_cap ? tm->node_cap * 2 : 1024;
    while (new_cap < tm->node_count + extra) new_cap *= 2;
    RadixNode* p = realloc(tm->nodes, new_cap * sizeof(RadixNode));
    if (!p) return false;
    tm->nodes = p;
    tm->node_cap = new_cap;
    return true;
}

static bool ensure_arena(TrackerMatcher* tm, size_t extra) {
    if (tm->str_used + extra <= tm->str_cap) return true;
    size_t new_cap = tm->str_cap ? tm->str_cap * 2 : 16384;
    while (new_cap < tm->str_used + extra) new_cap *= 2;
    char* p = realloc(tm->str_arena, new_cap);
    if (!p) return false;
    tm->str_arena = p;
    tm->str_cap = new_cap;
    return true;
}

static uint32_t alloc_node(
    TrackerMatcher* tm,
    uint32_t edge_offset,
    uint16_t edge_len,
    uint8_t is_terminal
) {
    if (!ensure_nodes(tm, 1)) return TRIE_INVALID_IDX;
    uint32_t idx = (uint32_t)tm->node_count++;
    tm->nodes[idx].edge_offset = edge_offset;
    tm->nodes[idx].edge_len = edge_len;
    tm->nodes[idx].is_terminal = is_terminal;
    tm->nodes[idx].reserved = 0;
    tm->nodes[idx].first_child = TRIE_INVALID_IDX;
    tm->nodes[idx].next_sibling = TRIE_INVALID_IDX;
    return idx;
}

static uint32_t arena_push(TrackerMatcher* tm, const char* s, size_t len) {
    if (!ensure_arena(tm, len)) return UINT32_MAX;
    uint32_t off = (uint32_t)tm->str_used;
    memcpy(tm->str_arena + off, s, len);
    tm->str_used += len;
    return off;
}

static int32_t ac_alloc_state(TrackerMatcher* tm) {
    if (tm->ac_count >= tm->ac_cap) {
        size_t new_cap = tm->ac_cap ? tm->ac_cap * 2 : 64;
        AcState* p = realloc(tm->ac_states, new_cap * sizeof(AcState));
        if (!p) return -1;
        tm->ac_states = p;
        tm->ac_cap = new_cap;
    }
    int32_t idx = (int32_t)tm->ac_count++;
    for (int i = 0; i < AC_ALPHABET; i++) {
        tm->ac_states[idx].next[i] = -1;
    }
    tm->ac_states[idx].fail = 0;
    tm->ac_states[idx].is_match = false;
    return idx;
}

TrackerMatcher* tracker_matcher_create(void) {
    TrackerMatcher* tm = calloc(1, sizeof(TrackerMatcher));
    if (!tm) return NULL;

    // Root node at index 0
    if (alloc_node(tm, 0, 0, 0) == TRIE_INVALID_IDX) {
        tracker_matcher_destroy(tm);
        return NULL;
    }

    // AC root state at index 0
    if (ac_alloc_state(tm) < 0) {
        tracker_matcher_destroy(tm);
        return NULL;
    }

    return tm;
}

void tracker_matcher_destroy(TrackerMatcher* tm) {
    if (!tm) return;
    free(tm->nodes);
    free(tm->str_arena);
    free(tm->ac_states);
    free(tm);
}

static size_t normalize_and_reverse(const char* domain, char* out_rev, size_t max_len) {
    if (!domain) return 0;
    while (*domain && isspace((unsigned char)*domain)) domain++;
    size_t len = strlen(domain);
    while (len > 0 && (isspace((unsigned char)domain[len - 1]) || domain[len - 1] == '.')) {
        len--;
    }
    if (len == 0 || len > max_len) return 0;

    for (size_t i = 0; i < len; i++) {
        char c = to_lower_ascii(domain[len - 1 - i]);
        if (c == '\0' || isspace((unsigned char)c)) return 0;
        out_rev[i] = c;
    }
    out_rev[len] = '\0';
    return len;
}

bool tracker_matcher_add_domain(TrackerMatcher* tm, const char* domain) {
    if (!tm || !domain) return false;

    char rev[MAX_DOMAIN_LEN + 1];
    size_t rem_len = normalize_and_reverse(domain, rev, MAX_DOMAIN_LEN);
    if (rem_len == 0) return false;

    const char* rem = rev;
    uint32_t cur = 0;

    for (;;) {
        uint32_t child = tm->nodes[cur].first_child;
        uint32_t match_child = TRIE_INVALID_IDX;

        while (child != TRIE_INVALID_IDX) {
            const char* edge = tm->str_arena + tm->nodes[child].edge_offset;
            if (edge[0] == rem[0]) {
                match_child = child;
                break;
            }
            child = tm->nodes[child].next_sibling;
        }

        if (match_child == TRIE_INVALID_IDX) {
            uint32_t off = arena_push(tm, rem, rem_len);
            if (off == UINT32_MAX) return false;
            uint32_t leaf = alloc_node(tm, off, (uint16_t)rem_len, 1);
            if (leaf == TRIE_INVALID_IDX) return false;
            tm->nodes[leaf].next_sibling = tm->nodes[cur].first_child;
            tm->nodes[cur].first_child = leaf;
            tm->domain_count++;
            return true;
        }

        const char* edge = tm->str_arena + tm->nodes[match_child].edge_offset;
        uint16_t edge_len = tm->nodes[match_child].edge_len;
        size_t k = 0;
        while (k < edge_len && k < rem_len && edge[k] == rem[k]) {
            k++;
        }

        if (k == edge_len && k == rem_len) {
            if (!tm->nodes[match_child].is_terminal) {
                tm->nodes[match_child].is_terminal = 1;
                tm->domain_count++;
            }
            return true;
        }

        if (k == edge_len) {
            cur = match_child;
            rem += k;
            rem_len -= k;
            continue;
        }

        // Split match_child at offset k (pre-reserve 2 nodes to keep indices stable)
        if (!ensure_nodes(tm, 2)) return false;

        uint32_t split_off = tm->nodes[match_child].edge_offset + (uint32_t)k;
        uint16_t split_len = (uint16_t)(edge_len - k);
        uint32_t suffix = alloc_node(
            tm,
            split_off,
            split_len,
            tm->nodes[match_child].is_terminal
        );
        if (suffix == TRIE_INVALID_IDX) return false;
        tm->nodes[suffix].first_child = tm->nodes[match_child].first_child;

        tm->nodes[match_child].edge_len = (uint16_t)k;
        tm->nodes[match_child].first_child = suffix;

        if (k == rem_len) {
            tm->nodes[match_child].is_terminal = 1;
            tm->domain_count++;
            return true;
        }

        tm->nodes[match_child].is_terminal = 0;
        uint32_t new_off = arena_push(tm, rem + k, rem_len - k);
        if (new_off == UINT32_MAX) return false;
        uint32_t leaf = alloc_node(tm, new_off, (uint16_t)(rem_len - k), 1);
        if (leaf == TRIE_INVALID_IDX) return false;

        tm->nodes[leaf].next_sibling = suffix;
        tm->nodes[match_child].first_child = leaf;
        tm->domain_count++;
        return true;
    }
}

bool tracker_matcher_add_keyword(TrackerMatcher* tm, const char* keyword) {
    if (!tm || !keyword || !keyword[0]) return false;

    int32_t state = 0;
    size_t added = 0;
    for (const char* p = keyword; *p; p++) {
        int idx = ac_char_index((unsigned char)*p);
        if (idx < 0) continue;
        if (tm->ac_states[state].next[idx] == -1) {
            int32_t nxt = ac_alloc_state(tm);
            if (nxt < 0) return false;
            tm->ac_states[state].next[idx] = nxt;
        }
        state = tm->ac_states[state].next[idx];
        added++;
    }
    if (added == 0) return false;
    tm->ac_states[state].is_match = true;
    tm->ac_dirty = true;
    return true;
}

void tracker_matcher_compile_keywords(TrackerMatcher* tm) {
    if (!tm || !tm->ac_dirty) return;

    int32_t* queue = malloc(tm->ac_count * sizeof(int32_t));
    if (!queue) return;

    size_t qh = 0;
    size_t qt = 0;

    for (int c = 0; c < AC_ALPHABET; c++) {
        int32_t nxt = tm->ac_states[0].next[c];
        if (nxt != -1) {
            tm->ac_states[nxt].fail = 0;
            queue[qt++] = nxt;
        } else {
            tm->ac_states[0].next[c] = 0;
        }
    }

    while (qh < qt) {
        int32_t u = queue[qh++];
        for (int c = 0; c < AC_ALPHABET; c++) {
            int32_t v = tm->ac_states[u].next[c];
            if (v != -1) {
                int32_t f = tm->ac_states[u].fail;
                tm->ac_states[v].fail = tm->ac_states[f].next[c];
                if (tm->ac_states[tm->ac_states[v].fail].is_match) {
                    tm->ac_states[v].is_match = true;
                }
                queue[qt++] = v;
            } else {
                int32_t f = tm->ac_states[u].fail;
                tm->ac_states[u].next[c] = tm->ac_states[f].next[c];
            }
        }
    }

    free(queue);
    tm->ac_dirty = false;
}

static bool trie_match_reversed(const TrackerMatcher* tm, const char* rev, size_t len) {
    uint32_t cur = 0;
    size_t pos = 0;

    while (pos < len) {
        uint32_t child = tm->nodes[cur].first_child;
        uint32_t next_node = TRIE_INVALID_IDX;

        while (child != TRIE_INVALID_IDX) {
            const char* edge = tm->str_arena + tm->nodes[child].edge_offset;
            if (edge[0] == rev[pos]) {
                next_node = child;
                break;
            }
            child = tm->nodes[child].next_sibling;
        }

        if (next_node == TRIE_INVALID_IDX) return false;

        uint16_t edge_len = tm->nodes[next_node].edge_len;
        if (pos + edge_len > len) return false;

        const char* edge = tm->str_arena + tm->nodes[next_node].edge_offset;
        if (memcmp(rev + pos, edge, edge_len) != 0) return false;

        pos += edge_len;
        if (tm->nodes[next_node].is_terminal) {
            if (pos == len || rev[pos] == '.') {
                return true;
            }
        }
        cur = next_node;
    }

    return false;
}

static bool ac_match(TrackerMatcher* tm, const char* host) {
    if (tm->ac_count <= 1) return false;
    if (tm->ac_dirty) tracker_matcher_compile_keywords(tm);

    int32_t state = 0;
    for (const char* p = host; *p; p++) {
        int idx = ac_char_index((unsigned char)*p);
        if (idx < 0) {
            state = 0;
            continue;
        }
        state = tm->ac_states[state].next[idx];
        if (tm->ac_states[state].is_match) {
            return true;
        }
    }
    return false;
}

bool tracker_matcher_match(TrackerMatcher* tm, const char* host) {
    if (!tm || !host || !host[0]) return false;

    char rev[MAX_DOMAIN_LEN + 1];
    size_t len = normalize_and_reverse(host, rev, MAX_DOMAIN_LEN);
    if (len > 0 && trie_match_reversed(tm, rev, len)) {
        return true;
    }

    return ac_match(tm, host);
}

void tracker_matcher_load_defaults(TrackerMatcher* tm) {
    if (!tm) return;

    static const char* const DEFAULT_DOMAINS[] = {
        "doubleclick.net",
        "google-analytics.com",
        "googletagmanager.com",
        "googlesyndication.com",
        "googleadservices.com",
        "app-measurement.com",
        "crashlytics.com",
        "vortex.data.microsoft.com",
        "telemetry.microsoft.com",
        "watson.telemetry.microsoft.com",
        "settings-win.data.microsoft.com",
        "sentry.io",
        "segment.io",
        "segment.com",
        "mixpanel.com",
        "amplitude.com",
        "hotjar.com",
        "fullstory.com",
        "scorecardresearch.com",
        "quantserve.com",
        "adnxs.com",
        "criteo.com",
        "outbrain.com",
        "taboola.com",
        "ads.twitter.com",
        "analytics.twitter.com",
        "pixel.facebook.com",
        "an.facebook.com",
        "metrics.icloud.com",
        "metrics.apple.com",
        "iadsdk.apple.com",
        "telemetry.mozilla.org",
        "incoming.telemetry.mozilla.org"
    };

    static const char* const DEFAULT_KEYWORDS[] = {
        "telemetry",
        "analytics",
        "metrics",
        "doubleclick",
        "crashlytics",
        "vortex.data",
        "sentry",
        "app-measurement",
        "adservice",
        "tracker"
    };

    for (size_t i = 0; i < sizeof(DEFAULT_DOMAINS) / sizeof(DEFAULT_DOMAINS[0]); i++) {
        tracker_matcher_add_domain(tm, DEFAULT_DOMAINS[i]);
    }
    for (size_t i = 0; i < sizeof(DEFAULT_KEYWORDS) / sizeof(DEFAULT_KEYWORDS[0]); i++) {
        tracker_matcher_add_keyword(tm, DEFAULT_KEYWORDS[i]);
    }
    tracker_matcher_compile_keywords(tm);
}

static bool is_local_or_meta_host(const char* dom) {
    return strcmp(dom, "localhost") == 0 ||
           strcmp(dom, "localhost.localdomain") == 0 ||
           strcmp(dom, "local") == 0 ||
           strcmp(dom, "broadcasthost") == 0 ||
           strcmp(dom, "ip6-localhost") == 0 ||
           strcmp(dom, "ip6-loopback") == 0;
}

size_t tracker_matcher_load_file(TrackerMatcher* tm, const char* path) {
    if (!tm || !path) return (size_t)-1;
    FILE* f = fopen(path, "r");
    if (!f) return (size_t)-1;

    char line[1024];
    size_t added = 0;

    while (fgets(line, sizeof(line), f)) {
        char* p = line;
        while (*p && isspace((unsigned char)*p)) p++;

        // Strip inline comments
        char* hash = strchr(p, '#');
        if (hash) *hash = '\0';

        // Skip empty lines and Adblock metadata/comments
        if (*p == '\0' || *p == '!' || *p == '[' || *p == '@') continue;

        size_t len = strlen(p);
        while (len > 0 && isspace((unsigned char)p[len - 1])) {
            p[--len] = '\0';
        }
        if (len == 0) continue;

        // Adblock / EasyList format: ||domain^ or ||domain^$third-party
        if (p[0] == '|' && p[1] == '|') {
            p += 2;
            char* caret = strchr(p, '^');
            if (caret) *caret = '\0';
            char* slash = strchr(p, '/');
            if (slash) *slash = '\0';
            if (strchr(p, '*') == NULL && strchr(p, '.') != NULL && !is_local_or_meta_host(p)) {
                if (tracker_matcher_add_domain(tm, p)) added++;
            }
            continue;
        }

        // Hosts format: <ip> <domain> [aliases...]
        char* tok1 = p;
        char* sp = p;
        while (*sp && !isspace((unsigned char)*sp)) sp++;

        if (*sp != '\0') {
            *sp = '\0';
            char* rest = sp + 1;
            while (*rest && isspace((unsigned char)*rest)) rest++;

            bool is_hosts_ip = (strcmp(tok1, "0.0.0.0") == 0 ||
                                strcmp(tok1, "127.0.0.1") == 0 ||
                                strcmp(tok1, "::") == 0 ||
                                strcmp(tok1, "::1") == 0);
            if (is_hosts_ip && *rest != '\0') {
                char* end = rest;
                while (*end && !isspace((unsigned char)*end)) end++;
                *end = '\0';
                if (strchr(rest, '.') != NULL && !is_local_or_meta_host(rest)) {
                    if (tracker_matcher_add_domain(tm, rest)) added++;
                }
                continue;
            }
        }

        // Plain domain per line
        if (strchr(tok1, '.') != NULL && strchr(tok1, '/') == NULL && !is_local_or_meta_host(tok1)) {
            if (tracker_matcher_add_domain(tm, tok1)) added++;
        }
    }

    fclose(f);
    return added;
}

TrackerMatcherStats tracker_matcher_stats(const TrackerMatcher* tm) {
    TrackerMatcherStats st = {0};
    if (!tm) return st;
    st.domain_count = tm->domain_count;
    st.trie_nodes = tm->node_count;
    st.arena_bytes = tm->node_count * sizeof(RadixNode) + tm->str_used;
    st.ac_states = tm->ac_count;
    return st;
}

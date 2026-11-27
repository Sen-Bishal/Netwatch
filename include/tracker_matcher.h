#ifndef TRACKER_MATCHER_H
#define TRACKER_MATCHER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct TrackerMatcher TrackerMatcher;

typedef struct {
    size_t domain_count;
    size_t trie_nodes;
    size_t arena_bytes;
    size_t ac_states;
} TrackerMatcherStats;

TrackerMatcher* tracker_matcher_create(void);
void tracker_matcher_destroy(TrackerMatcher* tm);

// Loads built-in curated tracker domains and telemetry keywords.
void tracker_matcher_load_defaults(TrackerMatcher* tm);

// Inserts a single domain (e.g. "doubleclick.net"). Matches exact + any subdomain.
bool tracker_matcher_add_domain(TrackerMatcher* tm, const char* domain);

// Inserts a substring keyword into the Aho-Corasick keyword automaton.
bool tracker_matcher_add_keyword(TrackerMatcher* tm, const char* keyword);

// Builds Aho-Corasick failure links after adding keywords (called automatically on match if dirty).
void tracker_matcher_compile_keywords(TrackerMatcher* tm);

// Loads domains from a hosts file (0.0.0.0 / 127.0.0.1), plain domain list, or EasyList (||domain^).
// Returns the number of domains added, or (size_t)-1 if the file could not be opened.
size_t tracker_matcher_load_file(TrackerMatcher* tm, const char* path);

// Returns true if host matches an exact/subdomain rule in the Radix Trie
// or a keyword in the Aho-Corasick automaton.
bool tracker_matcher_match(TrackerMatcher* tm, const char* host);

TrackerMatcherStats tracker_matcher_stats(const TrackerMatcher* tm);

#endif // TRACKER_MATCHER_H

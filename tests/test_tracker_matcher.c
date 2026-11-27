#include "tracker_matcher.h"
#include <stdio.h>
#include <stdlib.h>

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

static void test_trie_subdomain_boundaries(void) {
    TrackerMatcher* tm = tracker_matcher_create();
    CHECK(tm != NULL);

    CHECK(tracker_matcher_add_domain(tm, "doubleclick.net"));
    CHECK(tracker_matcher_add_domain(tm, "sub.example.org"));
    CHECK(tracker_matcher_add_domain(tm, "example.org"));

    // Exact & subdomain matches
    CHECK(tracker_matcher_match(tm, "doubleclick.net"));
    CHECK(tracker_matcher_match(tm, "ad.doubleclick.net"));
    CHECK(tracker_matcher_match(tm, "STATS.G.DOUBLECLICK.NET."));
    CHECK(tracker_matcher_match(tm, "example.org"));
    CHECK(tracker_matcher_match(tm, "sub.example.org"));
    CHECK(tracker_matcher_match(tm, "deep.sub.example.org"));

    // Must NOT match partial label prefixes
    CHECK(!tracker_matcher_match(tm, "notdoubleclick.net"));
    CHECK(!tracker_matcher_match(tm, "myexample.org"));
    CHECK(!tracker_matcher_match(tm, "example.com"));

    tracker_matcher_destroy(tm);
}

static void test_ac_keywords(void) {
    TrackerMatcher* tm = tracker_matcher_create();
    CHECK(tm != NULL);
    tracker_matcher_load_defaults(tm);

    CHECK(tracker_matcher_match(tm, "ec2-52-1-2-3.telemetry-ingest.example.com"));
    CHECK(tracker_matcher_match(tm, "ingest.sentry.io"));
    CHECK(!tracker_matcher_match(tm, "cdn.cloudflare.com"));

    tracker_matcher_destroy(tm);
}

static void test_blocklist_file_formats(void) {
    const char* tmp_path = "test_blocklist_tmp.txt";
    FILE* f = fopen(tmp_path, "w");
    CHECK(f != NULL);
    fprintf(f, "# Comment line\n");
    fprintf(f, "127.0.0.1 localhost\n");
    fprintf(f, "0.0.0.0 metrics.vendor.io # inline comment\n");
    fprintf(f, "127.0.0.1 pixel.ads.example\n");
    fprintf(f, "||telemetry.cdn.org^$third-party\n");
    fprintf(f, "! EasyList comment\n");
    fprintf(f, "beacon.example.net\n");
    fclose(f);

    TrackerMatcher* tm = tracker_matcher_create();
    CHECK(tm != NULL);
    size_t loaded = tracker_matcher_load_file(tm, tmp_path);
    CHECK(loaded == 4);

    CHECK(tracker_matcher_match(tm, "metrics.vendor.io"));
    CHECK(tracker_matcher_match(tm, "sub.pixel.ads.example"));
    CHECK(tracker_matcher_match(tm, "telemetry.cdn.org"));
    CHECK(tracker_matcher_match(tm, "beacon.example.net"));
    CHECK(!tracker_matcher_match(tm, "localhost"));

    tracker_matcher_destroy(tm);
    remove(tmp_path);
}

static void test_large_scale_50k(void) {
    TrackerMatcher* tm = tracker_matcher_create();
    CHECK(tm != NULL);

    char buf[64];
    for (int i = 0; i < 50000; i++) {
        snprintf(buf, sizeof(buf), "trk-%d.trackers%d.example.com", i, i % 97);
        CHECK(tracker_matcher_add_domain(tm, buf));
    }

    TrackerMatcherStats st = tracker_matcher_stats(tm);
    CHECK(st.domain_count == 50000);
    CHECK(tracker_matcher_match(tm, "cdn.trk-4242.trackers71.example.com"));
    CHECK(!tracker_matcher_match(tm, "clean-site.example.org"));

    tracker_matcher_destroy(tm);
}

int main(void) {
    test_trie_subdomain_boundaries();
    test_ac_keywords();
    test_blocklist_file_formats();
    test_large_scale_50k();
    printf("[PASS] test_tracker_matcher\n");
    return 0;
}

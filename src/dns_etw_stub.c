#include "dns_etw.h"
#include <stdio.h>
#include <stdlib.h>

struct DnsEtw {
    int unused;
};

DnsEtw* dns_etw_create(DnsCache* cache) {
    (void)cache;
    return calloc(1, sizeof(DnsEtw));
}

void dns_etw_destroy(DnsEtw* etw) {
    free(etw);
}

DnsEtwStats dns_etw_stats(DnsEtw* etw) {
    (void)etw;
    DnsEtwStats s = {0};
    s.active = false;
    snprintf(s.status_msg, sizeof(s.status_msg), "N/A on Linux (async PTR active)");
    return s;
}

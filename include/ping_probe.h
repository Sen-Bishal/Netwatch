#ifndef PING_PROBE_H
#define PING_PROBE_H

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    char target_ip[46];
    uint32_t rtt_ms;
    bool success;
} PingResult;

PingResult ping_host(const char* ipv4_addr, uint32_t timeout_ms);

#endif // PING_PROBE_H
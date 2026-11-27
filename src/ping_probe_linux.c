#define _POSIX_C_SOURCE 200809L
#include "ping_probe.h"
#include "pal_thread.h"
#include <arpa/inet.h>
#include <netinet/ip_icmp.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static uint16_t icmp_checksum(const void* data, size_t len) {
    const uint16_t* words = (const uint16_t*)data;
    uint32_t sum = 0;
    while (len > 1) {
        sum += *words++;
        len -= 2;
    }
    if (len == 1) {
        sum += *(const uint8_t*)words;
    }
    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);
    return (uint16_t)(~sum);
}

PingResult ping_host(const char* ipv4_addr, uint32_t timeout_ms) {
    PingResult res = { .rtt_ms = 0, .success = false };
    if (!ipv4_addr) return res;
    snprintf(res.target_ip, sizeof(res.target_ip), "%s", ipv4_addr);

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    if (inet_pton(AF_INET, ipv4_addr, &dst.sin_addr) != 1) return res;

    int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    if (sock < 0) {
        sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    }
    if (sock < 0) return res;

    struct {
        struct icmphdr hdr;
        char payload[24];
    } pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.hdr.type = ICMP_ECHO;
    pkt.hdr.code = 0;
    pkt.hdr.un.echo.id = (uint16_t)(getpid() & 0xFFFF);
    pkt.hdr.un.echo.sequence = 1;
    memcpy(pkt.payload, "netwatch_ping_probe", 19);
    pkt.hdr.checksum = icmp_checksum(&pkt, sizeof(pkt));

    uint64_t t0 = pal_monotonic_ms();
    if (sendto(sock, &pkt, sizeof(pkt), 0, (struct sockaddr*)&dst, sizeof(dst)) >= 0) {
        struct pollfd pfd = { .fd = sock, .events = POLLIN };
        if (poll(&pfd, 1, (int)timeout_ms) > 0 && (pfd.revents & POLLIN)) {
            uint8_t buf[256];
            if (recv(sock, buf, sizeof(buf), 0) > 0) {
                uint64_t t1 = pal_monotonic_ms();
                res.rtt_ms = (uint32_t)(t1 - t0);
                res.success = true;
            }
        }
    }

    close(sock);
    return res;
}

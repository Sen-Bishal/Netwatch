#include "ping_probe.h"
#include <stdio.h>
#include <string.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <icmpapi.h>

PingResult ping_host(const char* ipv4_addr, uint32_t timeout_ms) {
    PingResult res = { .rtt_ms = 0, .success = false };
    snprintf(res.target_ip, sizeof(res.target_ip), "%s", ipv4_addr);

    struct in_addr dest;
    if (inet_pton(AF_INET, ipv4_addr, &dest) != 1) return res;

    HANDLE hIcmp = IcmpCreateFile();
    if (hIcmp == INVALID_HANDLE_VALUE) return res;

    char send_data[32] = "netwatch_ping_probe";
    DWORD reply_size = sizeof(ICMP_ECHO_REPLY) + sizeof(send_data) + 8;
    char reply_buf[128];

    DWORD ret = IcmpSendEcho(hIcmp, dest.S_un.S_addr, send_data, sizeof(send_data),
                             NULL, reply_buf, reply_size, timeout_ms);

    if (ret > 0) {
        PICMP_ECHO_REPLY reply = (PICMP_ECHO_REPLY)reply_buf;
        if (reply->Status == IP_SUCCESS) {
            res.rtt_ms = reply->RoundTripTime;
            res.success = true;
        }
    }

    IcmpCloseHandle(hIcmp);
    return res;
}
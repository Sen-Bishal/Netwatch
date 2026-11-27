#include "conn_scanner.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <psapi.h>

struct ConnScanner {
    ConnectionEntry* entries;
    size_t count;
    size_t capacity;
};

static const char* TRACKER_KEYWORDS[] = {
    "telemetry", "analytics", "metrics", "doubleclick",
    "ads", "tracker", "crashlytics", "vortex.data", "sentry"
};

ConnScanner* conn_scanner_create(void) {
    ConnScanner* self = calloc(1, sizeof(ConnScanner));
    return self;
}

void conn_scanner_destroy(ConnScanner* self) {
    if (!self) return;
    free(self->entries);
    free(self);
}

static void get_process_name(DWORD pid, char* buf, size_t buf_size) {
    if (pid == 0) { snprintf(buf, buf_size, "System Idle"); return; }
    if (pid == 4) { snprintf(buf, buf_size, "System"); return; }

    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (hProc) {
        if (GetModuleBaseNameA(hProc, NULL, buf, (DWORD)buf_size) == 0) {
            snprintf(buf, buf_size, "PID:%lu", pid);
        }
        CloseHandle(hProc);
    } else {
        snprintf(buf, buf_size, "PID:%lu (Restricted)", pid);
    }
}

static bool check_tracker_signature(const char* host) {
    size_t num_kw = sizeof(TRACKER_KEYWORDS) / sizeof(TRACKER_KEYWORDS[0]);
    for (size_t i = 0; i < num_kw; i++) {
        if (strstr(host, TRACKER_KEYWORDS[i]) != NULL) {
            return true;
        }
    }
    return false;
}

static const char* tcp_state_str(DWORD state) {
    switch (state) {
        case MIB_TCP_STATE_LISTEN:     return "LISTEN";
        case MIB_TCP_STATE_ESTAB:      return "ESTABLISHED";
        case MIB_TCP_STATE_TIME_WAIT:  return "TIME_WAIT";
        case MIB_TCP_STATE_CLOSE_WAIT: return "CLOSE_WAIT";
        default:                       return "OTHER";
    }
}

size_t conn_scanner_scan(ConnScanner* self, bool resolve_dns) {
    if (!self) return 0;
    self->count = 0;

    DWORD size = 0;
    GetExtendedTcpTable(NULL, &size, TRUE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    PMIB_TCPTABLE_OWNER_PID table = malloc(size);
    if (!table) return 0;

    if (GetExtendedTcpTable(table, &size, TRUE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != NO_ERROR) {
        free(table);
        return 0;
    }

    if (table->dwNumEntries > self->capacity) {
        self->capacity = table->dwNumEntries;
        self->entries = realloc(self->entries, self->capacity * sizeof(ConnectionEntry));
    }

    for (DWORD i = 0; i < table->dwNumEntries; i++) {
        MIB_TCPROW_OWNER_PID row = table->table[i];
        // Focus on active listening or established connections
        if (row.dwState != MIB_TCP_STATE_ESTAB && row.dwState != MIB_TCP_STATE_LISTEN) continue;

        ConnectionEntry* e = &self->entries[self->count++];
        memset(e, 0, sizeof(ConnectionEntry));

        e->pid = row.dwOwningPid;
        get_process_name(row.dwOwningPid, e->process_name, sizeof(e->process_name));

        struct in_addr local_addr = { .S_un.S_addr = row.dwLocalAddr };
        struct in_addr remote_addr = { .S_un.S_addr = row.dwRemoteAddr };
        inet_ntop(AF_INET, &local_addr, e->local_ip, sizeof(e->local_ip));
        inet_ntop(AF_INET, &remote_addr, e->remote_ip, sizeof(e->remote_ip));

        e->local_port = ntohs((u_short)row.dwLocalPort);
        e->remote_port = ntohs((u_short)row.dwRemotePort);
        snprintf(e->state, sizeof(e->state), "%s", tcp_state_str(row.dwState));

        if (resolve_dns && row.dwState == MIB_TCP_STATE_ESTAB && row.dwRemoteAddr != 0) {
            struct sockaddr_in sa = { .sin_family = AF_INET, .sin_addr = remote_addr };
            if (getnameinfo((struct sockaddr*)&sa, sizeof(sa), e->remote_host,
                            sizeof(e->remote_host), NULL, 0, 0) == 0) {
                e->is_suspected_tracker = check_tracker_signature(e->remote_host);
            }
        }
    }

    free(table);
    return self->count;
}

void conn_scanner_print(const ConnScanner* self, bool trackers_only) {
    printf("\n=== Active Services & Connections ===\n");
    printf("%-22s %-8s %-12s %-22s %s\n", "PROCESS", "PID", "STATE", "REMOTE", "HOST / FLAG");
    printf("------------------------------------------------------------------------------------\n");

    for (size_t i = 0; i < self->count; i++) {
        const ConnectionEntry* e = &self->entries[i];
        if (trackers_only && !e->is_suspected_tracker) continue;

        char remote_buf[64];
        snprintf(remote_buf, sizeof(remote_buf), "%s:%u", e->remote_ip, e->remote_port);

        printf("%-22.22s %-8u %-12s %-22s %s %s\n",
               e->process_name, e->pid, e->state, remote_buf,
               e->remote_host[0] ? e->remote_host : "-",
               e->is_suspected_tracker ? "[! TRACKER]" : "");
    }
}
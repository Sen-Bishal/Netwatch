#include "conn_scanner_internal.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    DWORD pid;
    char name[64];
} PidNameSlot;

#define PID_CACHE_SIZE 256

typedef struct {
    PidNameSlot slots[PID_CACHE_SIZE];
    bool occupied[PID_CACHE_SIZE];
} PidNameCache;

static void resolve_pid_name_os(DWORD pid, char* buf, size_t buf_size) {
    if (pid == 0) {
        snprintf(buf, buf_size, "System Idle");
        return;
    }
    if (pid == 4) {
        snprintf(buf, buf_size, "System");
        return;
    }

    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (hProc) {
        if (GetModuleBaseNameA(hProc, NULL, buf, (DWORD)buf_size) != 0) {
            CloseHandle(hProc);
            return;
        }
        CloseHandle(hProc);
    }

    hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (hProc) {
        char full_path[MAX_PATH];
        DWORD len = (DWORD)sizeof(full_path);
        if (QueryFullProcessImageNameA(hProc, 0, full_path, &len)) {
            const char* slash = strrchr(full_path, '\\');
            const char* base = slash ? (slash + 1) : full_path;
            snprintf(buf, buf_size, "%s", base);
            CloseHandle(hProc);
            return;
        }
        CloseHandle(hProc);
    }

    snprintf(buf, buf_size, "PID:%lu", (unsigned long)pid);
}

static void get_process_name_cached(PidNameCache* cache, DWORD pid, char* buf, size_t buf_size) {
    size_t idx = (size_t)pid % PID_CACHE_SIZE;
    if (cache->occupied[idx] && cache->slots[idx].pid == pid) {
        snprintf(buf, buf_size, "%s", cache->slots[idx].name);
        return;
    }
    resolve_pid_name_os(pid, buf, buf_size);
    cache->occupied[idx] = true;
    cache->slots[idx].pid = pid;
    snprintf(cache->slots[idx].name, sizeof(cache->slots[idx].name), "%s", buf);
}

static const char* tcp_state_str(DWORD state) {
    switch (state) {
        case MIB_TCP_STATE_LISTEN:     return "LISTEN";
        case MIB_TCP_STATE_ESTAB:      return "ESTABLISHED";
        case MIB_TCP_STATE_TIME_WAIT:  return "TIME_WAIT";
        case MIB_TCP_STATE_CLOSE_WAIT: return "CLOSE_WAIT";
        case MIB_TCP_STATE_SYN_SENT:   return "SYN_SENT";
        case MIB_TCP_STATE_SYN_RCVD:   return "SYN_RCVD";
        default:                       return "OTHER";
    }
}

static void* fetch_tcp_table(ULONG af, DWORD* out_err) {
    DWORD size = 0;
    for (int attempt = 0; attempt < 3; attempt++) {
        DWORD err = GetExtendedTcpTable(NULL, &size, TRUE, af, TCP_TABLE_OWNER_PID_ALL, 0);
        if (err != ERROR_INSUFFICIENT_BUFFER && err != NO_ERROR) {
            *out_err = err;
            return NULL;
        }
        if (size == 0) {
            *out_err = NO_ERROR;
            return NULL;
        }
        void* buf = malloc(size);
        if (!buf) {
            *out_err = ERROR_OUTOFMEMORY;
            return NULL;
        }
        err = GetExtendedTcpTable(buf, &size, TRUE, af, TCP_TABLE_OWNER_PID_ALL, 0);
        if (err == NO_ERROR) {
            *out_err = NO_ERROR;
            return buf;
        }
        free(buf);
        if (err != ERROR_INSUFFICIENT_BUFFER) {
            *out_err = err;
            return NULL;
        }
    }
    *out_err = ERROR_INSUFFICIENT_BUFFER;
    return NULL;
}

static void* fetch_udp_table(ULONG af, DWORD* out_err) {
    DWORD size = 0;
    for (int attempt = 0; attempt < 3; attempt++) {
        DWORD err = GetExtendedUdpTable(NULL, &size, TRUE, af, UDP_TABLE_OWNER_PID, 0);
        if (err != ERROR_INSUFFICIENT_BUFFER && err != NO_ERROR) {
            *out_err = err;
            return NULL;
        }
        if (size == 0) {
            *out_err = NO_ERROR;
            return NULL;
        }
        void* buf = malloc(size);
        if (!buf) {
            *out_err = ERROR_OUTOFMEMORY;
            return NULL;
        }
        err = GetExtendedUdpTable(buf, &size, TRUE, af, UDP_TABLE_OWNER_PID, 0);
        if (err == NO_ERROR) {
            *out_err = NO_ERROR;
            return buf;
        }
        free(buf);
        if (err != ERROR_INSUFFICIENT_BUFFER) {
            *out_err = err;
            return NULL;
        }
    }
    *out_err = ERROR_INSUFFICIENT_BUFFER;
    return NULL;
}

static void collect_tcp4(ConnScanner* self, PidNameCache* pcache) {
    DWORD err = 0;
    PMIB_TCPTABLE_OWNER_PID tbl = (PMIB_TCPTABLE_OWNER_PID)fetch_tcp_table(AF_INET, &err);
    if (!tbl) return;

    for (DWORD i = 0; i < tbl->dwNumEntries; i++) {
        MIB_TCPROW_OWNER_PID row = tbl->table[i];
        if (row.dwState != MIB_TCP_STATE_ESTAB && row.dwState != MIB_TCP_STATE_LISTEN) continue;

        ConnectionEntry* e = conn_scanner_push_entry(self);
        if (!e) break;

        e->pid = row.dwOwningPid;
        get_process_name_cached(pcache, row.dwOwningPid, e->process_name, sizeof(e->process_name));
        snprintf(e->proto, sizeof(e->proto), "TCP");

        struct in_addr local_addr = { .S_un.S_addr = row.dwLocalAddr };
        struct in_addr remote_addr = { .S_un.S_addr = row.dwRemoteAddr };
        inet_ntop(AF_INET, &local_addr, e->local_ip, sizeof(e->local_ip));
        inet_ntop(AF_INET, &remote_addr, e->remote_ip, sizeof(e->remote_ip));
        e->local_port = ntohs((u_short)row.dwLocalPort);
        e->remote_port = ntohs((u_short)row.dwRemotePort);
        snprintf(e->state, sizeof(e->state), "%s", tcp_state_str(row.dwState));
    }
    free(tbl);
}

static void collect_tcp6(ConnScanner* self, PidNameCache* pcache) {
    DWORD err = 0;
    PMIB_TCP6TABLE_OWNER_PID tbl = (PMIB_TCP6TABLE_OWNER_PID)fetch_tcp_table(AF_INET6, &err);
    if (!tbl) return;

    for (DWORD i = 0; i < tbl->dwNumEntries; i++) {
        MIB_TCP6ROW_OWNER_PID row = tbl->table[i];
        if (row.dwState != MIB_TCP_STATE_ESTAB && row.dwState != MIB_TCP_STATE_LISTEN) continue;

        ConnectionEntry* e = conn_scanner_push_entry(self);
        if (!e) break;

        e->pid = row.dwOwningPid;
        get_process_name_cached(pcache, row.dwOwningPid, e->process_name, sizeof(e->process_name));
        snprintf(e->proto, sizeof(e->proto), "TCP6");

        inet_ntop(AF_INET6, row.ucLocalAddr, e->local_ip, sizeof(e->local_ip));
        inet_ntop(AF_INET6, row.ucRemoteAddr, e->remote_ip, sizeof(e->remote_ip));
        e->local_port = ntohs((u_short)row.dwLocalPort);
        e->remote_port = ntohs((u_short)row.dwRemotePort);
        snprintf(e->state, sizeof(e->state), "%s", tcp_state_str(row.dwState));
    }
    free(tbl);
}

static void collect_udp4(ConnScanner* self, PidNameCache* pcache) {
    DWORD err = 0;
    PMIB_UDPTABLE_OWNER_PID tbl = (PMIB_UDPTABLE_OWNER_PID)fetch_udp_table(AF_INET, &err);
    if (!tbl) return;

    for (DWORD i = 0; i < tbl->dwNumEntries; i++) {
        MIB_UDPROW_OWNER_PID row = tbl->table[i];
        ConnectionEntry* e = conn_scanner_push_entry(self);
        if (!e) break;

        e->pid = row.dwOwningPid;
        get_process_name_cached(pcache, row.dwOwningPid, e->process_name, sizeof(e->process_name));
        snprintf(e->proto, sizeof(e->proto), "UDP");

        struct in_addr local_addr = { .S_un.S_addr = row.dwLocalAddr };
        inet_ntop(AF_INET, &local_addr, e->local_ip, sizeof(e->local_ip));
        snprintf(e->remote_ip, sizeof(e->remote_ip), "*");
        e->local_port = ntohs((u_short)row.dwLocalPort);
        e->remote_port = 0;
        snprintf(e->state, sizeof(e->state), "OPEN");
    }
    free(tbl);
}

static void collect_udp6(ConnScanner* self, PidNameCache* pcache) {
    DWORD err = 0;
    PMIB_UDP6TABLE_OWNER_PID tbl = (PMIB_UDP6TABLE_OWNER_PID)fetch_udp_table(AF_INET6, &err);
    if (!tbl) return;

    for (DWORD i = 0; i < tbl->dwNumEntries; i++) {
        MIB_UDP6ROW_OWNER_PID row = tbl->table[i];
        ConnectionEntry* e = conn_scanner_push_entry(self);
        if (!e) break;

        e->pid = row.dwOwningPid;
        get_process_name_cached(pcache, row.dwOwningPid, e->process_name, sizeof(e->process_name));
        snprintf(e->proto, sizeof(e->proto), "UDP6");

        inet_ntop(AF_INET6, row.ucLocalAddr, e->local_ip, sizeof(e->local_ip));
        snprintf(e->remote_ip, sizeof(e->remote_ip), "*");
        e->local_port = ntohs((u_short)row.dwLocalPort);
        e->remote_port = 0;
        snprintf(e->state, sizeof(e->state), "OPEN");
    }
    free(tbl);
}

bool conn_scanner_os_collect(ConnScanner* self) {
    PidNameCache pcache;
    memset(&pcache, 0, sizeof(pcache));

    collect_tcp4(self, &pcache);
    collect_tcp6(self, &pcache);
    collect_udp4(self, &pcache);
    collect_udp6(self, &pcache);
    return true;
}

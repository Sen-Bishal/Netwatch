#define _POSIX_C_SOURCE 200809L
#include "conn_scanner_internal.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
    unsigned long inode;
    uint32_t pid;
    char comm[64];
} InodeMapEntry;

typedef struct {
    InodeMapEntry* items;
    size_t count;
    size_t cap;
} InodeMap;

static void inode_map_add(InodeMap* m, unsigned long inode, uint32_t pid, const char* comm) {
    if (inode == 0) return;
    if (m->count >= m->cap) {
        size_t new_cap = m->cap ? m->cap * 2 : 256;
        InodeMapEntry* p = realloc(m->items, new_cap * sizeof(InodeMapEntry));
        if (!p) return;
        m->items = p;
        m->cap = new_cap;
    }
    m->items[m->count].inode = inode;
    m->items[m->count].pid = pid;
    snprintf(m->items[m->count].comm, sizeof(m->items[m->count].comm), "%s", comm);
    m->count++;
}

static int cmp_inode_entry(const void* a, const void* b) {
    const InodeMapEntry* ea = (const InodeMapEntry*)a;
    const InodeMapEntry* eb = (const InodeMapEntry*)b;
    if (ea->inode < eb->inode) return -1;
    if (ea->inode > eb->inode) return 1;
    return 0;
}

static const InodeMapEntry* inode_map_find(const InodeMap* m, unsigned long inode) {
    if (!m || m->count == 0 || inode == 0) return NULL;
    InodeMapEntry key = { .inode = inode };
    return (const InodeMapEntry*)bsearch(&key, m->items, m->count, sizeof(InodeMapEntry), cmp_inode_entry);
}

static void build_inode_map(InodeMap* map) {
    memset(map, 0, sizeof(*map));
    DIR* proc = opendir("/proc");
    if (!proc) return;

    struct dirent* ent;
    while ((ent = readdir(proc)) != NULL) {
        if (!isdigit((unsigned char)ent->d_name[0])) continue;
        uint32_t pid = (uint32_t)strtoul(ent->d_name, NULL, 10);

        char comm[64] = {0};
        char comm_path[128];
        snprintf(comm_path, sizeof(comm_path), "/proc/%u/comm", pid);
        FILE* cf = fopen(comm_path, "r");
        if (cf) {
            if (fgets(comm, sizeof(comm), cf)) {
                size_t l = strlen(comm);
                while (l > 0 && (comm[l - 1] == '\n' || comm[l - 1] == '\r')) comm[--l] = '\0';
            }
            fclose(cf);
        }
        if (!comm[0]) snprintf(comm, sizeof(comm), "PID:%u", pid);

        char fd_dir_path[128];
        snprintf(fd_dir_path, sizeof(fd_dir_path), "/proc/%u/fd", pid);
        DIR* fds = opendir(fd_dir_path);
        if (!fds) continue;

        struct dirent* fd_ent;
        while ((fd_ent = readdir(fds)) != NULL) {
            if (fd_ent->d_name[0] == '.') continue;
            char link_path[384];
            char target[128];
            snprintf(link_path, sizeof(link_path), "/proc/%u/fd/%s", pid, fd_ent->d_name);
            ssize_t len = readlink(link_path, target, sizeof(target) - 1);
            if (len > 0) {
                target[len] = '\0';
                unsigned long inode = 0;
                if (sscanf(target, "socket:[%lu]", &inode) == 1) {
                    inode_map_add(map, inode, pid, comm);
                }
            }
        }
        closedir(fds);
    }
    closedir(proc);

    if (map->count > 1) {
        qsort(map->items, map->count, sizeof(InodeMapEntry), cmp_inode_entry);
    }
}

static const char* linux_tcp_state_str(unsigned st) {
    switch (st) {
        case 0x01: return "ESTABLISHED";
        case 0x02: return "SYN_SENT";
        case 0x03: return "SYN_RECV";
        case 0x06: return "TIME_WAIT";
        case 0x08: return "CLOSE_WAIT";
        case 0x0A: return "LISTEN";
        default:   return "OTHER";
    }
}

static bool hex_to_ipv4(const char* hex, char* out, size_t out_len) {
    unsigned int val = 0;
    if (sscanf(hex, "%x", &val) != 1) return false;
    struct in_addr addr;
    addr.s_addr = (uint32_t)val;
    return inet_ntop(AF_INET, &addr, out, (socklen_t)out_len) != NULL;
}

static bool hex_to_ipv6(const char* hex, char* out, size_t out_len) {
    if (strlen(hex) < 32) return false;
    struct in6_addr addr;
    for (int w = 0; w < 4; w++) {
        unsigned int word = 0;
        if (sscanf(hex + w * 8, "%8x", &word) != 1) return false;
        memcpy(&addr.s6_addr[w * 4], &word, 4);
    }
    return inet_ntop(AF_INET6, &addr, out, (socklen_t)out_len) != NULL;
}

static void parse_proc_net(
    ConnScanner* self,
    const InodeMap* imap,
    const char* path,
    const char* proto,
    bool is_v6,
    bool is_udp
) {
    FILE* f = fopen(path, "r");
    if (!f) return;

    char line[512];
    if (!fgets(line, sizeof(line), f)) {
        fclose(f);
        return;
    }

    while (fgets(line, sizeof(line), f)) {
        char local_hex[64] = {0};
        char remote_hex[64] = {0};
        unsigned int local_port = 0;
        unsigned int remote_port = 0;
        unsigned int state = 0;
        unsigned long inode = 0;

        int matched = sscanf(
            line,
            " %*d: %63[^:]:%x %63[^:]:%x %x %*s %*s %*s %*d %*d %lu",
            local_hex, &local_port, remote_hex, &remote_port, &state, &inode
        );
        if (matched != 6) continue;

        if (!is_udp && state != 0x01 && state != 0x0A) continue;

        ConnectionEntry* e = conn_scanner_push_entry(self);
        if (!e) break;

        snprintf(e->proto, sizeof(e->proto), "%s", proto);
        e->local_port = (uint16_t)local_port;
        e->remote_port = (uint16_t)remote_port;

        if (is_v6) {
            if (!hex_to_ipv6(local_hex, e->local_ip, sizeof(e->local_ip))) {
                snprintf(e->local_ip, sizeof(e->local_ip), "::");
            }
            if (!hex_to_ipv6(remote_hex, e->remote_ip, sizeof(e->remote_ip))) {
                snprintf(e->remote_ip, sizeof(e->remote_ip), "::");
            }
        } else {
            if (!hex_to_ipv4(local_hex, e->local_ip, sizeof(e->local_ip))) {
                snprintf(e->local_ip, sizeof(e->local_ip), "0.0.0.0");
            }
            if (!hex_to_ipv4(remote_hex, e->remote_ip, sizeof(e->remote_ip))) {
                snprintf(e->remote_ip, sizeof(e->remote_ip), "0.0.0.0");
            }
        }

        if (is_udp) {
            snprintf(e->state, sizeof(e->state), state == 0x01 ? "CONNECTED" : "OPEN");
        } else {
            snprintf(e->state, sizeof(e->state), "%s", linux_tcp_state_str(state));
        }

        const InodeMapEntry* owner = inode_map_find(imap, inode);
        if (owner) {
            e->pid = owner->pid;
            snprintf(e->process_name, sizeof(e->process_name), "%s", owner->comm);
        } else {
            e->pid = 0;
            snprintf(e->process_name, sizeof(e->process_name), "kernel/unknown");
        }
    }

    fclose(f);
}

bool conn_scanner_os_collect(ConnScanner* self) {
    InodeMap imap;
    build_inode_map(&imap);

    parse_proc_net(self, &imap, "/proc/net/tcp", "TCP", false, false);
    parse_proc_net(self, &imap, "/proc/net/tcp6", "TCP6", true, false);
    parse_proc_net(self, &imap, "/proc/net/udp", "UDP", false, true);
    parse_proc_net(self, &imap, "/proc/net/udp6", "UDP6", true, true);

    free(imap.items);
    return true;
}

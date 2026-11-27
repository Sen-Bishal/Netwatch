#ifndef CONN_SCANNER_H
#define CONN_SCANNER_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

typedef struct {
    uint32_t pid;
    char process_name[64];
    char local_ip[46];
    uint16_t local_port;
    char remote_ip[46];
    uint16_t remote_port;
    char remote_host[128];
    char state[24];
    bool is_suspected_tracker;
} ConnectionEntry;

// Opaque "Class" handle
typedef struct ConnScanner ConnScanner;

// Constructor & Destructor
ConnScanner* conn_scanner_create(void);
void conn_scanner_destroy(ConnScanner* self);

// Methods
size_t conn_scanner_scan(ConnScanner* self, bool resolve_dns);
void conn_scanner_print(const ConnScanner* self, bool trackers_only);

#endif // CONN_SCANNER_H
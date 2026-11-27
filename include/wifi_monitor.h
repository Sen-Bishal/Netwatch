#ifndef WIFI_MONITOR_H
#define WIFI_MONITOR_H

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    char ssid[64];
    char bssid[32];
    char auth_algo[32];
    uint32_t signal_quality; // 0 - 100%
    int32_t rssi;            // dBm (approximate if unavailable)
    uint32_t rx_rate_kbps;
    uint32_t tx_rate_kbps;
    bool is_connected;
} WifiDetails;

// Opaque "Class" handle
typedef struct WifiMonitor WifiMonitor;

// Constructor & Destructor
WifiMonitor* wifi_monitor_create(void);
void wifi_monitor_destroy(WifiMonitor* self);

// Methods
bool wifi_monitor_query(WifiMonitor* self, WifiDetails* out_details);
void wifi_details_print(const WifiDetails* details);

#endif // WIFI_MONITOR_H
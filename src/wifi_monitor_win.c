#include "wifi_monitor.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <wlanapi.h>

// Private class state
struct WifiMonitor {
    HANDLE client_handle;
    DWORD negotiated_version;
};

WifiMonitor* wifi_monitor_create(void) {
    WifiMonitor* self = calloc(1, sizeof(WifiMonitor));
    if (!self) return NULL;

    DWORD max_client = 2;
    if (WlanOpenHandle(max_client, NULL, &self->negotiated_version, &self->client_handle) != ERROR_SUCCESS) {
        free(self);
        return NULL;
    }
    return self;
}

void wifi_monitor_destroy(WifiMonitor* self) {
    if (!self) return;
    if (self->client_handle) {
        WlanCloseHandle(self->client_handle, NULL);
    }
    free(self);
}

static const char* auth_to_string(DOT11_AUTH_ALGORITHM auth) {
    switch (auth) {
        case DOT11_AUTH_ALGO_80211_OPEN:       return "Open";
        case DOT11_AUTH_ALGO_RSNA_PSK:         return "WPA2-Personal";
        case DOT11_AUTH_ALGO_WPA3_SAE:         return "WPA3-Personal";
        case DOT11_AUTH_ALGO_RSNA:             return "WPA2-Enterprise";
        default:                               return "Other/Unknown";
    }
}

bool wifi_monitor_query(WifiMonitor* self, WifiDetails* out) {
    if (!self || !out) return false;
    memset(out, 0, sizeof(WifiDetails));

    PWLAN_INTERFACE_INFO_LIST if_list = NULL;
    if (WlanEnumInterfaces(self->client_handle, NULL, &if_list) != ERROR_SUCCESS) {
        return false;
    }

    bool found = false;
    for (DWORD i = 0; i < if_list->dwNumberOfItems; i++) {
        PWLAN_INTERFACE_INFO info = &if_list->InterfaceInfo[i];
        if (info->isState != wlan_interface_state_connected) continue;

        PWLAN_CONNECTION_ATTRIBUTES conn_attr = NULL;
        DWORD data_size = sizeof(WLAN_CONNECTION_ATTRIBUTES);
        WLAN_OPCODE_VALUE_TYPE op_code;

        if (WlanQueryInterface(self->client_handle, &info->InterfaceGuid,
                               wlan_intf_opcode_current_connection, NULL,
                               &data_size, (PVOID*)&conn_attr, &op_code) == ERROR_SUCCESS) {

            DOT11_SSID ssid = conn_attr->wlanAssociationAttributes.dot11Ssid;
            size_t len = ssid.uSSIDLength < 63 ? ssid.uSSIDLength : 63;
            memcpy(out->ssid, ssid.ucSSID, len);
            out->ssid[len] = '\0';

            const unsigned char* mac = conn_attr->wlanAssociationAttributes.dot11Bssid;
            snprintf(out->bssid, sizeof(out->bssid), "%02X:%02X:%02X:%02X:%02X:%02X",
                     mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);

            out->signal_quality = conn_attr->wlanAssociationAttributes.wlanSignalQuality;
            out->rssi = (int32_t)(out->signal_quality / 2) - 100; // Standard dBm estimate
            out->rx_rate_kbps = conn_attr->wlanAssociationAttributes.ulRxRate;
            out->tx_rate_kbps = conn_attr->wlanAssociationAttributes.ulTxRate;
            snprintf(out->auth_algo, sizeof(out->auth_algo), "%s",
                     auth_to_string(conn_attr->wlanSecurityAttributes.dot11AuthAlgorithm));
            out->is_connected = true;

            WlanFreeMemory(conn_attr);
            found = true;
            break;
        }
    }

    WlanFreeMemory(if_list);
    return found;
}

void wifi_details_print(const WifiDetails* d) {
    if (!d || !d->is_connected) {
        printf("[Wi-Fi] Not connected to any wireless network.\n");
        return;
    }
    printf("\n=== Connected Wi-Fi Network ===\n");
    printf("  SSID      : %s\n", d->ssid);
    printf("  BSSID     : %s\n", d->bssid);
    printf("  Security  : %s\n", d->auth_algo);
    printf("  Signal    : %u%% (~%d dBm)\n", d->signal_quality, d->rssi);
    printf("  Link Rate : RX %u Mbps / TX %u Mbps\n", d->rx_rate_kbps / 1000, d->tx_rate_kbps / 1000);
}
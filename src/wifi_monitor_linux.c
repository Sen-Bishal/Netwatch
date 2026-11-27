#define _POSIX_C_SOURCE 200809L
#include "wifi_monitor.h"
#include <dirent.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <linux/nl80211.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

struct WifiMonitor {
    int nl_sock;
    uint16_t nl80211_family_id;
    uint32_t seq;
};

static int nl_send_recv(
    int sock,
    uint16_t family_id,
    uint8_t cmd,
    uint16_t flags,
    uint32_t seq,
    const void* attrs,
    size_t attrs_len,
    uint8_t* recv_buf,
    size_t recv_cap
) {
    uint8_t req_buf[512];
    memset(req_buf, 0, sizeof(req_buf));

    struct nlmsghdr* nlh = (struct nlmsghdr*)req_buf;
    struct genlmsghdr* genl = (struct genlmsghdr*)(req_buf + NLMSG_HDRLEN);

    size_t total = NLMSG_HDRLEN + GENL_HDRLEN + attrs_len;
    if (total > sizeof(req_buf)) return -1;

    nlh->nlmsg_len = (uint32_t)total;
    nlh->nlmsg_type = family_id;
    nlh->nlmsg_flags = NLM_F_REQUEST | flags;
    nlh->nlmsg_seq = seq;
    nlh->nlmsg_pid = (uint32_t)getpid();

    genl->cmd = cmd;
    genl->version = 1;

    if (attrs && attrs_len > 0) {
        memcpy(req_buf + NLMSG_HDRLEN + GENL_HDRLEN, attrs, attrs_len);
    }

    struct sockaddr_nl dst;
    memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;

    if (sendto(sock, req_buf, total, 0, (struct sockaddr*)&dst, sizeof(dst)) < 0) {
        return -1;
    }

    ssize_t n = recv(sock, recv_buf, recv_cap, 0);
    return (int)n;
}

static uint16_t resolve_nl80211_family(int sock, uint32_t seq) {
    uint8_t attr_buf[64];
    memset(attr_buf, 0, sizeof(attr_buf));
    struct nlattr* nla = (struct nlattr*)attr_buf;
    const char name[] = "nl80211";
    nla->nla_type = CTRL_ATTR_FAMILY_NAME;
    nla->nla_len = (uint16_t)(NLA_HDRLEN + sizeof(name));
    memcpy(attr_buf + NLA_HDRLEN, name, sizeof(name));

    uint8_t resp[2048];
    int len = nl_send_recv(
        sock, GENL_ID_CTRL, CTRL_CMD_GETFAMILY, 0, seq,
        attr_buf, NLA_ALIGN(nla->nla_len), resp, sizeof(resp)
    );
    if (len < (int)(NLMSG_HDRLEN + GENL_HDRLEN)) return 0;

    struct nlmsghdr* nlh = (struct nlmsghdr*)resp;
    if (nlh->nlmsg_type == NLMSG_ERROR) return 0;

    int rem = (int)nlh->nlmsg_len - (int)(NLMSG_HDRLEN + GENL_HDRLEN);
    struct nlattr* attr = (struct nlattr*)(resp + NLMSG_HDRLEN + GENL_HDRLEN);
    while (rem >= (int)NLA_HDRLEN && (int)attr->nla_len >= (int)NLA_HDRLEN && (int)attr->nla_len <= rem) {
        if (attr->nla_type == CTRL_ATTR_FAMILY_ID && attr->nla_len >= NLA_HDRLEN + sizeof(uint16_t)) {
            uint16_t fam = 0;
            memcpy(&fam, (uint8_t*)attr + NLA_HDRLEN, sizeof(fam));
            return fam;
        }
        int step = NLA_ALIGN(attr->nla_len);
        rem -= step;
        attr = (struct nlattr*)((uint8_t*)attr + step);
    }
    return 0;
}

WifiMonitor* wifi_monitor_create(void) {
    WifiMonitor* self = calloc(1, sizeof(WifiMonitor));
    if (!self) return NULL;
    self->nl_sock = -1;

    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);
    if (fd >= 0) {
        struct sockaddr_nl src;
        memset(&src, 0, sizeof(src));
        src.nl_family = AF_NETLINK;
        if (bind(fd, (struct sockaddr*)&src, sizeof(src)) == 0) {
            self->nl_sock = fd;
            self->nl80211_family_id = resolve_nl80211_family(fd, ++self->seq);
        } else {
            close(fd);
        }
    }
    return self;
}

void wifi_monitor_destroy(WifiMonitor* self) {
    if (!self) return;
    if (self->nl_sock >= 0) close(self->nl_sock);
    free(self);
}

static bool query_proc_wireless_fallback(WifiDetails* out) {
    FILE* f = fopen("/proc/net/wireless", "r");
    if (!f) return false;

    char line[256];
    // Skip two header lines
    if (!fgets(line, sizeof(line), f) || !fgets(line, sizeof(line), f)) {
        fclose(f);
        return false;
    }

    bool found = false;
    while (fgets(line, sizeof(line), f)) {
        char iface[32] = {0};
        double link = 0.0;
        double level = 0.0;
        if (sscanf(line, " %31[^:]: %*u %lf %lf", iface, &link, &level) >= 3) {
            snprintf(out->ssid, sizeof(out->ssid), "%s", iface);
            snprintf(out->bssid, sizeof(out->bssid), "00:00:00:00:00:00");
            snprintf(out->auth_algo, sizeof(out->auth_algo), "Unknown");
            int32_t rssi = (int32_t)level;
            if (rssi > 0) rssi -= 256;
            out->rssi = rssi;
            int q = (rssi + 100) * 2;
            if (q < 0) q = 0;
            if (q > 100) q = 100;
            out->signal_quality = (uint32_t)q;
            out->is_connected = true;
            found = true;
            break;
        }
    }
    fclose(f);
    return found;
}

static bool find_wireless_iface_index(uint32_t* out_ifindex, char* out_ifname, size_t name_len) {
    DIR* d = opendir("/sys/class/net");
    if (!d) return false;
    struct dirent* ent;
    bool found = false;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        char wireless_path[320];
        snprintf(wireless_path, sizeof(wireless_path), "/sys/class/net/%s/wireless", ent->d_name);
        if (access(wireless_path, F_OK) == 0) {
            unsigned int idx = if_nametoindex(ent->d_name);
            if (idx != 0) {
                *out_ifindex = (uint32_t)idx;
                snprintf(out_ifname, name_len, "%.*s", (int)(name_len - 1), ent->d_name);
                found = true;
                break;
            }
        }
    }
    closedir(d);
    return found;
}

static void parse_nl80211_station_info(const uint8_t* data, int len, WifiDetails* out) {
    int rem = len;
    const struct nlattr* attr = (const struct nlattr*)data;
    while (rem >= (int)NLA_HDRLEN && (int)attr->nla_len >= (int)NLA_HDRLEN && (int)attr->nla_len <= rem) {
        if (attr->nla_type == NL80211_ATTR_MAC && attr->nla_len >= NLA_HDRLEN + 6) {
            const uint8_t* mac = (const uint8_t*)attr + NLA_HDRLEN;
            snprintf(out->bssid, sizeof(out->bssid), "%02X:%02X:%02X:%02X:%02X:%02X",
                     mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
        } else if (attr->nla_type == NL80211_ATTR_STA_INFO) {
            int srem = (int)attr->nla_len - (int)NLA_HDRLEN;
            const struct nlattr* sa = (const struct nlattr*)((const uint8_t*)attr + NLA_HDRLEN);
            while (srem >= (int)NLA_HDRLEN && (int)sa->nla_len >= (int)NLA_HDRLEN && (int)sa->nla_len <= srem) {
                if (sa->nla_type == NL80211_STA_INFO_SIGNAL && sa->nla_len >= NLA_HDRLEN + 1) {
                    int8_t sig = 0;
                    memcpy(&sig, (const uint8_t*)sa + NLA_HDRLEN, 1);
                    out->rssi = (int32_t)sig;
                    int q = (out->rssi + 100) * 2;
                    if (q < 0) q = 0;
                    if (q > 100) q = 100;
                    out->signal_quality = (uint32_t)q;
                    out->is_connected = true;
                } else if (sa->nla_type == NL80211_STA_INFO_RX_BITRATE ||
                           sa->nla_type == NL80211_STA_INFO_TX_BITRATE) {
                    int brem = (int)sa->nla_len - (int)NLA_HDRLEN;
                    const struct nlattr* ba = (const struct nlattr*)((const uint8_t*)sa + NLA_HDRLEN);
                    while (brem >= (int)NLA_HDRLEN && (int)ba->nla_len >= (int)NLA_HDRLEN && (int)ba->nla_len <= brem) {
                        if (ba->nla_type == NL80211_RATE_INFO_BITRATE32 && ba->nla_len >= NLA_HDRLEN + 4) {
                            uint32_t rate_100kbps = 0;
                            memcpy(&rate_100kbps, (const uint8_t*)ba + NLA_HDRLEN, 4);
                            if (sa->nla_type == NL80211_STA_INFO_RX_BITRATE) out->rx_rate_kbps = rate_100kbps * 100;
                            else out->tx_rate_kbps = rate_100kbps * 100;
                        }
                        int bstep = NLA_ALIGN(ba->nla_len);
                        brem -= bstep;
                        ba = (const struct nlattr*)((const uint8_t*)ba + bstep);
                    }
                }
                int sstep = NLA_ALIGN(sa->nla_len);
                srem -= sstep;
                sa = (const struct nlattr*)((const uint8_t*)sa + sstep);
            }
        }
        int step = NLA_ALIGN(attr->nla_len);
        rem -= step;
        attr = (const struct nlattr*)((const uint8_t*)attr + step);
    }
}

bool wifi_monitor_query(WifiMonitor* self, WifiDetails* out) {
    if (!self || !out) return false;
    memset(out, 0, sizeof(WifiDetails));

    uint32_t ifindex = 0;
    char ifname[64] = {0};
    if (self->nl_sock >= 0 && self->nl80211_family_id != 0 &&
        find_wireless_iface_index(&ifindex, ifname, sizeof(ifname))) {
        uint8_t attr_buf[16];
        memset(attr_buf, 0, sizeof(attr_buf));
        struct nlattr* nla = (struct nlattr*)attr_buf;
        nla->nla_type = NL80211_ATTR_IFINDEX;
        nla->nla_len = NLA_HDRLEN + sizeof(uint32_t);
        memcpy(attr_buf + NLA_HDRLEN, &ifindex, sizeof(uint32_t));

        uint8_t resp[4096];
        int n = nl_send_recv(
            self->nl_sock, self->nl80211_family_id, NL80211_CMD_GET_STATION,
            NLM_F_DUMP, ++self->seq, attr_buf, NLA_ALIGN(nla->nla_len),
            resp, sizeof(resp)
        );

        if (n >= (int)(NLMSG_HDRLEN + GENL_HDRLEN)) {
            struct nlmsghdr* nlh = (struct nlmsghdr*)resp;
            if (nlh->nlmsg_type != NLMSG_ERROR && nlh->nlmsg_type != NLMSG_DONE) {
                snprintf(out->ssid, sizeof(out->ssid), "%s", ifname);
                snprintf(out->auth_algo, sizeof(out->auth_algo), "nl80211");
                parse_nl80211_station_info(
                    resp + NLMSG_HDRLEN + GENL_HDRLEN,
                    (int)nlh->nlmsg_len - (int)(NLMSG_HDRLEN + GENL_HDRLEN),
                    out
                );
                if (out->is_connected) return true;
            }
        }
    }

    return query_proc_wireless_fallback(out);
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

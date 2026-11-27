#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "tui_app.h"
#include "conn_scanner_internal.h"
#include "pal_thread.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#else
#include <signal.h>
#include <unistd.h>
#endif

#define SEEN_TRACKERS_MAX 256

typedef struct {
    uint32_t pid;
    char remote_ip[46];
} SeenTrackerKey;

struct TuiEngine {
    ConnScannerConfig cfg;
    char blocklist_copy[260];
    char ping_target[64];
    uint32_t interval_ms;

    PalThread worker;
    bool worker_started;
    PalMutex wake_lock;
    PalCond wake_cond;
    bool stopping;

    PalMutex snap_lock;
    AppSnapshot back_snap;

    SeenTrackerKey seen_trackers[SEEN_TRACKERS_MAX];
    size_t seen_count;
    size_t seen_cursor;
};

static const AppSnapshot* g_sort_snap = NULL;
static TuiSortCol g_sort_col = TUI_SORT_PID;
static bool g_sort_desc = false;

static void format_now_hms(char* out, size_t out_len) {
    time_t now = time(NULL);
    struct tm tm_now;
#ifdef _WIN32
    localtime_s(&tm_now, &now);
#else
    localtime_r(&now, &tm_now);
#endif
    snprintf(out, out_len, "%02d:%02d:%02d", tm_now.tm_hour, tm_now.tm_min, tm_now.tm_sec);
}

static bool contains_icase(const char* haystack, const char* needle) {
    if (!needle || !needle[0]) return true;
    if (!haystack || !haystack[0]) return false;
    size_t nlen = strlen(needle);
    for (const char* p = haystack; *p; p++) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return true;
    }
    return false;
}

void app_snapshot_init(AppSnapshot* s) {
    memset(s, 0, sizeof(*s));
}

void app_snapshot_free(AppSnapshot* s) {
    if (!s) return;
    free(s->entries);
    memset(s, 0, sizeof(*s));
}

void tui_view_state_init(TuiViewState* vs) {
    memset(vs, 0, sizeof(*vs));
    vs->inspector_open = true;
    vs->page_rows = 16;
}

void tui_view_state_free(TuiViewState* vs) {
    if (!vs) return;
    free(vs->visible_indices);
    memset(vs, 0, sizeof(*vs));
}

static void push_ring_samples(AppSnapshot* s, const PingResult* pr, const WifiDetails* wd, bool wifi_ok) {
    size_t idx;
    if (s->ring_count < TUI_RING_CAP) {
        idx = (s->ring_head + s->ring_count) % TUI_RING_CAP;
        s->ring_count++;
    } else {
        idx = s->ring_head;
        s->ring_head = (s->ring_head + 1) % TUI_RING_CAP;
    }

    s->rtt_valid[idx] = pr->success;
    s->rtt_ring[idx] = pr->success ? pr->rtt_ms : UINT32_MAX;
    s->rssi_ring[idx] = wifi_ok ? wd->rssi : -100;
}

static bool is_tracker_seen(const TuiEngine* eng, uint32_t pid, const char* ip) {
    for (size_t i = 0; i < eng->seen_count; i++) {
        if (eng->seen_trackers[i].pid == pid &&
            strcmp(eng->seen_trackers[i].remote_ip, ip) == 0) {
            return true;
        }
    }
    return false;
}

static void record_tracker_alert(TuiEngine* eng, AppSnapshot* s, const ConnectionEntry* e) {
    if (is_tracker_seen(eng, e->pid, e->remote_ip)) return;

    size_t slot = eng->seen_cursor;
    eng->seen_trackers[slot].pid = e->pid;
    snprintf(eng->seen_trackers[slot].remote_ip, sizeof(eng->seen_trackers[slot].remote_ip), "%s", e->remote_ip);
    eng->seen_cursor = (eng->seen_cursor + 1) % SEEN_TRACKERS_MAX;
    if (eng->seen_count < SEEN_TRACKERS_MAX) eng->seen_count++;

    // Shift alerts down so index 0 is newest
    if (s->alert_count < TUI_ALERT_CAP) {
        for (size_t i = s->alert_count; i > 0; i--) {
            s->alerts[i] = s->alerts[i - 1];
        }
        s->alert_count++;
    } else {
        for (size_t i = TUI_ALERT_CAP - 1; i > 0; i--) {
            s->alerts[i] = s->alerts[i - 1];
        }
    }

    format_now_hms(s->alerts[0].timestamp, sizeof(s->alerts[0].timestamp));
    snprintf(
        s->alerts[0].message,
        sizeof(s->alerts[0].message),
        "FLAGGED: %.32s (PID %u) -> %.46s (%.72s)",
        e->process_name,
        e->pid,
        e->remote_ip,
        e->remote_host[0] ? e->remote_host : "unknown"
    );
}

static void* tui_worker_main(void* arg) {
    TuiEngine* eng = (TuiEngine*)arg;

    WifiMonitor* wifi = wifi_monitor_create();
    ConnScanner* scanner = conn_scanner_create_with_config(&eng->cfg);

    for (;;) {
        uint64_t tick_start = pal_monotonic_ms();

        WifiDetails wd;
        memset(&wd, 0, sizeof(wd));
        bool wifi_ok = (wifi != NULL) && wifi_monitor_query(wifi, &wd);
        PingResult pr = ping_host(eng->ping_target, 500);

        size_t count = 0;
        const ConnectionEntry* entries = NULL;
        ConnScannerStats stats;
        memset(&stats, 0, sizeof(stats));

        if (scanner) {
            count = conn_scanner_scan_ex(scanner, true, false);
            entries = conn_scanner_entries(scanner);
            stats = conn_scanner_stats(scanner);
        }

        double rss_mb = (double)pal_get_rss_bytes() / (1024.0 * 1024.0);

        pal_mutex_lock(&eng->snap_lock);
        AppSnapshot* b = &eng->back_snap;
        b->wifi = wd;
        b->wifi_ok = wifi_ok;
        b->ping = pr;
        b->stats = stats;
        b->rss_mb = rss_mb;
        push_ring_samples(b, &pr, &wd, wifi_ok);

        if (count > b->entry_cap) {
            size_t new_cap = count + 64;
            ConnectionEntry* p = realloc(b->entries, new_cap * sizeof(ConnectionEntry));
            if (p) {
                b->entries = p;
                b->entry_cap = new_cap;
            }
        }
        if (entries && b->entries && count <= b->entry_cap) {
            memcpy(b->entries, entries, count * sizeof(ConnectionEntry));
            b->entry_count = count;
        } else {
            b->entry_count = 0;
        }

        for (size_t i = 0; i < b->entry_count; i++) {
            if (b->entries[i].is_suspected_tracker) {
                record_tracker_alert(eng, b, &b->entries[i]);
            }
        }
        b->seq++;
        pal_mutex_unlock(&eng->snap_lock);

        uint64_t elapsed = pal_monotonic_ms() - tick_start;
        uint32_t wait_ms = (elapsed < eng->interval_ms) ? (uint32_t)(eng->interval_ms - elapsed) : 10;

        pal_mutex_lock(&eng->wake_lock);
        if (!eng->stopping) {
            pal_cond_timedwait_ms(&eng->wake_cond, &eng->wake_lock, wait_ms);
        }
        bool should_stop = eng->stopping;
        pal_mutex_unlock(&eng->wake_lock);
        if (should_stop) break;
    }

    if (scanner) conn_scanner_destroy(scanner);
    if (wifi) wifi_monitor_destroy(wifi);
    return NULL;
}

TuiEngine* tui_engine_create(
    const ConnScannerConfig* cfg,
    const char* ping_target,
    uint32_t interval_ms
) {
    TuiEngine* eng = calloc(1, sizeof(TuiEngine));
    if (!eng) return NULL;

    if (cfg) {
        eng->cfg = *cfg;
        if (cfg->blocklist_path && cfg->blocklist_path[0]) {
            snprintf(eng->blocklist_copy, sizeof(eng->blocklist_copy), "%s", cfg->blocklist_path);
            eng->cfg.blocklist_path = eng->blocklist_copy;
        }
    } else {
        eng->cfg.enable_etw = true;
        eng->cfg.dns_workers = 4;
        eng->cfg.dns_cache_capacity = 2048;
    }

    snprintf(eng->ping_target, sizeof(eng->ping_target), "%s",
             (ping_target && ping_target[0]) ? ping_target : "1.1.1.1");
    eng->interval_ms = (interval_ms >= 100) ? interval_ms : 1000;

    app_snapshot_init(&eng->back_snap);
    pal_mutex_init(&eng->snap_lock);
    pal_mutex_init(&eng->wake_lock);
    pal_cond_init(&eng->wake_cond);

    eng->worker_started = pal_thread_create(&eng->worker, tui_worker_main, eng);
    if (!eng->worker_started) {
        tui_engine_destroy(eng);
        return NULL;
    }
    return eng;
}

void tui_engine_destroy(TuiEngine* eng) {
    if (!eng) return;

    pal_mutex_lock(&eng->wake_lock);
    eng->stopping = true;
    pal_cond_broadcast(&eng->wake_cond);
    pal_mutex_unlock(&eng->wake_lock);

    if (eng->worker_started) {
        pal_thread_join(eng->worker);
        eng->worker_started = false;
    }

    pal_cond_destroy(&eng->wake_cond);
    pal_mutex_destroy(&eng->wake_lock);
    pal_mutex_destroy(&eng->snap_lock);
    app_snapshot_free(&eng->back_snap);
    free(eng);
}

static int cmp_visible_entry(const void* a, const void* b) {
    size_t ia = *(const size_t*)a;
    size_t ib = *(const size_t*)b;
    const ConnectionEntry* ea = &g_sort_snap->entries[ia];
    const ConnectionEntry* eb = &g_sort_snap->entries[ib];

    int cmp = 0;
    switch (g_sort_col) {
        case TUI_SORT_PID:
            cmp = (ea->pid < eb->pid) ? -1 : ((ea->pid > eb->pid) ? 1 : 0);
            break;
        case TUI_SORT_PROCESS:
            cmp = strcmp(ea->process_name, eb->process_name);
            break;
        case TUI_SORT_REMOTE:
            cmp = strcmp(ea->remote_ip, eb->remote_ip);
            if (cmp == 0) {
                cmp = (ea->remote_port < eb->remote_port) ? -1 : ((ea->remote_port > eb->remote_port) ? 1 : 0);
            }
            break;
        case TUI_SORT_STATE:
            cmp = strcmp(ea->state, eb->state);
            if (cmp == 0) cmp = strcmp(ea->proto, eb->proto);
            break;
    }
    if (cmp == 0) {
        cmp = (ia < ib) ? -1 : ((ia > ib) ? 1 : 0);
    }
    return g_sort_desc ? -cmp : cmp;
}

void tui_view_clamp_selection(const AppSnapshot* snap, TuiViewState* vs) {
    if (vs->visible_count == 0) {
        vs->selected_row = 0;
        vs->scroll_offset = 0;
        return;
    }
    if (vs->selected_row >= vs->visible_count) {
        vs->selected_row = vs->visible_count - 1;
    }
    size_t page = vs->page_rows > 0 ? vs->page_rows : 16;
    if (vs->selected_row < vs->scroll_offset) {
        vs->scroll_offset = vs->selected_row;
    } else if (vs->selected_row >= vs->scroll_offset + page) {
        vs->scroll_offset = vs->selected_row - page + 1;
    }

    if (vs->inspector_open && snap && vs->visible_count > 0) {
        const ConnectionEntry* sel = &snap->entries[vs->visible_indices[vs->selected_row]];
        if (sel->pid != vs->inspector_cached_pid) {
            vs->inspector_cached_pid = sel->pid;
            tui_get_process_exe_path(sel->pid, vs->inspector_exe_path, sizeof(vs->inspector_exe_path));
        }
    }
}

void tui_view_rebuild(const AppSnapshot* snap, TuiViewState* vs) {
    vs->visible_count = 0;
    if (!snap || snap->entry_count == 0) {
        tui_view_clamp_selection(snap, vs);
        return;
    }

    if (snap->entry_count > vs->visible_cap) {
        size_t* p = realloc(vs->visible_indices, snap->entry_count * sizeof(size_t));
        if (!p) return;
        vs->visible_indices = p;
        vs->visible_cap = snap->entry_count;
    }

    char port_buf[16];
    for (size_t i = 0; i < snap->entry_count; i++) {
        const ConnectionEntry* e = &snap->entries[i];
        if (vs->trackers_only && !e->is_suspected_tracker) continue;

        if (vs->filter_text[0]) {
            snprintf(port_buf, sizeof(port_buf), "%u", e->remote_port ? e->remote_port : e->local_port);
            bool match = contains_icase(e->process_name, vs->filter_text) ||
                         contains_icase(e->remote_ip, vs->filter_text) ||
                         contains_icase(e->remote_host, vs->filter_text) ||
                         contains_icase(e->state, vs->filter_text) ||
                         contains_icase(e->proto, vs->filter_text) ||
                         contains_icase(port_buf, vs->filter_text);
            if (!match) continue;
        }
        vs->visible_indices[vs->visible_count++] = i;
    }

    if (vs->visible_count > 1) {
        g_sort_snap = snap;
        g_sort_col = vs->sort_col;
        g_sort_desc = vs->sort_desc;
        qsort(vs->visible_indices, vs->visible_count, sizeof(size_t), cmp_visible_entry);
    }

    tui_view_clamp_selection(snap, vs);
}

bool tui_engine_sync_view(TuiEngine* eng, AppSnapshot* view_snap, TuiViewState* vs) {
    if (!eng || !view_snap) return false;

    bool updated = false;
    pal_mutex_lock(&eng->snap_lock);
    const AppSnapshot* b = &eng->back_snap;
    if (b->seq != view_snap->seq) {
        updated = true;
        view_snap->seq = b->seq;
        view_snap->wifi = b->wifi;
        view_snap->wifi_ok = b->wifi_ok;
        view_snap->ping = b->ping;
        view_snap->stats = b->stats;
        view_snap->rss_mb = b->rss_mb;
        memcpy(view_snap->rtt_ring, b->rtt_ring, sizeof(b->rtt_ring));
        memcpy(view_snap->rtt_valid, b->rtt_valid, sizeof(b->rtt_valid));
        memcpy(view_snap->rssi_ring, b->rssi_ring, sizeof(b->rssi_ring));
        view_snap->ring_count = b->ring_count;
        view_snap->ring_head = b->ring_head;
        memcpy(view_snap->alerts, b->alerts, sizeof(b->alerts));
        view_snap->alert_count = b->alert_count;

        if (b->entry_count > view_snap->entry_cap) {
            size_t new_cap = b->entry_count + 64;
            ConnectionEntry* p = realloc(view_snap->entries, new_cap * sizeof(ConnectionEntry));
            if (p) {
                view_snap->entries = p;
                view_snap->entry_cap = new_cap;
            }
        }
        if (b->entries && view_snap->entries && b->entry_count <= view_snap->entry_cap) {
            memcpy(view_snap->entries, b->entries, b->entry_count * sizeof(ConnectionEntry));
            view_snap->entry_count = b->entry_count;
        } else {
            view_snap->entry_count = 0;
        }
    }
    pal_mutex_unlock(&eng->snap_lock);

    if (updated && vs) {
        tui_view_rebuild(view_snap, vs);
    }
    return updated;
}

void tui_get_process_exe_path(uint32_t pid, char* out_path, size_t out_len) {
    if (!out_path || out_len == 0) return;
    if (pid == 0) {
        snprintf(out_path, out_len, "System Idle Process");
        return;
    }
#ifdef _WIN32
    if (pid == 4) {
        snprintf(out_path, out_len, "NT Kernel & System");
        return;
    }
    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (hProc) {
        DWORD sz = (DWORD)out_len;
        if (QueryFullProcessImageNameA(hProc, 0, out_path, &sz)) {
            CloseHandle(hProc);
            return;
        }
        CloseHandle(hProc);
    }
    snprintf(out_path, out_len, "(Protected / Unavailable for PID %u)", pid);
#else
    char link_path[64];
    snprintf(link_path, sizeof(link_path), "/proc/%u/exe", pid);
    ssize_t n = readlink(link_path, out_path, out_len - 1);
    if (n > 0) {
        out_path[n] = '\0';
        return;
    }
    snprintf(out_path, out_len, "(Unavailable for PID %u)", pid);
#endif
}

static void set_status(TuiViewState* vs, const char* msg) {
    snprintf(vs->status_banner, sizeof(vs->status_banner), "%s", msg);
    vs->status_expire_ms = pal_monotonic_ms() + 4500ULL;
}

static void action_copy_selected(const ConnectionEntry* sel, TuiViewState* vs) {
    const char* target = sel->remote_host[0] ? sel->remote_host : sel->remote_ip;
#ifdef _WIN32
    if (OpenClipboard(NULL)) {
        EmptyClipboard();
        size_t len = strlen(target) + 1;
        HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, len);
        if (hMem) {
            void* ptr = GlobalLock(hMem);
            if (ptr) {
                memcpy(ptr, target, len);
                GlobalUnlock(hMem);
                SetClipboardData(CF_TEXT, hMem);
            } else {
                GlobalFree(hMem);
            }
        }
        CloseClipboard();
        char msg[192];
        snprintf(msg, sizeof(msg), "Copied '%s' to clipboard", target);
        set_status(vs, msg);
        return;
    }
#endif
    char msg[192];
    snprintf(msg, sizeof(msg), "Target: %s", target);
    set_status(vs, msg);
}

static void action_terminate_pid(uint32_t pid, TuiViewState* vs) {
    if (pid <= 4) {
        set_status(vs, "Refused: cannot terminate system PID <= 4");
        return;
    }
    char msg[192];
#ifdef _WIN32
    HANDLE hProc = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (!hProc) {
        snprintf(msg, sizeof(msg), "OpenProcess(PID %u) failed (err=%lu)", pid, GetLastError());
        set_status(vs, msg);
        return;
    }
    BOOL ok = TerminateProcess(hProc, 1);
    DWORD err = GetLastError();
    CloseHandle(hProc);
    if (ok) snprintf(msg, sizeof(msg), "Terminated PID %u", pid);
    else snprintf(msg, sizeof(msg), "TerminateProcess(PID %u) failed (err=%lu)", pid, err);
#else
    if (kill((pid_t)pid, SIGTERM) == 0) {
        snprintf(msg, sizeof(msg), "Sent SIGTERM to PID %u", pid);
    } else {
        snprintf(msg, sizeof(msg), "kill(PID %u) failed (try elevated)", pid);
    }
#endif
    set_status(vs, msg);
}

static void action_block_ip(const char* ip, TuiViewState* vs) {
    if (!ip || !ip[0] || strcmp(ip, "*") == 0 || strcmp(ip, "0.0.0.0") == 0 || strcmp(ip, "::") == 0) {
        set_status(vs, "No valid remote IP selected to block");
        return;
    }
    char msg[192];
#ifdef _WIN32
    char cmd[256];
    snprintf(
        cmd,
        sizeof(cmd),
        "netsh advfirewall firewall add rule name=\"netwatch_block_%s\" dir=out action=block remoteip=%s",
        ip,
        ip
    );
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    memset(&pi, 0, sizeof(pi));
    if (CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 3000);
        DWORD exit_code = 1;
        GetExitCodeProcess(pi.hProcess, &exit_code);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        if (exit_code == 0) {
            snprintf(msg, sizeof(msg), "Firewall rule added blocking %s", ip);
        } else {
            snprintf(msg, sizeof(msg), "netsh failed (exit=%lu - run as Administrator)", exit_code);
        }
    } else {
        snprintf(msg, sizeof(msg), "Failed to launch netsh (err=%lu)", GetLastError());
    }
#else
    snprintf(msg, sizeof(msg), "Block command: sudo ufw deny out to %s", ip);
#endif
    set_status(vs, msg);
}

static void json_write_escaped(FILE* f, const char* s) {
    fputc('"', f);
    if (s) {
        for (; *s; s++) {
            unsigned char c = (unsigned char)*s;
            if (c == '"') fputs("\\\"", f);
            else if (c == '\\') fputs("\\\\", f);
            else if (c == '\n') fputs("\\n", f);
            else if (c == '\r') fputs("\\r", f);
            else if (c == '\t') fputs("\\t", f);
            else if (c < 0x20) fprintf(f, "\\u%04x", c);
            else fputc(c, f);
        }
    }
    fputc('"', f);
}

static void action_export_json(const AppSnapshot* snap, TuiViewState* vs) {
    char filename[64];
    time_t now = time(NULL);
    struct tm tm_now;
#ifdef _WIN32
    localtime_s(&tm_now, &now);
#else
    localtime_r(&now, &tm_now);
#endif
    snprintf(filename, sizeof(filename), "netwatch_snapshot_%04d%02d%02d_%02d%02d%02d.json",
             tm_now.tm_year + 1900, tm_now.tm_mon + 1, tm_now.tm_mday,
             tm_now.tm_hour, tm_now.tm_min, tm_now.tm_sec);

    FILE* f = fopen(filename, "w");
    if (!f) {
        set_status(vs, "Export failed: unable to write snapshot JSON");
        return;
    }

    fprintf(f, "{\"wifi\":{\"connected\":%s,\"ssid\":", snap->wifi_ok ? "true" : "false");
    json_write_escaped(f, snap->wifi.ssid);
    fprintf(f, ",\"rssi_dbm\":%d,\"signal_quality\":%u},", snap->wifi.rssi, snap->wifi.signal_quality);
    fprintf(f, "\"ping\":{\"target\":");
    json_write_escaped(f, snap->ping.target_ip);
    fprintf(f, ",\"reachable\":%s,\"rtt_ms\":%u},",
            snap->ping.success ? "true" : "false", snap->ping.rtt_ms);
    fprintf(f, "\"stats\":{\"scan_us\":%llu,\"total\":%zu,\"trackers\":%zu,\"rss_mb\":%.2f},",
            (unsigned long long)snap->stats.last_scan_us,
            snap->stats.total_connections,
            snap->stats.tracker_count,
            snap->rss_mb);
    fputs("\"connections\":[", f);
    for (size_t i = 0; i < snap->entry_count; i++) {
        const ConnectionEntry* e = &snap->entries[i];
        if (i > 0) fputc(',', f);
        fprintf(f, "{\"pid\":%u,\"process\":", e->pid);
        json_write_escaped(f, e->process_name);
        fputs(",\"proto\":", f);
        json_write_escaped(f, e->proto);
        fputs(",\"state\":", f);
        json_write_escaped(f, e->state);
        fputs(",\"remote_ip\":", f);
        json_write_escaped(f, e->remote_ip);
        fprintf(f, ",\"remote_port\":%u,\"remote_host\":", e->remote_port);
        json_write_escaped(f, e->remote_host);
        fprintf(f, ",\"tracker\":%s}", e->is_suspected_tracker ? "true" : "false");
    }
    fputs("]}\n", f);
    fclose(f);

    char msg[192];
    snprintf(msg, sizeof(msg), "Exported snapshot to %s", filename);
    set_status(vs, msg);
}

const char* tui_sort_col_name(TuiSortCol col) {
    switch (col) {
        case TUI_SORT_PID:     return "PID";
        case TUI_SORT_PROCESS: return "PROCESS";
        case TUI_SORT_REMOTE:  return "REMOTE";
        case TUI_SORT_STATE:   return "STATE";
        default:               return "PID";
    }
}

bool tui_handle_key(
    const AppSnapshot* snap,
    TuiViewState* vs,
    TuiKeyType key_type,
    uint32_t ch
) {
    if (!vs) return false;

    if (vs->pending_action != TUI_ACT_NONE) {
        if (key_type == TUI_KEY_CHAR && (ch == 'y' || ch == 'Y')) {
            if (vs->pending_action == TUI_ACT_CONFIRM_KILL) {
                action_terminate_pid(vs->action_pid, vs);
            } else if (vs->pending_action == TUI_ACT_CONFIRM_BLOCK) {
                action_block_ip(vs->action_target, vs);
            }
        } else {
            set_status(vs, "Action cancelled");
        }
        vs->pending_action = TUI_ACT_NONE;
        return true;
    }

    if (vs->filter_editing) {
        if (key_type == TUI_KEY_ESC || key_type == TUI_KEY_ENTER) {
            vs->filter_editing = false;
            return true;
        }
        if (key_type == TUI_KEY_BACKSPACE) {
            size_t len = strlen(vs->filter_text);
            if (len > 0) {
                vs->filter_text[len - 1] = '\0';
                tui_view_rebuild(snap, vs);
            }
            return true;
        }
        if (key_type == TUI_KEY_CHAR && ch >= 32 && ch < 127) {
            size_t len = strlen(vs->filter_text);
            if (len + 1 < sizeof(vs->filter_text)) {
                vs->filter_text[len] = (char)ch;
                vs->filter_text[len + 1] = '\0';
                tui_view_rebuild(snap, vs);
            }
            return true;
        }
        return true;
    }

    const ConnectionEntry* sel = NULL;
    if (snap && vs->visible_count > 0 && vs->selected_row < vs->visible_count) {
        sel = &snap->entries[vs->visible_indices[vs->selected_row]];
    }

    switch (key_type) {
        case TUI_KEY_UP:
            if (vs->selected_row > 0) vs->selected_row--;
            tui_view_clamp_selection(snap, vs);
            break;
        case TUI_KEY_DOWN:
            if (vs->selected_row + 1 < vs->visible_count) vs->selected_row++;
            tui_view_clamp_selection(snap, vs);
            break;
        case TUI_KEY_PGUP: {
            size_t step = vs->page_rows > 1 ? vs->page_rows / 2 : 8;
            vs->selected_row = (vs->selected_row > step) ? (vs->selected_row - step) : 0;
            tui_view_clamp_selection(snap, vs);
            break;
        }
        case TUI_KEY_PGDN: {
            size_t step = vs->page_rows > 1 ? vs->page_rows / 2 : 8;
            if (vs->visible_count > 0) {
                vs->selected_row += step;
                if (vs->selected_row >= vs->visible_count) vs->selected_row = vs->visible_count - 1;
            }
            tui_view_clamp_selection(snap, vs);
            break;
        }
        case TUI_KEY_HOME:
            vs->selected_row = 0;
            tui_view_clamp_selection(snap, vs);
            break;
        case TUI_KEY_END:
            if (vs->visible_count > 0) vs->selected_row = vs->visible_count - 1;
            tui_view_clamp_selection(snap, vs);
            break;
        case TUI_KEY_ENTER:
        case TUI_KEY_TAB:
            vs->inspector_open = !vs->inspector_open;
            vs->inspector_cached_pid = UINT32_MAX;
            tui_view_clamp_selection(snap, vs);
            break;
        case TUI_KEY_ESC:
            if (vs->filter_text[0]) {
                vs->filter_text[0] = '\0';
                tui_view_rebuild(snap, vs);
            }
            break;
        case TUI_KEY_CHAR:
            if (ch == 'q' || ch == 'Q') return false;
            if (ch == 'j') {
                if (vs->selected_row + 1 < vs->visible_count) vs->selected_row++;
                tui_view_clamp_selection(snap, vs);
            } else if (ch == 'k') {
                if (vs->selected_row > 0) vs->selected_row--;
                tui_view_clamp_selection(snap, vs);
            } else if (ch == '/') {
                vs->filter_editing = true;
            } else if (ch == 't' || ch == 'T') {
                vs->trackers_only = !vs->trackers_only;
                tui_view_rebuild(snap, vs);
            } else if (ch == 'i' || ch == 'I') {
                vs->inspector_open = !vs->inspector_open;
                vs->inspector_cached_pid = UINT32_MAX;
                tui_view_clamp_selection(snap, vs);
            } else if (ch == 's' || ch == 'S') {
                vs->sort_col = (TuiSortCol)((vs->sort_col + 1) % 4);
                tui_view_rebuild(snap, vs);
            } else if (ch == '1' || ch == '2' || ch == '3' || ch == '4') {
                TuiSortCol target_col = (TuiSortCol)(ch - '1');
                if (vs->sort_col == target_col) vs->sort_desc = !vs->sort_desc;
                else { vs->sort_col = target_col; vs->sort_desc = false; }
                tui_view_rebuild(snap, vs);
            } else if (ch == 'r' || ch == 'R') {
                vs->sort_desc = !vs->sort_desc;
                tui_view_rebuild(snap, vs);
            } else if ((ch == 'c' || ch == 'C') && sel) {
                action_copy_selected(sel, vs);
            } else if ((ch == 'x' || ch == 'X') && sel) {
                vs->pending_action = TUI_ACT_CONFIRM_KILL;
                vs->action_pid = sel->pid;
                snprintf(vs->action_target, sizeof(vs->action_target), "%s", sel->process_name);
            } else if ((ch == 'b' || ch == 'B') && sel) {
                vs->pending_action = TUI_ACT_CONFIRM_BLOCK;
                vs->action_pid = sel->pid;
                snprintf(vs->action_target, sizeof(vs->action_target), "%s", sel->remote_ip);
            } else if ((ch == 'e' || ch == 'E') && snap) {
                action_export_json(snap, vs);
            }
            break;
        default:
            break;
    }

    return true;
}

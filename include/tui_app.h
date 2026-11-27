#ifndef TUI_APP_H
#define TUI_APP_H

#include "conn_scanner.h"
#include "ping_probe.h"
#include "wifi_monitor.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define TUI_RING_CAP 120
#define TUI_ALERT_CAP 16

typedef enum {
    TUI_SORT_PID = 0,
    TUI_SORT_PROCESS,
    TUI_SORT_REMOTE,
    TUI_SORT_STATE
} TuiSortCol;

typedef enum {
    TUI_ACT_NONE = 0,
    TUI_ACT_CONFIRM_KILL,
    TUI_ACT_CONFIRM_BLOCK
} TuiPendingAction;

typedef enum {
    TUI_KEY_NONE = 0,
    TUI_KEY_UP,
    TUI_KEY_DOWN,
    TUI_KEY_PGUP,
    TUI_KEY_PGDN,
    TUI_KEY_HOME,
    TUI_KEY_END,
    TUI_KEY_ENTER,
    TUI_KEY_ESC,
    TUI_KEY_BACKSPACE,
    TUI_KEY_TAB,
    TUI_KEY_CHAR
} TuiKeyType;

typedef struct {
    char timestamp[12];
    char message[192];
} TuiAlert;

typedef struct {
    uint64_t seq;
    WifiDetails wifi;
    bool wifi_ok;
    PingResult ping;
    ConnScannerStats stats;
    ConnectionEntry* entries;
    size_t entry_count;
    size_t entry_cap;

    uint32_t rtt_ring[TUI_RING_CAP];
    bool rtt_valid[TUI_RING_CAP];
    int32_t rssi_ring[TUI_RING_CAP];
    size_t ring_count;
    size_t ring_head;

    TuiAlert alerts[TUI_ALERT_CAP];
    size_t alert_count;
    double rss_mb;
} AppSnapshot;

typedef struct {
    char filter_text[64];
    bool filter_editing;
    bool trackers_only;
    TuiSortCol sort_col;
    bool sort_desc;
    size_t selected_row;
    size_t scroll_offset;
    bool inspector_open;
    char inspector_exe_path[260];
    uint32_t inspector_cached_pid;

    TuiPendingAction pending_action;
    uint32_t action_pid;
    char action_target[64];

    char status_banner[192];
    uint64_t status_expire_ms;

    size_t* visible_indices;
    size_t visible_count;
    size_t visible_cap;
    size_t page_rows;
} TuiViewState;

typedef struct TuiEngine TuiEngine;

TuiEngine* tui_engine_create(
    const ConnScannerConfig* cfg,
    const char* ping_target,
    uint32_t interval_ms
);
void tui_engine_destroy(TuiEngine* eng);

void app_snapshot_init(AppSnapshot* s);
void app_snapshot_free(AppSnapshot* s);
void tui_view_state_init(TuiViewState* vs);
void tui_view_state_free(TuiViewState* vs);

// Copies latest background snapshot if seq changed and updates filtered/sorted view indices.
bool tui_engine_sync_view(TuiEngine* eng, AppSnapshot* view_snap, TuiViewState* vs);
void tui_view_rebuild(const AppSnapshot* snap, TuiViewState* vs);
void tui_view_clamp_selection(const AppSnapshot* snap, TuiViewState* vs);

// Returns false if user requested quit ('q' outside filter input).
bool tui_handle_key(
    const AppSnapshot* snap,
    TuiViewState* vs,
    TuiKeyType key_type,
    uint32_t ch
);

void tui_get_process_exe_path(uint32_t pid, char* out_path, size_t out_len);
const char* tui_sort_col_name(TuiSortCol col);

// Platform TUI entry point (implemented by tui_notcurses.c or tui_native.c)
int tui_run(const ConnScannerConfig* cfg, const char* ping_target, uint32_t interval_ms);

#endif // TUI_APP_H

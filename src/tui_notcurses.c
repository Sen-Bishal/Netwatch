#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif

#include "tui_app.h"
#include "pal_thread.h"

#include <notcurses/notcurses.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile sig_atomic_t g_nc_running = 1;

static void nc_sigint(int sig) {
    (void)sig;
    g_nc_running = 0;
}

typedef struct {
    struct ncplane* rssi_plane;
    struct ncplane* rtt_plane;
    struct ncuplot* rssi_plot;
    struct ncuplot* rtt_plot;
    unsigned last_cols;
    unsigned last_rows;
    uint64_t sample_x;
} NcPlots;

static void destroy_plots(NcPlots* p) {
    if (p->rssi_plot) { ncuplot_destroy(p->rssi_plot); p->rssi_plot = NULL; }
    if (p->rtt_plot)  { ncuplot_destroy(p->rtt_plot);  p->rtt_plot = NULL; }
    if (p->rssi_plane) { ncplane_destroy(p->rssi_plane); p->rssi_plane = NULL; }
    if (p->rtt_plane)  { ncplane_destroy(p->rtt_plane);  p->rtt_plane = NULL; }
}

static void create_plots(struct ncplane* stdn, NcPlots* p, unsigned cols, unsigned rows) {
    destroy_plots(p);
    p->last_cols = cols;
    p->last_rows = rows;
    if (cols < 60 || rows < 20) return;

    unsigned plot_w = (cols - 4) / 2;
    if (plot_w < 20) plot_w = 20;

    ncplane_options rssi_nopts = {
        .y = 1,
        .x = 1,
        .rows = 3,
        .cols = plot_w,
        .name = "rssi_plot",
    };
    p->rssi_plane = ncplane_create(stdn, &rssi_nopts);
    if (p->rssi_plane) {
        ncplot_options popts = {
            .minchannels = NCCHANNELS_INITIALIZER(243, 139, 168, 24, 24, 37),
            .maxchannels = NCCHANNELS_INITIALIZER(137, 180, 250, 24, 24, 37),
            .gridtype = NCBLIT_BRAILLE,
            .rangex = (int)plot_w,
            .title = "Wi-Fi Signal (dBm+100)",
            .flags = NCPLOT_OPTION_PRINTSAMPLE | NCPLOT_OPTION_LABELTICKSD,
        };
        p->rssi_plot = ncuplot_create(p->rssi_plane, &popts, 0, 80);
    }

    ncplane_options rtt_nopts = {
        .y = 1,
        .x = (int)(plot_w + 2),
        .rows = 3,
        .cols = plot_w,
        .name = "rtt_plot",
    };
    p->rtt_plane = ncplane_create(stdn, &rtt_nopts);
    if (p->rtt_plane) {
        ncplot_options popts = {
            .minchannels = NCCHANNELS_INITIALIZER(166, 227, 161, 24, 24, 37),
            .maxchannels = NCCHANNELS_INITIALIZER(243, 139, 168, 24, 24, 37),
            .gridtype = NCBLIT_BRAILLE,
            .rangex = (int)plot_w,
            .title = "Ping RTT (ms)",
            .flags = NCPLOT_OPTION_DETECTMAXONLY | NCPLOT_OPTION_PRINTSAMPLE | NCPLOT_OPTION_LABELTICKSD,
        };
        p->rtt_plot = ncuplot_create(p->rtt_plane, &popts, 0, 120);
    }
}

static void push_snapshot_to_plots(NcPlots* p, const AppSnapshot* snap) {
    if (!p->rssi_plot || !p->rtt_plot || snap->ring_count == 0) return;

    size_t newest_idx = (snap->ring_head + snap->ring_count - 1) % TUI_RING_CAP;
    int32_t rssi_val = snap->rssi_ring[newest_idx] + 100;
    if (rssi_val < 0) rssi_val = 0;
    if (rssi_val > 80) rssi_val = 80;

    uint64_t rtt_val = snap->rtt_valid[newest_idx] ? (uint64_t)snap->rtt_ring[newest_idx] : 200ULL;
    p->sample_x++;
    ncuplot_add_sample(p->rssi_plot, p->sample_x, (uint64_t)rssi_val);
    ncuplot_add_sample(p->rtt_plot, p->sample_x, rtt_val);
}

static void render_nc_dashboard(
    struct ncplane* stdn,
    const AppSnapshot* snap,
    TuiViewState* vs,
    unsigned cols,
    unsigned rows,
    int* out_table_top,
    int* out_table_rows
) {
    ncplane_erase(stdn);

    // 1. Header bar (row 0)
    ncplane_set_bg_rgb8(stdn, 30, 30, 46);
    ncplane_set_fg_rgb8(stdn, 137, 180, 250);
    ncplane_printf_yx(stdn, 0, 0, " NETWATCH [NOTCURSES] ");
    ncplane_set_fg_rgb8(stdn, 205, 214, 244);
    ncplane_printf_yx(
        stdn, 0, 23,
        "| Scan: %.2f ms | Conns: %zu | Trackers: %zu | Cache: %zu/%zu (H:%llu) | RSS: %.1f MB | ETW: %s%*s",
        (double)snap->stats.last_scan_us / 1000.0,
        snap->stats.total_connections,
        snap->stats.tracker_count,
        snap->stats.dns_cache.entries,
        snap->stats.dns_cache.capacity,
        (unsigned long long)snap->stats.dns_cache.hits,
        snap->rss_mb,
        snap->stats.dns_etw.active ? "ON" : "PTR",
        (int)cols, ""
    );

    // Rows 1..3 are occupied by the two ncuplot subplanes; row 4 is summary status
    ncplane_set_bg_default(stdn);
    ncplane_set_fg_rgb8(stdn, 137, 180, 250);
    ncplane_printf_yx(
        stdn, 4, 1,
        "Wi-Fi: %-16.16s (%u%% / %d dBm)   Ping(%s): %s (%u ms)",
        snap->wifi_ok ? snap->wifi.ssid : "Disconnected",
        snap->wifi_ok ? snap->wifi.signal_quality : 0,
        snap->wifi_ok ? snap->wifi.rssi : -100,
        snap->ping.target_ip[0] ? snap->ping.target_ip : "1.1.1.1",
        snap->ping.success ? "OK" : "TIMEOUT",
        snap->ping.rtt_ms
    );

    // 2. Filter & Sort bar (row 5)
    ncplane_set_bg_rgb8(stdn, 24, 24, 37);
    ncplane_set_fg_rgb8(stdn, 205, 214, 244);
    ncplane_printf_yx(
        stdn, 5, 0,
        " Filter[/]: %-18.18s | [t] TrackersOnly:%s | [s/1-4] Sort:%s%s | [i] Inspector:%s | %zu/%zu%*s",
        vs->filter_text[0] ? vs->filter_text : (vs->filter_editing ? "_" : "(all)"),
        vs->trackers_only ? "ON " : "OFF",
        tui_sort_col_name(vs->sort_col),
        vs->sort_desc ? "v" : "^",
        vs->inspector_open ? "ON " : "OFF",
        vs->visible_count,
        snap->entry_count,
        (int)cols, ""
    );

    int body_top = 7;
    int footer_block = 5; // 3 alert rows + 1 banner + 1 margin
    int body_rows = (int)rows - body_top - footer_block;
    if (body_rows < 5) body_rows = 5;
    vs->page_rows = (size_t)body_rows;
    *out_table_top = body_top;
    *out_table_rows = body_rows;

    int drawer_w = (vs->inspector_open && cols >= 104) ? 38 : 0;
    int table_w = (int)cols - (drawer_w > 0 ? drawer_w + 3 : 0);

    // 3. Table header (row 6)
    ncplane_set_bg_rgb8(stdn, 49, 50, 68);
    ncplane_set_fg_rgb8(stdn, 245, 224, 220);
    int host_w = table_w > 72 ? (table_w - 70) : 14;
    ncplane_printf_yx(
        stdn, 6, 0,
        " %-18s %-6s %-5s %-11s %-23s %-*s",
        "PROCESS", "PID", "PROTO", "STATE", "REMOTE", host_w, "HOST / TRACKER"
    );
    if (drawer_w > 0) {
        ncplane_set_fg_rgb8(stdn, 137, 180, 250);
        ncplane_printf_yx(stdn, 6, table_w + 1, "| %-*s", drawer_w, "PROCESS & SOCKET INSPECTOR");
    }

    const ConnectionEntry* sel = NULL;
    if (vs->visible_count > 0 && vs->selected_row < vs->visible_count) {
        sel = &snap->entries[vs->visible_indices[vs->selected_row]];
    }

    // 4. Table rows + Inspector drawer
    for (int r = 0; r < body_rows; r++) {
        int y = body_top + r;
        size_t idx = vs->scroll_offset + (size_t)r;
        if (idx < vs->visible_count) {
            const ConnectionEntry* e = &snap->entries[vs->visible_indices[idx]];
            bool is_sel = (idx == vs->selected_row);

            if (is_sel) ncplane_set_bg_rgb8(stdn, 69, 71, 90);
            else ncplane_set_bg_default(stdn);

            if (e->is_suspected_tracker) ncplane_set_fg_rgb8(stdn, 243, 139, 168);
            else if (is_sel) ncplane_set_fg_rgb8(stdn, 255, 255, 255);
            else ncplane_set_fg_rgb8(stdn, 205, 214, 244);

            char remote_buf[64];
            if (strchr(e->remote_ip, ':') != NULL) {
                snprintf(remote_buf, sizeof(remote_buf), "[%s]:%u", e->remote_ip, e->remote_port);
            } else {
                snprintf(remote_buf, sizeof(remote_buf), "%s:%u", e->remote_ip, e->remote_port);
            }

            const char* host_disp = e->remote_host[0]
                ? e->remote_host
                : (strcmp(e->domain_source, "PENDING") == 0 ? "(resolving...)" : "-");
            char host_col[160];
            snprintf(host_col, sizeof(host_col), "%s%s",
                     host_disp, e->is_suspected_tracker ? " [!TRK]" : "");

            ncplane_printf_yx(
                stdn, y, 0,
                " %-18.18s %-6u %-5.5s %-11.11s %-23.23s %-*.*s",
                e->process_name, e->pid, e->proto, e->state, remote_buf,
                host_w, host_w, host_col
            );
        }

        if (drawer_w > 0) {
            ncplane_set_bg_default(stdn);
            ncplane_set_fg_rgb8(stdn, 88, 91, 112);
            ncplane_putstr_yx(stdn, y, table_w + 1, "|");
            char dline[320] = "";
            if (!sel) {
                if (r == 0) snprintf(dline, sizeof(dline), "No connection selected");
            } else {
                switch (r) {
                    case 0: snprintf(dline, sizeof(dline), "Proc : %s (PID %u)", sel->process_name, sel->pid); break;
                    case 1: snprintf(dline, sizeof(dline), "Path : %s", vs->inspector_exe_path); break;
                    case 2: snprintf(dline, sizeof(dline), "Proto: %s  State: %s", sel->proto, sel->state); break;
                    case 3: snprintf(dline, sizeof(dline), "Local: %s:%u", sel->local_ip, sel->local_port); break;
                    case 4: snprintf(dline, sizeof(dline), "Peer : %s:%u", sel->remote_ip, sel->remote_port); break;
                    case 5: snprintf(dline, sizeof(dline), "Host : %s", sel->remote_host[0] ? sel->remote_host : "-"); break;
                    case 6: snprintf(dline, sizeof(dline), "Src  : %s | Flag: %s",
                                     sel->domain_source[0] ? sel->domain_source : "-",
                                     sel->is_suspected_tracker ? "TRACKER!" : "Clean"); break;
                    case 8: snprintf(dline, sizeof(dline), "Actions:"); break;
                    case 9: snprintf(dline, sizeof(dline), " [c] Copy IP/Host"); break;
                    case 10: snprintf(dline, sizeof(dline), " [x] Terminate Process"); break;
                    case 11: snprintf(dline, sizeof(dline), " [b] Block IP Hint"); break;
                    case 12: snprintf(dline, sizeof(dline), " [e] Export JSON Snapshot"); break;
                    default: break;
                }
            }
            if (r == 6 && sel && sel->is_suspected_tracker) ncplane_set_fg_rgb8(stdn, 243, 139, 168);
            else ncplane_set_fg_rgb8(stdn, 186, 194, 222);
            ncplane_printf_yx(stdn, y, table_w + 3, "%-*.*s", drawer_w - 1, drawer_w - 1, dline);
        }
    }

    // 5. Threat Alert Feed
    int alert_y = body_top + body_rows;
    ncplane_set_bg_rgb8(stdn, 24, 24, 37);
    ncplane_set_fg_rgb8(stdn, 243, 139, 168);
    ncplane_printf_yx(stdn, alert_y, 0, " THREAT / TELEMETRY FEED (live tracker detections)%*s", (int)cols, "");

    ncplane_set_bg_default(stdn);
    for (int a = 0; a < 2; a++) {
        if ((size_t)a < snap->alert_count) {
            ncplane_set_fg_rgb8(stdn, 249, 226, 175);
            ncplane_printf_yx(stdn, alert_y + 1 + a, 1, "[%s]", snap->alerts[a].timestamp);
            ncplane_set_fg_rgb8(stdn, 243, 139, 168);
            ncplane_printf_yx(stdn, alert_y + 1 + a, 12, "%.*s", (int)cols - 13, snap->alerts[a].message);
        } else if (a == 0) {
            ncplane_set_fg_rgb8(stdn, 127, 132, 156);
            ncplane_putstr_yx(stdn, alert_y + 1, 1, "(No tracker alerts captured yet)");
        }
    }

    // 6. Status / Confirmation Footer
    int footer_y = alert_y + 3;
    uint64_t now = pal_monotonic_ms();
    if (vs->pending_action == TUI_ACT_CONFIRM_KILL) {
        ncplane_set_bg_rgb8(stdn, 243, 139, 168);
        ncplane_set_fg_rgb8(stdn, 17, 17, 27);
        ncplane_printf_yx(stdn, footer_y, 0,
                          " CONFIRM: Terminate %s (PID %u)? [y] Yes / any key Cancel%*s",
                          vs->action_target, vs->action_pid, (int)cols, "");
    } else if (vs->pending_action == TUI_ACT_CONFIRM_BLOCK) {
        ncplane_set_bg_rgb8(stdn, 243, 139, 168);
        ncplane_set_fg_rgb8(stdn, 17, 17, 27);
        ncplane_printf_yx(stdn, footer_y, 0,
                          " CONFIRM: Block IP %s? [y] Yes / any key Cancel%*s",
                          vs->action_target, (int)cols, "");
    } else if (vs->status_banner[0] && now < vs->status_expire_ms) {
        ncplane_set_bg_rgb8(stdn, 166, 227, 161);
        ncplane_set_fg_rgb8(stdn, 17, 17, 27);
        ncplane_printf_yx(stdn, footer_y, 0, " %s%*s", vs->status_banner, (int)cols, "");
    } else {
        ncplane_set_bg_default(stdn);
        ncplane_set_fg_rgb8(stdn, 147, 153, 178);
        ncplane_putstr_yx(stdn, footer_y, 1,
                          "[Up/Dn/Click] Select  [/] Filter  [t] Trackers  [s] Sort  [i] Inspector  [c] Copy  [x] Kill  [e] Export  [q] Quit");
    }
    ncplane_set_bg_default(stdn);
    ncplane_set_fg_default(stdn);
}

int tui_run(const ConnScannerConfig* cfg, const char* ping_target, uint32_t interval_ms) {
    signal(SIGINT, nc_sigint);

    notcurses_options ncopts = {
        .flags = NCOPTION_SUPPRESS_BANNERS,
    };
    struct notcurses* nc = notcurses_core_init(&ncopts, NULL);
    if (!nc) {
        fprintf(stderr, "notcurses_core_init failed\n");
        return 1;
    }
    notcurses_mice_enable(nc, NCMICE_ALL_EVENTS);

    TuiEngine* eng = tui_engine_create(cfg, ping_target, interval_ms);
    if (!eng) {
        notcurses_stop(nc);
        return 1;
    }

    AppSnapshot view_snap;
    app_snapshot_init(&view_snap);
    TuiViewState vs;
    tui_view_state_init(&vs);

    unsigned cols = 0;
    unsigned rows = 0;
    struct ncplane* stdn = notcurses_stddim_yx(nc, &rows, &cols);
    NcPlots plots = {0};
    create_plots(stdn, &plots, cols, rows);

    int table_top = 7;
    int table_rows = 12;
    bool dirty = true;

    while (g_nc_running) {
        uint64_t frame_start = pal_monotonic_ms();

        if (tui_engine_sync_view(eng, &view_snap, &vs)) {
            push_snapshot_to_plots(&plots, &view_snap);
            dirty = true;
        }

        ncinput ni;
        uint32_t key = 0;
        while ((key = notcurses_get_nblock(nc, &ni)) != 0) {
            if (key == (uint32_t)-1) break;
            if (key == NCKEY_RESIZE) {
                stdn = notcurses_stddim_yx(nc, &rows, &cols);
                create_plots(stdn, &plots, cols, rows);
                dirty = true;
                continue;
            }
            if (key == NCKEY_BUTTON1) {
                if (ni.y >= table_top && ni.y < table_top + table_rows) {
                    size_t row_idx = vs.scroll_offset + (size_t)(ni.y - table_top);
                    if (row_idx < vs.visible_count) {
                        vs.selected_row = row_idx;
                        tui_view_clamp_selection(&view_snap, &vs);
                        dirty = true;
                    }
                }
                continue;
            }
            if (key == NCKEY_SCROLL_UP) {
                if (!tui_handle_key(&view_snap, &vs, TUI_KEY_UP, 0)) g_nc_running = 0;
                dirty = true;
                continue;
            }
            if (key == NCKEY_SCROLL_DOWN) {
                if (!tui_handle_key(&view_snap, &vs, TUI_KEY_DOWN, 0)) g_nc_running = 0;
                dirty = true;
                continue;
            }

            TuiKeyType kt = TUI_KEY_NONE;
            uint32_t ch = ni.id;
            switch (key) {
                case NCKEY_UP:        kt = TUI_KEY_UP; break;
                case NCKEY_DOWN:      kt = TUI_KEY_DOWN; break;
                case NCKEY_PGUP:      kt = TUI_KEY_PGUP; break;
                case NCKEY_PGDOWN:    kt = TUI_KEY_PGDN; break;
                case NCKEY_HOME:      kt = TUI_KEY_HOME; break;
                case NCKEY_END:       kt = TUI_KEY_END; break;
                case NCKEY_ENTER:     kt = TUI_KEY_ENTER; break;
                case NCKEY_ESC:       kt = TUI_KEY_ESC; break;
                case NCKEY_BACKSPACE: kt = TUI_KEY_BACKSPACE; break;
                case NCKEY_TAB:       kt = TUI_KEY_TAB; break;
                default:
                    if (key >= 32 && key < 127) {
                        kt = TUI_KEY_CHAR;
                        ch = key;
                    }
                    break;
            }
            if (kt != TUI_KEY_NONE) {
                if (!tui_handle_key(&view_snap, &vs, kt, ch)) {
                    g_nc_running = 0;
                    break;
                }
                dirty = true;
            }
        }

        if (vs.status_banner[0] && pal_monotonic_ms() >= vs.status_expire_ms) {
            vs.status_banner[0] = '\0';
            dirty = true;
        }

        if (dirty && g_nc_running) {
            stdn = notcurses_stddim_yx(nc, &rows, &cols);
            render_nc_dashboard(stdn, &view_snap, &vs, cols, rows, &table_top, &table_rows);
            notcurses_render(nc);
            dirty = false;
        }

        uint64_t elapsed = pal_monotonic_ms() - frame_start;
        if (elapsed < 16) {
            pal_sleep_ms((uint32_t)(16 - elapsed));
        }
    }

    destroy_plots(&plots);
    tui_view_state_free(&vs);
    app_snapshot_free(&view_snap);
    tui_engine_destroy(eng);
    notcurses_stop(nc);
    return 0;
}

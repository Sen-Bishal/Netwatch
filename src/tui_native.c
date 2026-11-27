#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "tui_app.h"
#include "pal_thread.h"

#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#else
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>
#include <poll.h>
#endif

static volatile sig_atomic_t g_tui_running = 1;

static void tui_sigint(int sig) {
    (void)sig;
    g_tui_running = 0;
}

typedef struct {
    char* data;
    size_t len;
    size_t cap;
} FrameBuf;

static void fb_append_n(FrameBuf* fb, const char* s, size_t n) {
    if (fb->len + n + 1 > fb->cap) {
        size_t new_cap = fb->cap ? fb->cap * 2 : 16384;
        while (new_cap < fb->len + n + 1) new_cap *= 2;
        char* p = realloc(fb->data, new_cap);
        if (!p) return;
        fb->data = p;
        fb->cap = new_cap;
    }
    memcpy(fb->data + fb->len, s, n);
    fb->len += n;
    fb->data[fb->len] = '\0';
}

static void fb_append(FrameBuf* fb, const char* s) {
    if (s) fb_append_n(fb, s, strlen(s));
}

static void fb_printf(FrameBuf* fb, const char* fmt, ...) {
    char tmp[1024];
    va_list args;
    va_start(args, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, args);
    va_end(args);
    if (n > 0) {
        size_t copy_len = (size_t)n < sizeof(tmp) ? (size_t)n : (sizeof(tmp) - 1);
        fb_append_n(fb, tmp, copy_len);
    }
}

#ifdef _WIN32
static DWORD g_orig_out_mode = 0;
static DWORD g_orig_in_mode = 0;

static void platform_term_enter(void) {
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    if (hOut != INVALID_HANDLE_VALUE) {
        GetConsoleMode(hOut, &g_orig_out_mode);
        SetConsoleMode(hOut, g_orig_out_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    }
    if (hIn != INVALID_HANDLE_VALUE) {
        GetConsoleMode(hIn, &g_orig_in_mode);
        DWORD new_in = (g_orig_in_mode | ENABLE_WINDOW_INPUT | ENABLE_MOUSE_INPUT | ENABLE_EXTENDED_FLAGS)
                     & ~(DWORD)(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_QUICK_EDIT_MODE);
        SetConsoleMode(hIn, new_in);
    }
    SetConsoleOutputCP(CP_UTF8);
    printf("\x1b[?1049h\x1b[?25l");
    fflush(stdout);
}

static void platform_term_leave(void) {
    printf("\x1b[0m\x1b[?25h\x1b[?1049l");
    fflush(stdout);
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    if (hOut != INVALID_HANDLE_VALUE && g_orig_out_mode) SetConsoleMode(hOut, g_orig_out_mode);
    if (hIn != INVALID_HANDLE_VALUE && g_orig_in_mode) SetConsoleMode(hIn, g_orig_in_mode);
}

static void platform_term_size(int* cols, int* rows) {
    CONSOLE_SCREEN_BUFFER_INFO csbi;
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut != INVALID_HANDLE_VALUE && GetConsoleScreenBufferInfo(hOut, &csbi)) {
        *cols = csbi.srWindow.Right - csbi.srWindow.Left + 1;
        *rows = csbi.srWindow.Bottom - csbi.srWindow.Top + 1;
    } else {
        *cols = 120;
        *rows = 36;
    }
}

static bool platform_poll_input(
    const AppSnapshot* snap,
    TuiViewState* vs,
    int table_top_row,
    int table_rows,
    bool* out_dirty
) {
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    if (hIn == INVALID_HANDLE_VALUE) return true;

    DWORD avail = 0;
    while (GetNumberOfConsoleInputEvents(hIn, &avail) && avail > 0) {
        INPUT_RECORD rec;
        DWORD read = 0;
        if (!ReadConsoleInputW(hIn, &rec, 1, &read) || read == 0) break;

        if (rec.EventType == WINDOW_BUFFER_SIZE_EVENT) {
            *out_dirty = true;
            continue;
        }
        if (rec.EventType == MOUSE_EVENT) {
            MOUSE_EVENT_RECORD m = rec.Event.MouseEvent;
            if (m.dwEventFlags == MOUSE_WHEELED) {
                SHORT delta = (SHORT)HIWORD(m.dwButtonState);
                if (!tui_handle_key(snap, vs, delta > 0 ? TUI_KEY_UP : TUI_KEY_DOWN, 0)) {
                    return false;
                }
                *out_dirty = true;
            } else if (m.dwEventFlags == 0 && (m.dwButtonState & FROM_LEFT_1ST_BUTTON_PRESSED)) {
                int y = m.dwMousePosition.Y;
                if (y >= table_top_row && y < table_top_row + table_rows) {
                    size_t row_idx = vs->scroll_offset + (size_t)(y - table_top_row);
                    if (row_idx < vs->visible_count) {
                        vs->selected_row = row_idx;
                        tui_view_clamp_selection(snap, vs);
                        *out_dirty = true;
                    }
                }
            }
            continue;
        }
        if (rec.EventType == KEY_EVENT && rec.Event.KeyEvent.bKeyDown) {
            KEY_EVENT_RECORD k = rec.Event.KeyEvent;
            TuiKeyType kt = TUI_KEY_NONE;
            uint32_t ch = (uint32_t)k.uChar.UnicodeChar;

            switch (k.wVirtualKeyCode) {
                case VK_UP:     kt = TUI_KEY_UP; break;
                case VK_DOWN:   kt = TUI_KEY_DOWN; break;
                case VK_PRIOR:  kt = TUI_KEY_PGUP; break;
                case VK_NEXT:   kt = TUI_KEY_PGDN; break;
                case VK_HOME:   kt = TUI_KEY_HOME; break;
                case VK_END:    kt = TUI_KEY_END; break;
                case VK_RETURN: kt = TUI_KEY_ENTER; break;
                case VK_ESCAPE: kt = TUI_KEY_ESC; break;
                case VK_BACK:   kt = TUI_KEY_BACKSPACE; break;
                case VK_TAB:    kt = TUI_KEY_TAB; break;
                default:
                    if (ch >= 32 && ch < 127) kt = TUI_KEY_CHAR;
                    break;
            }
            if (kt != TUI_KEY_NONE) {
                if (!tui_handle_key(snap, vs, kt, ch)) return false;
                *out_dirty = true;
            }
        }
    }
    return true;
}
#else
static struct termios g_orig_termios;
static bool g_termios_saved = false;

static void platform_term_enter(void) {
    if (tcgetattr(STDIN_FILENO, &g_orig_termios) == 0) {
        g_termios_saved = true;
        struct termios raw = g_orig_termios;
        raw.c_lflag &= (tcflag_t)~(ECHO | ICANON);
        raw.c_cc[VMIN] = 0;
        raw.c_cc[VTIME] = 0;
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw);
    }
    printf("\x1b[?1049h\x1b[?25l");
    fflush(stdout);
}

static void platform_term_leave(void) {
    printf("\x1b[0m\x1b[?25h\x1b[?1049l");
    fflush(stdout);
    if (g_termios_saved) {
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &g_orig_termios);
    }
}

static void platform_term_size(int* cols, int* rows) {
    struct winsize ws;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0 && ws.ws_row > 0) {
        *cols = ws.ws_col;
        *rows = ws.ws_row;
    } else {
        *cols = 120;
        *rows = 36;
    }
}

static bool platform_poll_input(
    const AppSnapshot* snap,
    TuiViewState* vs,
    int table_top_row,
    int table_rows,
    bool* out_dirty
) {
    (void)table_top_row;
    (void)table_rows;
    struct pollfd pfd = { .fd = STDIN_FILENO, .events = POLLIN };
    while (poll(&pfd, 1, 0) > 0 && (pfd.revents & POLLIN)) {
        unsigned char b[8] = {0};
        ssize_t n = read(STDIN_FILENO, b, 1);
        if (n <= 0) break;

        TuiKeyType kt = TUI_KEY_NONE;
        uint32_t ch = b[0];
        if (b[0] == 27) {
            if (poll(&pfd, 1, 5) > 0 && read(STDIN_FILENO, b + 1, 2) == 2 && b[1] == '[') {
                if (b[2] == 'A') kt = TUI_KEY_UP;
                else if (b[2] == 'B') kt = TUI_KEY_DOWN;
                else if (b[2] == 'H') kt = TUI_KEY_HOME;
                else if (b[2] == 'F') kt = TUI_KEY_END;
                else if (b[2] == '5') { unsigned char d; if (read(STDIN_FILENO, &d, 1) > 0) kt = TUI_KEY_PGUP; }
                else if (b[2] == '6') { unsigned char d; if (read(STDIN_FILENO, &d, 1) > 0) kt = TUI_KEY_PGDN; }
            } else {
                kt = TUI_KEY_ESC;
            }
        } else if (b[0] == '\r' || b[0] == '\n') kt = TUI_KEY_ENTER;
        else if (b[0] == 127 || b[0] == 8) kt = TUI_KEY_BACKSPACE;
        else if (b[0] == '\t') kt = TUI_KEY_TAB;
        else if (b[0] >= 32 && b[0] < 127) kt = TUI_KEY_CHAR;

        if (kt != TUI_KEY_NONE) {
            if (!tui_handle_key(snap, vs, kt, ch)) return false;
            *out_dirty = true;
        }
    }
    return true;
}
#endif

static const char* SPARK_GLYPHS[8] = {
    "\xE2\x96\x81", "\xE2\x96\x82", "\xE2\x96\x83", "\xE2\x96\x84",
    "\xE2\x96\x85", "\xE2\x96\x86", "\xE2\x96\x87", "\xE2\x96\x88"
};

static void render_rtt_sparkline(FrameBuf* fb, const AppSnapshot* snap, int width) {
    if (width <= 0) return;
    size_t count = snap->ring_count;
    size_t show = count < (size_t)width ? count : (size_t)width;
    size_t start_offset = count - show;

    uint32_t max_rtt = 50;
    for (size_t i = 0; i < show; i++) {
        size_t idx = (snap->ring_head + start_offset + i) % TUI_RING_CAP;
        if (snap->rtt_valid[idx] && snap->rtt_ring[idx] > max_rtt) {
            max_rtt = snap->rtt_ring[idx];
        }
    }

    for (size_t pad = show; pad < (size_t)width; pad++) {
        fb_append(fb, "\x1b[38;2;70;75;90m\xC2\xB7");
    }
    for (size_t i = 0; i < show; i++) {
        size_t idx = (snap->ring_head + start_offset + i) % TUI_RING_CAP;
        if (!snap->rtt_valid[idx]) {
            fb_append(fb, "\x1b[38;2;243;139;168m!");
            continue;
        }
        uint32_t v = snap->rtt_ring[idx];
        int level = (int)((v * 7ULL) / (max_rtt > 0 ? max_rtt : 1));
        if (level < 0) level = 0;
        if (level > 7) level = 7;
        if (v >= 100) fb_append(fb, "\x1b[38;2;243;139;168m");
        else if (v >= 45) fb_append(fb, "\x1b[38;2;249;226;175m");
        else fb_append(fb, "\x1b[38;2;166;227;161m");
        fb_append(fb, SPARK_GLYPHS[level]);
    }
    fb_append(fb, "\x1b[0m");
}

static void render_rssi_sparkline(FrameBuf* fb, const AppSnapshot* snap, int width) {
    if (width <= 0) return;
    size_t count = snap->ring_count;
    size_t show = count < (size_t)width ? count : (size_t)width;
    size_t start_offset = count - show;

    for (size_t pad = show; pad < (size_t)width; pad++) {
        fb_append(fb, "\x1b[38;2;70;75;90m\xC2\xB7");
    }
    for (size_t i = 0; i < show; i++) {
        size_t idx = (snap->ring_head + start_offset + i) % TUI_RING_CAP;
        int32_t rssi = snap->rssi_ring[idx];
        if (rssi < -95) rssi = -95;
        if (rssi > -35) rssi = -35;
        int level = ((rssi + 95) * 7) / 60;
        if (level < 0) level = 0;
        if (level > 7) level = 7;
        if (rssi <= -78) fb_append(fb, "\x1b[38;2;243;139;168m");
        else if (rssi <= -65) fb_append(fb, "\x1b[38;2;249;226;175m");
        else fb_append(fb, "\x1b[38;2;137;180;250m");
        fb_append(fb, SPARK_GLYPHS[level]);
    }
    fb_append(fb, "\x1b[0m");
}

static void render_frame(
    FrameBuf* fb,
    const AppSnapshot* snap,
    TuiViewState* vs,
    int cols,
    int rows,
    int* out_table_top,
    int* out_table_rows
) {
    fb->len = 0;
    if (cols < 72) cols = 72;
    if (rows < 20) rows = 20;

    fb_append(fb, "\x1b[H");

    // 1. Header Bar
    fb_printf(fb, "\x1b[48;2;30;30;46m\x1b[38;2;137;180;250m\x1b[1m NETWATCH TELEMETRY \x1b[0m");
    fb_printf(
        fb,
        "\x1b[48;2;30;30;46m\x1b[38;2;205;214;244m | Scan: %.2f ms | Conns: %zu | "
        "\x1b[38;2;%sTrackers: %zu\x1b[38;2;205;214;244m | Cache: %zu/%zu (H:%llu) | RSS: %.1f MB | ETW: %s\x1b[K\x1b[0m\n",
        (double)snap->stats.last_scan_us / 1000.0,
        snap->stats.total_connections,
        snap->stats.tracker_count > 0 ? "243;139;168m" : "166;227;161m",
        snap->stats.tracker_count,
        snap->stats.dns_cache.entries,
        snap->stats.dns_cache.capacity,
        (unsigned long long)snap->stats.dns_cache.hits,
        snap->rss_mb,
        snap->stats.dns_etw.active ? "ON" : "PTR"
    );

    // 2. Telemetry Sparklines Row (Wi-Fi + Ping RTT)
    int spark_w = (cols - 56) / 2;
    if (spark_w < 12) spark_w = 12;
    if (spark_w > 48) spark_w = 48;

    fb_printf(
        fb,
        "\x1b[38;2;137;180;250mWi-Fi:\x1b[0m %-16.16s (%3u%% %4d dBm) ",
        snap->wifi_ok ? snap->wifi.ssid : "Disconnected",
        snap->wifi_ok ? snap->wifi.signal_quality : 0,
        snap->wifi_ok ? snap->wifi.rssi : -100
    );
    render_rssi_sparkline(fb, snap, spark_w);

    if (snap->ping.success) {
        fb_printf(fb, "  \x1b[38;2;166;227;161mPing(%s):\x1b[0m %3u ms ",
                  snap->ping.target_ip[0] ? snap->ping.target_ip : "1.1.1.1",
                  snap->ping.rtt_ms);
    } else {
        fb_printf(fb, "  \x1b[38;2;243;139;168mPing(%s):\x1b[0m TMO    ",
                  snap->ping.target_ip[0] ? snap->ping.target_ip : "1.1.1.1");
    }
    render_rtt_sparkline(fb, snap, spark_w);
    fb_append(fb, "\x1b[K\n");

    // 3. Search / Filter & Sort Control Bar
    fb_printf(
        fb,
        "\x1b[48;2;24;24;37m Filter[/]: %s%-18.18s\x1b[48;2;24;24;37m | "
        "[t] TrackersOnly:%s | [s/1-4] Sort:%s%s | [i] Inspector:%s | Showing %zu/%zu\x1b[K\x1b[0m\n",
        vs->filter_editing ? "\x1b[38;2;249;226;175m> " : "\x1b[38;2;205;214;244m",
        vs->filter_text[0] ? vs->filter_text : (vs->filter_editing ? "_" : "(all)"),
        vs->trackers_only ? "\x1b[38;2;243;139;168mON \x1b[38;2;205;214;244m" : "OFF",
        tui_sort_col_name(vs->sort_col),
        vs->sort_desc ? "v" : "^",
        vs->inspector_open ? "ON" : "OFF",
        vs->visible_count,
        snap->entry_count
    );

    // Layout calculation
    int alert_rows = 3;
    int footer_rows = 2;
    int table_header_rows = 1;
    int body_rows = rows - (3 + table_header_rows + alert_rows + footer_rows);
    if (body_rows < 5) body_rows = 5;
    vs->page_rows = (size_t)body_rows;
    *out_table_top = 4; // 0-based line index of first connection row
    *out_table_rows = body_rows;

    int drawer_w = (vs->inspector_open && cols >= 104) ? 38 : 0;
    int table_w = cols - (drawer_w > 0 ? drawer_w + 3 : 0);

    // 4. Table Header
    fb_printf(
        fb,
        "\x1b[48;2;49;50;68m\x1b[38;2;245;224;220m %-18s %-6s %-5s %-11s %-23s %-*s",
        "PROCESS", "PID", "PROTO", "STATE", "REMOTE",
        table_w > 72 ? (table_w - 70) : 14, "HOST / TRACKER"
    );
    if (drawer_w > 0) {
        fb_printf(fb, "\x1b[0m \x1b[38;2;88;91;112m|\x1b[48;2;49;50;68m\x1b[38;2;137;180;250m %-*s",
                  drawer_w, "PROCESS & SOCKET INSPECTOR");
    }
    fb_append(fb, "\x1b[K\x1b[0m\n");

    const ConnectionEntry* sel = NULL;
    if (vs->visible_count > 0 && vs->selected_row < vs->visible_count) {
        sel = &snap->entries[vs->visible_indices[vs->selected_row]];
    }

    // 5. Table Body + Side Inspector Drawer
    for (int r = 0; r < body_rows; r++) {
        size_t idx = vs->scroll_offset + (size_t)r;
        if (idx < vs->visible_count) {
            const ConnectionEntry* e = &snap->entries[vs->visible_indices[idx]];
            bool is_sel = (idx == vs->selected_row);

            char remote_buf[64];
            if (strchr(e->remote_ip, ':') != NULL) {
                snprintf(remote_buf, sizeof(remote_buf), "[%s]:%u", e->remote_ip, e->remote_port);
            } else {
                snprintf(remote_buf, sizeof(remote_buf), "%s:%u", e->remote_ip, e->remote_port);
            }

            const char* host_disp = e->remote_host[0]
                ? e->remote_host
                : (strcmp(e->domain_source, "PENDING") == 0 ? "(resolving...)" : "-");

            if (is_sel) {
                fb_append(fb, "\x1b[48;2;69;71;90m");
            }
            if (e->is_suspected_tracker) {
                fb_append(fb, "\x1b[38;2;243;139;168m");
            } else if (is_sel) {
                fb_append(fb, "\x1b[38;2;255;255;255m");
            } else {
                fb_append(fb, "\x1b[38;2;205;214;244m");
            }

            int host_w = table_w > 72 ? (table_w - 70) : 14;
            char host_col[160];
            snprintf(host_col, sizeof(host_col), "%s%s",
                     host_disp, e->is_suspected_tracker ? " [!TRK]" : "");

            fb_printf(
                fb,
                " %-18.18s %-6u %-5.5s %-11.11s %-23.23s %-*.*s\x1b[0m",
                e->process_name, e->pid, e->proto, e->state, remote_buf,
                host_w, host_w, host_col
            );
        } else {
            fb_printf(fb, "%*s", table_w, "");
        }

        if (drawer_w > 0) {
            fb_append(fb, " \x1b[38;2;88;91;112m|\x1b[0m ");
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
                    case 11: snprintf(dline, sizeof(dline), " [b] Block IP in Firewall"); break;
                    case 12: snprintf(dline, sizeof(dline), " [e] Export JSON Snapshot"); break;
                    default: break;
                }
            }
            if (r == 6 && sel && sel->is_suspected_tracker) {
                fb_printf(fb, "\x1b[38;2;243;139;168m%-*.*s\x1b[0m", drawer_w - 1, drawer_w - 1, dline);
            } else {
                fb_printf(fb, "\x1b[38;2;186;194;222m%-*.*s\x1b[0m", drawer_w - 1, drawer_w - 1, dline);
            }
        }
        fb_append(fb, "\x1b[K\n");
    }

    // 6. Threat / Telemetry Alert Feed
    fb_printf(fb, "\x1b[48;2;24;24;37m\x1b[38;2;243;139;168m THREAT / TELEMETRY FEED \x1b[38;2;147;153;178m(live tracker detections)\x1b[K\x1b[0m\n");
    for (int a = 0; a < 2; a++) {
        if ((size_t)a < snap->alert_count) {
            fb_printf(fb, "\x1b[38;2;249;226;175m [%s] \x1b[38;2;243;139;168m%.*s\x1b[K\x1b[0m\n",
                      snap->alerts[a].timestamp, cols - 14, snap->alerts[a].message);
        } else if (a == 0) {
            fb_append(fb, "\x1b[38;2;127;132;156m (No tracker alerts captured yet)\x1b[K\x1b[0m\n");
        } else {
            fb_append(fb, "\x1b[K\n");
        }
    }

    // 7. Confirmation / Status Banner + Keymap Footer
    uint64_t now = pal_monotonic_ms();
    if (vs->pending_action == TUI_ACT_CONFIRM_KILL) {
        fb_printf(fb, "\x1b[48;2;243;139;168m\x1b[38;2;17;17;27m CONFIRM: Terminate %s (PID %u)? Press [y] to confirm, any other key to cancel \x1b[K\x1b[0m\n",
                  vs->action_target, vs->action_pid);
    } else if (vs->pending_action == TUI_ACT_CONFIRM_BLOCK) {
        fb_printf(fb, "\x1b[48;2;243;139;168m\x1b[38;2;17;17;27m CONFIRM: Block IP %s in firewall? Press [y] to confirm, any other key to cancel \x1b[K\x1b[0m\n",
                  vs->action_target);
    } else if (vs->status_banner[0] && now < vs->status_expire_ms) {
        fb_printf(fb, "\x1b[48;2;166;227;161m\x1b[38;2;17;17;27m %s \x1b[K\x1b[0m\n", vs->status_banner);
    } else {
        fb_append(fb, "\x1b[38;2;147;153;178m [Up/Dn/Click] Select  [/] Filter  [t] Trackers  [s] Sort  [i] Inspector  [c] Copy  [x] Kill  [b] Block  [e] Export  [q] Quit\x1b[K\x1b[0m\n");
    }
}

int tui_run(const ConnScannerConfig* cfg, const char* ping_target, uint32_t interval_ms) {
    signal(SIGINT, tui_sigint);
    platform_term_enter();

    TuiEngine* eng = tui_engine_create(cfg, ping_target, interval_ms);
    if (!eng) {
        platform_term_leave();
        fprintf(stderr, "Failed to start netwatch TUI engine\n");
        return 1;
    }

    AppSnapshot view_snap;
    app_snapshot_init(&view_snap);
    TuiViewState vs;
    tui_view_state_init(&vs);

    FrameBuf fb = {0};
    int last_cols = 0;
    int last_rows = 0;
    int table_top = 4;
    int table_rows = 16;
    bool dirty = true;

    while (g_tui_running) {
        uint64_t frame_start = pal_monotonic_ms();

        int cols = 120;
        int rows = 36;
        platform_term_size(&cols, &rows);
        if (cols != last_cols || rows != last_rows) {
            last_cols = cols;
            last_rows = rows;
            dirty = true;
        }

        if (tui_engine_sync_view(eng, &view_snap, &vs)) {
            dirty = true;
        }

        if (!platform_poll_input(&view_snap, &vs, table_top, table_rows, &dirty)) {
            break;
        }

        if (vs.status_banner[0] && pal_monotonic_ms() >= vs.status_expire_ms) {
            vs.status_banner[0] = '\0';
            dirty = true;
        }

        if (dirty) {
            render_frame(&fb, &view_snap, &vs, cols, rows, &table_top, &table_rows);
            if (fb.data && fb.len > 0) {
                fwrite(fb.data, 1, fb.len, stdout);
                fflush(stdout);
            }
            dirty = false;
        }

        // ~60 FPS frame budget (16 ms)
        uint64_t frame_elapsed = pal_monotonic_ms() - frame_start;
        if (frame_elapsed < 16) {
            pal_sleep_ms((uint32_t)(16 - frame_elapsed));
        }
    }

    free(fb.data);
    tui_view_state_free(&vs);
    app_snapshot_free(&view_snap);
    tui_engine_destroy(eng);
    platform_term_leave();
    return 0;
}

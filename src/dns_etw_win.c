#include "dns_etw.h"
#include "pal_thread.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <tdh.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// {1C95126E-7EEA-49A9-A3FE-A378B03DDB4D} - Microsoft-Windows-DNS-Client
static const GUID DNS_CLIENT_PROVIDER_GUID = {
    0x1C95126E, 0x7EEA, 0x49A9,
    { 0xA3, 0xFE, 0xA3, 0x78, 0xB0, 0x3D, 0xDB, 0x4D }
};

static const WCHAR* ETW_SESSION_NAME = L"NetWatchDnsTrace";

struct DnsEtw {
    DnsCache* cache;
    TRACEHANDLE session_handle;
    TRACEHANDLE trace_handle;
    PalThread thread;
    bool thread_started;
    bool active;
    PalMutex lock;
    uint64_t events_captured;
    uint64_t mappings_added;
    char status_msg[96];
};

static bool extract_wide_prop(
    PEVENT_RECORD rec,
    PTRACE_EVENT_INFO info,
    const WCHAR* prop_name,
    char* out_utf8,
    size_t out_len
) {
    (void)info;
    PROPERTY_DATA_DESCRIPTOR desc;
    memset(&desc, 0, sizeof(desc));
    desc.PropertyName = (ULONGLONG)(uintptr_t)prop_name;
    desc.ArrayIndex = ULONG_MAX;

    DWORD prop_size = 0;
    ULONG status = TdhGetPropertySize(rec, 0, NULL, 1, &desc, &prop_size);
    if (status != ERROR_SUCCESS || prop_size == 0 || prop_size > 4096) {
        return false;
    }

    WCHAR wbuf[2048];
    if (prop_size >= sizeof(wbuf)) {
        prop_size = sizeof(wbuf) - sizeof(WCHAR);
    }
    memset(wbuf, 0, sizeof(wbuf));

    status = TdhGetProperty(rec, 0, NULL, 1, &desc, prop_size, (PBYTE)wbuf);
    if (status != ERROR_SUCCESS) {
        return false;
    }
    wbuf[(sizeof(wbuf) / sizeof(WCHAR)) - 1] = L'\0';

    int n = WideCharToMultiByte(CP_UTF8, 0, wbuf, -1, out_utf8, (int)out_len, NULL, NULL);
    if (n <= 0) {
        out_utf8[0] = '\0';
        return false;
    }
    return out_utf8[0] != '\0';
}

static bool is_valid_ip_literal(const char* tok) {
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, tok, &a4) == 1) return true;
    if (inet_pton(AF_INET6, tok, &a6) == 1) return true;
    return false;
}

static void process_query_results(DnsEtw* etw, const char* query_name, char* results) {
    char* ctx = NULL;
    char* tok = strtok_s(results, "; \t\r\n", &ctx);
    while (tok) {
        if (is_valid_ip_literal(tok)) {
            dns_cache_put(etw->cache, tok, query_name, DNS_STATUS_RESOLVED, DNS_SOURCE_ETW);
            pal_mutex_lock(&etw->lock);
            etw->mappings_added++;
            pal_mutex_unlock(&etw->lock);
        }
        tok = strtok_s(NULL, "; \t\r\n", &ctx);
    }
}

static VOID WINAPI etw_event_callback(PEVENT_RECORD rec) {
    if (!rec || !rec->UserContext) return;
    DnsEtw* etw = (DnsEtw*)rec->UserContext;

    USHORT id = rec->EventHeader.EventDescriptor.Id;
    // 3008: DNS query completed; 3020: DNS response received
    if (id != 3008 && id != 3020) return;

    DWORD info_size = 0;
    ULONG status = TdhGetEventInformation(rec, 0, NULL, NULL, &info_size);
    if (status != ERROR_INSUFFICIENT_BUFFER || info_size == 0) return;

    PTRACE_EVENT_INFO info = malloc(info_size);
    if (!info) return;

    if (TdhGetEventInformation(rec, 0, NULL, info, &info_size) == ERROR_SUCCESS) {
        char query_name[128] = {0};
        char query_results[1024] = {0};
        if (extract_wide_prop(rec, info, L"QueryName", query_name, sizeof(query_name)) &&
            extract_wide_prop(rec, info, L"QueryResults", query_results, sizeof(query_results))) {
            pal_mutex_lock(&etw->lock);
            etw->events_captured++;
            pal_mutex_unlock(&etw->lock);
            process_query_results(etw, query_name, query_results);
        }
    }

    free(info);
}

static void* etw_thread_main(void* arg) {
    DnsEtw* etw = (DnsEtw*)arg;
    ProcessTrace(&etw->trace_handle, 1, NULL, NULL);
    return NULL;
}

static PEVENT_TRACE_PROPERTIES alloc_trace_props(void) {
    size_t name_bytes = (wcslen(ETW_SESSION_NAME) + 1) * sizeof(WCHAR);
    size_t total = sizeof(EVENT_TRACE_PROPERTIES) + name_bytes;
    PEVENT_TRACE_PROPERTIES props = calloc(1, total);
    if (!props) return NULL;

    props->Wnode.BufferSize = (ULONG)total;
    props->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props->Wnode.ClientContext = 1; // QPC clock
    props->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    return props;
}

DnsEtw* dns_etw_create(DnsCache* cache) {
    DnsEtw* etw = calloc(1, sizeof(DnsEtw));
    if (!etw) return NULL;
    etw->cache = cache;
    etw->trace_handle = INVALID_PROCESSTRACE_HANDLE;
    pal_mutex_init(&etw->lock);

    if (!cache) {
        snprintf(etw->status_msg, sizeof(etw->status_msg), "Disabled (no cache)");
        return etw;
    }

    PEVENT_TRACE_PROPERTIES props = alloc_trace_props();
    if (!props) {
        snprintf(etw->status_msg, sizeof(etw->status_msg), "Disabled (OOM)");
        return etw;
    }

    ULONG status = StartTraceW(&etw->session_handle, ETW_SESSION_NAME, props);
    if (status == ERROR_ALREADY_EXISTS) {
        PEVENT_TRACE_PROPERTIES stop_props = alloc_trace_props();
        if (stop_props) {
            ControlTraceW(0, ETW_SESSION_NAME, stop_props, EVENT_TRACE_CONTROL_STOP);
            free(stop_props);
        }
        status = StartTraceW(&etw->session_handle, ETW_SESSION_NAME, props);
    }

    if (status != ERROR_SUCCESS) {
        free(props);
        if (status == ERROR_ACCESS_DENIED) {
            snprintf(etw->status_msg, sizeof(etw->status_msg),
                     "Inactive (needs Admin/PerfLogUsers; PTR active)");
        } else {
            snprintf(etw->status_msg, sizeof(etw->status_msg),
                     "Inactive (StartTrace err=%lu; PTR active)", status);
        }
        return etw;
    }

    status = EnableTraceEx2(
        etw->session_handle,
        &DNS_CLIENT_PROVIDER_GUID,
        EVENT_CONTROL_CODE_ENABLE_PROVIDER,
        TRACE_LEVEL_INFORMATION,
        0,
        0,
        0,
        NULL
    );
    if (status != ERROR_SUCCESS) {
        ControlTraceW(etw->session_handle, NULL, props, EVENT_TRACE_CONTROL_STOP);
        etw->session_handle = 0;
        free(props);
        snprintf(etw->status_msg, sizeof(etw->status_msg),
                 "Inactive (EnableTrace err=%lu; PTR active)", status);
        return etw;
    }

    free(props);

    EVENT_TRACE_LOGFILEW logfile;
    memset(&logfile, 0, sizeof(logfile));
    logfile.LoggerName = (LPWSTR)ETW_SESSION_NAME;
    logfile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.EventRecordCallback = etw_event_callback;
    logfile.Context = etw;

    etw->trace_handle = OpenTraceW(&logfile);
    if (etw->trace_handle == INVALID_PROCESSTRACE_HANDLE) {
        PEVENT_TRACE_PROPERTIES stop_props = alloc_trace_props();
        if (stop_props) {
            ControlTraceW(etw->session_handle, NULL, stop_props, EVENT_TRACE_CONTROL_STOP);
            free(stop_props);
        }
        etw->session_handle = 0;
        snprintf(etw->status_msg, sizeof(etw->status_msg),
                 "Inactive (OpenTrace err=%lu; PTR active)", GetLastError());
        return etw;
    }

    if (!pal_thread_create(&etw->thread, etw_thread_main, etw)) {
        CloseTrace(etw->trace_handle);
        etw->trace_handle = INVALID_PROCESSTRACE_HANDLE;
        PEVENT_TRACE_PROPERTIES stop_props = alloc_trace_props();
        if (stop_props) {
            ControlTraceW(etw->session_handle, NULL, stop_props, EVENT_TRACE_CONTROL_STOP);
            free(stop_props);
        }
        etw->session_handle = 0;
        snprintf(etw->status_msg, sizeof(etw->status_msg), "Inactive (thread failed)");
        return etw;
    }

    etw->thread_started = true;
    etw->active = true;
    snprintf(etw->status_msg, sizeof(etw->status_msg), "Active (Microsoft-Windows-DNS-Client)");
    return etw;
}

void dns_etw_destroy(DnsEtw* etw) {
    if (!etw) return;

    if (etw->session_handle) {
        PEVENT_TRACE_PROPERTIES stop_props = alloc_trace_props();
        if (stop_props) {
            ControlTraceW(etw->session_handle, NULL, stop_props, EVENT_TRACE_CONTROL_STOP);
            free(stop_props);
        }
        etw->session_handle = 0;
    }

    if (etw->trace_handle != INVALID_PROCESSTRACE_HANDLE) {
        CloseTrace(etw->trace_handle);
        etw->trace_handle = INVALID_PROCESSTRACE_HANDLE;
    }

    if (etw->thread_started) {
        pal_thread_join(etw->thread);
        etw->thread_started = false;
    }

    pal_mutex_destroy(&etw->lock);
    free(etw);
}

DnsEtwStats dns_etw_stats(DnsEtw* etw) {
    DnsEtwStats s;
    memset(&s, 0, sizeof(s));
    if (!etw) {
        snprintf(s.status_msg, sizeof(s.status_msg), "Disabled");
        return s;
    }
    pal_mutex_lock(&etw->lock);
    s.active = etw->active;
    s.events_captured = etw->events_captured;
    s.mappings_added = etw->mappings_added;
    snprintf(s.status_msg, sizeof(s.status_msg), "%s", etw->status_msg);
    pal_mutex_unlock(&etw->lock);
    return s;
}

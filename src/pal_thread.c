#include "pal_thread.h"
#include <stdlib.h>

#ifdef _WIN32
#include <process.h>
#include <psapi.h>

typedef struct {
    PalThreadFunc func;
    void* arg;
} WinThreadStart;

static unsigned __stdcall win_thread_trampoline(void* p) {
    WinThreadStart* start = (WinThreadStart*)p;
    PalThreadFunc func = start->func;
    void* arg = start->arg;
    free(start);
    (void)func(arg);
    return 0;
}

void pal_mutex_init(PalMutex* m) {
    InitializeCriticalSection(m);
}

void pal_mutex_destroy(PalMutex* m) {
    DeleteCriticalSection(m);
}

void pal_mutex_lock(PalMutex* m) {
    EnterCriticalSection(m);
}

void pal_mutex_unlock(PalMutex* m) {
    LeaveCriticalSection(m);
}

void pal_cond_init(PalCond* c) {
    InitializeConditionVariable(c);
}

void pal_cond_destroy(PalCond* c) {
    (void)c;
}

void pal_cond_signal(PalCond* c) {
    WakeConditionVariable(c);
}

void pal_cond_broadcast(PalCond* c) {
    WakeAllConditionVariable(c);
}

void pal_cond_wait(PalCond* c, PalMutex* m) {
    SleepConditionVariableCS(c, m, INFINITE);
}

bool pal_cond_timedwait_ms(PalCond* c, PalMutex* m, uint32_t timeout_ms) {
    return SleepConditionVariableCS(c, m, timeout_ms) != 0;
}

bool pal_thread_create(PalThread* t, PalThreadFunc func, void* arg) {
    WinThreadStart* start = malloc(sizeof(WinThreadStart));
    if (!start) return false;
    start->func = func;
    start->arg = arg;
    uintptr_t h = _beginthreadex(NULL, 0, win_thread_trampoline, start, 0, NULL);
    if (h == 0) {
        free(start);
        return false;
    }
    *t = (HANDLE)h;
    return true;
}

void pal_thread_join(PalThread t) {
    if (t) {
        WaitForSingleObject(t, INFINITE);
        CloseHandle(t);
    }
}

uint64_t pal_monotonic_ms(void) {
    return (uint64_t)GetTickCount64();
}

uint64_t pal_monotonic_us(void) {
    static LARGE_INTEGER freq = {0};
    if (freq.QuadPart == 0) {
        QueryPerformanceFrequency(&freq);
    }
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    return (uint64_t)((now.QuadPart * 1000000ULL) / (uint64_t)freq.QuadPart);
}

void pal_sleep_ms(uint32_t ms) {
    Sleep(ms);
}

size_t pal_get_rss_bytes(void) {
    PROCESS_MEMORY_COUNTERS pmc;
    if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc))) {
        return (size_t)pmc.WorkingSetSize;
    }
    return 0;
}

#else

#include <errno.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

void pal_mutex_init(PalMutex* m) {
    pthread_mutex_init(m, NULL);
}

void pal_mutex_destroy(PalMutex* m) {
    pthread_mutex_destroy(m);
}

void pal_mutex_lock(PalMutex* m) {
    pthread_mutex_lock(m);
}

void pal_mutex_unlock(PalMutex* m) {
    pthread_mutex_unlock(m);
}

void pal_cond_init(PalCond* c) {
    pthread_cond_init(c, NULL);
}

void pal_cond_destroy(PalCond* c) {
    pthread_cond_destroy(c);
}

void pal_cond_signal(PalCond* c) {
    pthread_cond_signal(c);
}

void pal_cond_broadcast(PalCond* c) {
    pthread_cond_broadcast(c);
}

void pal_cond_wait(PalCond* c, PalMutex* m) {
    pthread_cond_wait(c, m);
}

bool pal_cond_timedwait_ms(PalCond* c, PalMutex* m, uint32_t timeout_ms) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += timeout_ms / 1000;
    ts.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }
    return pthread_cond_timedwait(c, m, &ts) == 0;
}

bool pal_thread_create(PalThread* t, PalThreadFunc func, void* arg) {
    return pthread_create(t, NULL, func, arg) == 0;
}

void pal_thread_join(PalThread t) {
    pthread_join(t, NULL);
}

uint64_t pal_monotonic_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

uint64_t pal_monotonic_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000L);
}

void pal_sleep_ms(uint32_t ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

size_t pal_get_rss_bytes(void) {
    FILE* f = fopen("/proc/self/statm", "r");
    if (!f) return 0;
    unsigned long size_pages = 0;
    unsigned long rss_pages = 0;
    int scanned = fscanf(f, "%lu %lu", &size_pages, &rss_pages);
    fclose(f);
    if (scanned == 2) {
        long page_size = sysconf(_SC_PAGESIZE);
        if (page_size > 0) {
            return (size_t)rss_pages * (size_t)page_size;
        }
    }
    return 0;
}

#endif

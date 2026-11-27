#ifndef PAL_THREAD_H
#define PAL_THREAD_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
typedef CRITICAL_SECTION PalMutex;
typedef CONDITION_VARIABLE PalCond;
typedef HANDLE PalThread;
#else
#include <pthread.h>
typedef pthread_mutex_t PalMutex;
typedef pthread_cond_t PalCond;
typedef pthread_t PalThread;
#endif

typedef void* (*PalThreadFunc)(void* arg);

void pal_mutex_init(PalMutex* m);
void pal_mutex_destroy(PalMutex* m);
void pal_mutex_lock(PalMutex* m);
void pal_mutex_unlock(PalMutex* m);

void pal_cond_init(PalCond* c);
void pal_cond_destroy(PalCond* c);
void pal_cond_signal(PalCond* c);
void pal_cond_broadcast(PalCond* c);
void pal_cond_wait(PalCond* c, PalMutex* m);
bool pal_cond_timedwait_ms(PalCond* c, PalMutex* m, uint32_t timeout_ms);

bool pal_thread_create(PalThread* t, PalThreadFunc func, void* arg);
void pal_thread_join(PalThread t);

uint64_t pal_monotonic_ms(void);
uint64_t pal_monotonic_us(void);
void pal_sleep_ms(uint32_t ms);
size_t pal_get_rss_bytes(void);

#endif // PAL_THREAD_H

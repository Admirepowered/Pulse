#ifndef PULSE_CLASH_ENGINE_INTERNAL_H
#define PULSE_CLASH_ENGINE_INTERNAL_H

#include "clash/clash.h"

#if PLATFORM_IS_WINDOWS
#include <windows.h>
typedef CRITICAL_SECTION ClashMutex;
typedef HANDLE ClashThread;
#else
#include <pthread.h>
typedef pthread_mutex_t ClashMutex;
typedef pthread_t ClashThread;
#endif

#define CLASH_MAX_LOG_SUBS 16

typedef struct {
    bool active;
    ClashLogEntry ring[256];
    int head;
    int tail;
    int count;
} ClashLogSub;

struct ClashEngine {
    ClashMutex lock;
    ClashConfig* config;

    bool running;
    bool stop_requested;
    SOCKET listen_sockets[3];
    int listen_count;
    ClashThread accept_threads[3];
    int accept_thread_count;

    bool ticker_running;
    ClashThread ticker_thread;

    /* Controller state */
    bool controller_running;
    bool controller_stop;
    SOCKET controller_socket;
    ClashThread controller_thread;
    char controller_addr[128];        /* Explicit CLI/UI override (empty = use config) */
    char controller_secret[128];      /* Explicit CLI/UI override (empty = use config) */
    char active_controller_addr[128]; /* Currently bound controller addr */
    char active_controller_secret[128];

    /* Traffic & connections */
    uint64_t next_conn_id;
    ClashConnection connections[CLASH_MAX_CONNECTIONS];
    uint64_t up_total;
    uint64_t down_total;
    uint64_t last_up_total;
    uint64_t last_down_total;
    uint64_t up_bps;
    uint64_t down_bps;
    float up_history[CLASH_TRAFFIC_HISTORY_LEN];
    float down_history[CLASH_TRAFFIC_HISTORY_LEN];
    int history_count;

    /* Log ring buffer + streaming subscribers */
    ClashMutex log_lock;
    ClashLogEntry logs[CLASH_MAX_LOG_ENTRIES];
    int log_head;
    int log_count;
    ClashLogSub log_subs[CLASH_MAX_LOG_SUBS];

    /* UI wakeup callback */
    ClashEventCallback wake_cb;
    void* wake_user;
};

void clash_mutex_init(ClashMutex* m);
void clash_mutex_destroy(ClashMutex* m);
void clash_mutex_lock(ClashMutex* m);
void clash_mutex_unlock(ClashMutex* m);
int64_t clash_now_ms(void);
void clash_sleep_ms(int ms);

/* Streaming log subscription helpers used by controller.c */
int clash_engine_log_subscribe(ClashEngine* engine, ClashLogEntry* initial_out, int max_initial, int* out_initial_count);
void clash_engine_log_unsubscribe(ClashEngine* engine, int sub_id);
bool clash_engine_log_pop(ClashEngine* engine, int sub_id, ClashLogEntry* out);

#endif /* PULSE_CLASH_ENGINE_INTERNAL_H */

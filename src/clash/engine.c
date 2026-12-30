#include "clash/engine_internal.h"
#include "core/proxy.h"
#include "outbounds/stream.h"
#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if PLATFORM_IS_WINDOWS
#include <process.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <net/if.h>
#include <sys/time.h>
#include <unistd.h>
#endif

/* --- Platform primitives --- */

void clash_mutex_init(ClashMutex* m) {
#if PLATFORM_IS_WINDOWS
    InitializeCriticalSection(m);
#else
    pthread_mutex_init(m, NULL);
#endif
}

void clash_mutex_destroy(ClashMutex* m) {
#if PLATFORM_IS_WINDOWS
    DeleteCriticalSection(m);
#else
    pthread_mutex_destroy(m);
#endif
}

void clash_mutex_lock(ClashMutex* m) {
#if PLATFORM_IS_WINDOWS
    EnterCriticalSection(m);
#else
    pthread_mutex_lock(m);
#endif
}

void clash_mutex_unlock(ClashMutex* m) {
#if PLATFORM_IS_WINDOWS
    LeaveCriticalSection(m);
#else
    pthread_mutex_unlock(m);
#endif
}

int64_t clash_now_ms(void) {
#if PLATFORM_IS_WINDOWS
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t t = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    return (int64_t)((t - 116444736000000000ULL) / 10000ULL);
#else
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (int64_t)tv.tv_sec * 1000 + tv.tv_usec / 1000;
#endif
}

void clash_sleep_ms(int ms) {
#if PLATFORM_IS_WINDOWS
    Sleep((DWORD)ms);
#else
    usleep((useconds_t)ms * 1000);
#endif
}

/* --- Global active engine + thread-local state + outbound interface bypass --- */

static ClashEngine* g_active_engine = NULL;
static char g_outbound_iface_name[128] = {0};
static uint32_t g_outbound_ipv4_be = 0;
static uint32_t g_outbound_if_index = 0;

typedef struct {
    ClashConnection* conn;
    SOCKET dial_socket;
} ClashTlsSlot;

#if PLATFORM_IS_WINDOWS
static volatile LONG g_tls_init_state = 0;
static DWORD g_tls_key = TLS_OUT_OF_INDEXES;

static void ensure_tls_key(void) {
    if (g_tls_init_state == 2) return;
    if (InterlockedCompareExchange(&g_tls_init_state, 1, 0) == 0) {
        g_tls_key = TlsAlloc();
        InterlockedExchange(&g_tls_init_state, 2);
    } else {
        while (g_tls_init_state != 2) Sleep(0);
    }
}

static ClashTlsSlot* get_tls_slot(bool create) {
    ensure_tls_key();
    if (g_tls_key == TLS_OUT_OF_INDEXES) return NULL;
    ClashTlsSlot* slot = (ClashTlsSlot*)TlsGetValue(g_tls_key);
    if (!slot && create) {
        slot = (ClashTlsSlot*)calloc(1, sizeof(ClashTlsSlot));
        if (slot) {
            slot->dial_socket = INVALID_SOCKET;
            TlsSetValue(g_tls_key, slot);
        }
    }
    return slot;
}
#else
static pthread_once_t g_tls_once = PTHREAD_ONCE_INIT;
static pthread_key_t g_tls_key;

static void free_tls_slot_posix(void* p) {
    free(p);
}

static void init_tls_key_posix(void) {
    pthread_key_create(&g_tls_key, free_tls_slot_posix);
}

static ClashTlsSlot* get_tls_slot(bool create) {
    pthread_once(&g_tls_once, init_tls_key_posix);
    ClashTlsSlot* slot = (ClashTlsSlot*)pthread_getspecific(g_tls_key);
    if (!slot && create) {
        slot = (ClashTlsSlot*)calloc(1, sizeof(ClashTlsSlot));
        if (slot) {
            slot->dial_socket = INVALID_SOCKET;
            pthread_setspecific(g_tls_key, slot);
        }
    }
    return slot;
}
#endif

void clash_runtime_tls_set_conn(ClashConnection* conn) {
    ClashTlsSlot* slot = get_tls_slot(conn != NULL);
    if (slot) slot->conn = conn;
}

ClashConnection* clash_runtime_tls_get_conn(void) {
    ClashTlsSlot* slot = get_tls_slot(false);
    return slot ? slot->conn : NULL;
}

void clash_runtime_tls_set_dial_socket(SOCKET sock) {
    ClashTlsSlot* slot = get_tls_slot(sock != INVALID_SOCKET);
    if (slot) slot->dial_socket = sock;
}

SOCKET clash_runtime_tls_take_dial_socket(void) {
    ClashTlsSlot* slot = get_tls_slot(false);
    if (!slot || slot->dial_socket == INVALID_SOCKET) return INVALID_SOCKET;
    SOCKET s = slot->dial_socket;
    slot->dial_socket = INVALID_SOCKET;
    return s;
}

void clash_runtime_set_outbound_interface(const char* iface_name, uint32_t ipv4_be, uint32_t if_index) {
    snprintf(g_outbound_iface_name, sizeof(g_outbound_iface_name), "%s", iface_name ? iface_name : "");
    g_outbound_ipv4_be = ipv4_be;
    g_outbound_if_index = if_index;
}

void clash_runtime_bind_outbound_socket(SOCKET sock, int family) {
    if (sock == INVALID_SOCKET) return;
    if (g_outbound_if_index == 0 && g_outbound_iface_name[0] == '\0' && g_outbound_ipv4_be == 0) {
        return;
    }
#if PLATFORM_IS_WINDOWS
    if (family == AF_INET) {
        if (g_outbound_if_index > 0) {
            DWORD if_be = htonl((u_long)g_outbound_if_index);
            setsockopt(sock, IPPROTO_IP, IP_UNICAST_IF, (const char*)&if_be, sizeof(if_be));
        } else if (g_outbound_ipv4_be != 0) {
            struct sockaddr_in sin;
            memset(&sin, 0, sizeof(sin));
            sin.sin_family = AF_INET;
            sin.sin_addr.s_addr = g_outbound_ipv4_be;
            sin.sin_port = 0;
            bind(sock, (struct sockaddr*)&sin, (int)sizeof(sin));
        }
    }
#elif defined(__APPLE__)
    if (family == AF_INET && g_outbound_if_index > 0) {
        unsigned int idx = g_outbound_if_index;
        setsockopt(sock, IPPROTO_IP, IP_BOUND_IF, &idx, sizeof(idx));
    }
#elif defined(__linux__)
    (void)family;
    if (g_outbound_iface_name[0]) {
        setsockopt(sock, SOL_SOCKET, SO_BINDTODEVICE, g_outbound_iface_name,
                   (socklen_t)strlen(g_outbound_iface_name) + 1);
    }
#endif
}

void clash_runtime_set_active_engine(ClashEngine* engine) {
    g_active_engine = engine;
}

bool clash_runtime_resolve_host(const char* host, char* out, size_t out_size) {
    ClashEngine* engine = g_active_engine;
    if (!engine || !host || !host[0] || !out || out_size == 0) return false;
    clash_mutex_lock(&engine->lock);
    char ip[64] = {0};
    char alias[256] = {0};
    bool ok = false;
    if (engine->config) {
        ok = clash_hosts_resolve(engine->config, host, ip, sizeof(ip), alias, sizeof(alias));
    }
    clash_mutex_unlock(&engine->lock);
    if (!ok) return false;
    if (ip[0]) {
        snprintf(out, out_size, "%s", ip);
        return true;
    }
    if (alias[0]) {
        snprintf(out, out_size, "%s", alias);
        return true;
    }
    return false;
}

void clash_runtime_add_traffic(uint64_t up_delta, uint64_t down_delta) {
    ClashConnection* c = clash_runtime_tls_get_conn();
    ClashEngine* engine = g_active_engine;
    if (c) {
        c->upload_bytes += up_delta;
        c->download_bytes += down_delta;
    }
    if (engine) {
        clash_mutex_lock(&engine->lock);
        engine->up_total += up_delta;
        engine->down_total += down_delta;
        clash_mutex_unlock(&engine->lock);
    }
}

/* --- Wake UI helper --- */

static void notify_ui(ClashEngine* engine) {
    if (!engine) return;
    clash_mutex_lock(&engine->wake_lock);
    if (engine->wake_cb) {
        engine->wake_cb(engine->wake_user);
    }
    clash_mutex_unlock(&engine->wake_lock);
}

/* --- Logging --- */

void clash_engine_log(ClashEngine* engine, ClashLogLevel level, const char* source, const char* fmt, ...) {
    if (!engine || !fmt) return;
    ClashLogEntry entry;
    memset(&entry, 0, sizeof(entry));
    entry.time_sec = (int64_t)time(NULL);
    entry.level = level;
    snprintf(entry.source, sizeof(entry.source), "%s", (source && source[0]) ? source : "clash");

    va_list ap;
    va_start(ap, fmt);
    vsnprintf(entry.message, sizeof(entry.message), fmt, ap);
    va_end(ap);

    clash_mutex_lock(&engine->log_lock);
    int pos = (engine->log_head + engine->log_count) % CLASH_MAX_LOG_ENTRIES;
    if (engine->log_count == CLASH_MAX_LOG_ENTRIES) {
        engine->logs[engine->log_head] = entry;
        engine->log_head = (engine->log_head + 1) % CLASH_MAX_LOG_ENTRIES;
    } else {
        engine->logs[pos] = entry;
        engine->log_count++;
    }

    for (int i = 0; i < CLASH_MAX_LOG_SUBS; ++i) {
        ClashLogSub* sub = &engine->log_subs[i];
        if (!sub->active) continue;
        if (sub->count == 256) {
            sub->head = (sub->head + 1) % 256;
            sub->count--;
        }
        sub->ring[sub->tail] = entry;
        sub->tail = (sub->tail + 1) % 256;
        sub->count++;
    }
    clash_mutex_unlock(&engine->log_lock);

    notify_ui(engine);
}

int clash_engine_get_logs(ClashEngine* engine, ClashLogEntry* out, int max_count) {
    if (!engine || !out || max_count <= 0) return 0;
    clash_mutex_lock(&engine->log_lock);
    int total = engine->log_count;
    int start = 0;
    if (total > max_count) {
        start = total - max_count;
        total = max_count;
    }
    for (int i = 0; i < total; ++i) {
        int idx = (engine->log_head + start + i) % CLASH_MAX_LOG_ENTRIES;
        out[i] = engine->logs[idx];
    }
    clash_mutex_unlock(&engine->log_lock);
    return total;
}

void clash_engine_clear_logs(ClashEngine* engine) {
    if (!engine) return;
    clash_mutex_lock(&engine->log_lock);
    engine->log_head = 0;
    engine->log_count = 0;
    clash_mutex_unlock(&engine->log_lock);
    notify_ui(engine);
}

int clash_engine_log_subscribe(ClashEngine* engine, ClashLogEntry* initial_out, int max_initial, int* out_initial_count) {
    if (out_initial_count) *out_initial_count = 0;
    if (!engine) return -1;
    clash_mutex_lock(&engine->log_lock);
    int sub_id = -1;
    for (int i = 0; i < CLASH_MAX_LOG_SUBS; ++i) {
        if (!engine->log_subs[i].active) {
            memset(&engine->log_subs[i], 0, sizeof(engine->log_subs[i]));
            engine->log_subs[i].active = true;
            sub_id = i;
            break;
        }
    }
    if (sub_id >= 0 && initial_out && max_initial > 0) {
        int total = engine->log_count;
        int start = 0;
        if (total > max_initial) {
            start = total - max_initial;
            total = max_initial;
        }
        for (int i = 0; i < total; ++i) {
            int idx = (engine->log_head + start + i) % CLASH_MAX_LOG_ENTRIES;
            initial_out[i] = engine->logs[idx];
        }
        if (out_initial_count) *out_initial_count = total;
    }
    clash_mutex_unlock(&engine->log_lock);
    return sub_id;
}

void clash_engine_log_unsubscribe(ClashEngine* engine, int sub_id) {
    if (!engine || sub_id < 0 || sub_id >= CLASH_MAX_LOG_SUBS) return;
    clash_mutex_lock(&engine->log_lock);
    engine->log_subs[sub_id].active = false;
    clash_mutex_unlock(&engine->log_lock);
}

bool clash_engine_log_pop(ClashEngine* engine, int sub_id, ClashLogEntry* out) {
    if (!engine || sub_id < 0 || sub_id >= CLASH_MAX_LOG_SUBS || !out) return false;
    bool got = false;
    clash_mutex_lock(&engine->log_lock);
    ClashLogSub* sub = &engine->log_subs[sub_id];
    if (sub->active && sub->count > 0) {
        *out = sub->ring[sub->head];
        sub->head = (sub->head + 1) % 256;
        sub->count--;
        got = true;
    }
    clash_mutex_unlock(&engine->log_lock);
    return got;
}

/* --- Outbound dispatch --- */

static int dispatch_endpoint(SOCKET client_socket, const EndpointConfig* ep, const ProxySession* session) {
    if (!ep) return -1;
    switch (ep->type) {
        case ENDPOINT_TYPE_VLESS:
            return proxy_vless_client(client_socket, ep, session);
        case ENDPOINT_TYPE_HYSTERIA2:
            return proxy_hysteria2_client(client_socket, ep, session);
        case ENDPOINT_TYPE_SHADOWSOCKS:
            return proxy_shadowsocks_client(client_socket, ep, session);
        case ENDPOINT_TYPE_SHADOWSOCKSR:
            return proxy_shadowsocksr_client(client_socket, ep, session);
        case ENDPOINT_TYPE_VMESS:
            return proxy_vmess_client(client_socket, ep, session);
        case ENDPOINT_TYPE_TROJAN:
            return proxy_trojan_client(client_socket, ep, session);
        case ENDPOINT_TYPE_TUIC:
            return proxy_tuic_client(client_socket, ep, session);
        case ENDPOINT_TYPE_ANYTLS:
            return proxy_anytls_client(client_socket, ep, session);
        case ENDPOINT_TYPE_SOCKS5:
            return proxy_socks5_client(client_socket, ep, session);
        case ENDPOINT_TYPE_HTTP:
            return proxy_http_client(client_socket, ep, session);
        default:
            return -1;
    }
}

/* --- Loopback socket pair helper (Windows + POSIX) for delay probing --- */

int clash_create_loopback_pair(SOCKET pair[2]) {
    pair[0] = INVALID_SOCKET;
    pair[1] = INVALID_SOCKET;
    SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == INVALID_SOCKET) return -1;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    if (bind(listener, (struct sockaddr*)&addr, (int)sizeof(addr)) != 0 ||
        listen(listener, 1) != 0) {
        closesocket(listener);
        return -1;
    }
    socklen_t len = (socklen_t)sizeof(addr);
    if (getsockname(listener, (struct sockaddr*)&addr, &len) != 0) {
        closesocket(listener);
        return -1;
    }

    SOCKET client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (client == INVALID_SOCKET) {
        closesocket(listener);
        return -1;
    }
    if (connect(client, (struct sockaddr*)&addr, (int)sizeof(addr)) != 0) {
        closesocket(client);
        closesocket(listener);
        return -1;
    }
    SOCKET server = accept(listener, NULL, NULL);
    closesocket(listener);
    if (server == INVALID_SOCKET) {
        closesocket(client);
        return -1;
    }
    pair[0] = client;
    pair[1] = server;
    return 0;
}

static int create_loopback_pair(SOCKET pair[2]) {
    return clash_create_loopback_pair(pair);
}

/* --- Multi-hop Proxy Chaining (Relay groups & dialer-proxy) --- */

typedef struct {
    SOCKET tunnel_sock;
    EndpointConfig hops[CLASH_MAX_CHAIN_DEPTH];
    int hop_count;
    ProxySession session;
} ChainHopWorkerArgs;

static int dispatch_endpoint_chain(SOCKET client_socket, const EndpointConfig* hops, int hop_count,
                                   const ProxySession* session);

#if PLATFORM_IS_WINDOWS
static unsigned __stdcall chain_hop_worker(void* raw)
#else
static void* chain_hop_worker(void* raw)
#endif
{
    ChainHopWorkerArgs* a = (ChainHopWorkerArgs*)raw;
    dispatch_endpoint_chain(a->tunnel_sock, a->hops, a->hop_count, &a->session);
    shutdown(a->tunnel_sock, SD_BOTH);
    closesocket(a->tunnel_sock);
    free(a);
#if PLATFORM_IS_WINDOWS
    return 0;
#else
    return NULL;
#endif
}

static int dispatch_endpoint_chain(SOCKET client_socket, const EndpointConfig* hops, int hop_count,
                                   const ProxySession* session) {
    if (!hops || hop_count <= 0) return -1;
    if (hop_count == 1) {
        return dispatch_endpoint(client_socket, &hops[0], session);
    }

    /* Dial hops[0..hop_count-2] to connect to hops[hop_count-1].server:port, then hand tunnel socket to last hop */
    const EndpointConfig* last_hop = &hops[hop_count - 1];
    SOCKET pair[2];
    if (clash_create_loopback_pair(pair) != 0) return -1;

    ChainHopWorkerArgs* wa = (ChainHopWorkerArgs*)calloc(1, sizeof(ChainHopWorkerArgs));
    if (!wa) {
        closesocket(pair[0]);
        closesocket(pair[1]);
        return -1;
    }
    wa->tunnel_sock = pair[1];
    wa->hop_count = hop_count - 1;
    for (int i = 0; i < hop_count - 1; ++i) wa->hops[i] = hops[i];
    wa->session.handshake_type = CLIENT_HANDSHAKE_HTTP_CONNECT;
    wa->session.destination.type = DEST_ADDR_DOMAIN;
    snprintf(wa->session.destination.host, sizeof(wa->session.destination.host), "%s", last_hop->server);
    wa->session.destination.port = (uint16_t)last_hop->port;

#if PLATFORM_IS_WINDOWS
    HANDLE h = (HANDLE)_beginthreadex(NULL, 0, chain_hop_worker, wa, 0, NULL);
    if (!h) { free(wa); closesocket(pair[0]); closesocket(pair[1]); return -1; }
    CloseHandle(h);
#else
    pthread_t tid;
    if (pthread_create(&tid, NULL, chain_hop_worker, wa) != 0) {
        free(wa); closesocket(pair[0]); closesocket(pair[1]); return -1;
    }
    pthread_detach(tid);
#endif

    /* Wait for HTTP/1.1 200 Connection Established from the inner hop chain */
    char hdr[512];
    size_t got = 0;
    bool established = false;
    while (got + 1 < sizeof(hdr)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(pair[0], &rfds);
        struct timeval tv = {8, 0};
        if (select((int)(pair[0] + 1), &rfds, NULL, NULL, &tv) <= 0) break;
        int r = recv(pair[0], hdr + got, 1, 0);
        if (r <= 0) break;
        got += (size_t)r;
        hdr[got] = '\0';
        if (got >= 4 && strstr(hdr, "\r\n\r\n") != NULL) {
            established = (strstr(hdr, " 200 ") != NULL);
            break;
        }
    }
    if (!established) {
        shutdown(pair[0], SD_BOTH);
        closesocket(pair[0]);
        if (session->handshake_type == CLIENT_HANDSHAKE_SOCKS5) send_socks_reply(client_socket, 0x05);
        else if (session->handshake_type == CLIENT_HANDSHAKE_HTTP_CONNECT) send_http_connect_reply(client_socket, 502);
        else send_http_forward_error(client_socket, 502, "Bad Gateway");
        return -1;
    }

    /* Hand the tunneled socket directly to connect_tcp_socket() for the final hop */
    clash_runtime_tls_set_dial_socket(pair[0]);
    int rc = dispatch_endpoint(client_socket, last_hop, session);
    SOCKET leftover = clash_runtime_tls_take_dial_socket();
    if (leftover != INVALID_SOCKET) {
        closesocket(leftover);
    }
    return rc;
}

static int collect_hop_chain_locked(ClashConfig* cfg, const ClashMatchResult* match,
                                    EndpointConfig out_hops[CLASH_MAX_CHAIN_DEPTH]) {
    if (!cfg || !match) return 0;
    int count = 0;
    if (match->relay_count > 0) {
        for (int i = 0; i < match->relay_count && count < CLASH_MAX_CHAIN_DEPTH; ++i) {
            int idx = match->relay_indices[i];
            if (idx >= 0 && idx < cfg->proxy_count) {
                out_hops[count++] = cfg->proxies[idx];
            }
        }
        return count;
    }
    if (match->proxy_index < 0 || match->proxy_index >= cfg->proxy_count) return 0;

    /* Walk dialer-proxy links backwards up to CLASH_MAX_CHAIN_DEPTH */
    int chain_idx[CLASH_MAX_CHAIN_DEPTH];
    int depth = 0;
    int cur = match->proxy_index;
    while (cur >= 0 && cur < cfg->proxy_count && depth < CLASH_MAX_CHAIN_DEPTH) {
        bool cycle = false;
        for (int k = 0; k < depth; ++k) {
            if (chain_idx[k] == cur) { cycle = true; break; }
        }
        if (cycle) break;
        chain_idx[depth++] = cur;
        const char* dp = cfg->proxies[cur].dialer_proxy;
        if (!dp[0]) break;
        int next_idx = clash_config_find_proxy(cfg, dp);
        if (next_idx < 0) {
            ClashMatchResult sub;
            clash_config_resolve_policy(cfg, dp, &sub);
            next_idx = sub.proxy_index;
        }
        cur = next_idx;
    }
    for (int i = depth - 1; i >= 0 && count < CLASH_MAX_CHAIN_DEPTH; --i) {
        out_hops[count++] = cfg->proxies[chain_idx[i]];
    }
    return count;
}

/* --- Connection management --- */

static ClashConnection* alloc_connection(ClashEngine* engine, SOCKET client_sock,
                                         const char* src_ip, uint16_t src_port,
                                         const char* inbound_label, const char* proc_name,
                                         const ProxySession* session, const ClashMatchResult* match) {
    ClashConnection* slot = NULL;
    clash_mutex_lock(&engine->lock);
    for (int i = 0; i < CLASH_MAX_CONNECTIONS; ++i) {
        if (!engine->connections[i].active) {
            slot = &engine->connections[i];
            memset(slot, 0, sizeof(*slot));
            slot->id = ++engine->next_conn_id;
            slot->active = true;
            slot->client_socket = client_sock;
            slot->remote_socket = INVALID_SOCKET;
            slot->start_time_ms = clash_now_ms();
            snprintf(slot->network, sizeof(slot->network), "tcp");
            snprintf(slot->inbound_type, sizeof(slot->inbound_type), "%s",
                     inbound_label && inbound_label[0] ? inbound_label :
                     (session->handshake_type == CLIENT_HANDSHAKE_SOCKS5 ? "SOCKS5" : "HTTP"));
            snprintf(slot->process_name, sizeof(slot->process_name), "%s", proc_name ? proc_name : "");
            snprintf(slot->src_ip, sizeof(slot->src_ip), "%s", src_ip ? src_ip : "127.0.0.1");
            slot->src_port = src_port;
            if (session->destination.type == DEST_ADDR_DOMAIN) {
                snprintf(slot->host, sizeof(slot->host), "%s", session->destination.host);
            } else {
                format_destination(&session->destination, slot->dst_ip, sizeof(slot->dst_ip));
                char* colon = strrchr(slot->dst_ip, ':');
                if (colon) *colon = '\0';
            }
            slot->dst_port = session->destination.port;
            snprintf(slot->rule_type, sizeof(slot->rule_type), "%s", match->rule_type);
            snprintf(slot->rule_payload, sizeof(slot->rule_payload), "%s", match->rule_payload);
            snprintf(slot->chain, sizeof(slot->chain), "%s", match->chain);
            break;
        }
    }
    clash_mutex_unlock(&engine->lock);
    return slot;
}

static void release_connection(ClashEngine* engine, ClashConnection* conn) {
    if (!engine || !conn) return;
    clash_mutex_lock(&engine->lock);
    ClashConnection closed_copy = *conn;
    closed_copy.active = false;
    closed_copy.closed_time_ms = clash_now_ms();
    closed_copy.up_bps = 0;
    closed_copy.down_bps = 0;
    closed_copy.client_socket = INVALID_SOCKET;
    closed_copy.remote_socket = INVALID_SOCKET;

    int pos = (engine->closed_head + engine->closed_count) % CLASH_MAX_CLOSED_CONNECTIONS;
    if (engine->closed_count == CLASH_MAX_CLOSED_CONNECTIONS) {
        engine->closed_connections[engine->closed_head] = closed_copy;
        engine->closed_head = (engine->closed_head + 1) % CLASH_MAX_CLOSED_CONNECTIONS;
    } else {
        engine->closed_connections[pos] = closed_copy;
        engine->closed_count++;
    }

    conn->active = false;
    conn->client_socket = INVALID_SOCKET;
    conn->remote_socket = INVALID_SOCKET;
    clash_mutex_unlock(&engine->lock);
}

/* --- Inbound worker thread --- */

typedef struct {
    ClashEngine* engine;
    SOCKET client_socket;
    InboundType inbound_type;
    char src_ip[64];
    uint16_t src_port;
} ClientWorkerArgs;

#if PLATFORM_IS_WINDOWS
static unsigned __stdcall clash_client_worker(void* raw_args)
#else
static void* clash_client_worker(void* raw_args)
#endif
{
    ClientWorkerArgs* args = (ClientWorkerArgs*)raw_args;
    ClashEngine* engine = args->engine;
    SOCKET client_socket = args->client_socket;
    InboundType inbound_type = args->inbound_type;
    char src_ip[64];
    uint16_t src_port = args->src_port;
    snprintf(src_ip, sizeof(src_ip), "%s", args->src_ip);
    free(args);

    ProxySession session;
    memset(&session, 0, sizeof(session));
    if (detect_and_handle_inbound(client_socket, inbound_type, &session) != 0) {
        shutdown(client_socket, SD_BOTH);
        closesocket(client_socket);
#if PLATFORM_IS_WINDOWS
        return 0;
#else
        return NULL;
#endif
    }

    char dst_host[256] = {0};
    char dst_ip[64] = {0};
    if (session.destination.type == DEST_ADDR_DOMAIN) {
        snprintf(dst_host, sizeof(dst_host), "%s", session.destination.host);
    } else if (session.destination.type == DEST_ADDR_IPV4) {
        inet_ntop(AF_INET, session.destination.raw_addr, dst_ip, (socklen_t)sizeof(dst_ip));
    } else if (session.destination.type == DEST_ADDR_IPV6) {
        inet_ntop(AF_INET6, session.destination.raw_addr, dst_ip, (socklen_t)sizeof(dst_ip));
    }

    char proc_name[128] = {0};
    clash_lookup_process_by_port(src_port, proc_name, sizeof(proc_name));

    ClashMatchResult match;
    EndpointConfig hops[CLASH_MAX_CHAIN_DEPTH];
    int hop_count = 0;

    clash_mutex_lock(&engine->lock);
    clash_config_match(engine->config, dst_host, dst_ip, session.destination.port,
                       src_ip, src_port, false, proc_name[0] ? proc_name : NULL, &match);
    if (match.action == ROUTE_ACTION_PROXY) {
        hop_count = collect_hop_chain_locked(engine->config, &match, hops);
    }
    clash_mutex_unlock(&engine->lock);

    char dst_text[300];
    format_destination(&session.destination, dst_text, sizeof(dst_text));

    if (match.rule_payload[0]) {
        clash_engine_log(engine, CLASH_LOG_INFO, "clash",
                         "[TCP] %s:%u%s%s%s --> %s match %s(%s) using %s",
                         src_ip, (unsigned)src_port,
                         proc_name[0] ? " (" : "", proc_name[0] ? proc_name : "", proc_name[0] ? ")" : "",
                         dst_text, match.rule_type, match.rule_payload, match.chain);
    } else {
        clash_engine_log(engine, CLASH_LOG_INFO, "clash",
                         "[TCP] %s:%u --> %s match %s using %s",
                         src_ip, (unsigned)src_port, dst_text,
                         match.rule_type, match.chain);
    }

    ClashConnection* conn = alloc_connection(engine, client_socket, src_ip, src_port, NULL, proc_name, &session, &match);
    clash_runtime_tls_set_conn(conn);

    int rc = -1;
    if (match.action == ROUTE_ACTION_REJECT) {
        if (session.handshake_type == CLIENT_HANDSHAKE_SOCKS5) send_socks_reply(client_socket, 0x02);
        else if (session.handshake_type == CLIENT_HANDSHAKE_HTTP_CONNECT) send_http_connect_reply(client_socket, 403);
        else send_http_forward_error(client_socket, 403, "Forbidden");
        rc = 0;
    } else if (match.action == ROUTE_ACTION_DIRECT) {
        rc = proxy_direct_client(client_socket, &session);
    } else if (match.action == ROUTE_ACTION_PROXY && hop_count > 0) {
        rc = dispatch_endpoint_chain(client_socket, hops, hop_count, &session);
    } else {
        if (session.handshake_type == CLIENT_HANDSHAKE_SOCKS5) send_socks_reply(client_socket, 0x05);
        else if (session.handshake_type == CLIENT_HANDSHAKE_HTTP_CONNECT) send_http_connect_reply(client_socket, 502);
        else send_http_forward_error(client_socket, 502, "Bad Gateway");
    }

    if (rc != 0 && match.action != ROUTE_ACTION_REJECT) {
        clash_engine_log(engine, CLASH_LOG_WARNING, "clash",
                         "[TCP] dial %s --> %s failed", match.chain, dst_text);
    }

    clash_runtime_tls_set_conn(NULL);
    release_connection(engine, conn);
    shutdown(client_socket, SD_BOTH);
    closesocket(client_socket);
#if PLATFORM_IS_WINDOWS
    return 0;
#else
    return NULL;
#endif
}

/* --- TUN TCP inbound worker --- */

typedef struct {
    ClashEngine* engine;
    SOCKET app_sock;
    char src_ip[64];
    uint16_t src_port;
    uint32_t dst_ipv4_be;
    uint16_t dst_port;
} TunTcpWorkerArgs;

#if PLATFORM_IS_WINDOWS
static unsigned __stdcall tun_tcp_worker(void* raw)
#else
static void* tun_tcp_worker(void* raw)
#endif
{
    TunTcpWorkerArgs* a = (TunTcpWorkerArgs*)raw;
    ClashEngine* engine = a->engine;
    SOCKET app_sock = a->app_sock;
    char src_ip[64];
    snprintf(src_ip, sizeof(src_ip), "%s", a->src_ip);
    uint16_t src_port = a->src_port;
    uint32_t dst_ipv4_be = a->dst_ipv4_be;
    uint16_t dst_port = a->dst_port;
    free(a);

    ProxySession session;
    memset(&session, 0, sizeof(session));
    session.handshake_type = CLIENT_HANDSHAKE_HTTP_FORWARD; /* raw stream: no CONNECT/SOCKS reply bytes */
    session.initial_data_len = 0;
    session.destination.port = dst_port;

    char dst_host[256] = {0};
    char dst_ip[64] = {0};
    inet_ntop(AF_INET, &dst_ipv4_be, dst_ip, (socklen_t)sizeof(dst_ip));

    if (clash_dns_lookup_fakeip(engine, dst_ipv4_be, dst_host, sizeof(dst_host)) && dst_host[0]) {
        session.destination.type = DEST_ADDR_DOMAIN;
        snprintf(session.destination.host, sizeof(session.destination.host), "%s", dst_host);
    } else {
        session.destination.type = DEST_ADDR_IPV4;
        session.destination.raw_addr_len = 4;
        memcpy(session.destination.raw_addr, &dst_ipv4_be, 4);
    }

    char proc_name[128] = {0};
    clash_lookup_process_by_port(src_port, proc_name, sizeof(proc_name));

    ClashMatchResult match;
    EndpointConfig hops[CLASH_MAX_CHAIN_DEPTH];
    int hop_count = 0;

    clash_mutex_lock(&engine->lock);
    clash_config_match(engine->config, dst_host, dst_ip, dst_port,
                       src_ip, src_port, false, proc_name[0] ? proc_name : NULL, &match);
    if (match.action == ROUTE_ACTION_PROXY) {
        hop_count = collect_hop_chain_locked(engine->config, &match, hops);
    }
    clash_mutex_unlock(&engine->lock);

    char dst_text[300];
    format_destination(&session.destination, dst_text, sizeof(dst_text));
    clash_engine_log(engine, CLASH_LOG_INFO, "tun",
                     "[TUN-TCP] %s:%u --> %s match %s(%s) using %s",
                     src_ip, (unsigned)src_port, dst_text,
                     match.rule_type, match.rule_payload[0] ? match.rule_payload : "*", match.chain);

    ClashConnection* conn = alloc_connection(engine, app_sock, src_ip, src_port, "TUN", proc_name, &session, &match);
    clash_runtime_tls_set_conn(conn);

    if (match.action == ROUTE_ACTION_DIRECT) {
        proxy_direct_client(app_sock, &session);
    } else if (match.action == ROUTE_ACTION_PROXY && hop_count > 0) {
        dispatch_endpoint_chain(app_sock, hops, hop_count, &session);
    }

    clash_runtime_tls_set_conn(NULL);
    release_connection(engine, conn);
    shutdown(app_sock, SD_BOTH);
    closesocket(app_sock);
#if PLATFORM_IS_WINDOWS
    return 0;
#else
    return NULL;
#endif
}

void clash_engine_handle_tun_tcp(ClashEngine* engine, SOCKET app_sock,
                                 const char* src_ip, uint16_t src_port,
                                 uint32_t dst_ipv4_be, uint16_t dst_port) {
    if (!engine || app_sock == INVALID_SOCKET) return;
    TunTcpWorkerArgs* a = (TunTcpWorkerArgs*)calloc(1, sizeof(TunTcpWorkerArgs));
    if (!a) { closesocket(app_sock); return; }
    a->engine = engine;
    a->app_sock = app_sock;
    snprintf(a->src_ip, sizeof(a->src_ip), "%s", src_ip ? src_ip : "198.18.0.1");
    a->src_port = src_port;
    a->dst_ipv4_be = dst_ipv4_be;
    a->dst_port = dst_port;
#if PLATFORM_IS_WINDOWS
    HANDLE h = (HANDLE)_beginthreadex(NULL, 0, tun_tcp_worker, a, 0, NULL);
    if (h) CloseHandle(h);
    else { free(a); closesocket(app_sock); }
#else
    pthread_t tid;
    if (pthread_create(&tid, NULL, tun_tcp_worker, a) == 0) pthread_detach(tid);
    else { free(a); closesocket(app_sock); }
#endif
}

/* --- Accept loop thread --- */

typedef struct {
    ClashEngine* engine;
    SOCKET listen_sock;
    InboundType inbound_type;
} AcceptLoopArgs;

#if PLATFORM_IS_WINDOWS
static unsigned __stdcall clash_accept_thread(void* raw)
#else
static void* clash_accept_thread(void* raw)
#endif
{
    AcceptLoopArgs* a = (AcceptLoopArgs*)raw;
    ClashEngine* engine = a->engine;
    SOCKET lsock = a->listen_sock;
    InboundType itype = a->inbound_type;
    free(a);

    while (!engine->stop_requested) {
        struct sockaddr_storage peer;
        socklen_t peer_len = (socklen_t)sizeof(peer);
        SOCKET client = accept(lsock, (struct sockaddr*)&peer, &peer_len);
        if (client == INVALID_SOCKET) {
            if (engine->stop_requested) break;
            clash_sleep_ms(20);
            continue;
        }

        ClientWorkerArgs* wargs = (ClientWorkerArgs*)calloc(1, sizeof(ClientWorkerArgs));
        if (!wargs) {
            closesocket(client);
            continue;
        }
        wargs->engine = engine;
        wargs->client_socket = client;
        wargs->inbound_type = itype;
        if (peer.ss_family == AF_INET) {
            struct sockaddr_in* s4 = (struct sockaddr_in*)&peer;
            inet_ntop(AF_INET, &s4->sin_addr, wargs->src_ip, (socklen_t)sizeof(wargs->src_ip));
            wargs->src_port = ntohs(s4->sin_port);
        } else if (peer.ss_family == AF_INET6) {
            struct sockaddr_in6* s6 = (struct sockaddr_in6*)&peer;
            inet_ntop(AF_INET6, &s6->sin6_addr, wargs->src_ip, (socklen_t)sizeof(wargs->src_ip));
            wargs->src_port = ntohs(s6->sin6_port);
        } else {
            snprintf(wargs->src_ip, sizeof(wargs->src_ip), "127.0.0.1");
        }

#if PLATFORM_IS_WINDOWS
        HANDLE h = (HANDLE)_beginthreadex(NULL, 0, clash_client_worker, wargs, 0, NULL);
        if (h) CloseHandle(h);
        else { free(wargs); closesocket(client); }
#else
        pthread_t tid;
        if (pthread_create(&tid, NULL, clash_client_worker, wargs) == 0) {
            pthread_detach(tid);
        } else {
            free(wargs);
            closesocket(client);
        }
#endif
    }
#if PLATFORM_IS_WINDOWS
    return 0;
#else
    return NULL;
#endif
}

/* --- Traffic 1-second ticker thread --- */

#if PLATFORM_IS_WINDOWS
static unsigned __stdcall clash_ticker_thread(void* raw)
#else
static void* clash_ticker_thread(void* raw)
#endif
{
    ClashEngine* engine = (ClashEngine*)raw;
    while (!engine->stop_requested) {
        for (int i = 0; i < 10 && !engine->stop_requested; ++i) {
            clash_sleep_ms(100);
        }
        if (engine->stop_requested) break;

        clash_mutex_lock(&engine->lock);
        uint64_t up_delta = engine->up_total >= engine->last_up_total ? (engine->up_total - engine->last_up_total) : 0;
        uint64_t dn_delta = engine->down_total >= engine->last_down_total ? (engine->down_total - engine->last_down_total) : 0;
        engine->last_up_total = engine->up_total;
        engine->last_down_total = engine->down_total;
        engine->up_bps = up_delta;
        engine->down_bps = dn_delta;

        /* Update per-connection instantaneous upload/download rates */
        for (int i = 0; i < CLASH_MAX_CONNECTIONS; ++i) {
            ClashConnection* c = &engine->connections[i];
            if (!c->active) continue;
            c->up_bps = c->upload_bytes >= c->last_up_bytes ? (c->upload_bytes - c->last_up_bytes) : 0;
            c->down_bps = c->download_bytes >= c->last_down_bytes ? (c->download_bytes - c->last_down_bytes) : 0;
            c->last_up_bytes = c->upload_bytes;
            c->last_down_bytes = c->download_bytes;
        }

        if (engine->history_count < CLASH_TRAFFIC_HISTORY_LEN) {
            engine->up_history[engine->history_count] = (float)up_delta / 1024.0f;
            engine->down_history[engine->history_count] = (float)dn_delta / 1024.0f;
            engine->history_count++;
        } else {
            memmove(engine->up_history, engine->up_history + 1, sizeof(float) * (CLASH_TRAFFIC_HISTORY_LEN - 1));
            memmove(engine->down_history, engine->down_history + 1, sizeof(float) * (CLASH_TRAFFIC_HISTORY_LEN - 1));
            engine->up_history[CLASH_TRAFFIC_HISTORY_LEN - 1] = (float)up_delta / 1024.0f;
            engine->down_history[CLASH_TRAFFIC_HISTORY_LEN - 1] = (float)dn_delta / 1024.0f;
        }
        clash_mutex_unlock(&engine->lock);
        notify_ui(engine);
    }
#if PLATFORM_IS_WINDOWS
    return 0;
#else
    return NULL;
#endif
}

static SOCKET bind_listener(const char* bind_addr, int port) {
    struct addrinfo hints;
    struct addrinfo* res = NULL;
    char port_s[16];
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_flags = AI_PASSIVE;
    snprintf(port_s, sizeof(port_s), "%d", port);

    const char* host = (bind_addr && bind_addr[0] && strcmp(bind_addr, "*") != 0) ? bind_addr : "0.0.0.0";
    if (getaddrinfo(host, port_s, &hints, &res) != 0 || !res) {
        return INVALID_SOCKET;
    }

    SOCKET s = INVALID_SOCKET;
    for (struct addrinfo* cur = res; cur; cur = cur->ai_next) {
        int reuse = 1;
        s = socket(cur->ai_family, cur->ai_socktype, cur->ai_protocol);
        if (s == INVALID_SOCKET) continue;
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char*)&reuse, sizeof(reuse));
        if (bind(s, cur->ai_addr, (int)cur->ai_addrlen) == 0 && listen(s, SOMAXCONN) == 0) {
            break;
        }
        closesocket(s);
        s = INVALID_SOCKET;
    }
    freeaddrinfo(res);
    return s;
}

/* --- Public Engine API --- */

ClashEngine* clash_engine_create(void) {
    platform_init_network();
    ClashEngine* engine = (ClashEngine*)calloc(1, sizeof(ClashEngine));
    if (!engine) return NULL;
    clash_mutex_init(&engine->lock);
    clash_mutex_init(&engine->log_lock);
    clash_mutex_init(&engine->dns_lock);
    clash_mutex_init(&engine->wake_lock);
    engine->config = clash_config_create();
    clash_tun_config_defaults(&engine->tun_config);
    engine->controller_enabled = false; /* Embedded in-process core: no controller port needed by default! */
    for (int i = 0; i < 3; ++i) engine->listen_sockets[i] = INVALID_SOCKET;
    engine->controller_socket = INVALID_SOCKET;
    return engine;
}

void clash_engine_destroy(ClashEngine* engine) {
    if (!engine) return;
    clash_engine_stop(engine);
    if (g_active_engine == engine) g_active_engine = NULL;
    clash_config_destroy(engine->config);
    clash_mutex_destroy(&engine->wake_lock);
    clash_mutex_destroy(&engine->dns_lock);
    clash_mutex_destroy(&engine->log_lock);
    clash_mutex_destroy(&engine->lock);
    free(engine);
}

void clash_engine_set_data_dir(ClashEngine* engine, const char* data_dir) {
    if (!engine) return;
    clash_mutex_lock(&engine->lock);
    snprintf(engine->data_dir, sizeof(engine->data_dir), "%s", data_dir ? data_dir : "");
    clash_mutex_unlock(&engine->lock);
}

void clash_engine_set_wake_callback(ClashEngine* engine, ClashEventCallback cb, void* user_data) {
    if (!engine) return;
    clash_mutex_lock(&engine->wake_lock);
    engine->wake_cb = cb;
    engine->wake_user = user_data;
    clash_mutex_unlock(&engine->wake_lock);
}

static void preserve_selected_groups(ClashConfig* next_cfg, const ClashConfig* prev_cfg) {
    if (!next_cfg || !prev_cfg) return;
    for (int i = 0; i < next_cfg->group_count; ++i) {
        ClashProxyGroup* ng = &next_cfg->groups[i];
        int old_gi = clash_config_find_group(prev_cfg, ng->name);
        if (old_gi < 0) continue;
        const ClashProxyGroup* og = &prev_cfg->groups[old_gi];
        if (og->selected_index < 0 || og->selected_index >= og->member_count) continue;
        const char* prev_sel = og->members[og->selected_index];
        for (int m = 0; m < ng->member_count; ++m) {
            if (strcmp(ng->members[m], prev_sel) == 0) {
                ng->selected_index = m;
                break;
            }
        }
    }
    for (int i = 0; i < next_cfg->proxy_count; ++i) {
        if (next_cfg->proxies[i].delay_ms != 0) continue;
        int old_pi = clash_config_find_proxy(prev_cfg, next_cfg->proxies[i].name);
        if (old_pi >= 0 && prev_cfg->proxies[old_pi].delay_ms != 0) {
            next_cfg->proxies[i].delay_ms = prev_cfg->proxies[old_pi].delay_ms;
        }
    }
}

int clash_engine_load_yaml(ClashEngine* engine, const char* yaml_text, const char* mmdb_path,
                           char* err_buf, size_t err_size) {
    if (!engine || !yaml_text) return -1;
    ClashConfig* next = clash_config_create();
    if (!next) return -1;
    if (clash_config_load_yaml_string(next, yaml_text, err_buf, err_size) != 0) {
        clash_config_destroy(next);
        return -1;
    }
    if (mmdb_path && mmdb_path[0]) {
        clash_config_open_mmdb(next, mmdb_path);
    }

    clash_mutex_lock(&engine->lock);
    preserve_selected_groups(next, engine->config);
    if (next->mmdb_handle == NULL && engine->config && engine->config->mmdb_path[0]) {
        clash_config_open_mmdb(next, engine->config->mmdb_path);
    }
    ClashConfig* old = engine->config;
    engine->config = next;
    clash_mutex_unlock(&engine->lock);
    clash_config_destroy(old);

    clash_engine_log(engine, CLASH_LOG_INFO, "clash",
                     "Config loaded: %d proxies, %d groups, %d rules, %d hosts",
                     next->proxy_count, next->group_count, next->rule_count, next->host_count);
    return 0;
}

int clash_engine_load_file(ClashEngine* engine, const char* yaml_path, const char* mmdb_path,
                           char* err_buf, size_t err_size) {
    if (!engine || !yaml_path) return -1;
    ClashConfig* next = clash_config_create();
    if (!next) return -1;
    if (clash_config_load_yaml_file(next, yaml_path, err_buf, err_size) != 0) {
        clash_config_destroy(next);
        return -1;
    }
    if (mmdb_path && mmdb_path[0]) {
        clash_config_open_mmdb(next, mmdb_path);
    }

    clash_mutex_lock(&engine->lock);
    preserve_selected_groups(next, engine->config);
    if (next->mmdb_handle == NULL && engine->config && engine->config->mmdb_path[0]) {
        clash_config_open_mmdb(next, engine->config->mmdb_path);
    }
    ClashConfig* old = engine->config;
    engine->config = next;
    clash_mutex_unlock(&engine->lock);
    clash_config_destroy(old);

    clash_engine_log(engine, CLASH_LOG_INFO, "clash",
                     "Loaded profile %s (%d proxies, %d groups, %d rules)",
                     yaml_path, next->proxy_count, next->group_count, next->rule_count);
    return 0;
}

int clash_engine_reload_file(ClashEngine* engine, const char* yaml_path, char* err_buf, size_t err_size) {
    if (!engine) return -1;
    char mmdb_copy[CONFIG_PATH_LEN] = {0};
    clash_mutex_lock(&engine->lock);
    if (engine->config && engine->config->mmdb_path[0]) {
        snprintf(mmdb_copy, sizeof(mmdb_copy), "%s", engine->config->mmdb_path);
    }
    clash_mutex_unlock(&engine->lock);
    return clash_engine_load_file(engine, yaml_path, mmdb_copy[0] ? mmdb_copy : NULL, err_buf, err_size);
}

static int start_inbound_listener(ClashEngine* engine, const char* bind_addr, int port, InboundType itype) {
    if (port <= 0 || engine->listen_count >= 3) return 0;
    SOCKET s = bind_listener(bind_addr, port);
    if (s == INVALID_SOCKET) return -1;

    AcceptLoopArgs* a = (AcceptLoopArgs*)calloc(1, sizeof(AcceptLoopArgs));
    if (!a) {
        closesocket(s);
        return -1;
    }
    a->engine = engine;
    a->listen_sock = s;
    a->inbound_type = itype;

    engine->listen_sockets[engine->listen_count++] = s;
#if PLATFORM_IS_WINDOWS
    HANDLE h = (HANDLE)_beginthreadex(NULL, 0, clash_accept_thread, a, 0, NULL);
    if (!h) {
        free(a);
        closesocket(s);
        engine->listen_count--;
        return -1;
    }
    engine->accept_threads[engine->accept_thread_count++] = h;
#else
    pthread_t tid;
    if (pthread_create(&tid, NULL, clash_accept_thread, a) != 0) {
        free(a);
        closesocket(s);
        engine->listen_count--;
        return -1;
    }
    engine->accept_threads[engine->accept_thread_count++] = tid;
#endif
    return 0;
}

int clash_engine_start(ClashEngine* engine, char* err_buf, size_t err_size) {
    if (!engine) return -1;
    clash_mutex_lock(&engine->lock);
    if (engine->running) {
        clash_mutex_unlock(&engine->lock);
        return 0;
    }
    if (!engine->config) {
        clash_mutex_unlock(&engine->lock);
        if (err_buf) snprintf(err_buf, err_size, "no config loaded");
        return -1;
    }
    int mixed_port = engine->config->mixed_port;
    int http_port = engine->config->http_port;
    int socks_port = engine->config->socks_port;
    bool allow_lan = engine->config->allow_lan;
    const char* bind_addr = allow_lan ? "0.0.0.0" : "127.0.0.1";
    char ctrl_addr[128];
    char ctrl_secret[128];
    snprintf(ctrl_addr, sizeof(ctrl_addr), "%s",
             engine->controller_addr[0] ? engine->controller_addr : engine->config->external_controller);
    snprintf(ctrl_secret, sizeof(ctrl_secret), "%s",
             engine->controller_secret[0] ? engine->controller_secret : engine->config->secret);

    engine->stop_requested = false;
    engine->listen_count = 0;
    engine->accept_thread_count = 0;
    clash_mutex_unlock(&engine->lock);

    g_active_engine = engine;

    if (mixed_port <= 0 && http_port <= 0 && socks_port <= 0) {
        mixed_port = 7890;
    }

    if (mixed_port > 0) {
        if (start_inbound_listener(engine, bind_addr, mixed_port, INBOUND_TYPE_MIXED) != 0) {
            if (err_buf) snprintf(err_buf, err_size, "failed to bind mixed-port %s:%d", bind_addr, mixed_port);
            clash_engine_stop(engine);
            return -1;
        }
        clash_engine_log(engine, CLASH_LOG_INFO, "clash", "Mixed (HTTP+SOCKS5) inbound listening at %s:%d", bind_addr, mixed_port);
    }
    if (http_port > 0 && http_port != mixed_port) {
        if (start_inbound_listener(engine, bind_addr, http_port, INBOUND_TYPE_HTTP) == 0) {
            clash_engine_log(engine, CLASH_LOG_INFO, "clash", "HTTP inbound listening at %s:%d", bind_addr, http_port);
        }
    }
    if (socks_port > 0 && socks_port != mixed_port && socks_port != http_port) {
        if (start_inbound_listener(engine, bind_addr, socks_port, INBOUND_TYPE_SOCKS5) == 0) {
            clash_engine_log(engine, CLASH_LOG_INFO, "clash", "SOCKS5 inbound listening at %s:%d", bind_addr, socks_port);
        }
    }

    /* Start traffic ticker */
#if PLATFORM_IS_WINDOWS
    engine->ticker_thread = (HANDLE)_beginthreadex(NULL, 0, clash_ticker_thread, engine, 0, NULL);
    engine->ticker_running = (engine->ticker_thread != NULL);
#else
    engine->ticker_running = (pthread_create(&engine->ticker_thread, NULL, clash_ticker_thread, engine) == 0);
#endif

    bool want_ctrl = false;
    ClashTunConfig tun_cfg;
    clash_mutex_lock(&engine->lock);
    want_ctrl = engine->controller_enabled;
    tun_cfg = engine->tun_config;
    clash_mutex_unlock(&engine->lock);

    if (want_ctrl && ctrl_addr[0]) {
        if (clash_controller_start(engine, ctrl_addr, ctrl_secret) != 0) {
            clash_engine_log(engine, CLASH_LOG_WARNING, "clash", "External controller failed to bind %s", ctrl_addr);
        }
    }

    if (tun_cfg.enable) {
        char tun_err[256] = {0};
        ClashTunRuntime* rt = clash_tun_runtime_start(engine, &tun_cfg, tun_err, sizeof(tun_err));
        clash_mutex_lock(&engine->lock);
        engine->tun_runtime = rt;
        if (rt) {
            snprintf(engine->tun_status, sizeof(engine->tun_status), "TUN (%s) 已启动: %s (%s)",
                     tun_cfg.driver, tun_cfg.device, tun_cfg.inet4_address);
        } else {
            snprintf(engine->tun_status, sizeof(engine->tun_status), "TUN 启动失败: %s",
                     tun_err[0] ? tun_err : "需要管理员权限");
        }
        clash_mutex_unlock(&engine->lock);
        if (!rt) {
            clash_engine_log(engine, CLASH_LOG_ERROR, "tun", "TUN start failed: %s", tun_err);
        }
    }

    clash_mutex_lock(&engine->lock);
    engine->running = true;
    clash_mutex_unlock(&engine->lock);
    notify_ui(engine);
    return 0;
}

void clash_engine_stop(ClashEngine* engine) {
    if (!engine) return;
    engine->stop_requested = true;

    ClashTunRuntime* tun_rt = NULL;
    clash_mutex_lock(&engine->lock);
    tun_rt = engine->tun_runtime;
    engine->tun_runtime = NULL;
    engine->tun_status[0] = '\0';
    clash_mutex_unlock(&engine->lock);
    if (tun_rt) {
        clash_tun_runtime_stop(tun_rt);
    }

    clash_controller_stop(engine);
    clash_engine_close_all_connections(engine);

    for (int i = 0; i < engine->listen_count; ++i) {
        if (engine->listen_sockets[i] != INVALID_SOCKET) {
            shutdown(engine->listen_sockets[i], SD_BOTH);
            closesocket(engine->listen_sockets[i]);
            engine->listen_sockets[i] = INVALID_SOCKET;
        }
    }
    for (int i = 0; i < engine->accept_thread_count; ++i) {
#if PLATFORM_IS_WINDOWS
        if (engine->accept_threads[i]) {
            WaitForSingleObject(engine->accept_threads[i], 3000);
            CloseHandle(engine->accept_threads[i]);
            engine->accept_threads[i] = NULL;
        }
#else
        pthread_join(engine->accept_threads[i], NULL);
#endif
    }
    engine->listen_count = 0;
    engine->accept_thread_count = 0;

    if (engine->ticker_running) {
#if PLATFORM_IS_WINDOWS
        WaitForSingleObject(engine->ticker_thread, 2000);
        CloseHandle(engine->ticker_thread);
        engine->ticker_thread = NULL;
#else
        pthread_join(engine->ticker_thread, NULL);
#endif
        engine->ticker_running = false;
    }

    clash_mutex_lock(&engine->lock);
    bool was_running = engine->running;
    engine->running = false;
    engine->up_bps = 0;
    engine->down_bps = 0;
    clash_mutex_unlock(&engine->lock);

    if (was_running) {
        clash_engine_log(engine, CLASH_LOG_INFO, "clash", "Clash core stopped");
    }
    notify_ui(engine);
}

bool clash_engine_is_running(ClashEngine* engine) {
    if (!engine) return false;
    clash_mutex_lock(&engine->lock);
    bool r = engine->running;
    clash_mutex_unlock(&engine->lock);
    return r;
}

/* --- Runtime controls --- */

void clash_engine_set_mode(ClashEngine* engine, ClashMode mode) {
    if (!engine) return;
    clash_mutex_lock(&engine->lock);
    if (engine->config) engine->config->mode = mode;
    clash_mutex_unlock(&engine->lock);
    clash_engine_log(engine, CLASH_LOG_INFO, "clash", "Mode switched to %s", clash_mode_name(mode));
}

ClashMode clash_engine_get_mode(ClashEngine* engine) {
    if (!engine) return CLASH_MODE_RULE;
    clash_mutex_lock(&engine->lock);
    ClashMode m = engine->config ? engine->config->mode : CLASH_MODE_RULE;
    clash_mutex_unlock(&engine->lock);
    return m;
}

void clash_engine_set_allow_lan(ClashEngine* engine, bool allow_lan) {
    if (!engine) return;
    clash_mutex_lock(&engine->lock);
    if (engine->config) engine->config->allow_lan = allow_lan;
    clash_mutex_unlock(&engine->lock);
}

bool clash_engine_get_allow_lan(ClashEngine* engine) {
    if (!engine) return false;
    clash_mutex_lock(&engine->lock);
    bool v = engine->config ? engine->config->allow_lan : false;
    clash_mutex_unlock(&engine->lock);
    return v;
}

void clash_engine_set_log_level(ClashEngine* engine, ClashLogLevel level) {
    if (!engine) return;
    clash_mutex_lock(&engine->lock);
    if (engine->config) engine->config->log_level = level;
    clash_mutex_unlock(&engine->lock);
}

ClashLogLevel clash_engine_get_log_level(ClashEngine* engine) {
    if (!engine) return CLASH_LOG_INFO;
    clash_mutex_lock(&engine->lock);
    ClashLogLevel l = engine->config ? engine->config->log_level : CLASH_LOG_INFO;
    clash_mutex_unlock(&engine->lock);
    return l;
}

int clash_engine_get_mixed_port(ClashEngine* engine) {
    if (!engine) return 7890;
    clash_mutex_lock(&engine->lock);
    int p = engine->config ? engine->config->mixed_port : 7890;
    clash_mutex_unlock(&engine->lock);
    return p;
}

void clash_engine_set_mixed_port(ClashEngine* engine, int port) {
    if (!engine || port <= 0 || port > 65535) return;
    clash_mutex_lock(&engine->lock);
    if (engine->config) engine->config->mixed_port = port;
    clash_mutex_unlock(&engine->lock);
}

void clash_engine_set_controller_enabled(ClashEngine* engine, bool enabled) {
    if (!engine) return;
    bool running = false;
    char addr[128] = {0}, sec[128] = {0};
    clash_mutex_lock(&engine->lock);
    engine->controller_enabled = enabled;
    running = engine->running;
    clash_mutex_unlock(&engine->lock);
    if (running) {
        if (enabled && !clash_controller_is_running(engine)) {
            clash_engine_get_controller(engine, addr, sizeof(addr), sec, sizeof(sec));
            if (addr[0]) clash_controller_start(engine, addr, sec);
        } else if (!enabled && clash_controller_is_running(engine)) {
            clash_controller_stop(engine);
        }
    }
}

bool clash_engine_get_controller_enabled(ClashEngine* engine) {
    if (!engine) return false;
    clash_mutex_lock(&engine->lock);
    bool e = engine->controller_enabled;
    clash_mutex_unlock(&engine->lock);
    return e;
}

int clash_engine_set_tun_config(ClashEngine* engine, const ClashTunConfig* cfg, char* err_buf, size_t err_size) {
    if (!engine || !cfg) return -1;
    ClashTunRuntime* old_rt = NULL;
    bool running = false;

    clash_mutex_lock(&engine->lock);
    engine->tun_config = *cfg;
    if (engine->config) engine->config->tun = *cfg;
    old_rt = engine->tun_runtime;
    engine->tun_runtime = NULL;
    running = engine->running;
    clash_mutex_unlock(&engine->lock);

    if (old_rt) {
        clash_tun_runtime_stop(old_rt);
    }

    if (!cfg->enable) {
        clash_mutex_lock(&engine->lock);
        engine->tun_status[0] = '\0';
        clash_mutex_unlock(&engine->lock);
        notify_ui(engine);
        return 0;
    }

    if (!running) {
        clash_mutex_lock(&engine->lock);
        snprintf(engine->tun_status, sizeof(engine->tun_status), "已启用 (%s)，启动核心后生效", cfg->driver);
        clash_mutex_unlock(&engine->lock);
        notify_ui(engine);
        return 0;
    }

    char err[256] = {0};
    ClashTunRuntime* rt = clash_tun_runtime_start(engine, cfg, err, sizeof(err));
    clash_mutex_lock(&engine->lock);
    engine->tun_runtime = rt;
    if (rt) {
        snprintf(engine->tun_status, sizeof(engine->tun_status), "TUN (%s) 运行中: %s (%s)",
                 cfg->driver, cfg->device, cfg->inet4_address);
    } else {
        snprintf(engine->tun_status, sizeof(engine->tun_status), "TUN 启动失败: %s", err);
    }
    clash_mutex_unlock(&engine->lock);
    notify_ui(engine);
    if (!rt) {
        if (err_buf && err_size > 0) snprintf(err_buf, err_size, "%s", err);
        return -1;
    }
    return 0;
}

void clash_engine_get_tun_config(ClashEngine* engine, ClashTunConfig* out) {
    if (!engine || !out) return;
    clash_mutex_lock(&engine->lock);
    *out = engine->tun_config;
    clash_mutex_unlock(&engine->lock);
}

bool clash_engine_is_tun_running(ClashEngine* engine) {
    if (!engine) return false;
    clash_mutex_lock(&engine->lock);
    bool r = engine->tun_runtime && clash_tun_runtime_is_running(engine->tun_runtime);
    clash_mutex_unlock(&engine->lock);
    return r;
}

void clash_engine_get_tun_status(ClashEngine* engine, char* status_out, size_t status_sz) {
    if (!status_out || status_sz == 0) return;
    status_out[0] = '\0';
    if (!engine) return;
    clash_mutex_lock(&engine->lock);
    snprintf(status_out, status_sz, "%s", engine->tun_status);
    clash_mutex_unlock(&engine->lock);
}

void clash_engine_set_controller(ClashEngine* engine, const char* addr, const char* secret) {
    if (!engine) return;
    clash_mutex_lock(&engine->lock);
    if (addr) snprintf(engine->controller_addr, sizeof(engine->controller_addr), "%s", addr);
    if (secret) snprintf(engine->controller_secret, sizeof(engine->controller_secret), "%s", secret);
    if (engine->config) {
        if (addr) snprintf(engine->config->external_controller, sizeof(engine->config->external_controller), "%s", addr);
        if (secret) snprintf(engine->config->secret, sizeof(engine->config->secret), "%s", secret);
    }
    clash_mutex_unlock(&engine->lock);
}

void clash_engine_get_controller(ClashEngine* engine, char* addr_out, size_t addr_sz,
                                 char* secret_out, size_t secret_sz) {
    if (!engine) return;
    clash_mutex_lock(&engine->lock);
    const char* addr = engine->active_controller_addr[0]
                     ? engine->active_controller_addr
                     : (engine->controller_addr[0]
                        ? engine->controller_addr
                        : (engine->config ? engine->config->external_controller : "127.0.0.1:9090"));
    const char* sec = engine->controller_running
                    ? engine->active_controller_secret
                    : (engine->controller_secret[0]
                       ? engine->controller_secret
                       : (engine->config ? engine->config->secret : ""));
    if (addr_out && addr_sz > 0) snprintf(addr_out, addr_sz, "%s", addr);
    if (secret_out && secret_sz > 0) snprintf(secret_out, secret_sz, "%s", sec);
    clash_mutex_unlock(&engine->lock);
}

bool clash_engine_select_proxy(ClashEngine* engine, const char* group_name, const char* member_name) {
    if (!engine || !group_name || !member_name) return false;
    bool ok = false;
    clash_mutex_lock(&engine->lock);
    if (engine->config) {
        int gi = clash_config_find_group(engine->config, group_name);
        if (gi >= 0) {
            ClashProxyGroup* g = &engine->config->groups[gi];
            for (int m = 0; m < g->member_count; ++m) {
                if (strcmp(g->members[m], member_name) == 0) {
                    g->selected_index = m;
                    ok = true;
                    break;
                }
            }
        }
    }
    clash_mutex_unlock(&engine->lock);
    if (ok) {
        clash_engine_log(engine, CLASH_LOG_INFO, "clash", "Selected [%s] in group [%s]", member_name, group_name);
    }
    return ok;
}

/* --- Real Latency Testing over loopback socket pair --- */

typedef struct {
    SOCKET worker_sock;
    EndpointConfig ep;
    ProxySession session;
} DelayWorkerArgs;

#if PLATFORM_IS_WINDOWS
static unsigned __stdcall delay_probe_worker(void* raw)
#else
static void* delay_probe_worker(void* raw)
#endif
{
    DelayWorkerArgs* a = (DelayWorkerArgs*)raw;
    dispatch_endpoint(a->worker_sock, &a->ep, &a->session);
    shutdown(a->worker_sock, SD_BOTH);
    closesocket(a->worker_sock);
    free(a);
#if PLATFORM_IS_WINDOWS
    return 0;
#else
    return NULL;
#endif
}

static void parse_http_url_parts(const char* url, char* host_out, size_t host_sz,
                                 uint16_t* port_out, char* path_out, size_t path_sz) {
    snprintf(host_out, host_sz, "cp.cloudflare.com");
    *port_out = 80;
    snprintf(path_out, path_sz, "/generate_204");
    if (!url || !url[0]) return;
    const char* p = strstr(url, "://");
    if (p) {
        if (strncmp(url, "https://", 8) == 0) *port_out = 443;
        p += 3;
    } else {
        p = url;
    }
    const char* slash = strchr(p, '/');
    char hostport[256];
    size_t hplen = slash ? (size_t)(slash - p) : strlen(p);
    if (hplen >= sizeof(hostport)) hplen = sizeof(hostport) - 1;
    memcpy(hostport, p, hplen);
    hostport[hplen] = '\0';
    if (slash) snprintf(path_out, path_sz, "%s", slash);
    char* colon = strchr(hostport, ':');
    if (colon) {
        *colon = '\0';
        int prt = atoi(colon + 1);
        if (prt > 0 && prt <= 65535) *port_out = (uint16_t)prt;
    }
    if (hostport[0]) snprintf(host_out, host_sz, "%s", hostport);
}

static int recv_with_timeout(SOCKET s, char* buf, size_t cap, int timeout_ms) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(s, &rfds);
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    int rc = select((int)(s + 1), &rfds, NULL, NULL, &tv);
    if (rc <= 0) return -1;
    return recv(s, buf, (int)cap, 0);
}

int clash_engine_test_proxy_delay(ClashEngine* engine, const char* proxy_name,
                                  const char* test_url, int timeout_ms) {
    if (!engine || !proxy_name) return -1;
    if (timeout_ms <= 0) timeout_ms = 5000;
    if (!test_url || !test_url[0]) test_url = "http://cp.cloudflare.com/generate_204";

    EndpointConfig ep;
    int proxy_idx = -1;
    clash_mutex_lock(&engine->lock);
    if (engine->config) {
        proxy_idx = clash_config_find_proxy(engine->config, proxy_name);
        if (proxy_idx < 0) {
            /* If proxy_name is a group, resolve its active proxy */
            ClashMatchResult m;
            clash_config_resolve_policy(engine->config, proxy_name, &m);
            proxy_idx = m.proxy_index;
        }
        if (proxy_idx >= 0 && proxy_idx < engine->config->proxy_count) {
            ep = engine->config->proxies[proxy_idx];
        }
    }
    clash_mutex_unlock(&engine->lock);

    if (proxy_idx < 0) return -1;

    char host[256], path[256];
    uint16_t port = 80;
    parse_http_url_parts(test_url, host, sizeof(host), &port, path, sizeof(path));
    /* Use plain HTTP port 80 for lightweight direct probe if URL was https */
    if (port == 443) port = 80;

    SOCKET pair[2];
    if (create_loopback_pair(pair) != 0) return -1;

    DelayWorkerArgs* wa = (DelayWorkerArgs*)calloc(1, sizeof(DelayWorkerArgs));
    if (!wa) {
        closesocket(pair[0]);
        closesocket(pair[1]);
        return -1;
    }
    wa->worker_sock = pair[1];
    wa->ep = ep;
    wa->session.handshake_type = CLIENT_HANDSHAKE_HTTP_CONNECT;
    wa->session.destination.type = DEST_ADDR_DOMAIN;
    snprintf(wa->session.destination.host, sizeof(wa->session.destination.host), "%s", host);
    wa->session.destination.port = port;

    int64_t t0 = clash_now_ms();
    g_active_engine = engine;

#if PLATFORM_IS_WINDOWS
    HANDLE h = (HANDLE)_beginthreadex(NULL, 0, delay_probe_worker, wa, 0, NULL);
    if (!h) { free(wa); closesocket(pair[0]); closesocket(pair[1]); return -1; }
    CloseHandle(h);
#else
    pthread_t tid;
    if (pthread_create(&tid, NULL, delay_probe_worker, wa) != 0) {
        free(wa); closesocket(pair[0]); closesocket(pair[1]); return -1;
    }
    pthread_detach(tid);
#endif

    /* Wait for HTTP/1.1 200 Connection Established from outbound handler */
    char buf[1024];
    int n = recv_with_timeout(pair[0], buf, sizeof(buf) - 1, timeout_ms);
    int delay_ms = -1;
    if (n > 0) {
        buf[n] = '\0';
        if (strstr(buf, " 200 ") != NULL) {
            char req[512];
            int rlen = snprintf(req, sizeof(req),
                "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Pulse-C/1.0\r\nConnection: close\r\n\r\n",
                path, host);
            if (send_all_socket(pair[0], (const uint8_t*)req, (size_t)rlen) == 0) {
                int rem = timeout_ms - (int)(clash_now_ms() - t0);
                if (rem < 500) rem = 500;
                int rn = recv_with_timeout(pair[0], buf, sizeof(buf) - 1, rem);
                if (rn > 0) {
                    buf[rn] = '\0';
                    if (strncmp(buf, "HTTP/", 5) == 0) {
                        int elapsed = (int)(clash_now_ms() - t0);
                        delay_ms = elapsed > 0 ? elapsed : 1;
                    }
                }
            }
        }
    }

    shutdown(pair[0], SD_BOTH);
    closesocket(pair[0]);

    clash_mutex_lock(&engine->lock);
    if (engine->config && proxy_idx >= 0 && proxy_idx < engine->config->proxy_count &&
        strcmp(engine->config->proxies[proxy_idx].name, ep.name) == 0) {
        engine->config->proxies[proxy_idx].delay_ms = delay_ms;
        engine->delay_revision++;
    }
    clash_mutex_unlock(&engine->lock);
    notify_ui(engine);
    return delay_ms;
}

uint64_t clash_engine_get_delay_revision(ClashEngine* engine) {
    if (!engine) return 0;
    clash_mutex_lock(&engine->lock);
    uint64_t rev = engine->delay_revision;
    clash_mutex_unlock(&engine->lock);
    return rev;
}

typedef struct {
    ClashEngine* engine;
    char group_name[ENDPOINT_LABEL_LEN];
    char test_url[256];
    int timeout_ms;
} GroupTestArgs;

typedef struct {
    ClashEngine* engine;
    char** names;
    int count;
    int next_idx;
    ClashMutex idx_lock;
    char test_url[256];
    int timeout_ms;
} GroupTestPool;

#if PLATFORM_IS_WINDOWS
static unsigned __stdcall group_test_worker(void* raw)
#else
static void* group_test_worker(void* raw)
#endif
{
    GroupTestPool* pool = (GroupTestPool*)raw;
    for (;;) {
        int i = -1;
        clash_mutex_lock(&pool->idx_lock);
        if (pool->next_idx < pool->count) i = pool->next_idx++;
        clash_mutex_unlock(&pool->idx_lock);
        if (i < 0) break;
        clash_engine_test_proxy_delay(pool->engine, pool->names[i], pool->test_url, pool->timeout_ms);
    }
#if PLATFORM_IS_WINDOWS
    return 0;
#else
    return NULL;
#endif
}

#if PLATFORM_IS_WINDOWS
static unsigned __stdcall group_test_thread(void* raw)
#else
static void* group_test_thread(void* raw)
#endif
{
    GroupTestArgs* a = (GroupTestArgs*)raw;
    ClashEngine* engine = a->engine;

    GroupTestPool pool;
    memset(&pool, 0, sizeof(pool));
    pool.engine = engine;
    snprintf(pool.test_url, sizeof(pool.test_url), "%s", a->test_url);
    pool.timeout_ms = a->timeout_ms;
    clash_mutex_init(&pool.idx_lock);

    clash_mutex_lock(&engine->lock);
    if (engine->config) {
        int gi = clash_config_find_group(engine->config, a->group_name);
        if (gi >= 0) {
            ClashProxyGroup* g = &engine->config->groups[gi];
            pool.names = (char**)calloc((size_t)g->member_count, sizeof(char*));
            if (pool.names) {
                for (int i = 0; i < g->member_count; ++i) {
                    if (clash_config_find_proxy(engine->config, g->members[i]) >= 0) {
                        size_t l = strlen(g->members[i]);
                        pool.names[pool.count] = (char*)malloc(l + 1);
                        if (pool.names[pool.count]) {
                            memcpy(pool.names[pool.count], g->members[i], l + 1);
                            pool.count++;
                        }
                    }
                }
            }
        }
    }
    clash_mutex_unlock(&engine->lock);

    clash_engine_log(engine, CLASH_LOG_INFO, "clash", "Testing latency for %d nodes in [%s] (8 workers)...", pool.count, a->group_name);
    int workers = pool.count < 8 ? pool.count : 8;
    if (workers > 0) {
        ClashThread threads[8];
        int started = 0;
        for (int w = 0; w < workers; ++w) {
#if PLATFORM_IS_WINDOWS
            HANDLE h = (HANDLE)_beginthreadex(NULL, 0, group_test_worker, &pool, 0, NULL);
            if (h) threads[started++] = h;
#else
            if (pthread_create(&threads[started], NULL, group_test_worker, &pool) == 0) started++;
#endif
        }
        for (int w = 0; w < started; ++w) {
#if PLATFORM_IS_WINDOWS
            WaitForSingleObject(threads[w], INFINITE);
            CloseHandle(threads[w]);
#else
            pthread_join(threads[w], NULL);
#endif
        }
    }

    for (int i = 0; i < pool.count; ++i) free(pool.names[i]);
    free(pool.names);
    clash_mutex_destroy(&pool.idx_lock);
    clash_mutex_lock(&engine->lock);
    engine->delay_revision++;
    clash_mutex_unlock(&engine->lock);
    clash_engine_log(engine, CLASH_LOG_INFO, "clash", "Latency test finished for [%s]", a->group_name);
    notify_ui(engine);
    free(a);
#if PLATFORM_IS_WINDOWS
    return 0;
#else
    return NULL;
#endif
}

void clash_engine_test_group_async(ClashEngine* engine, const char* group_name,
                                   const char* test_url, int timeout_ms) {
    if (!engine || !group_name) return;
    GroupTestArgs* a = (GroupTestArgs*)calloc(1, sizeof(GroupTestArgs));
    if (!a) return;
    a->engine = engine;
    snprintf(a->group_name, sizeof(a->group_name), "%s", group_name);
    snprintf(a->test_url, sizeof(a->test_url), "%s", (test_url && test_url[0]) ? test_url : "http://cp.cloudflare.com/generate_204");
    a->timeout_ms = timeout_ms > 0 ? timeout_ms : 4000;
#if PLATFORM_IS_WINDOWS
    HANDLE h = (HANDLE)_beginthreadex(NULL, 0, group_test_thread, a, 0, NULL);
    if (h) CloseHandle(h);
    else free(a);
#else
    pthread_t tid;
    if (pthread_create(&tid, NULL, group_test_thread, a) == 0) pthread_detach(tid);
    else free(a);
#endif
}

/* --- Snapshots --- */

void clash_engine_get_traffic(ClashEngine* engine, ClashTrafficStats* stats,
                              float* up_history_kbps, float* down_history_kbps, int max_points, int* out_points) {
    if (!engine) return;
    clash_mutex_lock(&engine->lock);
    if (stats) {
        stats->up_bps = engine->up_bps;
        stats->down_bps = engine->down_bps;
        stats->up_total = engine->up_total;
        stats->down_total = engine->down_total;
        stats->memory_bytes = clash_get_process_memory_bytes();
    }
    if (up_history_kbps && down_history_kbps && max_points > 0) {
        int n = engine->history_count < max_points ? engine->history_count : max_points;
        int start = engine->history_count - n;
        for (int i = 0; i < n; ++i) {
            up_history_kbps[i] = engine->up_history[start + i];
            down_history_kbps[i] = engine->down_history[start + i];
        }
        if (out_points) *out_points = n;
    } else if (out_points) {
        *out_points = 0;
    }
    clash_mutex_unlock(&engine->lock);
}

int clash_engine_get_connections(ClashEngine* engine, ClashConnection* out, int max_count) {
    if (!engine || !out || max_count <= 0) return 0;
    int n = 0;
    clash_mutex_lock(&engine->lock);
    for (int i = 0; i < CLASH_MAX_CONNECTIONS && n < max_count; ++i) {
        if (engine->connections[i].active) {
            out[n++] = engine->connections[i];
        }
    }
    clash_mutex_unlock(&engine->lock);
    return n;
}

int clash_engine_get_closed_connections(ClashEngine* engine, ClashConnection* out, int max_count) {
    if (!engine || !out || max_count <= 0) return 0;
    clash_mutex_lock(&engine->lock);
    int total = engine->closed_count;
    int take = total < max_count ? total : max_count;
    for (int i = 0; i < take; ++i) {
        /* Return newest closed first */
        int idx = (engine->closed_head + total - 1 - i) % CLASH_MAX_CLOSED_CONNECTIONS;
        out[i] = engine->closed_connections[idx];
    }
    clash_mutex_unlock(&engine->lock);
    return take;
}

void clash_engine_clear_closed_connections(ClashEngine* engine) {
    if (!engine) return;
    clash_mutex_lock(&engine->lock);
    engine->closed_head = 0;
    engine->closed_count = 0;
    clash_mutex_unlock(&engine->lock);
}

int clash_engine_close_connection(ClashEngine* engine, uint64_t conn_id) {
    if (!engine) return -1;
    int found = -1;
    clash_mutex_lock(&engine->lock);
    for (int i = 0; i < CLASH_MAX_CONNECTIONS; ++i) {
        if (engine->connections[i].active && engine->connections[i].id == conn_id) {
            if (engine->connections[i].client_socket != INVALID_SOCKET) {
                shutdown(engine->connections[i].client_socket, SD_BOTH);
            }
            found = 0;
            break;
        }
    }
    clash_mutex_unlock(&engine->lock);
    return found;
}

void clash_engine_close_all_connections(ClashEngine* engine) {
    if (!engine) return;
    clash_mutex_lock(&engine->lock);
    for (int i = 0; i < CLASH_MAX_CONNECTIONS; ++i) {
        if (engine->connections[i].active && engine->connections[i].client_socket != INVALID_SOCKET) {
            shutdown(engine->connections[i].client_socket, SD_BOTH);
        }
    }
    clash_mutex_unlock(&engine->lock);
}

ClashConfig* clash_engine_lock_config(ClashEngine* engine) {
    if (!engine) return NULL;
    clash_mutex_lock(&engine->lock);
    return engine->config;
}

void clash_engine_unlock_config(ClashEngine* engine) {
    if (!engine) return;
    clash_mutex_unlock(&engine->lock);
}

#include "clash/engine_internal.h"
#include "core/proxy.h"
#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if PLATFORM_IS_WINDOWS
#include <process.h>
#else
#include <arpa/inet.h>
#include <strings.h>
#include <unistd.h>
#endif

static int strcasecmp_c(const char* a, const char* b) {
#if PLATFORM_IS_WINDOWS
    return _stricmp(a, b);
#else
    return strcasecmp(a, b);
#endif
}

/* --- Dynamic string buffer for JSON/text responses --- */

typedef struct {
    char* data;
    size_t len;
    size_t cap;
} StrBuf;

static void sb_init(StrBuf* sb, size_t initial) {
    sb->cap = initial > 64 ? initial : 256;
    sb->data = (char*)malloc(sb->cap);
    sb->len = 0;
    if (sb->data) sb->data[0] = '\0';
}

static void sb_free(StrBuf* sb) {
    free(sb->data);
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

static void sb_reserve(StrBuf* sb, size_t extra) {
    if (!sb->data) return;
    if (sb->len + extra + 1 <= sb->cap) return;
    size_t next = sb->cap * 2;
    while (next < sb->len + extra + 1) next *= 2;
    char* grown = (char*)realloc(sb->data, next);
    if (!grown) return;
    sb->data = grown;
    sb->cap = next;
}

static void sb_append(StrBuf* sb, const char* s) {
    if (!s || !sb->data) return;
    size_t n = strlen(s);
    sb_reserve(sb, n);
    if (sb->len + n + 1 > sb->cap) return;
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

static void sb_appendf(StrBuf* sb, const char* fmt, ...) {
    if (!sb->data) return;
    char tmp[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    size_t len = (size_t)n < sizeof(tmp) ? (size_t)n : sizeof(tmp) - 1;
    sb_reserve(sb, len);
    if (sb->len + len + 1 > sb->cap) return;
    memcpy(sb->data + sb->len, tmp, len);
    sb->len += len;
    sb->data[sb->len] = '\0';
}

static void sb_append_json_str(StrBuf* sb, const char* s) {
    sb_append(sb, "\"");
    if (s) {
        for (const unsigned char* p = (const unsigned char*)s; *p; ++p) {
            if (*p == '"') sb_append(sb, "\\\"");
            else if (*p == '\\') sb_append(sb, "\\\\");
            else if (*p == '\n') sb_append(sb, "\\n");
            else if (*p == '\r') sb_append(sb, "\\r");
            else if (*p == '\t') sb_append(sb, "\\t");
            else if (*p < 0x20) sb_appendf(sb, "\\u%04x", (unsigned)*p);
            else {
                sb_reserve(sb, 1);
                if (sb->len + 2 <= sb->cap) {
                    sb->data[sb->len++] = (char)*p;
                    sb->data[sb->len] = '\0';
                }
            }
        }
    }
    sb_append(sb, "\"");
}

/* --- URL decode & query helpers --- */

static int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void url_decode(const char* src, char* dst, size_t dst_sz) {
    size_t o = 0;
    for (size_t i = 0; src[i] && o + 1 < dst_sz; ++i) {
        if (src[i] == '%' && src[i + 1] && src[i + 2]) {
            int hi = hex_digit(src[i + 1]);
            int lo = hex_digit(src[i + 2]);
            if (hi >= 0 && lo >= 0) {
                dst[o++] = (char)((hi << 4) | lo);
                i += 2;
                continue;
            }
        } else if (src[i] == '+') {
            dst[o++] = ' ';
            continue;
        }
        dst[o++] = src[i];
    }
    dst[o] = '\0';
}

static bool query_param(const char* query, const char* key, char* out, size_t out_sz) {
    if (out && out_sz > 0) out[0] = '\0';
    if (!query || !key) return false;
    size_t klen = strlen(key);
    const char* p = query;
    while (*p) {
        const char* amp = strchr(p, '&');
        size_t seg_len = amp ? (size_t)(amp - p) : strlen(p);
        if (seg_len > klen && strncmp(p, key, klen) == 0 && p[klen] == '=') {
            char raw[512];
            size_t vlen = seg_len - klen - 1;
            if (vlen >= sizeof(raw)) vlen = sizeof(raw) - 1;
            memcpy(raw, p + klen + 1, vlen);
            raw[vlen] = '\0';
            url_decode(raw, out, out_sz);
            return true;
        }
        if (!amp) break;
        p = amp + 1;
    }
    return false;
}

/* Simple JSON field extractor for small request bodies ({"name":"...","mode":"..."}) */
static bool json_extract_string(const char* body, const char* key, char* out, size_t out_sz) {
    if (!body || !key || !out || out_sz == 0) return false;
    char needle[128];
    snprintf(needle, sizeof(needle), "\"%s\"", key);
    const char* p = strstr(body, needle);
    if (!p) return false;
    p += strlen(needle);
    while (*p && (isspace((unsigned char)*p) || *p == ':')) p++;
    if (*p != '"') return false;
    p++;
    size_t o = 0;
    while (*p && *p != '"' && o + 1 < out_sz) {
        if (*p == '\\' && p[1]) {
            p++;
            if (*p == 'n') out[o++] = '\n';
            else if (*p == 'r') out[o++] = '\r';
            else if (*p == 't') out[o++] = '\t';
            else out[o++] = *p;
        } else {
            out[o++] = *p;
        }
        p++;
    }
    out[o] = '\0';
    return true;
}

static bool json_extract_bool(const char* body, const char* key, bool* out) {
    if (!body || !key || !out) return false;
    char needle[128];
    snprintf(needle, sizeof(needle), "\"%s\"", key);
    const char* p = strstr(body, needle);
    if (!p) return false;
    p += strlen(needle);
    while (*p && (isspace((unsigned char)*p) || *p == ':')) p++;
    if (strncmp(p, "true", 4) == 0) { *out = true; return true; }
    if (strncmp(p, "false", 5) == 0) { *out = false; return true; }
    return false;
}

static bool json_extract_int(const char* body, const char* key, int* out) {
    if (!body || !key || !out) return false;
    char needle[128];
    snprintf(needle, sizeof(needle), "\"%s\"", key);
    const char* p = strstr(body, needle);
    if (!p) return false;
    p += strlen(needle);
    while (*p && (isspace((unsigned char)*p) || *p == ':')) p++;
    if (!isdigit((unsigned char)*p) && *p != '-') return false;
    *out = atoi(p);
    return true;
}

/* --- HTTP response helpers --- */

static void send_http_response(SOCKET sock, int status, const char* status_text,
                               const char* content_type, const char* body, size_t body_len) {
    char header[512];
    int hlen = snprintf(header, sizeof(header),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Cache-Control: no-store\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "Access-Control-Allow-Origin: *\r\n"
        "Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS\r\n"
        "Access-Control-Allow-Headers: Content-Type, Authorization\r\n"
        "Connection: close\r\n\r\n",
        status, status_text, content_type, body_len);
    send_all_socket(sock, (const uint8_t*)header, (size_t)hlen);
    if (body && body_len > 0) {
        send_all_socket(sock, (const uint8_t*)body, body_len);
    }
}

static int send_http_chunk(SOCKET sock, const char* data, size_t len) {
    if (len == 0) return 0;
    char hdr[32];
    int hlen = snprintf(hdr, sizeof(hdr), "%zx\r\n", len);
    if (send_all_socket(sock, (const uint8_t*)hdr, (size_t)hlen) != 0) return -1;
    if (send_all_socket(sock, (const uint8_t*)data, len) != 0) return -1;
    if (send_all_socket(sock, (const uint8_t*)"\r\n", 2) != 0) return -1;
    return 0;
}

static bool log_matches_filter(const ClashLogEntry* e, const char* level_filter, const char* source_filter) {
    if (level_filter && level_filter[0] && strcasecmp_c(level_filter, "all") != 0) {
        const char* want = strcasecmp_c(level_filter, "warn") == 0 ? "warning" : level_filter;
        if (strcasecmp_c(clash_log_level_name(e->level), want) != 0) return false;
    }
    if (source_filter && source_filter[0] && strcasecmp_c(source_filter, "all") != 0) {
        if (strcasecmp_c(e->source, source_filter) != 0) return false;
    }
    return true;
}

static void format_log_entry_plain(const ClashLogEntry* e, StrBuf* sb) {
    time_t t = (time_t)e->time_sec;
    struct tm tm_buf;
#if PLATFORM_IS_WINDOWS
    localtime_s(&tm_buf, &t);
#else
    localtime_r(&t, &tm_buf);
#endif
    char ts[32];
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm_buf);
    sb_appendf(sb, "%s [%s] [%s] %s\n", ts, clash_log_level_name(e->level), e->source, e->message);
}

static void format_log_entry_json(const ClashLogEntry* e, StrBuf* sb) {
    sb_appendf(sb, "{\"time\":%lld,\"level\":", (long long)e->time_sec);
    sb_append_json_str(sb, clash_log_level_name(e->level));
    sb_append(sb, ",\"source\":");
    sb_append_json_str(sb, e->source);
    sb_append(sb, ",\"message\":");
    sb_append_json_str(sb, e->message);
    sb_append(sb, "}");
}

/* --- Endpoint handlers --- */

static void handle_logs_recent(ClashEngine* engine, SOCKET sock, const char* query, const char* accept_hdr) {
    char tail_s[32] = {0}, level_f[32] = {0}, source_f[32] = {0}, fmt[32] = {0}, stream_s[16] = {0}, follow_s[16] = {0};
    query_param(query, "tail", tail_s, sizeof(tail_s));
    query_param(query, "level", level_f, sizeof(level_f));
    query_param(query, "source", source_f, sizeof(source_f));
    query_param(query, "format", fmt, sizeof(fmt));
    query_param(query, "stream", stream_s, sizeof(stream_s));
    query_param(query, "follow", follow_s, sizeof(follow_s));

    int tail = atoi(tail_s);
    if (tail <= 0) tail = 500;
    if (tail > CLASH_MAX_LOG_ENTRIES) tail = CLASH_MAX_LOG_ENTRIES;

    bool want_sse = strcasecmp_c(fmt, "sse") == 0 || (accept_hdr && strstr(accept_hdr, "text/event-stream") != NULL);
    bool want_ndjson = strcasecmp_c(fmt, "ndjson") == 0;
    bool want_stream = want_sse || want_ndjson ||
                       strcasecmp_c(stream_s, "1") == 0 || strcasecmp_c(stream_s, "true") == 0 ||
                       strcasecmp_c(follow_s, "1") == 0 || strcasecmp_c(follow_s, "true") == 0;

    if (want_stream) {
        ClashLogEntry* init_buf = (ClashLogEntry*)calloc((size_t)tail, sizeof(ClashLogEntry));
        int init_n = 0;
        int sub_id = clash_engine_log_subscribe(engine, init_buf, tail, &init_n);
        if (sub_id < 0) {
            free(init_buf);
            send_http_response(sock, 503, "Service Unavailable", "application/json", "{\"message\":\"too many log subscribers\"}", 38);
            return;
        }

        const char* ctype = want_sse ? "text/event-stream; charset=utf-8"
                          : (want_ndjson ? "application/x-ndjson; charset=utf-8" : "text/plain; charset=utf-8");
        char hdr[512];
        int hlen = snprintf(hdr, sizeof(hdr),
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: %s\r\n"
            "Transfer-Encoding: chunked\r\n"
            "Cache-Control: no-cache, no-store, must-revalidate\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "X-Accel-Buffering: no\r\n"
            "Access-Control-Allow-Origin: *\r\n\r\n", ctype);
        if (send_all_socket(sock, (const uint8_t*)hdr, (size_t)hlen) != 0) {
            clash_engine_log_unsubscribe(engine, sub_id);
            free(init_buf);
            return;
        }

        StrBuf sb;
        sb_init(&sb, 4096);
        for (int i = 0; i < init_n; ++i) {
            if (!log_matches_filter(&init_buf[i], level_f, source_f)) continue;
            if (want_sse) {
                sb_append(&sb, "data: ");
                format_log_entry_json(&init_buf[i], &sb);
                sb_append(&sb, "\n\n");
            } else if (want_ndjson) {
                format_log_entry_json(&init_buf[i], &sb);
                sb_append(&sb, "\n");
            } else {
                format_log_entry_plain(&init_buf[i], &sb);
            }
        }
        free(init_buf);
        if (sb.len > 0 && send_http_chunk(sock, sb.data, sb.len) != 0) {
            sb_free(&sb);
            clash_engine_log_unsubscribe(engine, sub_id);
            return;
        }

        int idle_ticks = 0;
        while (!engine->controller_stop) {
            ClashLogEntry entry;
            bool sent_any = false;
            while (clash_engine_log_pop(engine, sub_id, &entry)) {
                if (!log_matches_filter(&entry, level_f, source_f)) continue;
                sb.len = 0;
                sb.data[0] = '\0';
                if (want_sse) {
                    sb_append(&sb, "data: ");
                    format_log_entry_json(&entry, &sb);
                    sb_append(&sb, "\n\n");
                } else if (want_ndjson) {
                    format_log_entry_json(&entry, &sb);
                    sb_append(&sb, "\n");
                } else {
                    format_log_entry_plain(&entry, &sb);
                }
                if (send_http_chunk(sock, sb.data, sb.len) != 0) {
                    goto stream_done;
                }
                sent_any = true;
                idle_ticks = 0;
            }
            if (!sent_any) {
                /* Check if peer closed the connection */
                fd_set rfds;
                FD_ZERO(&rfds);
                FD_SET(sock, &rfds);
                struct timeval tv = {0, 100000}; /* 100 ms */
                int rc = select((int)(sock + 1), &rfds, NULL, NULL, &tv);
                if (rc > 0) {
                    char probe;
                    int r = recv(sock, &probe, 1, MSG_PEEK);
                    if (r <= 0) break;
                }
                idle_ticks++;
                if (want_sse && idle_ticks >= 150) {
                    if (send_http_chunk(sock, ": ping\n\n", 8) != 0) break;
                    idle_ticks = 0;
                }
            }
        }
    stream_done:
        sb_free(&sb);
        clash_engine_log_unsubscribe(engine, sub_id);
        return;
    }

    bool want_json = strcasecmp_c(fmt, "json") == 0 || (accept_hdr && strstr(accept_hdr, "application/json") != NULL);
    ClashLogEntry* items = (ClashLogEntry*)calloc((size_t)tail, sizeof(ClashLogEntry));
    int n = clash_engine_get_logs(engine, items, tail);

    StrBuf sb;
    sb_init(&sb, 4096);
    if (want_json) {
        sb_append(&sb, "[");
        bool first = true;
        for (int i = 0; i < n; ++i) {
            if (!log_matches_filter(&items[i], level_f, source_f)) continue;
            if (!first) sb_append(&sb, ",");
            first = false;
            format_log_entry_json(&items[i], &sb);
        }
        sb_append(&sb, "]");
        send_http_response(sock, 200, "OK", "application/json; charset=utf-8", sb.data, sb.len);
    } else {
        for (int i = 0; i < n; ++i) {
            if (!log_matches_filter(&items[i], level_f, source_f)) continue;
            format_log_entry_plain(&items[i], &sb);
        }
        send_http_response(sock, 200, "OK", "text/plain; charset=utf-8", sb.data, sb.len);
    }
    sb_free(&sb);
    free(items);
}

static void handle_get_proxies(ClashEngine* engine, SOCKET sock) {
    StrBuf sb;
    sb_init(&sb, 8192);
    sb_append(&sb, "{\"proxies\":{");
    sb_append(&sb, "\"DIRECT\":{\"name\":\"DIRECT\",\"type\":\"Direct\",\"history\":[]},");
    sb_append(&sb, "\"REJECT\":{\"name\":\"REJECT\",\"type\":\"Reject\",\"history\":[]}");

    ClashConfig* cfg = clash_engine_lock_config(engine);
    if (cfg) {
        for (int i = 0; i < cfg->group_count; ++i) {
            const ClashProxyGroup* g = &cfg->groups[i];
            sb_append(&sb, ",");
            sb_append_json_str(&sb, g->name);
            sb_append(&sb, ":{\"name\":");
            sb_append_json_str(&sb, g->name);
            sb_append(&sb, ",\"type\":");
            sb_append_json_str(&sb, clash_group_type_name(g->type));
            const char* now_name = (g->selected_index >= 0 && g->selected_index < g->member_count)
                                   ? g->members[g->selected_index] : "";
            sb_append(&sb, ",\"now\":");
            sb_append_json_str(&sb, now_name);
            sb_append(&sb, ",\"all\":[");
            for (int m = 0; m < g->member_count; ++m) {
                if (m > 0) sb_append(&sb, ",");
                sb_append_json_str(&sb, g->members[m]);
            }
            sb_append(&sb, "],\"history\":[]}");
        }
        for (int i = 0; i < cfg->proxy_count; ++i) {
            const EndpointConfig* ep = &cfg->proxies[i];
            sb_append(&sb, ",");
            sb_append_json_str(&sb, ep->name);
            sb_append(&sb, ":{\"name\":");
            sb_append_json_str(&sb, ep->name);
            sb_append(&sb, ",\"type\":");
            sb_append_json_str(&sb, clash_endpoint_type_name(ep->type));
            sb_appendf(&sb, ",\"udp\":%s,\"history\":[", ep->udp ? "true" : "false");
            if (ep->delay_ms > 0) {
                sb_appendf(&sb, "{\"delay\":%d}", ep->delay_ms);
            }
            sb_append(&sb, "]}");
        }
    }
    clash_engine_unlock_config(engine);

    sb_append(&sb, "}}");
    send_http_response(sock, 200, "OK", "application/json; charset=utf-8", sb.data, sb.len);
    sb_free(&sb);
}

static void handle_get_rules(ClashEngine* engine, SOCKET sock) {
    StrBuf sb;
    sb_init(&sb, 8192);
    sb_append(&sb, "{\"rules\":[");
    ClashConfig* cfg = clash_engine_lock_config(engine);
    if (cfg) {
        for (int i = 0; i < cfg->rule_count; ++i) {
            if (i > 0) sb_append(&sb, ",");
            sb_append(&sb, "{\"type\":");
            sb_append_json_str(&sb, clash_rule_type_name(cfg->rules[i]->type));
            sb_append(&sb, ",\"payload\":");
            sb_append_json_str(&sb, cfg->rules[i]->payload);
            sb_append(&sb, ",\"proxy\":");
            sb_append_json_str(&sb, cfg->rules[i]->target);
            sb_append(&sb, "}");
        }
    }
    clash_engine_unlock_config(engine);
    sb_append(&sb, "]}");
    send_http_response(sock, 200, "OK", "application/json; charset=utf-8", sb.data, sb.len);
    sb_free(&sb);
}

static void handle_get_connections(ClashEngine* engine, SOCKET sock) {
    ClashTrafficStats stats;
    clash_engine_get_traffic(engine, &stats, NULL, NULL, 0, NULL);
    ClashConnection* conns = (ClashConnection*)calloc(CLASH_MAX_CONNECTIONS, sizeof(ClashConnection));
    int n = clash_engine_get_connections(engine, conns, CLASH_MAX_CONNECTIONS);

    StrBuf sb;
    sb_init(&sb, 4096);
    sb_appendf(&sb, "{\"downloadTotal\":%llu,\"uploadTotal\":%llu,\"connections\":[",
               (unsigned long long)stats.down_total, (unsigned long long)stats.up_total);
    for (int i = 0; i < n; ++i) {
        if (i > 0) sb_append(&sb, ",");
        sb_appendf(&sb, "{\"id\":\"%llu\",\"upload\":%llu,\"download\":%llu,\"rule\":",
                   (unsigned long long)conns[i].id,
                   (unsigned long long)conns[i].upload_bytes,
                   (unsigned long long)conns[i].download_bytes);
        sb_append_json_str(&sb, conns[i].rule_type);
        sb_append(&sb, ",\"rulePayload\":");
        sb_append_json_str(&sb, conns[i].rule_payload);
        sb_append(&sb, ",\"chains\":[");
        sb_append_json_str(&sb, conns[i].chain);
        sb_append(&sb, "],\"metadata\":{\"network\":");
        sb_append_json_str(&sb, conns[i].network);
        sb_append(&sb, ",\"type\":");
        sb_append_json_str(&sb, conns[i].inbound_type);
        sb_append(&sb, ",\"host\":");
        sb_append_json_str(&sb, conns[i].host);
        sb_append(&sb, ",\"destinationIP\":");
        sb_append_json_str(&sb, conns[i].dst_ip);
        sb_appendf(&sb, ",\"destinationPort\":\"%u\",\"sourceIP\":", (unsigned)conns[i].dst_port);
        sb_append_json_str(&sb, conns[i].src_ip);
        sb_appendf(&sb, ",\"sourcePort\":\"%u\"}}", (unsigned)conns[i].src_port);
    }
    sb_append(&sb, "]}");
    send_http_response(sock, 200, "OK", "application/json; charset=utf-8", sb.data, sb.len);
    sb_free(&sb);
    free(conns);
}

static void handle_get_configs(ClashEngine* engine, SOCKET sock) {
    StrBuf sb;
    sb_init(&sb, 512);
    ClashConfig* cfg = clash_engine_lock_config(engine);
    int mixed = cfg ? cfg->mixed_port : 7890;
    int http_p = cfg ? cfg->http_port : 0;
    int socks_p = cfg ? cfg->socks_port : 0;
    bool lan = cfg ? cfg->allow_lan : false;
    const char* mode = cfg ? clash_mode_name(cfg->mode) : "rule";
    const char* ll = cfg ? clash_log_level_name(cfg->log_level) : "info";
    const char* bind_a = cfg ? cfg->bind_address : "127.0.0.1";
    sb_appendf(&sb, "{\"port\":%d,\"socks-port\":%d,\"mixed-port\":%d,\"allow-lan\":%s,\"bind-address\":",
               http_p, socks_p, mixed, lan ? "true" : "false");
    sb_append_json_str(&sb, bind_a);
    sb_append(&sb, ",\"mode\":");
    sb_append_json_str(&sb, mode);
    sb_append(&sb, ",\"log-level\":");
    sb_append_json_str(&sb, ll);
    sb_append(&sb, "}");
    clash_engine_unlock_config(engine);
    send_http_response(sock, 200, "OK", "application/json; charset=utf-8", sb.data, sb.len);
    sb_free(&sb);
}

/* --- Controller per-connection worker --- */

typedef struct {
    ClashEngine* engine;
    SOCKET sock;
} CtrlClientArgs;

#if PLATFORM_IS_WINDOWS
static unsigned __stdcall controller_client_worker(void* raw)
#else
static void* controller_client_worker(void* raw)
#endif
{
    CtrlClientArgs* a = (CtrlClientArgs*)raw;
    ClashEngine* engine = a->engine;
    SOCKET sock = a->sock;
    free(a);

    char req_buf[16384];
    size_t total = 0;
    char* hdr_end = NULL;
    while (total + 1 < sizeof(req_buf)) {
        int r = recv(sock, req_buf + total, (int)(sizeof(req_buf) - 1 - total), 0);
        if (r <= 0) break;
        total += (size_t)r;
        req_buf[total] = '\0';
        hdr_end = strstr(req_buf, "\r\n\r\n");
        if (hdr_end) break;
    }
    if (!hdr_end) {
        closesocket(sock);
#if PLATFORM_IS_WINDOWS
        return 0;
#else
        return NULL;
#endif
    }

    size_t hdr_len = (size_t)(hdr_end - req_buf) + 4;
    int content_length = 0;
    char auth_hdr[256] = {0};
    char accept_hdr[256] = {0};

    /* Parse headers */
    const char* line = strstr(req_buf, "\r\n");
    while (line && line < hdr_end) {
        line += 2;
        const char* next = strstr(line, "\r\n");
        if (!next || next > hdr_end) break;
        size_t llen = (size_t)(next - line);
        if (llen > 15 && strncasecmp(line, "Content-Length:", 15) == 0) {
            content_length = atoi(line + 15);
        } else if (llen > 14 && strncasecmp(line, "Authorization:", 14) == 0) {
            const char* v = line + 14;
            while (v < next && isspace((unsigned char)*v)) v++;
            size_t vl = (size_t)(next - v);
            if (vl >= sizeof(auth_hdr)) vl = sizeof(auth_hdr) - 1;
            memcpy(auth_hdr, v, vl);
            auth_hdr[vl] = '\0';
        } else if (llen > 7 && strncasecmp(line, "Accept:", 7) == 0) {
            const char* v = line + 7;
            while (v < next && isspace((unsigned char)*v)) v++;
            size_t vl = (size_t)(next - v);
            if (vl >= sizeof(accept_hdr)) vl = sizeof(accept_hdr) - 1;
            memcpy(accept_hdr, v, vl);
            accept_hdr[vl] = '\0';
        }
        line = next;
    }

    /* Read remaining body if needed */
    if (content_length > 0 && content_length < (int)(sizeof(req_buf) - hdr_len)) {
        while (total < hdr_len + (size_t)content_length) {
            int r = recv(sock, req_buf + total, (int)(hdr_len + (size_t)content_length - total), 0);
            if (r <= 0) break;
            total += (size_t)r;
            req_buf[total] = '\0';
        }
    }
    const char* body = req_buf + hdr_len;

    char method[16] = {0};
    char raw_target[1024] = {0};
    sscanf(req_buf, "%15s %1023s", method, raw_target);

    if (strcasecmp_c(method, "OPTIONS") == 0) {
        send_http_response(sock, 204, "No Content", "text/plain", "", 0);
        closesocket(sock);
#if PLATFORM_IS_WINDOWS
        return 0;
#else
        return NULL;
#endif
    }

    char path[512] = {0};
    char query[512] = {0};
    char* qm = strchr(raw_target, '?');
    if (qm) {
        size_t plen = (size_t)(qm - raw_target);
        if (plen >= sizeof(path)) plen = sizeof(path) - 1;
        memcpy(path, raw_target, plen);
        path[plen] = '\0';
        snprintf(query, sizeof(query), "%s", qm + 1);
    } else {
        snprintf(path, sizeof(path), "%s", raw_target);
    }

    /* Authentication check */
    char secret[128] = {0};
    clash_engine_get_controller(engine, NULL, 0, secret, sizeof(secret));
    if (secret[0] != '\0') {
        bool authorized = false;
        if (strncmp(auth_hdr, "Bearer ", 7) == 0 && strcmp(auth_hdr + 7, secret) == 0) {
            authorized = true;
        }
        if (!authorized && (strcmp(path, "/logs/recent") == 0 || strcmp(path, "/logs") == 0 || strcmp(path, "/traffic") == 0)) {
            char qtok[128] = {0};
            if (query_param(query, "token", qtok, sizeof(qtok)) && strcmp(qtok, secret) == 0) {
                authorized = true;
            }
        }
        if (!authorized) {
            send_http_response(sock, 401, "Unauthorized", "application/json", "{\"message\":\"Unauthorized\"}", 26);
            closesocket(sock);
#if PLATFORM_IS_WINDOWS
            return 0;
#else
            return NULL;
#endif
        }
    }

    /* Route dispatch */
    if (strcmp(method, "GET") == 0 && strcmp(path, "/") == 0) {
        send_http_response(sock, 200, "OK", "application/json", "{\"hello\":\"clash\"}", 17);
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/version") == 0) {
        char vbuf[128];
        int vn = snprintf(vbuf, sizeof(vbuf), "{\"version\":\"%s\",\"meta\":true}", CLASH_VERSION_STRING);
        send_http_response(sock, 200, "OK", "application/json", vbuf, (size_t)vn);
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/configs") == 0) {
        handle_get_configs(engine, sock);
    } else if (strcmp(method, "PATCH") == 0 && strcmp(path, "/configs") == 0) {
        char mode_s[32] = {0}, ll_s[32] = {0};
        bool lan_v = false;
        int mport = 0;
        if (json_extract_string(body, "mode", mode_s, sizeof(mode_s))) {
            clash_engine_set_mode(engine, clash_mode_from_string(mode_s));
        }
        if (json_extract_string(body, "log-level", ll_s, sizeof(ll_s))) {
            clash_engine_set_log_level(engine, clash_log_level_from_string(ll_s));
        }
        if (json_extract_bool(body, "allow-lan", &lan_v)) {
            clash_engine_set_allow_lan(engine, lan_v);
        }
        if (json_extract_int(body, "mixed-port", &mport) && mport > 0) {
            clash_engine_set_mixed_port(engine, mport);
        }
        send_http_response(sock, 204, "No Content", "application/json", "", 0);
    } else if (strcmp(method, "PUT") == 0 && strcmp(path, "/configs") == 0) {
        char cfg_path[CONFIG_PATH_LEN] = {0};
        char err[256] = {0};
        if (json_extract_string(body, "path", cfg_path, sizeof(cfg_path)) && cfg_path[0]) {
            if (clash_engine_reload_file(engine, cfg_path, err, sizeof(err)) == 0) {
                send_http_response(sock, 204, "No Content", "application/json", "", 0);
            } else {
                StrBuf sb;
                sb_init(&sb, 256);
                sb_append(&sb, "{\"message\":");
                sb_append_json_str(&sb, err[0] ? err : "reload failed");
                sb_append(&sb, "}");
                send_http_response(sock, 400, "Bad Request", "application/json", sb.data, sb.len);
                sb_free(&sb);
            }
        } else {
            send_http_response(sock, 400, "Bad Request", "application/json", "{\"message\":\"missing path\"}", 26);
        }
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/proxies") == 0) {
        handle_get_proxies(engine, sock);
    } else if (strncmp(path, "/proxies/", 9) == 0) {
        char rest[512];
        snprintf(rest, sizeof(rest), "%s", path + 9);
        char* delay_suffix = strstr(rest, "/delay");
        if (strcmp(method, "GET") == 0 && delay_suffix && strcmp(delay_suffix, "/delay") == 0) {
            *delay_suffix = '\0';
            char pname[256];
            url_decode(rest, pname, sizeof(pname));
            char turl[256] = {0}, tms_s[32] = {0};
            query_param(query, "url", turl, sizeof(turl));
            query_param(query, "timeout", tms_s, sizeof(tms_s));
            int tms = atoi(tms_s);
            if (tms <= 0) tms = 5000;
            int delay = clash_engine_test_proxy_delay(engine, pname, turl[0] ? turl : NULL, tms);
            if (delay > 0) {
                char out[64];
                int n = snprintf(out, sizeof(out), "{\"delay\":%d}", delay);
                send_http_response(sock, 200, "OK", "application/json", out, (size_t)n);
            } else {
                send_http_response(sock, 504, "Gateway Timeout", "application/json", "{\"message\":\"timeout\"}", 21);
            }
        } else if (strcmp(method, "PUT") == 0) {
            char gname[256], target_name[256] = {0};
            url_decode(rest, gname, sizeof(gname));
            if (json_extract_string(body, "name", target_name, sizeof(target_name)) &&
                clash_engine_select_proxy(engine, gname, target_name)) {
                send_http_response(sock, 204, "No Content", "application/json", "", 0);
            } else {
                send_http_response(sock, 400, "Bad Request", "application/json", "{\"message\":\"selector update failed\"}", 36);
            }
        } else {
            send_http_response(sock, 404, "Not Found", "application/json", "{\"message\":\"not found\"}", 23);
        }
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/rules") == 0) {
        handle_get_rules(engine, sock);
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/connections") == 0) {
        handle_get_connections(engine, sock);
    } else if (strcmp(method, "DELETE") == 0 && strcmp(path, "/connections") == 0) {
        clash_engine_close_all_connections(engine);
        send_http_response(sock, 204, "No Content", "application/json", "", 0);
    } else if (strcmp(method, "DELETE") == 0 && strncmp(path, "/connections/", 13) == 0) {
        uint64_t cid = (uint64_t)strtoull(path + 13, NULL, 10);
        clash_engine_close_connection(engine, cid);
        send_http_response(sock, 204, "No Content", "application/json", "", 0);
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/traffic") == 0) {
        const char* hdr =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/json; charset=utf-8\r\n"
            "Transfer-Encoding: chunked\r\n"
            "Cache-Control: no-cache\r\n"
            "Access-Control-Allow-Origin: *\r\n\r\n";
        if (send_all_socket(sock, (const uint8_t*)hdr, strlen(hdr)) == 0) {
            while (!engine->controller_stop) {
                ClashTrafficStats st;
                clash_engine_get_traffic(engine, &st, NULL, NULL, 0, NULL);
                char line_buf[128];
                int ln = snprintf(line_buf, sizeof(line_buf), "{\"up\":%llu,\"down\":%llu}\n",
                                  (unsigned long long)st.up_bps, (unsigned long long)st.down_bps);
                if (send_http_chunk(sock, line_buf, (size_t)ln) != 0) break;
                clash_sleep_ms(1000);
            }
        }
    } else if (strcmp(method, "GET") == 0 && (strcmp(path, "/logs/recent") == 0 || strcmp(path, "/logs") == 0)) {
        handle_logs_recent(engine, sock, query, accept_hdr);
    } else {
        send_http_response(sock, 404, "Not Found", "application/json", "{\"message\":\"not found\"}", 23);
    }

    shutdown(sock, SD_BOTH);
    closesocket(sock);
#if PLATFORM_IS_WINDOWS
    return 0;
#else
    return NULL;
#endif
}

/* --- Controller accept thread --- */

#if PLATFORM_IS_WINDOWS
static unsigned __stdcall controller_accept_thread(void* raw)
#else
static void* controller_accept_thread(void* raw)
#endif
{
    ClashEngine* engine = (ClashEngine*)raw;
    while (!engine->controller_stop) {
        SOCKET c = accept(engine->controller_socket, NULL, NULL);
        if (c == INVALID_SOCKET) {
            if (engine->controller_stop) break;
            clash_sleep_ms(20);
            continue;
        }
        CtrlClientArgs* a = (CtrlClientArgs*)malloc(sizeof(CtrlClientArgs));
        if (!a) { closesocket(c); continue; }
        a->engine = engine;
        a->sock = c;
#if PLATFORM_IS_WINDOWS
        HANDLE h = (HANDLE)_beginthreadex(NULL, 0, controller_client_worker, a, 0, NULL);
        if (h) CloseHandle(h);
        else { free(a); closesocket(c); }
#else
        pthread_t tid;
        if (pthread_create(&tid, NULL, controller_client_worker, a) == 0) pthread_detach(tid);
        else { free(a); closesocket(c); }
#endif
    }
#if PLATFORM_IS_WINDOWS
    return 0;
#else
    return NULL;
#endif
}

int clash_controller_start(ClashEngine* engine, const char* listen_addr, const char* secret) {
    if (!engine || !listen_addr || !listen_addr[0]) return -1;
    clash_controller_stop(engine);

    char host[128] = "127.0.0.1";
    int port = 9090;
    const char* colon = strrchr(listen_addr, ':');
    if (colon) {
        size_t hlen = (size_t)(colon - listen_addr);
        if (hlen > 0 && hlen < sizeof(host)) {
            memcpy(host, listen_addr, hlen);
            host[hlen] = '\0';
        }
        port = atoi(colon + 1);
    }
    if (port <= 0 || port > 65535) return -1;

    struct addrinfo hints, *res = NULL;
    char port_s[16];
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_flags = AI_PASSIVE;
    snprintf(port_s, sizeof(port_s), "%d", port);

    if (getaddrinfo(host, port_s, &hints, &res) != 0 || !res) return -1;

    SOCKET s = INVALID_SOCKET;
    for (struct addrinfo* cur = res; cur; cur = cur->ai_next) {
        int reuse = 1;
        s = socket(cur->ai_family, cur->ai_socktype, cur->ai_protocol);
        if (s == INVALID_SOCKET) continue;
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char*)&reuse, sizeof(reuse));
        if (bind(s, cur->ai_addr, (int)cur->ai_addrlen) == 0 && listen(s, 32) == 0) break;
        closesocket(s);
        s = INVALID_SOCKET;
    }
    freeaddrinfo(res);
    if (s == INVALID_SOCKET) return -1;

    engine->controller_socket = s;
    engine->controller_stop = false;
    snprintf(engine->active_controller_addr, sizeof(engine->active_controller_addr), "%s:%d", host, port);
    snprintf(engine->active_controller_secret, sizeof(engine->active_controller_secret), "%s", secret ? secret : "");

#if PLATFORM_IS_WINDOWS
    engine->controller_thread = (HANDLE)_beginthreadex(NULL, 0, controller_accept_thread, engine, 0, NULL);
    engine->controller_running = (engine->controller_thread != NULL);
#else
    engine->controller_running = (pthread_create(&engine->controller_thread, NULL, controller_accept_thread, engine) == 0);
#endif
    if (!engine->controller_running) {
        closesocket(s);
        engine->controller_socket = INVALID_SOCKET;
        return -1;
    }

    clash_engine_log(engine, CLASH_LOG_INFO, "clash",
                     "RESTful API listening at http://%s:%d (logs: http://%s:%d/logs/recent?stream=1)",
                     host, port, host, port);
    return 0;
}

void clash_controller_stop(ClashEngine* engine) {
    if (!engine) return;
    engine->controller_stop = true;
    if (engine->controller_socket != INVALID_SOCKET) {
        shutdown(engine->controller_socket, SD_BOTH);
        closesocket(engine->controller_socket);
        engine->controller_socket = INVALID_SOCKET;
    }
    if (engine->controller_running) {
#if PLATFORM_IS_WINDOWS
        WaitForSingleObject(engine->controller_thread, 2000);
        CloseHandle(engine->controller_thread);
        engine->controller_thread = NULL;
#else
        pthread_join(engine->controller_thread, NULL);
#endif
        engine->controller_running = false;
    }
}

bool clash_controller_is_running(ClashEngine* engine) {
    return engine && engine->controller_running;
}

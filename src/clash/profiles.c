#include "clash/clash.h"
#include "outbounds/stream.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#if PLATFORM_IS_WINDOWS
#include <direct.h>
#include <windows.h>
#define mkdir_p(p) _mkdir(p)
#else
#include <unistd.h>
#define mkdir_p(p) mkdir((p), 0755)
#endif

static bool file_exists_nonempty(const char* path) {
    if (!path || !path[0]) return false;
    struct stat st;
    return stat(path, &st) == 0 && st.st_size > 0;
}

static void ensure_dir_recursive(const char* dir) {
    if (!dir || !dir[0]) return;
    char tmp[CONFIG_PATH_LEN];
    snprintf(tmp, sizeof(tmp), "%s", dir);
    size_t len = strlen(tmp);
    for (size_t i = 1; i < len; ++i) {
        if (tmp[i] == '/' || tmp[i] == '\\') {
            if (i == 2 && tmp[1] == ':') continue;
            char saved = tmp[i];
            tmp[i] = '\0';
            mkdir_p(tmp);
            tmp[i] = saved;
        }
    }
    mkdir_p(tmp);
}

static void default_data_dir(char* out, size_t out_sz) {
#if PLATFORM_IS_WINDOWS
    const char* appdata = getenv("APPDATA");
    if (appdata && appdata[0]) {
        snprintf(out, out_sz, "%s\\PulseC", appdata);
        return;
    }
    snprintf(out, out_sz, ".\\PulseC-data");
#elif defined(__APPLE__)
    const char* home = getenv("HOME");
    if (home && home[0]) {
        snprintf(out, out_sz, "%s/Library/Application Support/PulseC", home);
        return;
    }
    snprintf(out, out_sz, "./PulseC-data");
#else
    const char* xdg = getenv("XDG_CONFIG_HOME");
    const char* home = getenv("HOME");
    if (xdg && xdg[0]) {
        snprintf(out, out_sz, "%s/PulseC", xdg);
    } else if (home && home[0]) {
        snprintf(out, out_sz, "%s/.config/PulseC", home);
    } else {
        snprintf(out, out_sz, "./PulseC-data");
    }
#endif
}

void clash_store_discover_mmdb(ClashAppStore* store) {
    if (!store) return;
    if (file_exists_nonempty(store->mmdb_path)) return;

    char cand[CONFIG_PATH_LEN];
    snprintf(cand, sizeof(cand), "%s/Country.mmdb", store->data_dir);
    if (file_exists_nonempty(cand)) { snprintf(store->mmdb_path, sizeof(store->mmdb_path), "%s", cand); return; }

    if (file_exists_nonempty("Country.mmdb")) { snprintf(store->mmdb_path, sizeof(store->mmdb_path), "Country.mmdb"); return; }

#if PLATFORM_IS_WINDOWS
    const char* appdata = getenv("APPDATA");
    if (appdata && appdata[0]) {
        snprintf(cand, sizeof(cand), "%s\\Pulse\\Country.mmdb", appdata);
        if (file_exists_nonempty(cand)) { snprintf(store->mmdb_path, sizeof(store->mmdb_path), "%s", cand); return; }
    }
#endif
}

void clash_store_init(ClashAppStore* store, const char* custom_data_dir) {
    if (!store) return;
    memset(store, 0, sizeof(*store));
    if (custom_data_dir && custom_data_dir[0]) {
        snprintf(store->data_dir, sizeof(store->data_dir), "%s", custom_data_dir);
    } else {
        default_data_dir(store->data_dir, sizeof(store->data_dir));
    }
    ensure_dir_recursive(store->data_dir);
    char prof_dir[CONFIG_PATH_LEN];
    snprintf(prof_dir, sizeof(prof_dir), "%s/profiles", store->data_dir);
    ensure_dir_recursive(prof_dir);

    store->mixed_port = 7890;
    store->allow_lan = false;
    store->auto_start_core = false;
    store->system_proxy = false;
    store->mode = CLASH_MODE_RULE;
    store->log_level = CLASH_LOG_INFO;
    snprintf(store->external_controller, sizeof(store->external_controller), "127.0.0.1:9090");
    store->theme_mode = 0;
    store->accent_index = 2; /* Teal */
    clash_store_discover_mmdb(store);
}

void clash_store_free(ClashAppStore* store) {
    if (!store) return;
    free(store->profiles);
    store->profiles = NULL;
    store->profile_count = 0;
    store->profile_cap = 0;
}

static ClashProfileItem* store_alloc_profile(ClashAppStore* store) {
    if (store->profile_count >= store->profile_cap) {
        int next = store->profile_cap == 0 ? 8 : store->profile_cap * 2;
        ClashProfileItem* grown = (ClashProfileItem*)realloc(store->profiles, (size_t)next * sizeof(ClashProfileItem));
        if (!grown) return NULL;
        store->profiles = grown;
        store->profile_cap = next;
    }
    ClashProfileItem* p = &store->profiles[store->profile_count++];
    memset(p, 0, sizeof(*p));
    return p;
}

int clash_store_save(const ClashAppStore* store) {
    if (!store || !store->data_dir[0]) return -1;
    ensure_dir_recursive(store->data_dir);
    char path[CONFIG_PATH_LEN];
    snprintf(path, sizeof(path), "%s/store.ini", store->data_dir);
    FILE* f = fopen(path, "wb");
    if (!f) return -1;

    fprintf(f, "[settings]\n");
    fprintf(f, "active_profile_id=%s\n", store->active_profile_id);
    fprintf(f, "mmdb_path=%s\n", store->mmdb_path);
    fprintf(f, "mixed_port=%d\n", store->mixed_port);
    fprintf(f, "allow_lan=%d\n", store->allow_lan ? 1 : 0);
    fprintf(f, "auto_start_core=%d\n", store->auto_start_core ? 1 : 0);
    fprintf(f, "system_proxy=%d\n", store->system_proxy ? 1 : 0);
    fprintf(f, "mode=%s\n", clash_mode_name(store->mode));
    fprintf(f, "log_level=%s\n", clash_log_level_name(store->log_level));
    fprintf(f, "external_controller=%s\n", store->external_controller);
    fprintf(f, "secret=%s\n", store->secret);
    fprintf(f, "theme_mode=%d\n", store->theme_mode);
    fprintf(f, "accent_index=%d\n", store->accent_index);

    for (int i = 0; i < store->profile_count; ++i) {
        const ClashProfileItem* p = &store->profiles[i];
        fprintf(f, "\n[profile]\n");
        fprintf(f, "id=%s\n", p->id);
        fprintf(f, "name=%s\n", p->name);
        fprintf(f, "url=%s\n", p->url);
        fprintf(f, "file_path=%s\n", p->file_path);
        fprintf(f, "updated_at=%lld\n", (long long)p->updated_at);
        fprintf(f, "sub_upload=%llu\n", (unsigned long long)p->sub_upload);
        fprintf(f, "sub_download=%llu\n", (unsigned long long)p->sub_download);
        fprintf(f, "sub_total=%llu\n", (unsigned long long)p->sub_total);
        fprintf(f, "sub_expire=%lld\n", (long long)p->sub_expire);
    }
    fclose(f);
    return 0;
}

int clash_store_load(ClashAppStore* store) {
    if (!store || !store->data_dir[0]) return -1;
    char path[CONFIG_PATH_LEN];
    snprintf(path, sizeof(path), "%s/store.ini", store->data_dir);
    FILE* f = fopen(path, "rb");
    if (!f) {
        clash_store_discover_mmdb(store);
        return 0;
    }

    char line[1024];
    bool in_profile = false;
    ClashProfileItem* cur = NULL;

    while (fgets(line, sizeof(line), f)) {
        size_t l = strlen(line);
        while (l > 0 && (line[l - 1] == '\r' || line[l - 1] == '\n')) line[--l] = '\0';
        if (l == 0 || line[0] == '#') continue;
        if (strcmp(line, "[settings]") == 0) {
            in_profile = false;
            cur = NULL;
            continue;
        }
        if (strcmp(line, "[profile]") == 0) {
            in_profile = true;
            cur = store_alloc_profile(store);
            continue;
        }
        char* eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        const char* k = line;
        const char* v = eq + 1;

        if (!in_profile) {
            if (strcmp(k, "active_profile_id") == 0) snprintf(store->active_profile_id, sizeof(store->active_profile_id), "%s", v);
            else if (strcmp(k, "mmdb_path") == 0) snprintf(store->mmdb_path, sizeof(store->mmdb_path), "%s", v);
            else if (strcmp(k, "mixed_port") == 0 && atoi(v) > 0) store->mixed_port = atoi(v);
            else if (strcmp(k, "allow_lan") == 0) store->allow_lan = atoi(v) != 0;
            else if (strcmp(k, "auto_start_core") == 0) store->auto_start_core = atoi(v) != 0;
            else if (strcmp(k, "system_proxy") == 0) store->system_proxy = atoi(v) != 0;
            else if (strcmp(k, "mode") == 0) store->mode = clash_mode_from_string(v);
            else if (strcmp(k, "log_level") == 0) store->log_level = clash_log_level_from_string(v);
            else if (strcmp(k, "external_controller") == 0 && v[0]) snprintf(store->external_controller, sizeof(store->external_controller), "%s", v);
            else if (strcmp(k, "secret") == 0) snprintf(store->secret, sizeof(store->secret), "%s", v);
            else if (strcmp(k, "theme_mode") == 0) store->theme_mode = atoi(v);
            else if (strcmp(k, "accent_index") == 0) store->accent_index = atoi(v);
        } else if (cur) {
            if (strcmp(k, "id") == 0) snprintf(cur->id, sizeof(cur->id), "%s", v);
            else if (strcmp(k, "name") == 0) snprintf(cur->name, sizeof(cur->name), "%s", v);
            else if (strcmp(k, "url") == 0) snprintf(cur->url, sizeof(cur->url), "%s", v);
            else if (strcmp(k, "file_path") == 0) snprintf(cur->file_path, sizeof(cur->file_path), "%s", v);
            else if (strcmp(k, "updated_at") == 0) cur->updated_at = (int64_t)strtoll(v, NULL, 10);
            else if (strcmp(k, "sub_upload") == 0) cur->sub_upload = (uint64_t)strtoull(v, NULL, 10);
            else if (strcmp(k, "sub_download") == 0) cur->sub_download = (uint64_t)strtoull(v, NULL, 10);
            else if (strcmp(k, "sub_total") == 0) cur->sub_total = (uint64_t)strtoull(v, NULL, 10);
            else if (strcmp(k, "sub_expire") == 0) cur->sub_expire = (int64_t)strtoll(v, NULL, 10);
        }
    }
    fclose(f);
    clash_store_discover_mmdb(store);
    return 0;
}

static void sanitize_filename(const char* name, char* out, size_t out_sz) {
    size_t o = 0;
    for (size_t i = 0; name[i] && o + 1 < out_sz; ++i) {
        char c = name[i];
        if (c == '/' || c == '\\' || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|') {
            out[o++] = '_';
        } else {
            out[o++] = c;
        }
    }
    out[o] = '\0';
}

int clash_store_import_file(ClashAppStore* store, const char* src_path, const char* display_name,
                            char* err_buf, size_t err_size) {
    if (!store || !src_path || !src_path[0]) {
        if (err_buf) snprintf(err_buf, err_size, "empty file path");
        return -1;
    }

    /* Validate YAML first */
    ClashConfig* test_cfg = clash_config_create();
    if (!test_cfg) return -1;
    if (clash_config_load_yaml_file(test_cfg, src_path, err_buf, err_size) != 0) {
        clash_config_destroy(test_cfg);
        return -1;
    }
    clash_config_destroy(test_cfg);

    FILE* in = fopen(src_path, "rb");
    if (!in) {
        if (err_buf) snprintf(err_buf, err_size, "cannot read %s", src_path);
        return -1;
    }
    fseek(in, 0, SEEK_END);
    long sz = ftell(in);
    fseek(in, 0, SEEK_SET);
    char* buf = (char*)malloc((size_t)sz + 1);
    if (!buf) { fclose(in); return -1; }
    size_t rn = fread(buf, 1, (size_t)sz, in);
    fclose(in);

    char base_name[128] = {0};
    if (display_name && display_name[0]) {
        snprintf(base_name, sizeof(base_name), "%s", display_name);
    } else {
        const char* slash1 = strrchr(src_path, '/');
        const char* slash2 = strrchr(src_path, '\\');
        const char* base = src_path;
        if (slash1 && slash1 + 1 > base) base = slash1 + 1;
        if (slash2 && slash2 + 1 > base) base = slash2 + 1;
        snprintf(base_name, sizeof(base_name), "%s", base);
        char* dot = strrchr(base_name, '.');
        if (dot) *dot = '\0';
    }

    char safe[128];
    sanitize_filename(base_name, safe, sizeof(safe));
    char id[64];
    snprintf(id, sizeof(id), "p%lld-%d", (long long)time(NULL), store->profile_count + 1);
    char dst_path[CONFIG_PATH_LEN];
    snprintf(dst_path, sizeof(dst_path), "%s/profiles/%s-%s.yaml", store->data_dir, id, safe);

    FILE* out = fopen(dst_path, "wb");
    if (!out) {
        free(buf);
        if (err_buf) snprintf(err_buf, err_size, "cannot write %s", dst_path);
        return -1;
    }
    fwrite(buf, 1, rn, out);
    fclose(out);
    free(buf);

    ClashProfileItem* item = store_alloc_profile(store);
    if (!item) return -1;
    snprintf(item->id, sizeof(item->id), "%s", id);
    snprintf(item->name, sizeof(item->name), "%s", base_name[0] ? base_name : id);
    snprintf(item->file_path, sizeof(item->file_path), "%s", dst_path);
    item->updated_at = (int64_t)time(NULL);
    if (!store->active_profile_id[0]) {
        snprintf(store->active_profile_id, sizeof(store->active_profile_id), "%s", item->id);
    }
    clash_store_save(store);
    return 0;
}

/* --- HTTP/HTTPS subscription fetcher using OpenSSL RemoteStream --- */

static int parse_url_full(const char* url, bool* is_https, char* host, size_t host_sz,
                          int* port, char* path, size_t path_sz) {
    *is_https = false;
    *port = 80;
    snprintf(path, path_sz, "/");
    const char* p = url;
    if (strncmp(p, "https://", 8) == 0) {
        *is_https = true;
        *port = 443;
        p += 8;
    } else if (strncmp(p, "http://", 7) == 0) {
        p += 7;
    } else {
        return -1;
    }
    const char* slash = strchr(p, '/');
    char hp[256];
    size_t hplen = slash ? (size_t)(slash - p) : strlen(p);
    if (hplen == 0 || hplen >= sizeof(hp)) return -1;
    memcpy(hp, p, hplen);
    hp[hplen] = '\0';
    if (slash) snprintf(path, path_sz, "%s", slash);
    char* colon = strchr(hp, ':');
    if (colon) {
        *colon = '\0';
        *port = atoi(colon + 1);
    }
    snprintf(host, host_sz, "%s", hp);
    return (*port > 0 && *port <= 65535 && host[0]) ? 0 : -1;
}

static void parse_sub_userinfo(const char* hdr, uint64_t* up, uint64_t* down, uint64_t* total, int64_t* expire) {
    const char* p = hdr;
    while (p && *p) {
        while (*p && (isspace((unsigned char)*p) || *p == ';')) p++;
        if (strncmp(p, "upload=", 7) == 0) *up = (uint64_t)strtoull(p + 7, NULL, 10);
        else if (strncmp(p, "download=", 9) == 0) *down = (uint64_t)strtoull(p + 9, NULL, 10);
        else if (strncmp(p, "total=", 6) == 0) *total = (uint64_t)strtoull(p + 6, NULL, 10);
        else if (strncmp(p, "expire=", 7) == 0) *expire = (int64_t)strtoll(p + 7, NULL, 10);
        p = strchr(p, ';');
    }
}

static char* fetch_subscription_http(const char* url, bool use_proxy, const char* proxy_host, int proxy_port,
                                     size_t* out_len, uint64_t* up, uint64_t* down, uint64_t* total, int64_t* expire,
                                     char* err_buf, size_t err_size) {
    char cur_url[1024];
    snprintf(cur_url, sizeof(cur_url), "%s", url);

    for (int hop = 0; hop < 5; ++hop) {
        bool is_https = false;
        char host[256], path[768];
        int port = 80;
        if (parse_url_full(cur_url, &is_https, host, sizeof(host), &port, path, sizeof(path)) != 0) {
            if (err_buf) snprintf(err_buf, err_size, "invalid URL: %s", cur_url);
            return NULL;
        }

        RemoteStream s;
        if (use_proxy && proxy_host && proxy_host[0] && proxy_port > 0) {
            if (remote_stream_connect(&s, proxy_host, proxy_port) != 0) {
                if (err_buf) snprintf(err_buf, err_size, "proxy connect failed %s:%d", proxy_host, proxy_port);
                return NULL;
            }
            if (is_https) {
                char creq[512];
                int clen = snprintf(creq, sizeof(creq), "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n", host, port, host, port);
                if (remote_stream_send(&s, (const uint8_t*)creq, (size_t)clen) != 0) {
                    remote_stream_close(&s);
                    if (err_buf) snprintf(err_buf, err_size, "proxy CONNECT send failed");
                    return NULL;
                }
                char cresp[1024];
                size_t cl = 0;
                while (cl + 1 < sizeof(cresp)) {
                    uint8_t ch = 0;
                    if (remote_stream_recv_exact(&s, &ch, 1) != 0) { remote_stream_close(&s); return NULL; }
                    cresp[cl++] = (char)ch;
                    cresp[cl] = '\0';
                    if (cl >= 4 && memcmp(cresp + cl - 4, "\r\n\r\n", 4) == 0) break;
                }
                int code = 0;
                sscanf(cresp, "HTTP/%*s %d", &code);
                if (code < 200 || code >= 300) {
                    remote_stream_close(&s);
                    if (err_buf) snprintf(err_buf, err_size, "proxy CONNECT returned %d", code);
                    return NULL;
                }
                if (remote_stream_enable_tls(&s, host, 1) != 0) {
                    remote_stream_close(&s);
                    if (err_buf) snprintf(err_buf, err_size, "TLS handshake failed");
                    return NULL;
                }
            }
        } else {
            if (remote_stream_connect(&s, host, port) != 0) {
                if (err_buf) snprintf(err_buf, err_size, "connect failed %s:%d", host, port);
                return NULL;
            }
            if (is_https && remote_stream_enable_tls(&s, host, 1) != 0) {
                remote_stream_close(&s);
                if (err_buf) snprintf(err_buf, err_size, "TLS handshake failed");
                return NULL;
            }
        }

        char req[1536];
        int rlen = 0;
        if (use_proxy && !is_https) {
            rlen = snprintf(req, sizeof(req),
                "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: clash.meta/1.19.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
                cur_url, host);
        } else {
            rlen = snprintf(req, sizeof(req),
                "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: clash.meta/1.19.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
                path, host);
        }
        if (remote_stream_send(&s, (const uint8_t*)req, (size_t)rlen) != 0) {
            remote_stream_close(&s);
            if (err_buf) snprintf(err_buf, err_size, "request send failed");
            return NULL;
        }

        size_t cap = 65536;
        size_t len = 0;
        char* raw = (char*)malloc(cap);
        if (!raw) { remote_stream_close(&s); return NULL; }
        for (;;) {
            if (len + 4096 >= cap) {
                if (cap > 16 * 1024 * 1024) break;
                cap *= 2;
                char* grown = (char*)realloc(raw, cap);
                if (!grown) { free(raw); remote_stream_close(&s); return NULL; }
                raw = grown;
            }
            int r = remote_stream_recv(&s, (uint8_t*)raw + len, 4096);
            if (r <= 0) break;
            len += (size_t)r;
        }
        raw[len] = '\0';
        remote_stream_close(&s);

        char* hend = strstr(raw, "\r\n\r\n");
        if (!hend) {
            free(raw);
            if (err_buf) snprintf(err_buf, err_size, "invalid HTTP response");
            return NULL;
        }
        int status = 0;
        sscanf(raw, "HTTP/%*s %d", &status);

        /* Parse Location & Subscription-Userinfo & Transfer-Encoding */
        char location[1024] = {0};
        bool chunked = false;
        const char* hl = strstr(raw, "\r\n");
        while (hl && hl < hend) {
            hl += 2;
            const char* nxt = strstr(hl, "\r\n");
            if (!nxt || nxt > hend) break;
            size_t llen = (size_t)(nxt - hl);
            if (llen > 9 && strncasecmp(hl, "Location:", 9) == 0) {
                const char* v = hl + 9;
                while (v < nxt && isspace((unsigned char)*v)) v++;
                size_t vl = (size_t)(nxt - v);
                if (vl >= sizeof(location)) vl = sizeof(location) - 1;
                memcpy(location, v, vl);
                location[vl] = '\0';
            } else if (llen > 22 && strncasecmp(hl, "Subscription-Userinfo:", 22) == 0) {
                char ubuf[256];
                size_t vl = llen - 22;
                if (vl >= sizeof(ubuf)) vl = sizeof(ubuf) - 1;
                memcpy(ubuf, hl + 22, vl);
                ubuf[vl] = '\0';
                parse_sub_userinfo(ubuf, up, down, total, expire);
            } else if (llen > 18 && strncasecmp(hl, "Transfer-Encoding:", 18) == 0) {
                if (strstr(hl, "chunked") && strstr(hl, "chunked") < nxt) chunked = true;
            }
            hl = nxt;
        }

        if ((status == 301 || status == 302 || status == 307 || status == 308) && location[0]) {
            snprintf(cur_url, sizeof(cur_url), "%s", location);
            free(raw);
            continue;
        }
        if (status < 200 || status >= 300) {
            free(raw);
            if (err_buf) snprintf(err_buf, err_size, "HTTP status %d", status);
            return NULL;
        }

        const char* bstart = hend + 4;
        size_t blen = len - (size_t)(bstart - raw);
        char* body = (char*)malloc(blen + 1);
        if (!body) { free(raw); return NULL; }

        if (chunked) {
            size_t out_pos = 0;
            const char* p = bstart;
            const char* end = bstart + blen;
            while (p < end) {
                char* crlf = strstr(p, "\r\n");
                if (!crlf) break;
                size_t csz = (size_t)strtoull(p, NULL, 16);
                p = crlf + 2;
                if (csz == 0 || p + csz > end) break;
                memcpy(body + out_pos, p, csz);
                out_pos += csz;
                p += csz;
                if (p + 2 <= end && p[0] == '\r' && p[1] == '\n') p += 2;
            }
            body[out_pos] = '\0';
            *out_len = out_pos;
        } else {
            memcpy(body, bstart, blen);
            body[blen] = '\0';
            *out_len = blen;
        }
        free(raw);
        return body;
    }

    if (err_buf) snprintf(err_buf, err_size, "too many redirects");
    return NULL;
}

int clash_store_import_url(ClashAppStore* store, const char* url, const char* display_name,
                           bool use_proxy, const char* proxy_host, int proxy_port,
                           char* err_buf, size_t err_size) {
    if (!store || !url || !url[0]) {
        if (err_buf) snprintf(err_buf, err_size, "subscription URL is empty");
        return -1;
    }
    size_t blen = 0;
    uint64_t up = 0, dn = 0, tot = 0;
    int64_t exp = 0;
    char* body = fetch_subscription_http(url, use_proxy, proxy_host, proxy_port,
                                         &blen, &up, &dn, &tot, &exp, err_buf, err_size);
    if (!body || blen == 0) {
        free(body);
        return -1;
    }

    ClashConfig* test_cfg = clash_config_create();
    int rc = clash_config_load_yaml_string(test_cfg, body, err_buf, err_size);
    int pcount = test_cfg ? test_cfg->proxy_count : 0;
    clash_config_destroy(test_cfg);
    if (rc != 0 || pcount == 0) {
        free(body);
        if (err_buf && !err_buf[0]) snprintf(err_buf, err_size, "subscription does not contain valid Clash YAML proxies");
        return -1;
    }

    char name_buf[128] = {0};
    if (display_name && display_name[0]) {
        snprintf(name_buf, sizeof(name_buf), "%s", display_name);
    } else {
        bool is_https = false;
        char host[128], path[256];
        int port = 80;
        if (parse_url_full(url, &is_https, host, sizeof(host), &port, path, sizeof(path)) == 0) {
            snprintf(name_buf, sizeof(name_buf), "%s", host);
        } else {
            snprintf(name_buf, sizeof(name_buf), "Subscription");
        }
    }

    char safe[128];
    sanitize_filename(name_buf, safe, sizeof(safe));
    char id[64];
    snprintf(id, sizeof(id), "sub%lld-%d", (long long)time(NULL), store->profile_count + 1);
    char dst_path[CONFIG_PATH_LEN];
    snprintf(dst_path, sizeof(dst_path), "%s/profiles/%s-%s.yaml", store->data_dir, id, safe);

    FILE* f = fopen(dst_path, "wb");
    if (!f) {
        free(body);
        if (err_buf) snprintf(err_buf, err_size, "cannot write %s", dst_path);
        return -1;
    }
    fwrite(body, 1, blen, f);
    fclose(f);
    free(body);

    ClashProfileItem* item = store_alloc_profile(store);
    if (!item) return -1;
    snprintf(item->id, sizeof(item->id), "%s", id);
    snprintf(item->name, sizeof(item->name), "%s", name_buf);
    snprintf(item->url, sizeof(item->url), "%s", url);
    snprintf(item->file_path, sizeof(item->file_path), "%s", dst_path);
    item->updated_at = (int64_t)time(NULL);
    item->sub_upload = up;
    item->sub_download = dn;
    item->sub_total = tot;
    item->sub_expire = exp;
    snprintf(store->active_profile_id, sizeof(store->active_profile_id), "%s", item->id);
    clash_store_save(store);
    return 0;
}

int clash_store_update_profile(ClashAppStore* store, const char* profile_id,
                               bool use_proxy, const char* proxy_host, int proxy_port,
                               char* err_buf, size_t err_size) {
    if (!store || !profile_id) return -1;
    ClashProfileItem* item = NULL;
    for (int i = 0; i < store->profile_count; ++i) {
        if (strcmp(store->profiles[i].id, profile_id) == 0) {
            item = &store->profiles[i];
            break;
        }
    }
    if (!item || !item->url[0]) {
        if (err_buf) snprintf(err_buf, err_size, "profile has no subscription URL");
        return -1;
    }
    size_t blen = 0;
    uint64_t up = item->sub_upload, dn = item->sub_download, tot = item->sub_total;
    int64_t exp = item->sub_expire;
    char* body = fetch_subscription_http(item->url, use_proxy, proxy_host, proxy_port,
                                         &blen, &up, &dn, &tot, &exp, err_buf, err_size);
    if (!body || blen == 0) { free(body); return -1; }

    FILE* f = fopen(item->file_path, "wb");
    if (!f) { free(body); return -1; }
    fwrite(body, 1, blen, f);
    fclose(f);
    free(body);

    item->updated_at = (int64_t)time(NULL);
    item->sub_upload = up;
    item->sub_download = dn;
    item->sub_total = tot;
    item->sub_expire = exp;
    clash_store_save(store);
    return 0;
}

int clash_store_delete_profile(ClashAppStore* store, const char* profile_id) {
    if (!store || !profile_id) return -1;
    int idx = -1;
    for (int i = 0; i < store->profile_count; ++i) {
        if (strcmp(store->profiles[i].id, profile_id) == 0) {
            idx = i;
            break;
        }
    }
    if (idx < 0) return -1;
    remove(store->profiles[idx].file_path);
    for (int i = idx; i + 1 < store->profile_count; ++i) {
        store->profiles[i] = store->profiles[i + 1];
    }
    store->profile_count--;
    if (strcmp(store->active_profile_id, profile_id) == 0) {
        if (store->profile_count > 0) {
            snprintf(store->active_profile_id, sizeof(store->active_profile_id), "%s", store->profiles[0].id);
        } else {
            store->active_profile_id[0] = '\0';
        }
    }
    clash_store_save(store);
    return 0;
}

const ClashProfileItem* clash_store_active_profile(const ClashAppStore* store) {
    if (!store || store->profile_count == 0) return NULL;
    for (int i = 0; i < store->profile_count; ++i) {
        if (strcmp(store->profiles[i].id, store->active_profile_id) == 0) {
            return &store->profiles[i];
        }
    }
    return &store->profiles[0];
}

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
    const char* env_dir = getenv("PULSE_DATA_DIR");
    if (env_dir && env_dir[0]) {
        snprintf(out, out_sz, "%s", env_dir);
        return;
    }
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

    char data_mmdb[CONFIG_PATH_LEN];
    snprintf(data_mmdb, sizeof(data_mmdb), "%s/Country.mmdb", store->data_dir);
    if (file_exists_nonempty(data_mmdb)) {
        snprintf(store->mmdb_path, sizeof(store->mmdb_path), "%s", data_mmdb);
        return;
    }

    /* Prioritize Country.mmdb in current dir / exe dir and copy into data dir if missing */
    const char* local_cands[3] = { "Country.mmdb", "GeoIP.dat", NULL };
    for (int i = 0; local_cands[i]; ++i) {
        if (i == 0 && file_exists_nonempty(local_cands[i])) {
            FILE* src = fopen(local_cands[i], "rb");
            FILE* dst = src ? fopen(data_mmdb, "wb") : NULL;
            if (src && dst) {
                uint8_t buf[16384];
                size_t rn;
                while ((rn = fread(buf, 1, sizeof(buf), src)) > 0) fwrite(buf, 1, rn, dst);
                fclose(dst);
                fclose(src);
                snprintf(store->mmdb_path, sizeof(store->mmdb_path), "%s", data_mmdb);
                return;
            }
            if (src) fclose(src);
            if (dst) fclose(dst);
            snprintf(store->mmdb_path, sizeof(store->mmdb_path), "%s", local_cands[i]);
            return;
        }
    }

#if PLATFORM_IS_WINDOWS
    char exe_dir[MAX_PATH] = {0};
    DWORD n = GetModuleFileNameA(NULL, exe_dir, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        char* slash = strrchr(exe_dir, '\\');
        if (slash) *slash = '\0';
        char exe_mmdb[CONFIG_PATH_LEN];
        snprintf(exe_mmdb, sizeof(exe_mmdb), "%s\\Country.mmdb", exe_dir);
        if (file_exists_nonempty(exe_mmdb)) {
            FILE* src = fopen(exe_mmdb, "rb");
            FILE* dst = src ? fopen(data_mmdb, "wb") : NULL;
            if (src && dst) {
                uint8_t buf[16384];
                size_t rn;
                while ((rn = fread(buf, 1, sizeof(buf), src)) > 0) fwrite(buf, 1, rn, dst);
                fclose(dst);
                fclose(src);
                snprintf(store->mmdb_path, sizeof(store->mmdb_path), "%s", data_mmdb);
                return;
            }
            if (src) fclose(src);
            if (dst) fclose(dst);
            snprintf(store->mmdb_path, sizeof(store->mmdb_path), "%s", exe_mmdb);
            return;
        }
    }

    const char* appdata = getenv("APPDATA");
    if (appdata && appdata[0]) {
        char cand[CONFIG_PATH_LEN];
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
    store->auto_start_core = true;
    store->auto_start_os = false;
    store->system_proxy = false;
    store->subscription_proxy = false;
    store->mode = CLASH_MODE_RULE;
    store->log_level = CLASH_LOG_INFO;
    snprintf(store->delay_test_url, sizeof(store->delay_test_url), "http://cp.cloudflare.com/generate_204");
    store->close_behavior = 0; /* Minimize to tray */
    store->controller_enabled = false; /* Zero controller port needed by default! */
    snprintf(store->external_controller, sizeof(store->external_controller), "127.0.0.1:9090");
    clash_tun_config_defaults(&store->tun);
    store->theme_mode = 0;
    store->accent_index = 2; /* Blue/Teal */
    store->language = 0; /* zh-CN */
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
    fprintf(f, "auto_start_os=%d\n", store->auto_start_os ? 1 : 0);
    fprintf(f, "system_proxy=%d\n", store->system_proxy ? 1 : 0);
    fprintf(f, "subscription_proxy=%d\n", store->subscription_proxy ? 1 : 0);
    fprintf(f, "mode=%s\n", clash_mode_name(store->mode));
    fprintf(f, "log_level=%s\n", clash_log_level_name(store->log_level));
    fprintf(f, "delay_test_url=%s\n", store->delay_test_url);
    fprintf(f, "close_behavior=%d\n", store->close_behavior);
    fprintf(f, "controller_enabled=%d\n", store->controller_enabled ? 1 : 0);
    fprintf(f, "external_controller=%s\n", store->external_controller);
    fprintf(f, "secret=%s\n", store->secret);
    fprintf(f, "tun_enable=%d\n", store->tun.enable ? 1 : 0);
    fprintf(f, "tun_driver=%s\n", store->tun.driver);
    fprintf(f, "tun_device=%s\n", store->tun.device);
    fprintf(f, "tun_mtu=%d\n", store->tun.mtu);
    fprintf(f, "tun_inet4=%s\n", store->tun.inet4_address);
    fprintf(f, "tun_auto_route=%d\n", store->tun.auto_route ? 1 : 0);
    fprintf(f, "tun_auto_detect=%d\n", store->tun.auto_detect_interface ? 1 : 0);
    fprintf(f, "tun_outbound_if=%s\n", store->tun.outbound_interface);
    fprintf(f, "tun_dns_hijack=%s\n", store->tun.dns_hijack);
    fprintf(f, "theme_mode=%d\n", store->theme_mode);
    fprintf(f, "accent_index=%d\n", store->accent_index);
    fprintf(f, "language=%d\n", store->language);
    fprintf(f, "webdav_enabled=%d\n", store->webdav_enabled ? 1 : 0);
    fprintf(f, "webdav_url=%s\n", store->webdav_url);
    fprintf(f, "webdav_user=%s\n", store->webdav_user);
    fprintf(f, "webdav_pass=%s\n", store->webdav_pass);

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
            else if (strcmp(k, "auto_start_os") == 0) store->auto_start_os = atoi(v) != 0;
            else if (strcmp(k, "system_proxy") == 0) store->system_proxy = atoi(v) != 0;
            else if (strcmp(k, "subscription_proxy") == 0) store->subscription_proxy = atoi(v) != 0;
            else if (strcmp(k, "mode") == 0) store->mode = clash_mode_from_string(v);
            else if (strcmp(k, "log_level") == 0) store->log_level = clash_log_level_from_string(v);
            else if (strcmp(k, "delay_test_url") == 0 && v[0]) snprintf(store->delay_test_url, sizeof(store->delay_test_url), "%s", v);
            else if (strcmp(k, "close_behavior") == 0) store->close_behavior = atoi(v);
            else if (strcmp(k, "controller_enabled") == 0) store->controller_enabled = atoi(v) != 0;
            else if (strcmp(k, "external_controller") == 0 && v[0]) snprintf(store->external_controller, sizeof(store->external_controller), "%s", v);
            else if (strcmp(k, "secret") == 0) snprintf(store->secret, sizeof(store->secret), "%s", v);
            else if (strcmp(k, "tun_enable") == 0) store->tun.enable = atoi(v) != 0;
            else if (strcmp(k, "tun_driver") == 0 && v[0]) snprintf(store->tun.driver, sizeof(store->tun.driver), "%s", v);
            else if (strcmp(k, "tun_device") == 0 && v[0]) snprintf(store->tun.device, sizeof(store->tun.device), "%s", v);
            else if (strcmp(k, "tun_mtu") == 0 && atoi(v) > 0) store->tun.mtu = atoi(v);
            else if (strcmp(k, "tun_inet4") == 0 && v[0]) snprintf(store->tun.inet4_address, sizeof(store->tun.inet4_address), "%s", v);
            else if (strcmp(k, "tun_auto_route") == 0) store->tun.auto_route = atoi(v) != 0;
            else if (strcmp(k, "tun_auto_detect") == 0) store->tun.auto_detect_interface = atoi(v) != 0;
            else if (strcmp(k, "tun_outbound_if") == 0) snprintf(store->tun.outbound_interface, sizeof(store->tun.outbound_interface), "%s", v);
            else if (strcmp(k, "tun_dns_hijack") == 0 && v[0]) snprintf(store->tun.dns_hijack, sizeof(store->tun.dns_hijack), "%s", v);
            else if (strcmp(k, "theme_mode") == 0) store->theme_mode = atoi(v);
            else if (strcmp(k, "accent_index") == 0) store->accent_index = atoi(v);
            else if (strcmp(k, "language") == 0) store->language = atoi(v);
            else if (strcmp(k, "webdav_enabled") == 0) store->webdav_enabled = atoi(v) != 0;
            else if (strcmp(k, "webdav_url") == 0) snprintf(store->webdav_url, sizeof(store->webdav_url), "%s", v);
            else if (strcmp(k, "webdav_user") == 0) snprintf(store->webdav_user, sizeof(store->webdav_user), "%s", v);
            else if (strcmp(k, "webdav_pass") == 0) snprintf(store->webdav_pass, sizeof(store->webdav_pass), "%s", v);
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

static void set_socket_io_timeout(SOCKET fd, int timeout_ms) {
    if (fd == INVALID_SOCKET || timeout_ms <= 0) return;
#if PLATFORM_IS_WINDOWS
    DWORD tv = (DWORD)timeout_ms;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tv, sizeof(tv));
#else
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

static char* fetch_subscription_http(const char* url, bool use_proxy, const char* proxy_host, int proxy_port,
                                     size_t* out_len, uint64_t* up, uint64_t* down, uint64_t* total, int64_t* expire,
                                     char* err_buf, size_t err_size) {
    char cur_url[1024];
    snprintf(cur_url, sizeof(cur_url), "%s", url);

    for (int hop = 0; hop < 6; ++hop) {
        bool is_https = false;
        char host[256], path[768];
        int port = 80;
        if (parse_url_full(cur_url, &is_https, host, sizeof(host), &port, path, sizeof(path)) != 0) {
            if (err_buf) snprintf(err_buf, err_size, "订阅 URL 格式无效: %s", cur_url);
            return NULL;
        }

        RemoteStream s;
        if (use_proxy && proxy_host && proxy_host[0] && proxy_port > 0) {
            if (remote_stream_connect(&s, proxy_host, proxy_port) != 0) {
                if (err_buf) snprintf(err_buf, err_size, "无法连接本地代理 %s:%d（请先启动核心或关闭代理下载）", proxy_host, proxy_port);
                return NULL;
            }
            set_socket_io_timeout(s.socket_fd, 15000);
            if (is_https) {
                char creq[512];
                int clen = snprintf(creq, sizeof(creq), "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n", host, port, host, port);
                if (remote_stream_send(&s, (const uint8_t*)creq, (size_t)clen) != 0) {
                    remote_stream_close(&s);
                    if (err_buf) snprintf(err_buf, err_size, "代理 CONNECT 请求发送失败");
                    return NULL;
                }
                char cresp[1024];
                size_t cl = 0;
                while (cl + 1 < sizeof(cresp)) {
                    uint8_t ch = 0;
                    if (remote_stream_recv_exact(&s, &ch, 1) != 0) {
                        remote_stream_close(&s);
                        if (err_buf) snprintf(err_buf, err_size, "代理 CONNECT 响应超时");
                        return NULL;
                    }
                    cresp[cl++] = (char)ch;
                    cresp[cl] = '\0';
                    if (cl >= 4 && memcmp(cresp + cl - 4, "\r\n\r\n", 4) == 0) break;
                }
                int code = 0;
                sscanf(cresp, "HTTP/%*s %d", &code);
                if (code < 200 || code >= 300) {
                    remote_stream_close(&s);
                    if (err_buf) snprintf(err_buf, err_size, "代理 CONNECT 返回 HTTP %d", code);
                    return NULL;
                }
                if (remote_stream_enable_tls(&s, host, 1) != 0) {
                    remote_stream_close(&s);
                    if (err_buf) snprintf(err_buf, err_size, "TLS 握手失败 (%s)", host);
                    return NULL;
                }
            }
        } else {
            if (remote_stream_connect(&s, host, port) != 0) {
                if (err_buf) snprintf(err_buf, err_size, "连接服务器失败 %s:%d（可尝试开启代理下载）", host, port);
                return NULL;
            }
            set_socket_io_timeout(s.socket_fd, 15000);
            if (is_https && remote_stream_enable_tls(&s, host, 1) != 0) {
                remote_stream_close(&s);
                if (err_buf) snprintf(err_buf, err_size, "TLS 握手失败 (%s)", host);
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
            if (err_buf) snprintf(err_buf, err_size, "HTTP 请求发送失败");
            return NULL;
        }

        size_t cap = 65536;
        size_t len = 0;
        char* raw = (char*)malloc(cap);
        if (!raw) { remote_stream_close(&s); return NULL; }

        bool headers_parsed = false;
        size_t body_offset = 0;
        int64_t content_length = -1;
        bool is_chunked_hdr = false;
        int status = 0;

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
            raw[len] = '\0';

            if (!headers_parsed) {
                char* hend_probe = strstr(raw, "\r\n\r\n");
                if (hend_probe) {
                    headers_parsed = true;
                    body_offset = (size_t)(hend_probe - raw) + 4;
                    sscanf(raw, "HTTP/%*s %d", &status);
                    const char* hl = strstr(raw, "\r\n");
                    while (hl && hl < hend_probe) {
                        hl += 2;
                        const char* nxt = strstr(hl, "\r\n");
                        if (!nxt || nxt > hend_probe) break;
                        size_t llen = (size_t)(nxt - hl);
                        if (llen > 15 && strncasecmp(hl, "Content-Length:", 15) == 0) {
                            content_length = (int64_t)strtoll(hl + 15, NULL, 10);
                        } else if (llen > 18 && strncasecmp(hl, "Transfer-Encoding:", 18) == 0) {
                            const char* ch = strstr(hl, "chunked");
                            if (ch && ch < nxt) is_chunked_hdr = true;
                        }
                        hl = nxt;
                    }
                    /* 3xx redirects with empty body don't need to wait for server TCP close */
                    if ((status == 301 || status == 302 || status == 307 || status == 308) && content_length <= 0 && !is_chunked_hdr) {
                        break;
                    }
                }
            }

            if (headers_parsed) {
                size_t got_body = len - body_offset;
                if (content_length >= 0 && got_body >= (size_t)content_length) {
                    break;
                }
                if (is_chunked_hdr && got_body >= 5) {
                    if ((got_body >= 7 && memcmp(raw + len - 7, "\r\n0\r\n\r\n", 7) == 0) ||
                        (got_body == 5 && memcmp(raw + body_offset, "0\r\n\r\n", 5) == 0)) {
                        break;
                    }
                }
            }
        }
        raw[len] = '\0';
        remote_stream_close(&s);

        char* hend = strstr(raw, "\r\n\r\n");
        if (!hend) {
            free(raw);
            if (err_buf) snprintf(err_buf, err_size, "服务器响应超时或格式无效");
            return NULL;
        }
        status = 0;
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
                if (up && down && total && expire) {
                    parse_sub_userinfo(ubuf, up, down, total, expire);
                }
            } else if (llen > 18 && strncasecmp(hl, "Transfer-Encoding:", 18) == 0) {
                const char* ch = strstr(hl, "chunked");
                if (ch && ch < nxt) chunked = true;
            }
            hl = nxt;
        }

        if ((status == 301 || status == 302 || status == 307 || status == 308) && location[0]) {
            if (strncmp(location, "http://", 7) == 0 || strncmp(location, "https://", 8) == 0) {
                snprintf(cur_url, sizeof(cur_url), "%s", location);
            } else if (strncmp(location, "//", 2) == 0) {
                snprintf(cur_url, sizeof(cur_url), "%s:%s", is_https ? "https" : "http", location);
            } else if (location[0] == '/') {
                if ((is_https && port == 443) || (!is_https && port == 80)) {
                    snprintf(cur_url, sizeof(cur_url), "%s://%s%s", is_https ? "https" : "http", host, location);
                } else {
                    snprintf(cur_url, sizeof(cur_url), "%s://%s:%d%s", is_https ? "https" : "http", host, port, location);
                }
            } else {
                snprintf(cur_url, sizeof(cur_url), "%s", location);
            }
            free(raw);
            continue;
        }
        if (status < 200 || status >= 300) {
            free(raw);
            if (err_buf) snprintf(err_buf, err_size, "订阅服务器返回 HTTP %d", status);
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
                const char* crlf = strstr(p, "\r\n");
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

        /* Strip UTF-8 BOM if present */
        if (*out_len >= 3 && (unsigned char)body[0] == 0xEF &&
            (unsigned char)body[1] == 0xBB && (unsigned char)body[2] == 0xBF) {
            memmove(body, body + 3, *out_len - 2);
            *out_len -= 3;
        }

        free(raw);
        return body;
    }

    if (err_buf) snprintf(err_buf, err_size, "重定向次数过多");
    return NULL;
}

void clash_sub_download_free(ClashSubDownload* dl) {
    if (!dl) return;
    free(dl->body);
    memset(dl, 0, sizeof(*dl));
}

int clash_http_fetch_subscription(const char* url, bool use_proxy, const char* proxy_host, int proxy_port,
                                  ClashSubDownload* out, char* err_buf, size_t err_size) {
    if (!url || !url[0] || !out) {
        if (err_buf) snprintf(err_buf, err_size, "订阅链接不能为空");
        return -1;
    }
    memset(out, 0, sizeof(*out));
    char* body = fetch_subscription_http(url, use_proxy, proxy_host, proxy_port,
                                         &out->body_len, &out->upload, &out->download,
                                         &out->total, &out->expire, err_buf, err_size);
    if (!body || out->body_len == 0) {
        free(body);
        if (err_buf && !err_buf[0]) snprintf(err_buf, err_size, "订阅内容为空");
        return -1;
    }

    /* Validate Clash YAML right on the worker thread so UI stays responsive */
    ClashConfig* test_cfg = clash_config_create();
    int rc = clash_config_load_yaml_string(test_cfg, body, err_buf, err_size);
    int pcount = test_cfg ? test_cfg->proxy_count : 0;
    clash_config_destroy(test_cfg);
    if (rc != 0 || pcount == 0) {
        free(body);
        if (err_buf && !err_buf[0]) snprintf(err_buf, err_size, "下载内容不是有效的 Clash YAML 订阅（未解析到代理节点）");
        return -1;
    }
    out->body = body;
    return 0;
}

int clash_store_commit_downloaded_subscription(ClashAppStore* store, const char* url, const char* display_name,
                                               const ClashSubDownload* dl, char* err_buf, size_t err_size) {
    if (!store || !url || !url[0] || !dl || !dl->body || dl->body_len == 0) {
        if (err_buf) snprintf(err_buf, err_size, "无效的订阅数据");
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
        if (err_buf) snprintf(err_buf, err_size, "无法写入文件 %s", dst_path);
        return -1;
    }
    fwrite(dl->body, 1, dl->body_len, f);
    fclose(f);

    ClashProfileItem* item = store_alloc_profile(store);
    if (!item) return -1;
    snprintf(item->id, sizeof(item->id), "%s", id);
    snprintf(item->name, sizeof(item->name), "%s", name_buf);
    snprintf(item->url, sizeof(item->url), "%s", url);
    snprintf(item->file_path, sizeof(item->file_path), "%s", dst_path);
    item->updated_at = (int64_t)time(NULL);
    item->sub_upload = dl->upload;
    item->sub_download = dl->download;
    item->sub_total = dl->total;
    item->sub_expire = dl->expire;
    snprintf(store->active_profile_id, sizeof(store->active_profile_id), "%s", item->id);
    clash_store_save(store);
    return 0;
}

int clash_store_commit_updated_profile(ClashAppStore* store, const char* profile_id,
                                       const ClashSubDownload* dl, char* err_buf, size_t err_size) {
    if (!store || !profile_id || !dl || !dl->body || dl->body_len == 0) {
        if (err_buf) snprintf(err_buf, err_size, "无效的更新数据");
        return -1;
    }
    ClashProfileItem* item = NULL;
    for (int i = 0; i < store->profile_count; ++i) {
        if (strcmp(store->profiles[i].id, profile_id) == 0) {
            item = &store->profiles[i];
            break;
        }
    }
    if (!item) {
        if (err_buf) snprintf(err_buf, err_size, "配置不存在");
        return -1;
    }
    FILE* f = fopen(item->file_path, "wb");
    if (!f) {
        if (err_buf) snprintf(err_buf, err_size, "无法写入配置 %s", item->file_path);
        return -1;
    }
    fwrite(dl->body, 1, dl->body_len, f);
    fclose(f);

    item->updated_at = (int64_t)time(NULL);
    if (dl->total > 0 || dl->upload > 0 || dl->download > 0 || dl->expire > 0) {
        item->sub_upload = dl->upload;
        item->sub_download = dl->download;
        item->sub_total = dl->total;
        item->sub_expire = dl->expire;
    }
    clash_store_save(store);
    return 0;
}

int clash_store_import_url(ClashAppStore* store, const char* url, const char* display_name,
                           bool use_proxy, const char* proxy_host, int proxy_port,
                           char* err_buf, size_t err_size) {
    ClashSubDownload dl;
    if (clash_http_fetch_subscription(url, use_proxy, proxy_host, proxy_port, &dl, err_buf, err_size) != 0) {
        return -1;
    }
    int rc = clash_store_commit_downloaded_subscription(store, url, display_name, &dl, err_buf, err_size);
    clash_sub_download_free(&dl);
    return rc;
}

int clash_store_update_profile(ClashAppStore* store, const char* profile_id,
                               bool use_proxy, const char* proxy_host, int proxy_port,
                               char* err_buf, size_t err_size) {
    if (!store || !profile_id) return -1;
    const ClashProfileItem* item = NULL;
    for (int i = 0; i < store->profile_count; ++i) {
        if (strcmp(store->profiles[i].id, profile_id) == 0) {
            item = &store->profiles[i];
            break;
        }
    }
    if (!item || !item->url[0]) {
        if (err_buf) snprintf(err_buf, err_size, "该配置没有关联订阅链接");
        return -1;
    }
    ClashSubDownload dl;
    if (clash_http_fetch_subscription(item->url, use_proxy, proxy_host, proxy_port, &dl, err_buf, err_size) != 0) {
        return -1;
    }
    int rc = clash_store_commit_updated_profile(store, profile_id, &dl, err_buf, err_size);
    clash_sub_download_free(&dl);
    return rc;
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
    {
        char side[CONFIG_PATH_LEN];
        snprintf(side, sizeof(side), "%s/profiles/%s.rules.ini", store->data_dir, profile_id);
        remove(side);
        snprintf(side, sizeof(side), "%s/profiles/%s.custom.ini", store->data_dir, profile_id);
        remove(side);
        snprintf(side, sizeof(side), "%s/profiles/%s.delays.ini", store->data_dir, profile_id);
        remove(side);
    }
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

/* --- Profile YAML Read/Save/Import-Text/Rename/Edit-URL --- */

static ClashProfileItem* find_profile_mut(ClashAppStore* store, const char* profile_id) {
    if (!store || !profile_id) return NULL;
    for (int i = 0; i < store->profile_count; ++i) {
        if (strcmp(store->profiles[i].id, profile_id) == 0) return &store->profiles[i];
    }
    return NULL;
}

int clash_store_import_yaml_text(ClashAppStore* store, const char* display_name, const char* yaml_text,
                                 char* err_buf, size_t err_size) {
    if (!store || !yaml_text || !yaml_text[0]) {
        if (err_buf) snprintf(err_buf, err_size, "YAML 内容为空");
        return -1;
    }
    ClashConfig* test_cfg = clash_config_create();
    if (!test_cfg) return -1;
    if (clash_config_load_yaml_string(test_cfg, yaml_text, err_buf, err_size) != 0) {
        clash_config_destroy(test_cfg);
        return -1;
    }
    clash_config_destroy(test_cfg);

    const char* name = (display_name && display_name[0]) ? display_name : "Custom Profile";
    char safe[128];
    sanitize_filename(name, safe, sizeof(safe));
    char id[64];
    snprintf(id, sizeof(id), "p%lld-%d", (long long)time(NULL), store->profile_count + 1);
    char dst_path[CONFIG_PATH_LEN];
    snprintf(dst_path, sizeof(dst_path), "%s/profiles/%s-%s.yaml", store->data_dir, id, safe);

    FILE* f = fopen(dst_path, "wb");
    if (!f) {
        if (err_buf) snprintf(err_buf, err_size, "无法写入 %s", dst_path);
        return -1;
    }
    fwrite(yaml_text, 1, strlen(yaml_text), f);
    fclose(f);

    ClashProfileItem* item = store_alloc_profile(store);
    if (!item) return -1;
    snprintf(item->id, sizeof(item->id), "%s", id);
    snprintf(item->name, sizeof(item->name), "%s", name);
    snprintf(item->file_path, sizeof(item->file_path), "%s", dst_path);
    item->updated_at = (int64_t)time(NULL);
    snprintf(store->active_profile_id, sizeof(store->active_profile_id), "%s", item->id);
    clash_store_save(store);
    return 0;
}

int clash_store_rename_profile(ClashAppStore* store, const char* profile_id, const char* new_name) {
    ClashProfileItem* p = find_profile_mut(store, profile_id);
    if (!p || !new_name || !new_name[0]) return -1;
    snprintf(p->name, sizeof(p->name), "%s", new_name);
    return clash_store_save(store);
}

int clash_store_update_profile_url(ClashAppStore* store, const char* profile_id, const char* new_url) {
    ClashProfileItem* p = find_profile_mut(store, profile_id);
    if (!p || !new_url) return -1;
    snprintf(p->url, sizeof(p->url), "%s", new_url);
    return clash_store_save(store);
}

char* clash_store_read_profile_yaml(const ClashAppStore* store, const char* profile_id, size_t* out_len) {
    if (out_len) *out_len = 0;
    if (!store || !profile_id) return NULL;
    const ClashProfileItem* p = NULL;
    for (int i = 0; i < store->profile_count; ++i) {
        if (strcmp(store->profiles[i].id, profile_id) == 0) { p = &store->profiles[i]; break; }
    }
    if (!p) return NULL;
    FILE* f = fopen(p->file_path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0 || sz > 16 * 1024 * 1024) { fclose(f); return NULL; }
    char* buf = (char*)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t rn = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[rn] = '\0';
    if (out_len) *out_len = rn;
    return buf;
}

int clash_store_save_profile_yaml(const ClashAppStore* store, const char* profile_id, const char* yaml_text,
                                  char* err_buf, size_t err_size) {
    if (!store || !profile_id || !yaml_text) return -1;
    const ClashProfileItem* p = NULL;
    for (int i = 0; i < store->profile_count; ++i) {
        if (strcmp(store->profiles[i].id, profile_id) == 0) { p = &store->profiles[i]; break; }
    }
    if (!p) return -1;
    ClashConfig* test_cfg = clash_config_create();
    if (!test_cfg) return -1;
    if (clash_config_load_yaml_string(test_cfg, yaml_text, err_buf, err_size) != 0) {
        clash_config_destroy(test_cfg);
        return -1;
    }
    clash_config_destroy(test_cfg);
    FILE* f = fopen(p->file_path, "wb");
    if (!f) {
        if (err_buf) snprintf(err_buf, err_size, "无法保存配置 YAML");
        return -1;
    }
    fwrite(yaml_text, 1, strlen(yaml_text), f);
    fclose(f);
    return 0;
}

/* --- Per-Profile Custom Rules Persistence --- */

static void custom_rules_file_path(const ClashAppStore* store, const char* profile_id, char* out, size_t out_sz) {
    snprintf(out, out_sz, "%s/profiles/%s.rules.ini", store->data_dir, profile_id);
}

int clash_store_load_custom_rules(const ClashAppStore* store, const char* profile_id,
                                  ClashCustomRule** out_rules, int* out_count) {
    if (out_rules) *out_rules = NULL;
    if (out_count) *out_count = 0;
    if (!store || !profile_id || !profile_id[0]) return 0;

    char path[CONFIG_PATH_LEN];
    custom_rules_file_path(store, profile_id, path, sizeof(path));
    FILE* f = fopen(path, "rb");
    if (!f) return 0;

    ClashCustomRule* arr = NULL;
    int count = 0, cap = 0;
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        size_t l = strlen(line);
        while (l > 0 && (line[l - 1] == '\r' || line[l - 1] == '\n')) line[--l] = '\0';
        if (l == 0 || line[0] == '#') continue;

        /* Format: type|payload|proxy|no_resolve */
        char* p1 = strchr(line, '|');
        char* p2 = p1 ? strchr(p1 + 1, '|') : NULL;
        char* p3 = p2 ? strchr(p2 + 1, '|') : NULL;
        if (!p1 || !p2) continue;
        *p1 = '\0'; *p2 = '\0';
        if (p3) *p3 = '\0';

        if (count >= cap) {
            int next = cap == 0 ? 16 : cap * 2;
            ClashCustomRule* grown = (ClashCustomRule*)realloc(arr, (size_t)next * sizeof(ClashCustomRule));
            if (!grown) break;
            arr = grown;
            cap = next;
        }
        ClashCustomRule* r = &arr[count++];
        memset(r, 0, sizeof(*r));
        snprintf(r->type, sizeof(r->type), "%s", line);
        snprintf(r->payload, sizeof(r->payload), "%s", p1 + 1);
        snprintf(r->proxy, sizeof(r->proxy), "%s", p2 + 1);
        r->no_resolve = p3 ? (atoi(p3 + 1) != 0) : false;
    }
    fclose(f);
    if (out_rules) *out_rules = arr;
    else free(arr);
    if (out_count) *out_count = count;
    return 0;
}

int clash_store_save_custom_rules(const ClashAppStore* store, const char* profile_id,
                                  const ClashCustomRule* rules, int count) {
    if (!store || !profile_id || !profile_id[0]) return -1;
    char path[CONFIG_PATH_LEN];
    custom_rules_file_path(store, profile_id, path, sizeof(path));
    FILE* f = fopen(path, "wb");
    if (!f) return -1;
    for (int i = 0; i < count; ++i) {
        fprintf(f, "%s|%s|%s|%d\n",
                rules[i].type, rules[i].payload, rules[i].proxy, rules[i].no_resolve ? 1 : 0);
    }
    fclose(f);
    return 0;
}

/* --- Per-Profile Custom Nodes, Relay Chains & Group Member Overrides --- */

static void custom_nodes_file_path(const ClashAppStore* store, const char* profile_id, char* out, size_t out_sz) {
    snprintf(out, out_sz, "%s/profiles/%s.nodes.ini", store->data_dir, profile_id);
}

void clash_custom_nodes_free(ClashProfileCustomNodes* cn) {
    if (!cn) return;
    free(cn->nodes);
    free(cn->relays);
    free(cn->group_adds);
    memset(cn, 0, sizeof(*cn));
}

static EndpointConfig* cn_push_node(ClashProfileCustomNodes* cn) {
    if (cn->node_count >= cn->node_cap) {
        int next = cn->node_cap == 0 ? 8 : cn->node_cap * 2;
        EndpointConfig* g = (EndpointConfig*)realloc(cn->nodes, (size_t)next * sizeof(EndpointConfig));
        if (!g) return NULL;
        cn->nodes = g;
        cn->node_cap = next;
    }
    EndpointConfig* ep = &cn->nodes[cn->node_count++];
    memset(ep, 0, sizeof(*ep));
    ep->enabled = true;
    ep->udp = true;
    return ep;
}

static ClashRelayChain* cn_push_relay(ClashProfileCustomNodes* cn) {
    if (cn->relay_count >= cn->relay_cap) {
        int next = cn->relay_cap == 0 ? 8 : cn->relay_cap * 2;
        ClashRelayChain* g = (ClashRelayChain*)realloc(cn->relays, (size_t)next * sizeof(ClashRelayChain));
        if (!g) return NULL;
        cn->relays = g;
        cn->relay_cap = next;
    }
    ClashRelayChain* rc = &cn->relays[cn->relay_count++];
    memset(rc, 0, sizeof(*rc));
    return rc;
}

static ClashGroupMemberAdd* cn_push_group_add(ClashProfileCustomNodes* cn) {
    if (cn->group_add_count >= cn->group_add_cap) {
        int next = cn->group_add_cap == 0 ? 16 : cn->group_add_cap * 2;
        ClashGroupMemberAdd* g = (ClashGroupMemberAdd*)realloc(cn->group_adds, (size_t)next * sizeof(ClashGroupMemberAdd));
        if (!g) return NULL;
        cn->group_adds = g;
        cn->group_add_cap = next;
    }
    ClashGroupMemberAdd* ga = &cn->group_adds[cn->group_add_count++];
    memset(ga, 0, sizeof(*ga));
    return ga;
}

int clash_store_load_custom_nodes(const ClashAppStore* store, const char* profile_id, ClashProfileCustomNodes* out) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    if (!store || !profile_id || !profile_id[0]) return 0;

    char path[CONFIG_PATH_LEN];
    custom_nodes_file_path(store, profile_id, path, sizeof(path));
    FILE* f = fopen(path, "rb");
    if (!f) return 0;

    int sec = 0; /* 1=node, 2=relay, 3=group_add */
    EndpointConfig* ep = NULL;
    ClashRelayChain* rl = NULL;
    ClashGroupMemberAdd* ga = NULL;
    char line[1024];

    while (fgets(line, sizeof(line), f)) {
        size_t l = strlen(line);
        while (l > 0 && (line[l - 1] == '\r' || line[l - 1] == '\n')) line[--l] = '\0';
        if (l == 0 || line[0] == '#') continue;
        if (strcmp(line, "[node]") == 0) { sec = 1; ep = cn_push_node(out); continue; }
        if (strcmp(line, "[relay]") == 0) { sec = 2; rl = cn_push_relay(out); continue; }
        if (strcmp(line, "[group_add]") == 0) { sec = 3; ga = cn_push_group_add(out); continue; }

        char* eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        const char* k = line;
        const char* v = eq + 1;

        if (sec == 1 && ep) {
            if (strcmp(k, "name") == 0) { snprintf(ep->name, sizeof(ep->name), "%s", v); snprintf(ep->key, sizeof(ep->key), "%s", v); }
            else if (strcmp(k, "type") == 0) ep->type = (EndpointType)atoi(v);
            else if (strcmp(k, "server") == 0) snprintf(ep->server, sizeof(ep->server), "%s", v);
            else if (strcmp(k, "port") == 0) ep->port = atoi(v);
            else if (strcmp(k, "udp") == 0) ep->udp = atoi(v) != 0;
            else if (strcmp(k, "skip_verify") == 0) ep->skip_cert_verify = atoi(v) != 0;
            else if (strcmp(k, "dialer_proxy") == 0) snprintf(ep->dialer_proxy, sizeof(ep->dialer_proxy), "%s", v);
            else if (strcmp(k, "password") == 0) {
                snprintf(ep->shadowsocks.password, sizeof(ep->shadowsocks.password), "%s", v);
                snprintf(ep->trojan.password, sizeof(ep->trojan.password), "%s", v);
                snprintf(ep->hysteria2.password, sizeof(ep->hysteria2.password), "%s", v);
                snprintf(ep->anytls.password, sizeof(ep->anytls.password), "%s", v);
                snprintf(ep->socks5.password, sizeof(ep->socks5.password), "%s", v);
                snprintf(ep->http.password, sizeof(ep->http.password), "%s", v);
                snprintf(ep->shadowsocksr.password, sizeof(ep->shadowsocksr.password), "%s", v);
                snprintf(ep->tuic.password, sizeof(ep->tuic.password), "%s", v);
            } else if (strcmp(k, "username") == 0) {
                snprintf(ep->socks5.username, sizeof(ep->socks5.username), "%s", v);
                snprintf(ep->http.username, sizeof(ep->http.username), "%s", v);
            } else if (strcmp(k, "uuid") == 0) {
                snprintf(ep->vmess.uuid, sizeof(ep->vmess.uuid), "%s", v);
                snprintf(ep->vless.uuid, sizeof(ep->vless.uuid), "%s", v);
                snprintf(ep->tuic.uuid, sizeof(ep->tuic.uuid), "%s", v);
            } else if (strcmp(k, "cipher") == 0) {
                snprintf(ep->shadowsocks.method, sizeof(ep->shadowsocks.method), "%s", v);
                snprintf(ep->vmess.security, sizeof(ep->vmess.security), "%s", v);
                snprintf(ep->shadowsocksr.method, sizeof(ep->shadowsocksr.method), "%s", v);
            } else if (strcmp(k, "alter_id") == 0) {
                ep->vmess.alter_id = atoi(v);
            } else if (strcmp(k, "tls") == 0) {
                bool t = atoi(v) != 0;
                ep->vmess.tls = t; ep->vless.tls = t; ep->trojan.tls = t;
                ep->anytls.tls = t; ep->socks5.tls = t; ep->http.tls = t;
            } else if (strcmp(k, "sni") == 0) {
                snprintf(ep->vmess.servername, sizeof(ep->vmess.servername), "%s", v);
                snprintf(ep->vless.servername, sizeof(ep->vless.servername), "%s", v);
                snprintf(ep->trojan.servername, sizeof(ep->trojan.servername), "%s", v);
                snprintf(ep->hysteria2.sni, sizeof(ep->hysteria2.sni), "%s", v);
                snprintf(ep->anytls.servername, sizeof(ep->anytls.servername), "%s", v);
                snprintf(ep->tuic.sni, sizeof(ep->tuic.sni), "%s", v);
            } else if (strcmp(k, "network") == 0) {
                snprintf(ep->vmess.network, sizeof(ep->vmess.network), "%s", v);
                snprintf(ep->vless.network, sizeof(ep->vless.network), "%s", v);
                snprintf(ep->trojan.network, sizeof(ep->trojan.network), "%s", v);
            } else if (strcmp(k, "ws_path") == 0) {
                snprintf(ep->vmess.ws.path, sizeof(ep->vmess.ws.path), "%s", v);
                snprintf(ep->vless.ws.path, sizeof(ep->vless.ws.path), "%s", v);
                snprintf(ep->trojan.ws.path, sizeof(ep->trojan.ws.path), "%s", v);
            } else if (strcmp(k, "ws_host") == 0) {
                snprintf(ep->vmess.ws.host, sizeof(ep->vmess.ws.host), "%s", v);
                snprintf(ep->vless.ws.host, sizeof(ep->vless.ws.host), "%s", v);
                snprintf(ep->trojan.ws.host, sizeof(ep->trojan.ws.host), "%s", v);
            }
        } else if (sec == 2 && rl) {
            if (strcmp(k, "name") == 0) snprintf(rl->name, sizeof(rl->name), "%s", v);
            else if (strcmp(k, "node1") == 0) snprintf(rl->node1, sizeof(rl->node1), "%s", v);
            else if (strcmp(k, "node2") == 0) snprintf(rl->node2, sizeof(rl->node2), "%s", v);
            else if (strcmp(k, "target_groups") == 0) snprintf(rl->target_groups, sizeof(rl->target_groups), "%s", v);
        } else if (sec == 3 && ga) {
            if (strcmp(k, "group") == 0) snprintf(ga->group_name, sizeof(ga->group_name), "%s", v);
            else if (strcmp(k, "member") == 0) snprintf(ga->member_name, sizeof(ga->member_name), "%s", v);
        }
    }
    fclose(f);
    return 0;
}

static const char* ep_get_password(const EndpointConfig* ep) {
    switch (ep->type) {
        case ENDPOINT_TYPE_SHADOWSOCKS: return ep->shadowsocks.password;
        case ENDPOINT_TYPE_SHADOWSOCKSR: return ep->shadowsocksr.password;
        case ENDPOINT_TYPE_TROJAN: return ep->trojan.password;
        case ENDPOINT_TYPE_HYSTERIA2: return ep->hysteria2.password;
        case ENDPOINT_TYPE_ANYTLS: return ep->anytls.password;
        case ENDPOINT_TYPE_SOCKS5: return ep->socks5.password;
        case ENDPOINT_TYPE_HTTP: return ep->http.password;
        case ENDPOINT_TYPE_TUIC: return ep->tuic.password;
        default: return "";
    }
}

static const char* ep_get_sni(const EndpointConfig* ep) {
    switch (ep->type) {
        case ENDPOINT_TYPE_VMESS: return ep->vmess.servername;
        case ENDPOINT_TYPE_VLESS: return ep->vless.servername;
        case ENDPOINT_TYPE_TROJAN: return ep->trojan.servername;
        case ENDPOINT_TYPE_HYSTERIA2: return ep->hysteria2.sni;
        case ENDPOINT_TYPE_ANYTLS: return ep->anytls.servername;
        case ENDPOINT_TYPE_TUIC: return ep->tuic.sni;
        default: return "";
    }
}

static bool ep_get_tls(const EndpointConfig* ep) {
    switch (ep->type) {
        case ENDPOINT_TYPE_VMESS: return ep->vmess.tls;
        case ENDPOINT_TYPE_VLESS: return ep->vless.tls;
        case ENDPOINT_TYPE_TROJAN: return ep->trojan.tls;
        case ENDPOINT_TYPE_ANYTLS: return ep->anytls.tls;
        case ENDPOINT_TYPE_SOCKS5: return ep->socks5.tls;
        case ENDPOINT_TYPE_HTTP: return ep->http.tls;
        default: return false;
    }
}

int clash_store_save_custom_nodes(const ClashAppStore* store, const char* profile_id, const ClashProfileCustomNodes* cn) {
    if (!store || !profile_id || !profile_id[0] || !cn) return -1;
    char path[CONFIG_PATH_LEN];
    custom_nodes_file_path(store, profile_id, path, sizeof(path));
    FILE* f = fopen(path, "wb");
    if (!f) return -1;

    for (int i = 0; i < cn->node_count; ++i) {
        const EndpointConfig* ep = &cn->nodes[i];
        fprintf(f, "[node]\n");
        fprintf(f, "name=%s\ntype=%d\nserver=%s\nport=%d\nudp=%d\nskip_verify=%d\ndialer_proxy=%s\n",
                ep->name, (int)ep->type, ep->server, ep->port, ep->udp ? 1 : 0,
                ep->skip_cert_verify ? 1 : 0, ep->dialer_proxy);
        fprintf(f, "password=%s\nusername=%s\nuuid=%s\ncipher=%s\nalter_id=%d\ntls=%d\nsni=%s\n",
                ep_get_password(ep),
                ep->type == ENDPOINT_TYPE_HTTP ? ep->http.username : ep->socks5.username,
                ep->type == ENDPOINT_TYPE_VLESS ? ep->vless.uuid : (ep->type == ENDPOINT_TYPE_TUIC ? ep->tuic.uuid : ep->vmess.uuid),
                ep->type == ENDPOINT_TYPE_VMESS ? ep->vmess.security : (ep->type == ENDPOINT_TYPE_SHADOWSOCKSR ? ep->shadowsocksr.method : ep->shadowsocks.method),
                ep->vmess.alter_id, ep_get_tls(ep) ? 1 : 0, ep_get_sni(ep));
        const char* net = ep->type == ENDPOINT_TYPE_VLESS ? ep->vless.network : (ep->type == ENDPOINT_TYPE_TROJAN ? ep->trojan.network : ep->vmess.network);
        const char* wp  = ep->type == ENDPOINT_TYPE_VLESS ? ep->vless.ws.path : (ep->type == ENDPOINT_TYPE_TROJAN ? ep->trojan.ws.path : ep->vmess.ws.path);
        const char* wh  = ep->type == ENDPOINT_TYPE_VLESS ? ep->vless.ws.host : (ep->type == ENDPOINT_TYPE_TROJAN ? ep->trojan.ws.host : ep->vmess.ws.host);
        fprintf(f, "network=%s\nws_path=%s\nws_host=%s\n\n", net, wp, wh);
    }
    for (int i = 0; i < cn->relay_count; ++i) {
        fprintf(f, "[relay]\nname=%s\nnode1=%s\nnode2=%s\ntarget_groups=%s\n\n",
                cn->relays[i].name, cn->relays[i].node1, cn->relays[i].node2, cn->relays[i].target_groups);
    }
    for (int i = 0; i < cn->group_add_count; ++i) {
        fprintf(f, "[group_add]\ngroup=%s\nmember=%s\n\n",
                cn->group_adds[i].group_name, cn->group_adds[i].member_name);
    }
    fclose(f);
    return 0;
}

static void append_pipe_groups_as_adds(ClashProfileCustomNodes* cn, const char* member_name, const char* groups_pipe) {
    if (!cn || !member_name || !member_name[0] || !groups_pipe || !groups_pipe[0]) return;
    char copy[512];
    snprintf(copy, sizeof(copy), "%s", groups_pipe);
    char* p = copy;
    while (*p) {
        char* sep = strchr(p, '|');
        if (sep) *sep = '\0';
        if (*p) {
            bool dup = false;
            for (int i = 0; i < cn->group_add_count; ++i) {
                if (strcmp(cn->group_adds[i].group_name, p) == 0 &&
                    strcmp(cn->group_adds[i].member_name, member_name) == 0) {
                    dup = true;
                    break;
                }
            }
            if (!dup) {
                ClashGroupMemberAdd* ga = cn_push_group_add(cn);
                if (ga) {
                    snprintf(ga->group_name, sizeof(ga->group_name), "%s", p);
                    snprintf(ga->member_name, sizeof(ga->member_name), "%s", member_name);
                }
            }
        }
        if (!sep) break;
        p = sep + 1;
    }
}

int clash_store_add_custom_node(const ClashAppStore* store, const char* profile_id,
                                const EndpointConfig* ep, const char* target_groups_pipe) {
    if (!store || !profile_id || !ep || !ep->name[0]) return -1;
    ClashProfileCustomNodes cn;
    clash_store_load_custom_nodes(store, profile_id, &cn);
    int existing = -1;
    for (int i = 0; i < cn.node_count; ++i) {
        if (strcmp(cn.nodes[i].name, ep->name) == 0) { existing = i; break; }
    }
    if (existing >= 0) {
        cn.nodes[existing] = *ep;
    } else {
        EndpointConfig* slot = cn_push_node(&cn);
        if (slot) *slot = *ep;
    }
    append_pipe_groups_as_adds(&cn, ep->name, target_groups_pipe);
    int rc = clash_store_save_custom_nodes(store, profile_id, &cn);
    clash_custom_nodes_free(&cn);
    return rc;
}

int clash_store_remove_custom_node(const ClashAppStore* store, const char* profile_id, const char* node_name) {
    if (!store || !profile_id || !node_name) return -1;
    ClashProfileCustomNodes cn;
    clash_store_load_custom_nodes(store, profile_id, &cn);
    for (int i = 0; i < cn.node_count; ++i) {
        if (strcmp(cn.nodes[i].name, node_name) == 0) {
            if (i + 1 < cn.node_count) memmove(&cn.nodes[i], &cn.nodes[i + 1], (size_t)(cn.node_count - i - 1) * sizeof(EndpointConfig));
            cn.node_count--;
            break;
        }
    }
    for (int i = 0; i < cn.group_add_count; ) {
        if (strcmp(cn.group_adds[i].member_name, node_name) == 0) {
            if (i + 1 < cn.group_add_count) memmove(&cn.group_adds[i], &cn.group_adds[i + 1], (size_t)(cn.group_add_count - i - 1) * sizeof(ClashGroupMemberAdd));
            cn.group_add_count--;
        } else ++i;
    }
    int rc = clash_store_save_custom_nodes(store, profile_id, &cn);
    clash_custom_nodes_free(&cn);
    return rc;
}

int clash_store_add_relay_chain(const ClashAppStore* store, const char* profile_id, const ClashRelayChain* relay) {
    if (!store || !profile_id || !relay || !relay->name[0] || !relay->node1[0] || !relay->node2[0]) return -1;
    ClashProfileCustomNodes cn;
    clash_store_load_custom_nodes(store, profile_id, &cn);
    int existing = -1;
    for (int i = 0; i < cn.relay_count; ++i) {
        if (strcmp(cn.relays[i].name, relay->name) == 0) { existing = i; break; }
    }
    if (existing >= 0) {
        cn.relays[existing] = *relay;
    } else {
        ClashRelayChain* slot = cn_push_relay(&cn);
        if (slot) *slot = *relay;
    }
    append_pipe_groups_as_adds(&cn, relay->name, relay->target_groups);
    int rc = clash_store_save_custom_nodes(store, profile_id, &cn);
    clash_custom_nodes_free(&cn);
    return rc;
}

int clash_store_remove_relay_chain(const ClashAppStore* store, const char* profile_id, const char* relay_name) {
    if (!store || !profile_id || !relay_name) return -1;
    ClashProfileCustomNodes cn;
    clash_store_load_custom_nodes(store, profile_id, &cn);
    for (int i = 0; i < cn.relay_count; ++i) {
        if (strcmp(cn.relays[i].name, relay_name) == 0) {
            if (i + 1 < cn.relay_count) memmove(&cn.relays[i], &cn.relays[i + 1], (size_t)(cn.relay_count - i - 1) * sizeof(ClashRelayChain));
            cn.relay_count--;
            break;
        }
    }
    for (int i = 0; i < cn.group_add_count; ) {
        if (strcmp(cn.group_adds[i].member_name, relay_name) == 0) {
            if (i + 1 < cn.group_add_count) memmove(&cn.group_adds[i], &cn.group_adds[i + 1], (size_t)(cn.group_add_count - i - 1) * sizeof(ClashGroupMemberAdd));
            cn.group_add_count--;
        } else ++i;
    }
    int rc = clash_store_save_custom_nodes(store, profile_id, &cn);
    clash_custom_nodes_free(&cn);
    return rc;
}

int clash_store_add_group_member(const ClashAppStore* store, const char* profile_id,
                                 const char* group_name, const char* member_name) {
    if (!store || !profile_id || !group_name || !member_name) return -1;
    ClashProfileCustomNodes cn;
    clash_store_load_custom_nodes(store, profile_id, &cn);
    append_pipe_groups_as_adds(&cn, member_name, group_name);
    int rc = clash_store_save_custom_nodes(store, profile_id, &cn);
    clash_custom_nodes_free(&cn);
    return rc;
}

int clash_store_remove_group_member(const ClashAppStore* store, const char* profile_id,
                                    const char* group_name, const char* member_name) {
    if (!store || !profile_id || !group_name || !member_name) return -1;
    ClashProfileCustomNodes cn;
    clash_store_load_custom_nodes(store, profile_id, &cn);
    for (int i = 0; i < cn.group_add_count; ) {
        if (strcmp(cn.group_adds[i].group_name, group_name) == 0 &&
            strcmp(cn.group_adds[i].member_name, member_name) == 0) {
            if (i + 1 < cn.group_add_count) memmove(&cn.group_adds[i], &cn.group_adds[i + 1], (size_t)(cn.group_add_count - i - 1) * sizeof(ClashGroupMemberAdd));
            cn.group_add_count--;
        } else ++i;
    }
    int rc = clash_store_save_custom_nodes(store, profile_id, &cn);
    clash_custom_nodes_free(&cn);
    return rc;
}

static void delays_file_path(const ClashAppStore* store, const char* profile_id, char* out, size_t out_sz) {
    snprintf(out, out_sz, "%s/profiles/%s.delays.ini", store->data_dir, profile_id);
}

int clash_store_save_delays(const ClashAppStore* store, const char* profile_id, const ClashConfig* cfg) {
    if (!store || !profile_id || !profile_id[0] || !cfg) return -1;
    char path[CONFIG_PATH_LEN];
    char tmp_path[CONFIG_PATH_LEN + 8];
    delays_file_path(store, profile_id, path, sizeof(path));
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path);

    FILE* f = fopen(tmp_path, "wb");
    if (!f) return -1;
    for (int i = 0; i < cfg->proxy_count; ++i) {
        if (cfg->proxies[i].delay_ms != 0 && cfg->proxies[i].name[0]) {
            fprintf(f, "%d\t%s\n", cfg->proxies[i].delay_ms, cfg->proxies[i].name);
        }
    }
    fclose(f);
    remove(path);
    if (rename(tmp_path, path) != 0) {
        remove(tmp_path);
        return -1;
    }
    return 0;
}

int clash_store_load_delays(const ClashAppStore* store, const char* profile_id, ClashConfig* cfg) {
    if (!store || !profile_id || !profile_id[0] || !cfg) return -1;
    char path[CONFIG_PATH_LEN];
    delays_file_path(store, profile_id, path, sizeof(path));
    FILE* f = fopen(path, "rb");
    if (!f) return 0;

    char line[512];
    while (fgets(line, sizeof(line), f)) {
        size_t l = strlen(line);
        while (l > 0 && (line[l - 1] == '\r' || line[l - 1] == '\n')) line[--l] = '\0';
        char* tab = strchr(line, '\t');
        if (!tab || !tab[1]) continue;
        *tab = '\0';
        int ms = atoi(line);
        if (ms == 0) continue;
        const char* pname = tab + 1;
        int pi = clash_config_find_proxy(cfg, pname);
        if (pi >= 0) {
            cfg->proxies[pi].delay_ms = ms;
        }
    }
    fclose(f);
    return 0;
}

void clash_store_apply_profile_customizations(const ClashAppStore* store, const char* profile_id, ClashConfig* cfg) {
    if (!store || !profile_id || !profile_id[0] || !cfg) return;

    /* 1. Merge custom nodes, relay chains & target group memberships */
    ClashProfileCustomNodes cn;
    if (clash_store_load_custom_nodes(store, profile_id, &cn) == 0) {
        int global_gi = clash_config_find_group(cfg, "GLOBAL");
        for (int i = 0; i < cn.node_count; ++i) {
            clash_config_add_proxy(cfg, &cn.nodes[i]);
            if (global_gi >= 0) clash_group_add_member_unique(&cfg->groups[global_gi], cn.nodes[i].name);
        }
        for (int i = 0; i < cn.relay_count; ++i) {
            ClashProxyGroup* rg = clash_config_add_group(cfg, cn.relays[i].name, CLASH_GROUP_RELAY);
            if (rg) {
                rg->type = CLASH_GROUP_RELAY;
                clash_group_add_member_unique(rg, cn.relays[i].node1);
                clash_group_add_member_unique(rg, cn.relays[i].node2);
            }
            /* Re-fetch GLOBAL index in case groups array reallocated */
            global_gi = clash_config_find_group(cfg, "GLOBAL");
            if (global_gi >= 0) clash_group_add_member_unique(&cfg->groups[global_gi], cn.relays[i].name);
        }
        for (int i = 0; i < cn.group_add_count; ++i) {
            int gi = clash_config_find_group(cfg, cn.group_adds[i].group_name);
            if (gi >= 0) {
                clash_group_add_member_unique(&cfg->groups[gi], cn.group_adds[i].member_name);
            }
        }
        clash_custom_nodes_free(&cn);
    }

    /* 2. Restore cached proxy latency results (so users don't have to re-test on every restart/reload) */
    clash_store_load_delays(store, profile_id, cfg);

    /* 3. Prepend custom rules in reverse order so rule[0] stays highest priority */
    ClashCustomRule* crules = NULL;
    int rcount = 0;
    if (clash_store_load_custom_rules(store, profile_id, &crules, &rcount) == 0 && rcount > 0) {
        for (int i = rcount - 1; i >= 0; --i) {
            char line[512];
            if (strcmp(crules[i].type, "MATCH") == 0) {
                snprintf(line, sizeof(line), "MATCH,%s", crules[i].proxy);
            } else if (crules[i].no_resolve) {
                snprintf(line, sizeof(line), "%s,%s,%s,no-resolve", crules[i].type, crules[i].payload, crules[i].proxy);
            } else {
                snprintf(line, sizeof(line), "%s,%s,%s", crules[i].type, crules[i].payload, crules[i].proxy);
            }
            clash_config_prepend_rule_line(cfg, line, NULL, 0);
        }
        free(crules);
    }
}

/* --- GeoData Country.mmdb HTTPS Downloader --- */

int clash_geodata_download_mmdb(const char* dest_path, bool use_proxy, const char* proxy_host, int proxy_port,
                                char* err_buf, size_t err_size) {
    if (!dest_path || !dest_path[0]) return -1;
    static const char* urls[2] = {
        "https://github.com/Dreamacro/maxmind-geoip/releases/latest/download/Country.mmdb",
        "https://cdn.jsdelivr.net/gh/Dreamacro/maxmind-geoip@release/Country.mmdb"
    };
    for (int i = 0; i < 2; ++i) {
        size_t len = 0;
        char* data = fetch_subscription_http(urls[i], use_proxy, proxy_host, proxy_port,
                                             &len, NULL, NULL, NULL, NULL, err_buf, err_size);
        if (data && len > 100000) {
            char tmp_path[CONFIG_PATH_LEN + 8];
            snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", dest_path);
            FILE* f = fopen(tmp_path, "wb");
            if (f) {
                fwrite(data, 1, len, f);
                fclose(f);
                free(data);
                /* Verify it's a valid MMDB before swapping into place */
                mmdb* test = NULL;
                if (mmdb_open(tmp_path, &test) == 0) {
                    mmdb_close(test);
                    remove(dest_path);
                    rename(tmp_path, dest_path);
                    return 0;
                }
                remove(tmp_path);
                continue;
            }
        }
        free(data);
    }
    if (err_buf && !err_buf[0]) snprintf(err_buf, err_size, "Country.mmdb 下载失败，请尝试开启代理后重试");
    return -1;
}

/* --- Pure-C WebDAV Basic Auth PUT/GET Backup of store.ini --- */

static void base64_encode_str(const char* in, char* out, size_t out_sz) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t len = strlen(in);
    size_t o = 0;
    for (size_t i = 0; i < len && o + 4 < out_sz; i += 3) {
        uint32_t v = ((uint32_t)(unsigned char)in[i]) << 16;
        if (i + 1 < len) v |= ((uint32_t)(unsigned char)in[i + 1]) << 8;
        if (i + 2 < len) v |= (uint32_t)(unsigned char)in[i + 2];
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = (i + 1 < len) ? tbl[(v >> 6) & 63] : '=';
        out[o++] = (i + 2 < len) ? tbl[v & 63] : '=';
    }
    out[o] = '\0';
}

static int webdav_request(const ClashAppStore* store, const char* method, bool use_proxy,
                          const uint8_t* put_body, size_t put_len,
                          uint8_t** get_body, size_t* get_len,
                          char* err_buf, size_t err_size) {
    if (!store || !store->webdav_url[0]) {
        if (err_buf) snprintf(err_buf, err_size, "请先填写 WebDAV URL");
        return -1;
    }
    char full_url[600];
    size_t ulen = strlen(store->webdav_url);
    snprintf(full_url, sizeof(full_url), "%s%spulse-c-store.ini",
             store->webdav_url, (ulen > 0 && store->webdav_url[ulen - 1] == '/') ? "" : "/");

    bool is_https = false;
    char host[256] = {0}, path[512] = {0};
    int port = 443;
    if (parse_url_full(full_url, &is_https, host, sizeof(host), &port, path, sizeof(path)) != 0) {
        if (err_buf) snprintf(err_buf, err_size, "WebDAV URL 格式无效");
        return -1;
    }

    RemoteStream stream;
    if (use_proxy && store->mixed_port > 0) {
        if (remote_stream_connect(&stream, "127.0.0.1", store->mixed_port) != 0) {
            if (err_buf) snprintf(err_buf, err_size, "无法连接本地代理");
            return -1;
        }
        set_socket_io_timeout(stream.socket_fd, 15000);
        char creq[512];
        int clen = snprintf(creq, sizeof(creq), "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n", host, port, host, port);
        if (remote_stream_send(&stream, (const uint8_t*)creq, (size_t)clen) != 0) {
            remote_stream_close(&stream);
            return -1;
        }
        char cresp[512];
        int cr = remote_stream_recv(&stream, (uint8_t*)cresp, sizeof(cresp) - 1);
        if (cr <= 0 || strstr(cresp, " 200 ") == NULL) {
            remote_stream_close(&stream);
            if (err_buf) snprintf(err_buf, err_size, "代理 CONNECT 失败");
            return -1;
        }
    } else {
        if (remote_stream_connect(&stream, host, port) != 0) {
            if (err_buf) snprintf(err_buf, err_size, "无法连接 WebDAV 服务器 %s:%d", host, port);
            return -1;
        }
        set_socket_io_timeout(stream.socket_fd, 15000);
    }

    if (is_https && remote_stream_enable_tls(&stream, host, 1) != 0) {
        remote_stream_close(&stream);
        if (err_buf) snprintf(err_buf, err_size, "WebDAV TLS 握手失败");
        return -1;
    }

    char auth_hdr[512] = {0};
    if (store->webdav_user[0]) {
        char creds[300], b64[420];
        snprintf(creds, sizeof(creds), "%s:%s", store->webdav_user, store->webdav_pass);
        base64_encode_str(creds, b64, sizeof(b64));
        snprintf(auth_hdr, sizeof(auth_hdr), "Authorization: Basic %s\r\n", b64);
    }

    char req[1536];
    int rlen = snprintf(req, sizeof(req),
        "%s %s HTTP/1.1\r\n"
        "Host: %s\r\n"
        "%s"
        "User-Agent: Pulse-C/2.0\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n\r\n",
        method, path, host, auth_hdr, put_len);

    if (remote_stream_send(&stream, (const uint8_t*)req, (size_t)rlen) != 0 ||
        (put_len > 0 && remote_stream_send(&stream, put_body, put_len) != 0)) {
        remote_stream_close(&stream);
        if (err_buf) snprintf(err_buf, err_size, "WebDAV 请求发送失败");
        return -1;
    }

    size_t cap = 16384, tot = 0;
    uint8_t* raw = (uint8_t*)malloc(cap);
    if (!raw) { remote_stream_close(&stream); return -1; }
    for (;;) {
        if (tot + 4096 >= cap) {
            cap *= 2;
            if (cap > 8 * 1024 * 1024) break;
            uint8_t* grown = (uint8_t*)realloc(raw, cap);
            if (!grown) break;
            raw = grown;
        }
        int n = remote_stream_recv(&stream, raw + tot, 4096);
        if (n <= 0) break;
        tot += (size_t)n;
    }
    raw[tot] = '\0';
    remote_stream_close(&stream);

    int status = 0;
    sscanf((const char*)raw, "HTTP/%*s %d", &status);
    if (status < 200 || status >= 300) {
        free(raw);
        if (err_buf) snprintf(err_buf, err_size, "WebDAV 服务器返回 HTTP %d", status);
        return -1;
    }

    if (get_body && get_len) {
        char* sep = strstr((char*)raw, "\r\n\r\n");
        if (sep) {
            size_t hlen = (size_t)(sep - (char*)raw) + 4;
            size_t blen = tot - hlen;
            uint8_t* out = (uint8_t*)malloc(blen + 1);
            if (out) {
                memcpy(out, raw + hlen, blen);
                out[blen] = '\0';
                *get_body = out;
                *get_len = blen;
            }
        }
    }
    free(raw);
    return 0;
}

int clash_webdav_upload(const ClashAppStore* store, bool use_proxy, char* err_buf, size_t err_size) {
    char path[CONFIG_PATH_LEN];
    snprintf(path, sizeof(path), "%s/store.ini", store->data_dir);
    FILE* f = fopen(path, "rb");
    if (!f) {
        if (err_buf) snprintf(err_buf, err_size, "找不到本地 store.ini");
        return -1;
    }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t* buf = (uint8_t*)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return -1; }
    size_t rn = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    int rc = webdav_request(store, "PUT", use_proxy, buf, rn, NULL, NULL, err_buf, err_size);
    free(buf);
    return rc;
}

int clash_webdav_download(ClashAppStore* store, bool use_proxy, char* err_buf, size_t err_size) {
    uint8_t* data = NULL;
    size_t len = 0;
    if (webdav_request(store, "GET", use_proxy, NULL, 0, &data, &len, err_buf, err_size) != 0 || !data) {
        free(data);
        return -1;
    }
    char path[CONFIG_PATH_LEN];
    snprintf(path, sizeof(path), "%s/store.ini", store->data_dir);
    FILE* f = fopen(path, "wb");
    if (!f) { free(data); return -1; }
    fwrite(data, 1, len, f);
    fclose(f);
    free(data);
    return clash_store_load(store);
}

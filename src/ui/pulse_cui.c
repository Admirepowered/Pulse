/*
 * Pulse C - Complete Cross-Platform Clash Proxy Desktop Client in Pure C11 + CUI.
 *
 * Architecture:
 *   - Runs the full pure-C Clash engine (proxies, relay chains, rules, Fake-IP DNS,
 *     Wintun / TAP-Windows6 / POSIX TUN) directly IN-PROCESS alongside the native CUI UI.
 *   - NO external controller port required by default (zero HTTP round-trip, zero port conflict).
 *   - Optional external REST API & HTTP streaming log server can still be enabled in Settings.
 *   - 8 complete pages: Dashboard, Proxies, Profiles, Rules, Connections, Logs, TUN, Settings
 *     plus native modal dialogs for Add Node, Create Relay Chain, Manage Group Proxies,
 *     YAML Code Editor, Custom Rules Editor, and Edit/Rename Profile.
 */
#include <cui/cui.h>
#include <cui/cui_app.h>
#include "clash/clash.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(PULSE_HAVE_ZLIB)
#include <zlib.h>
#endif

#if defined(__ANDROID__)
extern void clash_android_get_insets(int* top_pt, int* bottom_pt);
#endif

typedef enum {
    PAGE_DASHBOARD = 0,
    PAGE_PROXIES,
    PAGE_PROFILES,
    PAGE_RULES,
    PAGE_CONNECTIONS,
    PAGE_LOGS,
    PAGE_TUN,
    PAGE_SETTINGS,
    PAGE_COUNT
} PulsePage;

#define MAX_CUSTOM_RULES_EDIT 128
#define YAML_EDITOR_CAP (512 * 1024)

typedef enum {
    ASYNC_JOB_NONE = 0,
    ASYNC_JOB_IMPORT_SUB,
    ASYNC_JOB_UPDATE_SUB,
    ASYNC_JOB_DOWNLOAD_MMDB,
    ASYNC_JOB_WEBDAV_UPLOAD,
    ASYNC_JOB_WEBDAV_DOWNLOAD,
    ASYNC_JOB_DELAY_SINGLE,
    ASYNC_JOB_TOGGLE_TUN
} AsyncJobKind;

typedef struct {
    volatile int active;
    volatile int completed;
    AsyncJobKind kind;
    char label[256];
    char target_id[128];
    char url[512];
    char name[128];
    char mmdb_dst[CONFIG_PATH_LEN];
    bool use_proxy;
    int mixed_port;
    ClashAppStore webdav_cfg;
    ClashTunConfig tun_cfg;

    int rc;
    int delay_ms;
    char err_msg[256];
    ClashSubDownload sub_dl;
} PulseAsyncJob;

typedef struct {
    cui_app* app;
    ClashEngine* engine;
    ClashAppStore store;
    ClashTray* tray;

    PulsePage page;
    bool drawer_open;
    bool is_admin;

    /* Proxies page state */
    int selected_group_idx;
    int proxy_sort_mode; /* 0=default, 1=delay asc, 2=delay desc, 3=name */
    char proxy_search[128];

    /* Modal 1: Add Custom Proxy Node */
    bool show_add_node_modal;
    int node_proto_idx; /* 0=SS,1=VMess,2=VLESS,3=Trojan,4=Hysteria2,5=AnyTLS,6=SOCKS5,7=HTTP,8=SSR,9=TUIC */
    char node_name[128];
    char node_server[256];
    char node_port[16];
    char node_password[128];
    char node_username[128];
    char node_uuid[64];
    char node_cipher[64];
    char node_sni[256];
    char node_ws_path[256];
    char node_ws_host[256];
    char node_dialer[128];
    int node_net_idx; /* 0=tcp, 1=ws */
    bool node_tls;
    bool node_skip_verify;
    bool node_udp;
    bool node_target_groups[64];

    /* Modal 2: Create Relay Chain */
    bool show_relay_modal;
    char relay_name[128];
    int relay_node1_idx;
    int relay_node2_idx;
    bool relay_target_groups[64];

    /* Modal 3: Manage Group Members */
    bool show_group_mgr_modal;
    char group_mgr_name[ENDPOINT_LABEL_LEN];
    int group_mgr_pick_idx;

    /* Profiles page state */
    char sub_url_input[512];
    char sub_name_input[128];

    /* Modal 4: Paste / Edit Profile YAML */
    bool show_yaml_modal;
    bool yaml_modal_is_new;
    char yaml_modal_profile_id[64];
    char yaml_modal_name[128];
    char* yaml_editor_buf;

    /* Modal 5: Custom Rules Editor */
    bool show_rules_modal;
    char rules_modal_profile_id[64];
    ClashCustomRule edit_rules[MAX_CUSTOM_RULES_EDIT];
    int edit_rule_count;

    /* Modal 6: Rename / Edit Subscription URL */
    bool show_rename_modal;
    char rename_profile_id[64];
    char rename_name_buf[128];
    char rename_url_buf[512];

    /* Rules page state */
    char rule_search[128];
    char rule_test_host[256];
    char rule_test_result[512];

    /* Connections page state */
    int conn_tab; /* 0=Active, 1=Closed */
    int conn_sort; /* 0=Default, 1=Download desc, 2=Download asc, 3=Speed desc, 4=Upload desc */
    char conn_search[128];
    ClashConnection live_conns[256];
    ClashConnection closed_conns[200];

    /* Logs page state */
    int log_level_filter; /* 0=All, 1=Info, 2=Warn, 3=Error, 4=Debug */
    char log_search[128];
    bool log_paused;
    ClashLogEntry frozen_logs[500];
    int frozen_log_count;
    ClashLogEntry live_logs[500];

    /* TUN page state */
    ClashNetInterface net_ifaces[CLASH_MAX_NET_INTERFACES];
    int net_iface_count;
    char tun_device_buf[64];
    char tun_inet4_buf[32];
    char tun_mtu_buf[16];
    char tun_dns_buf[256];

    /* Settings draft buffers */
    char port_buf[16];
    char delay_url_buf[256];
    char ctrl_buf[128];
    char secret_buf[128];
    char mmdb_buf[CONFIG_PATH_LEN];
    char webdav_url_buf[512];
    char webdav_user_buf[128];
    char webdav_pass_buf[128];

    /* Transient status toast/alert */
    char status_msg[256];
    cui_tone status_tone;
    int64_t status_expire_ms;

    /* Zero-render tray sleep / restore lifecycle */
    bool hide_to_tray_requested;
    bool quit_app_requested;
    bool tray_has_placement;
    cui_window_placement tray_saved_placement;
    volatile int ui_minimized;

    /* Background network task state (keeps UI responsive with animated loading banner) */
    PulseAsyncJob async_job;

    /* Persistent proxy delay cache tracking */
    uint64_t last_saved_delay_rev;
    int64_t last_delay_save_ms;
} PulseUIState;

static int64_t now_ms_ui(void) {
    return (int64_t)time(NULL) * 1000LL;
}

static bool str_contains_ci(const char* hay, const char* needle) {
    if (!needle || !needle[0]) return true;
    if (!hay || !hay[0]) return false;
    size_t nlen = strlen(needle);
    for (const char* p = hay; *p; ++p) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            ++i;
        }
        if (i == nlen) return true;
    }
    return false;
}

static void format_bytes(uint64_t bytes, char* out, size_t sz) {
    if (bytes < 1024ULL) {
        snprintf(out, sz, "%llu B", (unsigned long long)bytes);
    } else if (bytes < 1024ULL * 1024ULL) {
        snprintf(out, sz, "%.1f KB", (double)bytes / 1024.0);
    } else if (bytes < 1024ULL * 1024ULL * 1024ULL) {
        snprintf(out, sz, "%.2f MB", (double)bytes / (1024.0 * 1024.0));
    } else {
        snprintf(out, sz, "%.2f GB", (double)bytes / (1024.0 * 1024.0 * 1024.0));
    }
}

static void format_speed(uint64_t bps, char* out, size_t sz) {
    if (bps < 1024ULL) {
        snprintf(out, sz, "%llu B/s", (unsigned long long)bps);
    } else if (bps < 1024ULL * 1024ULL) {
        snprintf(out, sz, "%.1f KB/s", (double)bps / 1024.0);
    } else {
        snprintf(out, sz, "%.2f MB/s", (double)bps / (1024.0 * 1024.0));
    }
}

static void format_clock(int64_t ts_sec, char* out, size_t sz) {
    time_t t = (time_t)ts_sec;
    struct tm tm_buf;
#if PLATFORM_IS_WINDOWS
    localtime_s(&tm_buf, &t);
#else
    localtime_r(&t, &tm_buf);
#endif
    strftime(out, sz, "%H:%M:%S", &tm_buf);
}

static void format_date(int64_t ts_sec, char* out, size_t sz) {
    if (ts_sec <= 0) { snprintf(out, sz, "无限期"); return; }
    time_t t = (time_t)ts_sec;
    struct tm tm_buf;
#if PLATFORM_IS_WINDOWS
    localtime_s(&tm_buf, &t);
#else
    localtime_r(&t, &tm_buf);
#endif
    strftime(out, sz, "%Y-%m-%d", &tm_buf);
}

static void set_status(PulseUIState* s, cui_tone tone, const char* msg) {
    snprintf(s->status_msg, sizeof(s->status_msg), "%s", msg ? msg : "");
    s->status_tone = tone;
    s->status_expire_ms = now_ms_ui() + 4500;
}

static void sync_settings_buffers(PulseUIState* s) {
    snprintf(s->port_buf, sizeof(s->port_buf), "%d", s->store.mixed_port);
    snprintf(s->delay_url_buf, sizeof(s->delay_url_buf), "%s", s->store.delay_test_url);
    snprintf(s->ctrl_buf, sizeof(s->ctrl_buf), "%s", s->store.external_controller);
    snprintf(s->secret_buf, sizeof(s->secret_buf), "%s", s->store.secret);
    snprintf(s->mmdb_buf, sizeof(s->mmdb_buf), "%s", s->store.mmdb_path);
    snprintf(s->tun_device_buf, sizeof(s->tun_device_buf), "%s", s->store.tun.device);
    snprintf(s->tun_inet4_buf, sizeof(s->tun_inet4_buf), "%s", s->store.tun.inet4_address);
    snprintf(s->tun_mtu_buf, sizeof(s->tun_mtu_buf), "%d", s->store.tun.mtu > 0 ? s->store.tun.mtu : 9000);
    snprintf(s->tun_dns_buf, sizeof(s->tun_dns_buf), "%s", s->store.tun.dns_hijack);
    snprintf(s->webdav_url_buf, sizeof(s->webdav_url_buf), "%s", s->store.webdav_url);
    snprintf(s->webdav_user_buf, sizeof(s->webdav_user_buf), "%s", s->store.webdav_user);
    snprintf(s->webdav_pass_buf, sizeof(s->webdav_pass_buf), "%s", s->store.webdav_pass);
}

static void apply_theme_from_store(cui_ctx* ui, PulseUIState* s) {
    if (s->store.theme_mode == 1) {
        cui_app_follow_system_theme(s->app, false);
        cui_set_theme(ui, CUI_THEME_LIGHT);
    } else if (s->store.theme_mode == 2) {
        cui_app_follow_system_theme(s->app, false);
        cui_set_theme(ui, CUI_THEME_DARK);
    } else {
        cui_app_follow_system_theme(s->app, true);
    }
    int acc = s->store.accent_index;
    if (acc < 0 || acc >= CUI_ACCENT_COUNT) acc = CUI_ACCENT_BLUE;
    cui_set_accent(ui, (cui_accent)acc);
}

static void apply_store_to_engine(PulseUIState* s) {
    clash_engine_set_data_dir(s->engine, s->store.data_dir);
    clash_engine_set_mixed_port(s->engine, s->store.mixed_port);
    clash_engine_set_allow_lan(s->engine, s->store.allow_lan);
    clash_engine_set_mode(s->engine, s->store.mode);
    clash_engine_set_log_level(s->engine, s->store.log_level);
    clash_engine_set_controller(s->engine, s->store.external_controller, s->store.secret);
    clash_engine_set_controller_enabled(s->engine, s->store.controller_enabled);
}

static void save_active_profile_delays(PulseUIState* s) {
    if (!s || !s->engine) return;
    const ClashProfileItem* p = clash_store_active_profile(&s->store);
    if (!p || !p->id[0]) return;
    uint64_t rev = clash_engine_get_delay_revision(s->engine);
    ClashConfig* cfg = clash_engine_lock_config(s->engine);
    if (cfg) {
        clash_store_save_delays(&s->store, p->id, cfg);
    }
    clash_engine_unlock_config(s->engine);
    s->last_saved_delay_rev = rev;
    s->last_delay_save_ms = now_ms_ui();
}

static void maybe_flush_delay_cache(PulseUIState* s, bool force) {
    if (!s || !s->engine) return;
    uint64_t rev = clash_engine_get_delay_revision(s->engine);
    if (rev == s->last_saved_delay_rev) return;
    if (force || s->last_delay_save_ms == 0 || (now_ms_ui() - s->last_delay_save_ms) >= 500) {
        save_active_profile_delays(s);
    }
}

static bool load_active_profile_into_engine(PulseUIState* s) {
    const ClashProfileItem* p = clash_store_active_profile(&s->store);
    if (!p) return false;
    char err[256] = {0};
    if (clash_engine_load_file(s->engine, p->file_path,
                               s->store.mmdb_path[0] ? s->store.mmdb_path : NULL,
                               err, sizeof(err)) != 0) {
        set_status(s, CUI_TONE_DANGER, err[0] ? err : "配置加载失败");
        return false;
    }
    /* Apply per-profile custom nodes, relay chains, group additions & custom rules */
    ClashConfig* cfg = clash_engine_lock_config(s->engine);
    clash_store_apply_profile_customizations(&s->store, p->id, cfg);
    clash_engine_unlock_config(s->engine);

    apply_store_to_engine(s);
    char tun_err[256] = {0};
    if (clash_engine_set_tun_config(s->engine, &s->store.tun, tun_err, sizeof(tun_err)) != 0 && tun_err[0]) {
        set_status(s, CUI_TONE_WARNING, tun_err);
    }
    return true;
}

static void sync_tray_status(PulseUIState* s) {
    if (!s || !s->tray) return;
    clash_tray_set_status(s->tray, s->app != NULL,
                          clash_engine_is_running(s->engine),
                          s->store.system_proxy,
                          clash_engine_is_tun_running(s->engine),
                          s->store.mixed_port);
}

static void toggle_core(PulseUIState* s) {
    if (clash_engine_is_running(s->engine)) {
        if (s->store.system_proxy) {
            clash_sysproxy_set(false, "127.0.0.1", s->store.mixed_port);
        }
        clash_engine_stop(s->engine);
        set_status(s, CUI_TONE_NEUTRAL, "内置 Clash C 核心已停止");
    } else {
        if (!load_active_profile_into_engine(s)) {
            if (s->store.profile_count == 0) {
                set_status(s, CUI_TONE_WARNING, "请先在「配置」页导入 Clash YAML 订阅或本地文件");
            }
            return;
        }
        char err[256] = {0};
        if (clash_engine_start(s->engine, err, sizeof(err)) != 0) {
            set_status(s, CUI_TONE_DANGER, err[0] ? err : "核心启动失败");
            return;
        }
        if (s->store.system_proxy) {
            clash_sysproxy_set(true, "127.0.0.1", s->store.mixed_port);
        }
        set_status(s, CUI_TONE_SUCCESS, "内置 Clash C 核心已启动（直连内核，无需控制端口）");
    }
    sync_tray_status(s);
}

static void wake_ui_callback(void* user) {
    PulseUIState* s = (PulseUIState*)user;
    if (s && s->app && !s->ui_minimized) {
        cui_app_wake(s->app);
    }
}

/* --- Background Async Network Worker (Prevents UI Freeze on Download/Update) --- */

#if PLATFORM_IS_WINDOWS
static unsigned __stdcall pulse_async_job_thread(void* raw)
#else
static void* pulse_async_job_thread(void* raw)
#endif
{
    PulseUIState* s = (PulseUIState*)raw;
    PulseAsyncJob* j = &s->async_job;
    j->rc = -1;
    j->delay_ms = -1;
    j->err_msg[0] = '\0';

    switch (j->kind) {
        case ASYNC_JOB_IMPORT_SUB:
        case ASYNC_JOB_UPDATE_SUB:
            j->rc = clash_http_fetch_subscription(j->url, j->use_proxy, "127.0.0.1", j->mixed_port,
                                                  &j->sub_dl, j->err_msg, sizeof(j->err_msg));
            break;
        case ASYNC_JOB_DOWNLOAD_MMDB:
            j->rc = clash_geodata_download_mmdb(j->mmdb_dst, j->use_proxy, "127.0.0.1", j->mixed_port,
                                                j->err_msg, sizeof(j->err_msg));
            break;
        case ASYNC_JOB_WEBDAV_UPLOAD:
            j->rc = clash_webdav_upload(&j->webdav_cfg, j->use_proxy, j->err_msg, sizeof(j->err_msg));
            break;
        case ASYNC_JOB_WEBDAV_DOWNLOAD:
            j->rc = clash_webdav_download(&j->webdav_cfg, j->use_proxy, j->err_msg, sizeof(j->err_msg));
            clash_store_free(&j->webdav_cfg);
            break;
        case ASYNC_JOB_DELAY_SINGLE:
            j->delay_ms = clash_engine_test_proxy_delay(s->engine, j->target_id, j->url, 4500);
            j->rc = (j->delay_ms > 0) ? 0 : -1;
            break;
        case ASYNC_JOB_TOGGLE_TUN:
            j->rc = clash_engine_set_tun_config(s->engine, &j->tun_cfg, j->err_msg, sizeof(j->err_msg));
            break;
        default:
            break;
    }

    j->completed = 1;
    j->active = 0;
    wake_ui_callback(s);
#if PLATFORM_IS_WINDOWS
    return 0;
#else
    return NULL;
#endif
}

static bool launch_async_job(PulseUIState* s, AsyncJobKind kind, const char* label) {
    if (!s || s->async_job.active) {
        set_status(s, CUI_TONE_WARNING, "当前已有后台任务正在执行，请稍候...");
        return false;
    }
    PulseAsyncJob* j = &s->async_job;
    clash_sub_download_free(&j->sub_dl);
    j->kind = kind;
    snprintf(j->label, sizeof(j->label), "%s", label ? label : "正在后台处理...");
    j->rc = -1;
    j->delay_ms = -1;
    j->err_msg[0] = '\0';
    j->completed = 0;
    j->active = 1;

    clash_engine_log(s->engine, CLASH_LOG_INFO, "ui", "%s", j->label);

#if PLATFORM_IS_WINDOWS
    HANDLE h = (HANDLE)_beginthreadex(NULL, 0, pulse_async_job_thread, s, 0, NULL);
    if (!h) {
        j->active = 0;
        set_status(s, CUI_TONE_DANGER, "无法启动后台下载线程");
        return false;
    }
    CloseHandle(h);
#else
    pthread_t tid;
    if (pthread_create(&tid, NULL, pulse_async_job_thread, s) != 0) {
        j->active = 0;
        set_status(s, CUI_TONE_DANGER, "无法启动后台下载线程");
        return false;
    }
    pthread_detach(tid);
#endif
    return true;
}

static void poll_async_job_completion(PulseUIState* s) {
    if (!s || !s->async_job.completed || s->async_job.active) return;
    PulseAsyncJob* j = &s->async_job;
    j->completed = 0;

    switch (j->kind) {
        case ASYNC_JOB_IMPORT_SUB:
            if (j->rc == 0) {
                char cerr[256] = {0};
                if (clash_store_commit_downloaded_subscription(&s->store, j->url, j->name,
                                                               &j->sub_dl, cerr, sizeof(cerr)) == 0) {
                    s->sub_url_input[0] = '\0';
                    s->sub_name_input[0] = '\0';
                    load_active_profile_into_engine(s);
                    set_status(s, CUI_TONE_SUCCESS, "订阅导入成功并已设为当前配置");
                } else {
                    set_status(s, CUI_TONE_DANGER, cerr[0] ? cerr : "订阅保存失败");
                }
            } else {
                set_status(s, CUI_TONE_DANGER, j->err_msg[0] ? j->err_msg : "订阅下载失败");
            }
            clash_sub_download_free(&j->sub_dl);
            break;

        case ASYNC_JOB_UPDATE_SUB:
            if (j->rc == 0) {
                char cerr[256] = {0};
                if (clash_store_commit_updated_profile(&s->store, j->target_id,
                                                       &j->sub_dl, cerr, sizeof(cerr)) == 0) {
                    if (strcmp(s->store.active_profile_id, j->target_id) == 0) {
                        load_active_profile_into_engine(s);
                    }
                    set_status(s, CUI_TONE_SUCCESS, "订阅已更新并热重载");
                } else {
                    set_status(s, CUI_TONE_DANGER, cerr[0] ? cerr : "订阅保存失败");
                }
            } else {
                set_status(s, CUI_TONE_DANGER, j->err_msg[0] ? j->err_msg : "订阅更新失败");
            }
            clash_sub_download_free(&j->sub_dl);
            break;

        case ASYNC_JOB_DOWNLOAD_MMDB:
            if (j->rc == 0) {
                snprintf(s->mmdb_buf, sizeof(s->mmdb_buf), "%s", j->mmdb_dst);
                snprintf(s->store.mmdb_path, sizeof(s->store.mmdb_path), "%s", j->mmdb_dst);
                clash_store_save(&s->store);
                load_active_profile_into_engine(s);
                set_status(s, CUI_TONE_SUCCESS, "Country.mmdb 下载并加载成功");
            } else {
                set_status(s, CUI_TONE_DANGER, j->err_msg[0] ? j->err_msg : "Country.mmdb 下载失败");
            }
            break;

        case ASYNC_JOB_WEBDAV_UPLOAD:
            if (j->rc == 0) {
                set_status(s, CUI_TONE_SUCCESS, "已上传配置备份到 WebDAV");
            } else {
                set_status(s, CUI_TONE_DANGER, j->err_msg[0] ? j->err_msg : "WebDAV 上传失败");
            }
            break;

        case ASYNC_JOB_WEBDAV_DOWNLOAD:
            if (j->rc == 0) {
                s->store.profile_count = 0;
                clash_store_load(&s->store);
                sync_settings_buffers(s);
                load_active_profile_into_engine(s);
                set_status(s, CUI_TONE_SUCCESS, "已从 WebDAV 恢复配置");
            } else {
                set_status(s, CUI_TONE_DANGER, j->err_msg[0] ? j->err_msg : "WebDAV 恢复失败");
            }
            break;

        case ASYNC_JOB_DELAY_SINGLE: {
            char msg[256];
            maybe_flush_delay_cache(s, true);
            if (j->delay_ms > 0) {
                snprintf(msg, sizeof(msg), "%s 延迟: %d ms", j->target_id, j->delay_ms);
                set_status(s, CUI_TONE_SUCCESS, msg);
            } else {
                snprintf(msg, sizeof(msg), "%s 测速超时", j->target_id);
                set_status(s, CUI_TONE_WARNING, msg);
            }
            break;
        }
        case ASYNC_JOB_TOGGLE_TUN:
            if (j->rc == 0) {
                s->store.tun.enable = j->tun_cfg.enable;
                clash_store_save(&s->store);
                set_status(s, CUI_TONE_SUCCESS, j->tun_cfg.enable ? "TUN / VPN 虚拟网卡已开启" : "TUN / VPN 虚拟网卡已关闭");
            } else {
                s->store.tun.enable = false;
                clash_store_save(&s->store);
                set_status(s, CUI_TONE_WARNING, j->err_msg[0] ? j->err_msg : "开启 TUN / VPN 失败");
            }
            sync_tray_status(s);
            break;
        default:
            break;
    }
    j->kind = ASYNC_JOB_NONE;
}

static void request_tun_toggle(PulseUIState* s, bool enable) {
#if defined(__ANDROID__)
    if (enable && !clash_engine_is_running(s->engine)) {
        if (s->store.profile_count > 0) {
            toggle_core(s);
        } else {
            set_status(s, CUI_TONE_WARNING, "请先在「配置」页导入 Clash 订阅或 YAML");
            return;
        }
    }
    s->store.tun.enable = enable;
    s->async_job.tun_cfg = s->store.tun;
    launch_async_job(s, ASYNC_JOB_TOGGLE_TUN,
                     enable ? "正在请求 Android VPN 权限并启动纯 C TUN 栈..." : "正在关闭 Android VPN...");
#else
    s->store.tun.enable = enable;
    clash_store_save(&s->store);
    char terr[256] = {0};
    if (clash_engine_set_tun_config(s->engine, &s->store.tun, terr, sizeof(terr)) == 0) {
        set_status(s, CUI_TONE_SUCCESS, enable ? "TUN 虚拟网卡已开启" : "TUN 虚拟网卡已关闭");
    } else {
        s->store.tun.enable = false;
        clash_store_save(&s->store);
        set_status(s, CUI_TONE_WARNING, terr[0] ? terr : "开启 TUN 需要管理员权限");
    }
    sync_tray_status(s);
#endif
}

static void open_custom_rules_modal(PulseUIState* s, const char* profile_id) {
    if (!profile_id || !profile_id[0]) return;
    snprintf(s->rules_modal_profile_id, sizeof(s->rules_modal_profile_id), "%s", profile_id);
    ClashCustomRule* loaded = NULL;
    int n = 0;
    clash_store_load_custom_rules(&s->store, profile_id, &loaded, &n);
    s->edit_rule_count = n < MAX_CUSTOM_RULES_EDIT ? n : MAX_CUSTOM_RULES_EDIT;
    if (s->edit_rule_count > 0 && loaded) {
        memcpy(s->edit_rules, loaded, (size_t)s->edit_rule_count * sizeof(ClashCustomRule));
    }
    free(loaded);
    s->show_rules_modal = true;
}

static void open_yaml_editor_modal(PulseUIState* s, const char* profile_id, bool is_new) {
    if (!s->yaml_editor_buf) {
        s->yaml_editor_buf = (char*)calloc(1, YAML_EDITOR_CAP);
    }
    if (!s->yaml_editor_buf) return;
    s->yaml_editor_buf[0] = '\0';
    s->yaml_modal_is_new = is_new;
    if (is_new) {
        s->yaml_modal_profile_id[0] = '\0';
        snprintf(s->yaml_modal_name, sizeof(s->yaml_modal_name), "Custom Config");
        snprintf(s->yaml_editor_buf, YAML_EDITOR_CAP,
                 "mixed-port: 7890\nmode: rule\nproxies:\n  - { name: LocalSocks, type: socks5, server: 127.0.0.1, port: 1080 }\nproxy-groups:\n  - { name: Proxy, type: select, proxies: [LocalSocks, DIRECT] }\nrules:\n  - MATCH,Proxy\n");
    } else if (profile_id && profile_id[0]) {
        snprintf(s->yaml_modal_profile_id, sizeof(s->yaml_modal_profile_id), "%s", profile_id);
        size_t len = 0;
        char* content = clash_store_read_profile_yaml(&s->store, profile_id, &len);
        if (content) {
            if (len >= YAML_EDITOR_CAP) len = YAML_EDITOR_CAP - 1;
            memcpy(s->yaml_editor_buf, content, len);
            s->yaml_editor_buf[len] = '\0';
            free(content);
        }
    }
    s->show_yaml_modal = true;
}

/* --- Sidebar --- */

static void draw_sidebar(cui_ctx* ui, PulseUIState* s) {
    bool running = clash_engine_is_running(s->engine);
    bool tun_on = clash_engine_is_tun_running(s->engine);
    const ClashProfileItem* active = clash_store_active_profile(&s->store);

    cui_column(ui, .width = CUI_PX(220), .height = CUI_FILL, .bg = CUI_COLOR_SURFACE_MUTED, .pad = 14, .gap = 4) {
        /* Brand Header */
        cui_row(ui, .gap = 10, .pad_x = 6, .pad_top = 4, .pad_bottom = 14, .align = CUI_ALIGN_CENTER) {
            cui_box(ui, .width = CUI_PX(32), .height = CUI_PX(32), .radius = 9,
                    .bg = running ? CUI_COLOR_SUCCESS : CUI_COLOR_ACCENT,
                    .dir = CUI_STACK, .align = CUI_ALIGN_CENTER, .justify = CUI_JUSTIFY_CENTER) {
                cui_text(ui, "P", .font = CUI_FONT_DISPLAY, .size = 16, .color = CUI_COLOR_BACKGROUND);
            }
            cui_column(ui, .gap = 1, .width = CUI_FILL) {
                cui_text(ui, "Pulse C", .font = CUI_FONT_MEDIUM, .size = 15, .nowrap = true);
                cui_text(ui, running ? (tun_on ? "核心 + TUN 运行中" : "内置核心运行中") : "已停止",
                         .size = 11,
                         .color = running ? CUI_COLOR_SUCCESS : CUI_COLOR_TEXT_SECONDARY,
                         .nowrap = true);
            }
        }

        static const char* labels[PAGE_COUNT] = {
            "仪表盘", "代理", "配置", "规则", "连接", "日志", "TUN", "设置"
        };
        static const char* icons[PAGE_COUNT] = {
            CUI_ICON_LAYOUT_DASHBOARD,
            CUI_ICON_GLOBE,
            CUI_ICON_FILE_TEXT,
            CUI_ICON_LIST_CHECKS,
            CUI_ICON_ACTIVITY,
            CUI_ICON_TERMINAL,
            CUI_ICON_SHIELD,
            CUI_ICON_SETTINGS
        };

        for (int i = 0; i < PAGE_COUNT; ++i) {
            if (cui_nav_item(ui, labels[i], .icon = icons[i], .selected = (int)s->page == i)) {
                s->page = (PulsePage)i;
                s->drawer_open = false;
                if (s->page == PAGE_TUN) {
                    s->net_iface_count = clash_list_network_interfaces(s->net_ifaces, CLASH_MAX_NET_INTERFACES);
                }
            }
        }

        cui_spacer(ui);

        /* Bottom status card */
        cui_card(ui, .pad = 12, .gap = 6) {
            cui_row(ui, .align = CUI_ALIGN_CENTER, .gap = 6, .width = CUI_FILL) {
                cui_text(ui, "内置纯 C 内核", .size = 11, .color = CUI_COLOR_TEXT_SECONDARY, .nowrap = true);
                cui_spacer(ui);
                cui_badge(ui, clash_mode_name(s->store.mode), .tone = CUI_TONE_ACCENT);
            }
            cui_text(ui, active ? active->name : "未导入配置", .font = CUI_FONT_MEDIUM, .size = 13, .width = CUI_FILL, .nowrap = true);
            char port_line[64];
            snprintf(port_line, sizeof(port_line), "Mixed :%d · %s",
                     s->store.mixed_port, s->store.controller_enabled ? "API 开" : "无控制端口");
            cui_text(ui, port_line, .size = 11, .color = CUI_COLOR_TEXT_SECONDARY, .width = CUI_FILL, .nowrap = true);
        }
    }
}

/* --- Top Header Bar --- */

static void draw_topbar(cui_ctx* ui, PulseUIState* s) {
    bool running = clash_engine_is_running(s->engine);
    bool tun_on = clash_engine_is_tun_running(s->engine);
    float vw = cui_viewport_size(ui).x;
    bool narrow = vw < 780;
    bool mobile = vw < 600;

    static const char* page_titles[PAGE_COUNT] = {
        "仪表盘", "代理节点", "订阅与配置", "分流规则", "活动连接", "实时日志", "TUN 虚拟网卡", "偏好设置"
    };

    cui_row(ui, .width = CUI_FILL, .pad_x = mobile ? 12 : 24, .pad_y = mobile ? 10 : 14,
            .gap = mobile ? 6 : 10, .align = CUI_ALIGN_CENTER) {
        if (narrow && cui_icon_button(ui, CUI_ICON_LIST, .tooltip = "菜单")) {
            s->drawer_open = !s->drawer_open;
        }
        cui_heading(ui, page_titles[s->page], mobile ? 4 : 3);
        if (!mobile) {
            cui_badge(ui, running ? "运行中" : "已停止",
                      .tone = running ? CUI_TONE_SUCCESS : CUI_TONE_NEUTRAL, .dot = true);
        }
        if (tun_on) {
            cui_badge(ui, "VPN", .tone = CUI_TONE_ACCENT, .dot = true);
        }
        cui_spacer(ui);

        /* Quick Mode Switcher (shown inline on desktop/tablet; on Dashboard for narrow mobile) */
        if (!mobile) {
            static const char* mode_items[3] = { "规则", "全局", "直连" };
            int mode_idx = (int)s->store.mode;
            if (cui_segmented(ui, "top_mode", mode_items, 3, &mode_idx, .size = CUI_SIZE_SM)) {
                s->store.mode = (ClashMode)mode_idx;
                clash_engine_set_mode(s->engine, s->store.mode);
                clash_store_save(&s->store);
            }
        }

        /* Start / Stop Button */
        if (running) {
            if (cui_button(ui, mobile ? "停止" : "停止核心", .icon = CUI_ICON_SQUARE, .variant = CUI_BUTTON_DANGER, .size = CUI_SIZE_SM)) {
                toggle_core(s);
            }
        } else {
            if (cui_button(ui, mobile ? "启动" : "启动核心", .icon = CUI_ICON_PLAY, .variant = CUI_BUTTON_PRIMARY, .size = CUI_SIZE_SM)) {
                toggle_core(s);
            }
        }

        /* Light / Dark Theme Toggle */
        bool is_dark = cui_get_theme_mode(ui) == CUI_THEME_DARK;
        if (cui_icon_button(ui, is_dark ? CUI_ICON_SUN : CUI_ICON_MOON, .tooltip = "切换深色/浅色主题")) {
            s->store.theme_mode = is_dark ? 1 : 2;
            apply_theme_from_store(ui, s);
            clash_store_save(&s->store);
        }

        /* Hide to System Tray (tears down UI & trims RAM to minimum) */
        if (s->tray && cui_icon_button(ui, CUI_ICON_MINIMIZE_2, .tooltip = "隐藏到托盘 (停止渲染省内存)")) {
            s->hide_to_tray_requested = true;
            cui_app_quit(s->app);
        }
    }
    cui_separator(ui);
}

static void draw_mobile_bottom_nav(cui_ctx* ui, PulseUIState* s) {
    static const PulsePage nav_pages[5] = { PAGE_DASHBOARD, PAGE_PROXIES, PAGE_PROFILES, PAGE_TUN, PAGE_SETTINGS };
    static const char* nav_labels[5] = { "仪表盘", "代理", "配置", "VPN", "设置" };
    static const char* nav_icons[5] = {
        CUI_ICON_LAYOUT_DASHBOARD, CUI_ICON_GLOBE, CUI_ICON_FILE_TEXT, CUI_ICON_SHIELD, CUI_ICON_SETTINGS
    };

    cui_separator(ui);
    cui_row(ui, .width = CUI_FILL, .bg = CUI_COLOR_SURFACE_MUTED, .pad_x = 6, .pad_y = 6, .gap = 4, .align = CUI_ALIGN_CENTER) {
        for (int i = 0; i < 5; ++i) {
            bool sel = (s->page == nav_pages[i]);
            cui_box(ui, .width = CUI_GROW(1), .min_width = 0) {
                if (cui_button(ui, nav_labels[i], .icon = nav_icons[i],
                               .variant = sel ? CUI_BUTTON_PRIMARY : CUI_BUTTON_GHOST,
                               .size = CUI_SIZE_SM, .full_width = true)) {
                    s->page = nav_pages[i];
                    s->drawer_open = false;
                }
            }
        }
    }
}

/* --- Page 0: Dashboard --- */

static void draw_dashboard(cui_ctx* ui, PulseUIState* s) {
    ClashTrafficStats stats;
    float up_hist[CLASH_TRAFFIC_HISTORY_LEN] = {0};
    float dn_hist[CLASH_TRAFFIC_HISTORY_LEN] = {0};
    int hist_n = 0;
    clash_engine_get_traffic(s->engine, &stats, up_hist, dn_hist, CLASH_TRAFFIC_HISTORY_LEN, &hist_n);

    int active_conns = clash_engine_get_connections(s->engine, s->live_conns, 256);

    ClashConfig* cfg = clash_engine_lock_config(s->engine);
    int proxy_count = cfg ? cfg->proxy_count : 0;
    int group_count = cfg ? cfg->group_count : 0;
    int rule_count = cfg ? cfg->rule_count : 0;
    bool has_mmdb = cfg && cfg->mmdb_handle != NULL;
    clash_engine_unlock_config(s->engine);

    char up_s[48], dn_s[48], tot_up[48], tot_dn[48], mem_s[48];
    format_speed(stats.up_bps, up_s, sizeof(up_s));
    format_speed(stats.down_bps, dn_s, sizeof(dn_s));
    format_bytes(stats.up_total, tot_up, sizeof(tot_up));
    format_bytes(stats.down_total, tot_dn, sizeof(tot_dn));
    format_bytes(stats.memory_bytes, mem_s, sizeof(mem_s));

    /* KPI Strip */
    cui_card(ui, .dir = CUI_ROW, .width = CUI_FILL, .pad = 16, .gap = 16, .wrap = true) {
        cui_column(ui, .width = CUI_GROW(1), .min_width = 140, .gap = 4) {
            cui_text(ui, "下载速率", .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
            cui_text(ui, dn_s, .font = CUI_FONT_DISPLAY, .size = 22, .tabular = true);
            cui_textf(ui, "累计 %s", tot_dn);
        }
        cui_separator(ui);
        cui_column(ui, .width = CUI_GROW(1), .min_width = 140, .gap = 4) {
            cui_text(ui, "上传速率", .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
            cui_text(ui, up_s, .font = CUI_FONT_DISPLAY, .size = 22, .tabular = true);
            cui_textf(ui, "累计 %s", tot_up);
        }
        cui_separator(ui);
        cui_column(ui, .width = CUI_GROW(1), .min_width = 140, .gap = 4) {
            cui_text(ui, "活动连接 / 内存", .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
            char cn[32];
            snprintf(cn, sizeof(cn), "%d", active_conns);
            cui_text(ui, cn, .font = CUI_FONT_DISPLAY, .size = 22, .tabular = true);
            cui_textf(ui, "占用 %s", mem_s);
        }
        cui_separator(ui);
        cui_column(ui, .width = CUI_GROW(1), .min_width = 160, .gap = 4) {
            cui_text(ui, "已加载资源", .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
            char res_s[64];
            snprintf(res_s, sizeof(res_s), "%d 节点 / %d 规则", proxy_count, rule_count);
            cui_text(ui, res_s, .font = CUI_FONT_MEDIUM, .size = 16);
            cui_textf(ui, "%d 分组 · GeoIP %s", group_count, has_mmdb ? "就绪" : "未加载");
        }
    }

    bool mobile = cui_viewport_size(ui).x < 600;
    /* Traffic Chart + Quick Controls */
    cui_row(ui, .width = CUI_FILL, .gap = 16, .align = CUI_ALIGN_STRETCH, .wrap = true) {
        cui_card(ui, .width = CUI_GROW(2), .min_width = mobile ? 0 : 360, .pad = 16, .gap = 12) {
            cui_row(ui, .width = CUI_FILL, .align = CUI_ALIGN_CENTER, .gap = 8) {
                cui_column(ui, .gap = 2, .width = CUI_FILL) {
                    cui_label(ui, "实时流量趋势 (KB/s)");
                    cui_text(ui, "最近 60 秒上传 / 下载吞吐", .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
                }
                cui_badge(ui, s->store.controller_enabled ? "Pure C + API" : "进程内直连 · 零控制端口",
                          .tone = CUI_TONE_ACCENT);
            }
            static float zero_buf[8] = {0};
            cui_series series[2] = {
                { "下载", hist_n >= 2 ? dn_hist : zero_buf, hist_n >= 2 ? hist_n : 8, {0} },
                { "上传", hist_n >= 2 ? up_hist : zero_buf, hist_n >= 2 ? hist_n : 8, {0} }
            };
            cui_line_chart(ui, "dash_traffic", series, 2, .area = true, .smooth = true,
                           .height = 195, .format = "%.1f KB/s");
        }

        cui_card(ui, .width = CUI_GROW(1), .min_width = mobile ? 0 : 250, .pad = 16, .gap = 11) {
            cui_label(ui, "快捷开关");
            if (mobile) {
                static const char* mode_items[3] = { "规则", "全局", "直连" };
                int mode_idx = (int)s->store.mode;
                if (cui_segmented(ui, "dash_mob_mode", mode_items, 3, &mode_idx, .size = CUI_SIZE_SM, .full_width = true)) {
                    s->store.mode = (ClashMode)mode_idx;
                    clash_engine_set_mode(s->engine, s->store.mode);
                    clash_store_save(&s->store);
                }
            }
#if !defined(__ANDROID__)
            bool sys_proxy = s->store.system_proxy;
            if (cui_switch(ui, "系统代理 (HTTP/SOCKS)", &sys_proxy)) {
                s->store.system_proxy = sys_proxy;
                if (clash_engine_is_running(s->engine)) {
                    clash_sysproxy_set(sys_proxy, "127.0.0.1", s->store.mixed_port);
                }
                clash_store_save(&s->store);
                sync_tray_status(s);
                set_status(s, CUI_TONE_SUCCESS, sys_proxy ? "已开启系统代理" : "已关闭系统代理");
            }
#endif
            bool tun_en = s->store.tun.enable;
            if (cui_switch(ui,
#if defined(__ANDROID__)
                           "Android VPN 全局接管 (免 Root)",
#else
                           "TUN 虚拟网卡接管",
#endif
                           &tun_en)) {
                request_tun_toggle(s, tun_en);
            }
            bool lan = s->store.allow_lan;
            if (cui_switch(ui, "允许局域网连接", &lan)) {
                s->store.allow_lan = lan;
                clash_engine_set_allow_lan(s->engine, lan);
                clash_store_save(&s->store);
            }
            cui_separator(ui);
            cui_text(ui, "本地混合代理监听", .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
            char addr_line[128];
            snprintf(addr_line, sizeof(addr_line), "http://127.0.0.1:%d", s->store.mixed_port);
            cui_row(ui, .gap = 8, .align = CUI_ALIGN_CENTER, .width = CUI_FILL) {
                cui_text(ui, addr_line, .font = CUI_FONT_MONO, .size = 12, .nowrap = true);
                cui_spacer(ui);
                if (cui_button(ui, "复制", .icon = CUI_ICON_COPY, .size = CUI_SIZE_SM, .variant = CUI_BUTTON_OUTLINE)) {
                    cui_set_clipboard_text(ui, addr_line);
                    set_status(s, CUI_TONE_SUCCESS, "已复制本地代理地址");
                }
            }
            cui_row(ui, .gap = 8, .width = CUI_FILL) {
                if (cui_button(ui, "重载配置", .icon = CUI_ICON_REFRESH_CW, .size = CUI_SIZE_SM, .variant = CUI_BUTTON_OUTLINE)) {
                    if (load_active_profile_into_engine(s)) {
                        set_status(s, CUI_TONE_SUCCESS, "配置已热重载");
                    }
                }
                if (cui_button(ui, "数据目录", .icon = CUI_ICON_FOLDER_OPEN, .size = CUI_SIZE_SM, .variant = CUI_BUTTON_OUTLINE)) {
                    clash_open_directory(s->store.data_dir);
                }
            }
        }
    }

    /* Recent logs preview (direct in-process ring buffer) */
    cui_card(ui, .width = CUI_FILL, .pad = 16, .gap = 8) {
        cui_row(ui, .width = CUI_FILL, .align = CUI_ALIGN_CENTER) {
            cui_label(ui, "最新实时日志");
            cui_spacer(ui);
            if (cui_button(ui, "查看全部日志", .variant = CUI_BUTTON_GHOST, .size = CUI_SIZE_SM)) {
                s->page = PAGE_LOGS;
            }
        }
        ClashLogEntry recent[8];
        int rn = clash_engine_get_logs(s->engine, recent, 8);
        if (rn == 0) {
            cui_text(ui, "暂无日志。启动核心后这里会直接从内存流实时展示路由与连接记录。",
                     .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
        } else {
            for (int i = rn - 1; i >= 0; --i) {
                char clk[16];
                format_clock(recent[i].time_sec, clk, sizeof(clk));
                cui_row(ui, .gap = 10, .width = CUI_FILL, .align = CUI_ALIGN_CENTER) {
                    cui_box(ui, .width = CUI_PX(64)) {
                        cui_text(ui, clk, .font = CUI_FONT_MONO, .size = 11, .color = CUI_COLOR_TEXT_SECONDARY, .nowrap = true);
                    }
                    cui_box(ui, .width = CUI_PX(68)) {
                        cui_tone t = recent[i].level == CLASH_LOG_ERROR ? CUI_TONE_DANGER
                                   : (recent[i].level == CLASH_LOG_WARNING ? CUI_TONE_WARNING : CUI_TONE_ACCENT);
                        cui_badge(ui, clash_log_level_name(recent[i].level), .tone = t);
                    }
                    cui_text(ui, recent[i].message, .font = CUI_FONT_MONO, .size = 12, .width = CUI_FILL, .nowrap = true);
                }
            }
        }
    }
}

/* --- Page 1: Proxies (+ Add Custom Node / Relay Chain / Group Manager) --- */

typedef struct {
    int member_idx;
    char name[ENDPOINT_LABEL_LEN];
    char proto[32];
    int delay_ms;
    bool is_proxy;
    bool is_selected;
} ProxyCardView;

static int cmp_card_delay_asc(const void* a, const void* b) {
    const ProxyCardView* x = (const ProxyCardView*)a;
    const ProxyCardView* y = (const ProxyCardView*)b;
    int dx = x->delay_ms > 0 ? x->delay_ms : 999999;
    int dy = y->delay_ms > 0 ? y->delay_ms : 999999;
    return dx - dy;
}

static int cmp_card_delay_desc(const void* a, const void* b) {
    const ProxyCardView* x = (const ProxyCardView*)a;
    const ProxyCardView* y = (const ProxyCardView*)b;
    int dx = x->delay_ms > 0 ? x->delay_ms : -1;
    int dy = y->delay_ms > 0 ? y->delay_ms : -1;
    return dy - dx;
}

static int cmp_card_name(const void* a, const void* b) {
    const ProxyCardView* x = (const ProxyCardView*)a;
    const ProxyCardView* y = (const ProxyCardView*)b;
    return strcmp(x->name, y->name);
}

static void draw_proxies(cui_ctx* ui, PulseUIState* s) {
    ClashConfig* cfg = clash_engine_lock_config(s->engine);
    if (!cfg || cfg->group_count == 0) {
        clash_engine_unlock_config(s->engine);
        cui_row(ui, .width = CUI_FILL, .gap = 8) {
            if (cui_button(ui, "添加节点", .icon = CUI_ICON_PLUS, .variant = CUI_BUTTON_PRIMARY, .size = CUI_SIZE_SM)) {
                s->show_add_node_modal = true;
            }
        }
        cui_empty_state(ui, "尚未加载任何代理分组",
                        .description = "请前往「配置」页面导入 Clash YAML 订阅或本地文件，或点击上方「添加节点」。",
                        .icon = CUI_ICON_GLOBE);
        return;
    }

    if (s->selected_group_idx < 0 || s->selected_group_idx >= cfg->group_count) {
        s->selected_group_idx = 0;
    }

    /* Group selector strip */
    cui_row(ui, .width = CUI_FILL, .gap = 8, .wrap = true, .align = CUI_ALIGN_CENTER) {
        for (int g = 0; g < cfg->group_count; ++g) {
            bool active = (g == s->selected_group_idx);
            if (cui_button(ui, cfg->groups[g].name,
                           .variant = active ? CUI_BUTTON_PRIMARY : CUI_BUTTON_OUTLINE,
                           .size = CUI_SIZE_SM)) {
                s->selected_group_idx = g;
            }
        }
    }

    ClashProxyGroup* grp = &cfg->groups[s->selected_group_idx];
    char grp_name_copy[ENDPOINT_LABEL_LEN];
    char grp_url_copy[256];
    snprintf(grp_name_copy, sizeof(grp_name_copy), "%s", grp->name);
    snprintf(grp_url_copy, sizeof(grp_url_copy), "%s",
             s->store.delay_test_url[0] ? s->store.delay_test_url : grp->test_url);

    /* Toolbar: Type badge, Sort, Search, Add Node, Create Relay Chain, Manage Group, Test All */
    bool trigger_group_test = false;
    bool open_add_node = false;
    bool open_relay = false;
    bool open_group_mgr = false;

    static const char* sort_labels[4] = { "默认排序", "延迟升序", "延迟降序", "名称排序" };
    cui_row(ui, .width = CUI_FILL, .gap = 8, .align = CUI_ALIGN_CENTER, .wrap = true) {
        cui_badge(ui, clash_group_type_name(grp->type), .tone = CUI_TONE_ACCENT);
        cui_textf(ui, "%d 项", grp->member_count);
        cui_box(ui, .width = CUI_PX(120)) {
            cui_select(ui, "proxy_sort", sort_labels, 4, &s->proxy_sort_mode);
        }
        cui_box(ui, .width = CUI_GROW(1), .min_width = 160) {
            cui_search(ui, "proxy_search", s->proxy_search, sizeof(s->proxy_search), .placeholder = "搜索节点...");
        }
        if (cui_button(ui, "添加节点", .icon = CUI_ICON_PLUS, .size = CUI_SIZE_SM, .variant = CUI_BUTTON_OUTLINE)) {
            open_add_node = true;
        }
        if (cui_button(ui, "代理链", .icon = CUI_ICON_LINK, .size = CUI_SIZE_SM, .variant = CUI_BUTTON_OUTLINE)) {
            open_relay = true;
        }
        if (cui_button(ui, "分组管理", .icon = CUI_ICON_LAYERS, .size = CUI_SIZE_SM, .variant = CUI_BUTTON_OUTLINE)) {
            open_group_mgr = true;
        }
        if (cui_button(ui, "全部测速", .icon = CUI_ICON_ZAP, .size = CUI_SIZE_SM, .variant = CUI_BUTTON_SECONDARY)) {
            trigger_group_test = true;
        }
    }

    /* Build sortable card list under lock */
    int vis_cap = grp->member_count > 0 ? grp->member_count : 1;
    ProxyCardView* cards = (ProxyCardView*)calloc((size_t)vis_cap, sizeof(ProxyCardView));
    int vis_n = 0;
    for (int m = 0; cards && m < grp->member_count; ++m) {
        const char* mname = grp->members[m];
        if (!str_contains_ci(mname, s->proxy_search)) continue;
        ProxyCardView* c = &cards[vis_n++];
        c->member_idx = m;
        snprintf(c->name, sizeof(c->name), "%s", mname);
        c->is_selected = (m == grp->selected_index);
        int pi = clash_config_find_proxy(cfg, mname);
        int gi_sub = clash_config_find_group(cfg, mname);
        if (pi >= 0) {
            snprintf(c->proto, sizeof(c->proto), "%s", clash_endpoint_type_name(cfg->proxies[pi].type));
            c->delay_ms = cfg->proxies[pi].delay_ms;
            c->is_proxy = true;
        } else if (gi_sub >= 0) {
            snprintf(c->proto, sizeof(c->proto), "%s", clash_group_type_name(cfg->groups[gi_sub].type));
            c->is_proxy = false;
        } else {
            snprintf(c->proto, sizeof(c->proto), "%s", strcmp(mname, "REJECT") == 0 ? "REJECT" : "DIRECT");
            c->is_proxy = false;
        }
    }
    clash_engine_unlock_config(s->engine);

    if (cards && vis_n > 1) {
        if (s->proxy_sort_mode == 1) qsort(cards, (size_t)vis_n, sizeof(ProxyCardView), cmp_card_delay_asc);
        else if (s->proxy_sort_mode == 2) qsort(cards, (size_t)vis_n, sizeof(ProxyCardView), cmp_card_delay_desc);
        else if (s->proxy_sort_mode == 3) qsort(cards, (size_t)vis_n, sizeof(ProxyCardView), cmp_card_name);
    }

    int cols = cui_viewport_size(ui).x >= 1120 ? 3 : (cui_viewport_size(ui).x >= 760 ? 2 : 1);
    char clicked_member[ENDPOINT_LABEL_LEN] = {0};
    char test_single_member[ENDPOINT_LABEL_LEN] = {0};

    cui_box(ui, .dir = CUI_GRID, .columns = cols, .width = CUI_FILL, .gap = 10) {
        for (int i = 0; cards && i < vis_n; ++i) {
            const ProxyCardView* c = &cards[i];
            char card_id[64];
            snprintf(card_id, sizeof(card_id), "node_%d_%d", s->selected_group_idx, c->member_idx);
            cui_push_id(ui, card_id);
            bool card_clicked = cui_card_begin(ui, &(cui_card_opts){
                .pad = 12, .gap = 8, .width = CUI_FILL, .hoverable = true, .selected = c->is_selected
            });
            cui_row(ui, .width = CUI_FILL, .align = CUI_ALIGN_CENTER, .gap = 6) {
                cui_text(ui, c->name, .font = CUI_FONT_MEDIUM, .size = 13, .width = CUI_FILL, .nowrap = true);
            }
            cui_row(ui, .width = CUI_FILL, .align = CUI_ALIGN_CENTER, .gap = 6) {
                cui_badge(ui, c->proto, .tone = c->is_selected ? CUI_TONE_ACCENT : CUI_TONE_NEUTRAL);
                cui_spacer(ui);
                if (c->delay_ms > 0) {
                    char dtxt[32];
                    snprintf(dtxt, sizeof(dtxt), "%d ms", c->delay_ms);
                    cui_tone dt = c->delay_ms < 250 ? CUI_TONE_SUCCESS
                                : (c->delay_ms < 700 ? CUI_TONE_WARNING : CUI_TONE_DANGER);
                    cui_badge(ui, dtxt, .tone = dt);
                } else if (c->delay_ms < 0) {
                    cui_badge(ui, "超时", .tone = CUI_TONE_DANGER);
                }
                if (c->is_proxy || strcmp(c->proto, "Relay") == 0) {
                    if (cui_icon_button(ui, CUI_ICON_ZAP, .size = CUI_SIZE_SM, .tooltip = "测试延迟")) {
                        snprintf(test_single_member, sizeof(test_single_member), "%s", c->name);
                    }
                }
            }
            cui_card_end(ui);
            cui_pop_id(ui);

            if (card_clicked && !test_single_member[0]) {
                snprintf(clicked_member, sizeof(clicked_member), "%s", c->name);
            }
        }
    }
    free(cards);

    if (open_add_node) {
        memset(s->node_target_groups, 0, sizeof(s->node_target_groups));
        if (s->selected_group_idx < 64) s->node_target_groups[s->selected_group_idx] = true;
        if (!s->node_port[0]) snprintf(s->node_port, sizeof(s->node_port), "443");
        if (!s->node_cipher[0]) snprintf(s->node_cipher, sizeof(s->node_cipher), "aes-256-gcm");
        s->node_udp = true;
        s->show_add_node_modal = true;
    }
    if (open_relay) {
        memset(s->relay_target_groups, 0, sizeof(s->relay_target_groups));
        if (s->selected_group_idx < 64) s->relay_target_groups[s->selected_group_idx] = true;
        s->show_relay_modal = true;
    }
    if (open_group_mgr) {
        snprintf(s->group_mgr_name, sizeof(s->group_mgr_name), "%s", grp_name_copy);
        s->group_mgr_pick_idx = 0;
        s->show_group_mgr_modal = true;
    }
    if (trigger_group_test) {
        clash_engine_test_group_async(s->engine, grp_name_copy, grp_url_copy, 4500);
        set_status(s, CUI_TONE_ACCENT, "正在后台 8 线程并发测速...");
    }
    if (clicked_member[0]) {
        clash_engine_select_proxy(s->engine, grp_name_copy, clicked_member);
    }
    if (test_single_member[0]) {
        snprintf(s->async_job.target_id, sizeof(s->async_job.target_id), "%s", test_single_member);
        snprintf(s->async_job.url, sizeof(s->async_job.url), "%s", grp_url_copy);
        char lbl[256];
        snprintf(lbl, sizeof(lbl), "正在测速节点 %s ...", test_single_member);
        launch_async_job(s, ASYNC_JOB_DELAY_SINGLE, lbl);
    }
}

/* --- Page 2: Profiles --- */

static void draw_profiles(cui_ctx* ui, PulseUIState* s) {
    bool job_busy = s->async_job.active != 0;
    bool importing_sub = job_busy && s->async_job.kind == ASYNC_JOB_IMPORT_SUB;

    /* Import Subscription / Local / Paste YAML Card */
    cui_card(ui, .width = CUI_FILL, .pad = 16, .gap = 12) {
        cui_label(ui, "导入 Clash 订阅或本地 YAML 配置");
        cui_row(ui, .width = CUI_FILL, .gap = 10, .wrap = true, .align = CUI_ALIGN_CENTER) {
            cui_box(ui, .width = CUI_GROW(3), .min_width = 240) {
                cui_input(ui, "sub_url", s->sub_url_input, sizeof(s->sub_url_input),
                          .placeholder = "https://example.com/clash/subscribe...");
            }
            cui_box(ui, .width = CUI_GROW(1), .min_width = 130) {
                cui_input(ui, "sub_name", s->sub_name_input, sizeof(s->sub_name_input),
                          .placeholder = "配置名称 (可选)");
            }
            if (cui_icon_button(ui, CUI_ICON_CLIPBOARD, .size = CUI_SIZE_SM, .tooltip = "从剪贴板粘贴订阅链接")) {
                const char* clip = cui_get_clipboard_text(ui);
                if (clip && clip[0]) {
                    snprintf(s->sub_url_input, sizeof(s->sub_url_input), "%s", clip);
                    set_status(s, CUI_TONE_SUCCESS, "已从剪贴板粘贴订阅链接");
                } else {
                    set_status(s, CUI_TONE_WARNING, "剪贴板为空");
                }
            }
            if (cui_button(ui, importing_sub ? "下载中..." : "下载订阅",
                           .icon = CUI_ICON_DOWNLOAD, .variant = CUI_BUTTON_PRIMARY, .size = CUI_SIZE_SM,
                           .loading = importing_sub, .disabled = job_busy && !importing_sub)) {
                if (!s->sub_url_input[0]) {
                    set_status(s, CUI_TONE_WARNING, "请先粘贴订阅链接 (http:// 或 https://)");
                } else {
                    snprintf(s->async_job.url, sizeof(s->async_job.url), "%s", s->sub_url_input);
                    snprintf(s->async_job.name, sizeof(s->async_job.name), "%s", s->sub_name_input);
                    s->async_job.use_proxy = s->store.subscription_proxy;
                    s->async_job.mixed_port = s->store.mixed_port;
                    char lbl[256];
                    snprintf(lbl, sizeof(lbl), "正在下载订阅%s: %.120s",
                             s->store.subscription_proxy ? " (经本地代理)" : "", s->sub_url_input);
                    launch_async_job(s, ASYNC_JOB_IMPORT_SUB, lbl);
                }
            }
            if (cui_button(ui, "本地 YAML", .icon = CUI_ICON_FOLDER_OPEN, .variant = CUI_BUTTON_OUTLINE, .size = CUI_SIZE_SM)) {
                char chosen[CONFIG_PATH_LEN] = {0};
                if (cui_app_file_dialog(s->app, &(cui_file_dialog_opts){
                        .kind = CUI_FILE_OPEN,
                        .title = "选择 Clash YAML 配置文件",
                        .filter_name = "YAML 文件",
                        .filter = "yaml;yml"
                    }, chosen, sizeof(chosen))) {
                    char err[256] = {0};
                    if (clash_store_import_file(&s->store, chosen, NULL, err, sizeof(err)) == 0) {
                        load_active_profile_into_engine(s);
                        set_status(s, CUI_TONE_SUCCESS, "本地配置导入成功");
                    } else {
                        set_status(s, CUI_TONE_DANGER, err[0] ? err : "本地配置解析失败");
                    }
                }
            }
            if (cui_button(ui, "新建 / 粘贴 YAML", .icon = CUI_ICON_CODE, .variant = CUI_BUTTON_OUTLINE, .size = CUI_SIZE_SM)) {
                open_yaml_editor_modal(s, NULL, true);
            }
        }
        bool sub_px = s->store.subscription_proxy;
        if (cui_switch(ui, "下载与更新订阅时通过当前本地代理", &sub_px)) {
            s->store.subscription_proxy = sub_px;
            clash_store_save(&s->store);
        }
    }

    if (s->store.profile_count == 0) {
        cui_empty_state(ui, "还没有配置文件",
                        .description = "在上方粘贴订阅链接、点击「本地 YAML」或「新建 / 粘贴 YAML」开始使用。",
                        .icon = CUI_ICON_FILE_TEXT);
        return;
    }

    char delete_id[64] = {0};
    char activate_id[64] = {0};
    char update_id[64] = {0};
    char edit_yaml_id[64] = {0};
    char edit_rules_id[64] = {0};
    int rename_idx = -1;

    cui_column(ui, .width = CUI_FILL, .gap = 10) {
        for (int i = 0; i < s->store.profile_count; ++i) {
            const ClashProfileItem* p = &s->store.profiles[i];
            bool is_active = strcmp(s->store.active_profile_id, p->id) == 0;

            cui_push_id(ui, p->id);
            cui_card(ui, .width = CUI_FILL, .pad = 14, .gap = 8, .selected = is_active) {
                cui_row(ui, .width = CUI_FILL, .align = CUI_ALIGN_CENTER, .gap = 8, .wrap = true) {
                    cui_column(ui, .width = CUI_GROW(1), .min_width = 200, .gap = 2) {
                        cui_row(ui, .gap = 8, .align = CUI_ALIGN_CENTER) {
                            cui_text(ui, p->name, .font = CUI_FONT_MEDIUM, .size = 15, .nowrap = true);
                            if (is_active) cui_badge(ui, "使用中", .tone = CUI_TONE_SUCCESS, .dot = true);
                        }
                        cui_text(ui, p->url[0] ? p->url : p->file_path,
                                 .size = 11, .color = CUI_COLOR_TEXT_SECONDARY, .width = CUI_FILL, .nowrap = true);
                    }
                    if (!is_active) {
                        if (cui_button(ui, "启用", .size = CUI_SIZE_SM, .variant = CUI_BUTTON_PRIMARY)) {
                            snprintf(activate_id, sizeof(activate_id), "%s", p->id);
                        }
                    }
                    if (p->url[0]) {
                        bool updating_this = job_busy && s->async_job.kind == ASYNC_JOB_UPDATE_SUB &&
                                             strcmp(s->async_job.target_id, p->id) == 0;
                        if (cui_button(ui, updating_this ? "更新中..." : "更新",
                                       .icon = CUI_ICON_REFRESH_CW, .size = CUI_SIZE_SM, .variant = CUI_BUTTON_OUTLINE,
                                       .loading = updating_this, .disabled = job_busy && !updating_this)) {
                            snprintf(update_id, sizeof(update_id), "%s", p->id);
                        }
                    }
                    if (cui_button(ui, "YAML", .icon = CUI_ICON_CODE, .size = CUI_SIZE_SM, .variant = CUI_BUTTON_OUTLINE)) {
                        snprintf(edit_yaml_id, sizeof(edit_yaml_id), "%s", p->id);
                    }
                    if (cui_button(ui, "自定义规则", .icon = CUI_ICON_SLIDERS_HORIZONTAL, .size = CUI_SIZE_SM, .variant = CUI_BUTTON_OUTLINE)) {
                        snprintf(edit_rules_id, sizeof(edit_rules_id), "%s", p->id);
                    }
                    if (cui_icon_button(ui, CUI_ICON_PENCIL, .size = CUI_SIZE_SM, .tooltip = "重命名 / 编辑链接")) {
                        rename_idx = i;
                    }
                    if (cui_icon_button(ui, CUI_ICON_TRASH_2, .size = CUI_SIZE_SM, .tooltip = "删除配置")) {
                        snprintf(delete_id, sizeof(delete_id), "%s", p->id);
                    }
                }

                if (p->sub_total > 0) {
                    uint64_t used = p->sub_upload + p->sub_download;
                    float ratio = (float)((double)used / (double)p->sub_total);
                    if (ratio > 1.0f) ratio = 1.0f;
                    char u_s[32], t_s[32], exp_s[32];
                    format_bytes(used, u_s, sizeof(u_s));
                    format_bytes(p->sub_total, t_s, sizeof(t_s));
                    format_date(p->sub_expire, exp_s, sizeof(exp_s));
                    cui_progress(ui, ratio);
                    cui_textf(ui, "已用流量 %s / %s  ·  到期时间: %s", u_s, t_s, exp_s);
                }
            }
            cui_pop_id(ui);
        }
    }

    if (activate_id[0]) {
        maybe_flush_delay_cache(s, true);
        snprintf(s->store.active_profile_id, sizeof(s->store.active_profile_id), "%s", activate_id);
        clash_store_save(&s->store);
        if (load_active_profile_into_engine(s)) {
            set_status(s, CUI_TONE_SUCCESS, "已切换并热重载配置");
        }
    }
    if (update_id[0]) {
        const ClashProfileItem* up_item = NULL;
        for (int i = 0; i < s->store.profile_count; ++i) {
            if (strcmp(s->store.profiles[i].id, update_id) == 0) {
                up_item = &s->store.profiles[i];
                break;
            }
        }
        if (up_item && up_item->url[0]) {
            snprintf(s->async_job.target_id, sizeof(s->async_job.target_id), "%s", up_item->id);
            snprintf(s->async_job.url, sizeof(s->async_job.url), "%s", up_item->url);
            s->async_job.use_proxy = s->store.subscription_proxy;
            s->async_job.mixed_port = s->store.mixed_port;
            char lbl[256];
            snprintf(lbl, sizeof(lbl), "正在更新订阅 [%s]%s...",
                     up_item->name, s->store.subscription_proxy ? " (经本地代理)" : "");
            launch_async_job(s, ASYNC_JOB_UPDATE_SUB, lbl);
        }
    }
    if (edit_yaml_id[0]) open_yaml_editor_modal(s, edit_yaml_id, false);
    if (edit_rules_id[0]) open_custom_rules_modal(s, edit_rules_id);
    if (rename_idx >= 0) {
        snprintf(s->rename_profile_id, sizeof(s->rename_profile_id), "%s", s->store.profiles[rename_idx].id);
        snprintf(s->rename_name_buf, sizeof(s->rename_name_buf), "%s", s->store.profiles[rename_idx].name);
        snprintf(s->rename_url_buf, sizeof(s->rename_url_buf), "%s", s->store.profiles[rename_idx].url);
        s->show_rename_modal = true;
    }
    if (delete_id[0]) {
        clash_store_delete_profile(&s->store, delete_id);
        set_status(s, CUI_TONE_NEUTRAL, "已删除配置");
    }
}

/* --- Page 3: Rules --- */

static void draw_rules(cui_ctx* ui, PulseUIState* s) {
    /* Live Rule Tester */
    cui_card(ui, .width = CUI_FILL, .pad = 14, .gap = 10) {
        cui_row(ui, .width = CUI_FILL, .gap = 10, .align = CUI_ALIGN_CENTER, .wrap = true) {
            cui_text(ui, "规则命中测试", .font = CUI_FONT_MEDIUM, .size = 13);
            cui_box(ui, .width = CUI_GROW(2), .min_width = 220) {
                cui_input(ui, "rule_test_host", s->rule_test_host, sizeof(s->rule_test_host),
                          .placeholder = "输入域名或 IP 测试命中，例如 google.com / 114.114.114.114");
            }
            if (cui_button(ui, "测试路由", .icon = CUI_ICON_ZAP, .size = CUI_SIZE_SM, .variant = CUI_BUTTON_PRIMARY)) {
                ClashConfig* cfg = clash_engine_lock_config(s->engine);
                ClashMatchResult m;
                clash_config_match(cfg, s->rule_test_host, "", 443, "127.0.0.1", 0, false, NULL, &m);
                clash_engine_unlock_config(s->engine);
                snprintf(s->rule_test_result, sizeof(s->rule_test_result),
                         "命中规则: %s(%s)  ->  策略链: %s",
                         m.rule_type, m.rule_payload[0] ? m.rule_payload : "*", m.chain);
            }
            const ClashProfileItem* ap = clash_store_active_profile(&s->store);
            if (ap && cui_button(ui, "编辑自定义规则", .icon = CUI_ICON_SLIDERS_HORIZONTAL, .size = CUI_SIZE_SM, .variant = CUI_BUTTON_OUTLINE)) {
                open_custom_rules_modal(s, ap->id);
            }
        }
        if (s->rule_test_result[0]) {
            cui_text(ui, s->rule_test_result, .font = CUI_FONT_MONO, .size = 12, .color = CUI_COLOR_ACCENT, .width = CUI_FILL, .nowrap = true);
        }
    }

    ClashConfig* cfg = clash_engine_lock_config(s->engine);
    int total = cfg ? cfg->rule_count : 0;

    cui_row(ui, .width = CUI_FILL, .align = CUI_ALIGN_CENTER, .gap = 10) {
        cui_textf(ui, "共 %d 条分流规则 (显示前 300 条匹配项)", total);
        cui_spacer(ui);
        cui_box(ui, .width = CUI_PX(260)) {
            cui_search(ui, "rule_search", s->rule_search, sizeof(s->rule_search), .placeholder = "搜索规则 / 策略...");
        }
    }

    cui_card(ui, .width = CUI_FILL, .pad = 0) {
        cui_table_column cols[] = {
            { "类型", CUI_PX(140), CUI_TEXT_LEFT, false },
            { "匹配内容", CUI_FILL, CUI_TEXT_LEFT, false },
            { "目标策略", CUI_PX(180), CUI_TEXT_LEFT, false }
        };
        cui_table(ui, "rules_tbl", cols, 3, .height = CUI_PX(440), .striped = true, .plain = true) {
            int shown = 0;
            for (int i = 0; cfg && i < cfg->rule_count && shown < 300; ++i) {
                const ClashRule* r = cfg->rules[i];
                const char* rtype = clash_rule_type_name(r->type);
                if (!str_contains_ci(r->payload, s->rule_search) &&
                    !str_contains_ci(r->target, s->rule_search) &&
                    !str_contains_ci(rtype, s->rule_search)) {
                    continue;
                }
                cui_table_row(ui, false);
                cui_table_cell(ui);
                cui_badge(ui, rtype, .tone = CUI_TONE_NEUTRAL);
                cui_table_cell_text(ui, r->payload[0] ? r->payload : "*");
                cui_table_cell(ui);
                cui_tone tt = strcmp(r->target, "DIRECT") == 0 ? CUI_TONE_SUCCESS
                            : (strcmp(r->target, "REJECT") == 0 ? CUI_TONE_DANGER : CUI_TONE_ACCENT);
                cui_badge(ui, r->target, .tone = tt);
                shown++;
            }
        }
    }
    clash_engine_unlock_config(s->engine);
}

/* --- Page 4: Connections (Active + Closed Tabs, Sort, Process Name, Close) --- */

static int cmp_conn_dn_desc(const void* a, const void* b) {
    const ClashConnection* x = (const ClashConnection*)a;
    const ClashConnection* y = (const ClashConnection*)b;
    if (y->download_bytes > x->download_bytes) return 1;
    if (y->download_bytes < x->download_bytes) return -1;
    return 0;
}

static int cmp_conn_dn_asc(const void* a, const void* b) { return -cmp_conn_dn_desc(a, b); }

static int cmp_conn_speed_desc(const void* a, const void* b) {
    const ClashConnection* x = (const ClashConnection*)a;
    const ClashConnection* y = (const ClashConnection*)b;
    if (y->down_bps > x->down_bps) return 1;
    if (y->down_bps < x->down_bps) return -1;
    return 0;
}

static int cmp_conn_up_desc(const void* a, const void* b) {
    const ClashConnection* x = (const ClashConnection*)a;
    const ClashConnection* y = (const ClashConnection*)b;
    if (y->upload_bytes > x->upload_bytes) return 1;
    if (y->upload_bytes < x->upload_bytes) return -1;
    return 0;
}

static void draw_connections(cui_ctx* ui, PulseUIState* s) {
    int active_n = clash_engine_get_connections(s->engine, s->live_conns, 256);
    int closed_n = clash_engine_get_closed_connections(s->engine, s->closed_conns, 200);

    char b0[16], b1[16];
    snprintf(b0, sizeof(b0), "%d", active_n);
    snprintf(b1, sizeof(b1), "%d", closed_n);
    static const char* conn_tabs[2] = { "活动中", "已关闭" };
    const char* conn_badges[2] = { b0, b1 };
    static const char* sort_opts[5] = { "默认排序", "下载总量降序", "下载总量升序", "下载速率降序", "上传总量降序" };

    cui_row(ui, .width = CUI_FILL, .align = CUI_ALIGN_CENTER, .gap = 10, .wrap = true) {
        cui_tabs(ui, "conn_tabs", conn_tabs, 2, &s->conn_tab, .badges = conn_badges, .size = CUI_SIZE_SM);
        cui_box(ui, .width = CUI_PX(140)) {
            cui_select(ui, "conn_sort", sort_opts, 5, &s->conn_sort);
        }
        cui_box(ui, .width = CUI_GROW(1), .min_width = 160) {
            cui_search(ui, "conn_search", s->conn_search, sizeof(s->conn_search), .placeholder = "搜索域名 / 进程 / 代理链...");
        }
        if (s->conn_tab == 0) {
            if (cui_button(ui, "断开全部", .icon = CUI_ICON_TRASH_2, .variant = CUI_BUTTON_DANGER, .size = CUI_SIZE_SM)) {
                clash_engine_close_all_connections(s->engine);
                set_status(s, CUI_TONE_NEUTRAL, "已请求断开所有活动连接");
            }
        } else {
            if (cui_button(ui, "清空历史", .icon = CUI_ICON_TRASH_2, .variant = CUI_BUTTON_OUTLINE, .size = CUI_SIZE_SM)) {
                clash_engine_clear_closed_connections(s->engine);
            }
        }
    }

    ClashConnection* rows = s->conn_tab == 0 ? s->live_conns : s->closed_conns;
    int n = s->conn_tab == 0 ? active_n : closed_n;

    if (n > 1) {
        if (s->conn_sort == 1) qsort(rows, (size_t)n, sizeof(ClashConnection), cmp_conn_dn_desc);
        else if (s->conn_sort == 2) qsort(rows, (size_t)n, sizeof(ClashConnection), cmp_conn_dn_asc);
        else if (s->conn_sort == 3) qsort(rows, (size_t)n, sizeof(ClashConnection), cmp_conn_speed_desc);
        else if (s->conn_sort == 4) qsort(rows, (size_t)n, sizeof(ClashConnection), cmp_conn_up_desc);
    }

    if (n == 0) {
        cui_empty_state(ui, s->conn_tab == 0 ? "当前没有活动连接" : "暂无已关闭的连接记录",
                        .description = "代理流量经过本地混合端口或 TUN 虚拟网卡时，连接详情与所属进程会实时显示在这里。",
                        .icon = CUI_ICON_ACTIVITY);
        return;
    }

    uint64_t close_id = 0;
    cui_card(ui, .width = CUI_FILL, .pad = 0) {
        cui_table_column cols[] = {
            { "目标地址", CUI_FILL, CUI_TEXT_LEFT, false },
            { "进程 / 入站", CUI_PX(130), CUI_TEXT_LEFT, false },
            { "规则", CUI_PX(130), CUI_TEXT_LEFT, false },
            { "代理链", CUI_PX(180), CUI_TEXT_LEFT, false },
            { "上传 / 下载", CUI_PX(145), CUI_TEXT_RIGHT, false },
            { "操作", CUI_PX(64), CUI_TEXT_CENTER, false }
        };
        cui_table(ui, "conns_tbl", cols, 6, .height = CUI_PX(460), .striped = true, .plain = true) {
            for (int i = 0; i < n; ++i) {
                char dst[320];
                snprintf(dst, sizeof(dst), "%s:%u",
                         rows[i].host[0] ? rows[i].host : rows[i].dst_ip,
                         (unsigned)rows[i].dst_port);
                if (!str_contains_ci(dst, s->conn_search) &&
                    !str_contains_ci(rows[i].chain, s->conn_search) &&
                    !str_contains_ci(rows[i].process_name, s->conn_search)) {
                    continue;
                }
                char u_s[32], d_s[32], io_s[80], proc_s[160];
                format_bytes(rows[i].upload_bytes, u_s, sizeof(u_s));
                format_bytes(rows[i].download_bytes, d_s, sizeof(d_s));
                snprintf(io_s, sizeof(io_s), "%s / %s", u_s, d_s);
                snprintf(proc_s, sizeof(proc_s), "%s (%s)",
                         rows[i].process_name[0] ? rows[i].process_name : "-", rows[i].inbound_type);

                char cid_s[32];
                snprintf(cid_s, sizeof(cid_s), "conn_%d_%llu", s->conn_tab, (unsigned long long)rows[i].id);
                cui_push_id(ui, cid_s);
                cui_table_row(ui, false);
                cui_table_cell_text(ui, dst);
                cui_table_cell_text(ui, proc_s);
                cui_table_cell_text(ui, rows[i].rule_type);
                cui_table_cell_text(ui, rows[i].chain);
                cui_table_cell_text(ui, io_s);
                cui_table_cell(ui);
                if (s->conn_tab == 0) {
                    if (cui_icon_button(ui, CUI_ICON_TRASH_2, .size = CUI_SIZE_SM, .tooltip = "断开连接")) {
                        close_id = rows[i].id;
                    }
                } else {
                    cui_text(ui, "-", .size = 11, .color = CUI_COLOR_TEXT_SECONDARY);
                }
                cui_pop_id(ui);
            }
        }
    }
    if (close_id > 0) {
        clash_engine_close_connection(s->engine, close_id);
    }
}

/* --- Page 5: Real-time In-Process Streaming Logs --- */

static void draw_logs(cui_ctx* ui, PulseUIState* s) {
    /* Status bar: direct in-process streaming (plus optional HTTP endpoint if enabled in Settings) */
    cui_card(ui, .dir = CUI_ROW, .width = CUI_FILL, .pad_x = 14, .pad_y = 10, .gap = 10, .align = CUI_ALIGN_CENTER, .wrap = true) {
        cui_badge(ui, "内存实时日志流", .tone = CUI_TONE_SUCCESS, .dot = true);
        if (s->store.controller_enabled) {
            char display_url[256], open_url[384];
            snprintf(display_url, sizeof(display_url), "http://%s/logs/recent?stream=1", s->store.external_controller);
            if (s->store.secret[0]) {
                snprintf(open_url, sizeof(open_url), "http://%s/logs/recent?stream=1&token=%s",
                         s->store.external_controller, s->store.secret);
            } else {
                snprintf(open_url, sizeof(open_url), "%s", display_url);
            }
            cui_text(ui, display_url, .font = CUI_FONT_MONO, .size = 12, .nowrap = true);
            cui_spacer(ui);
            if (cui_button(ui, "复制地址", .icon = CUI_ICON_COPY, .size = CUI_SIZE_SM, .variant = CUI_BUTTON_OUTLINE)) {
                cui_set_clipboard_text(ui, open_url);
                set_status(s, CUI_TONE_SUCCESS, "已复制 HTTP 流式日志地址");
            }
            if (cui_button(ui, "浏览器打开", .icon = CUI_ICON_EXTERNAL_LINK, .size = CUI_SIZE_SM, .variant = CUI_BUTTON_PRIMARY)) {
                cui_app_open_url(open_url);
            }
        } else {
            cui_text(ui, "直接订阅进程内 C 核心日志环，无需占用外部控制端口（可在「设置」中按需开启 HTTP API）",
                     .size = 12, .color = CUI_COLOR_TEXT_SECONDARY, .width = CUI_FILL, .nowrap = true);
        }
    }

    /* Filter & Stream Controls */
    static const char* lvl_items[5] = { "全部", "Info", "Warn", "Error", "Debug" };
    cui_row(ui, .width = CUI_FILL, .gap = 10, .align = CUI_ALIGN_CENTER, .wrap = true) {
        cui_segmented(ui, "log_lvl", lvl_items, 5, &s->log_level_filter, .size = CUI_SIZE_SM);
        cui_box(ui, .width = CUI_GROW(1), .min_width = 180) {
            cui_search(ui, "log_search", s->log_search, sizeof(s->log_search), .placeholder = "筛选域名 / 节点 / TUN / 关键字...");
        }
        if (cui_button(ui, s->log_paused ? "继续流" : "实时流",
                       .icon = s->log_paused ? CUI_ICON_PLAY : CUI_ICON_PAUSE,
                       .variant = s->log_paused ? CUI_BUTTON_OUTLINE : CUI_BUTTON_SECONDARY,
                       .size = CUI_SIZE_SM)) {
            if (!s->log_paused) {
                s->frozen_log_count = clash_engine_get_logs(s->engine, s->frozen_logs, 500);
                s->log_paused = true;
            } else {
                s->log_paused = false;
            }
        }
        if (cui_button(ui, "清空", .icon = CUI_ICON_TRASH_2, .variant = CUI_BUTTON_OUTLINE, .size = CUI_SIZE_SM)) {
            clash_engine_clear_logs(s->engine);
            s->frozen_log_count = 0;
        }
    }

    const ClashLogEntry* src = s->frozen_logs;
    int count = s->frozen_log_count;
    if (!s->log_paused) {
        count = clash_engine_get_logs(s->engine, s->live_logs, 500);
        src = s->live_logs;
    }

    cui_card(ui, .width = CUI_FILL, .height = CUI_FILL, .pad = 8) {
        cui_scroll(ui, .id = "log_stream_scroll", .width = CUI_FILL, .height = CUI_PX(430), .pad = 6, .gap = 4) {
            int matched = 0;
            for (int i = count - 1; i >= 0; --i) {
                const ClashLogEntry* e = &src[i];
                if (s->log_level_filter == 1 && e->level != CLASH_LOG_INFO) continue;
                if (s->log_level_filter == 2 && e->level != CLASH_LOG_WARNING) continue;
                if (s->log_level_filter == 3 && e->level != CLASH_LOG_ERROR) continue;
                if (s->log_level_filter == 4 && e->level != CLASH_LOG_DEBUG) continue;
                if (!str_contains_ci(e->message, s->log_search) && !str_contains_ci(e->source, s->log_search)) continue;

                char clk[16];
                format_clock(e->time_sec, clk, sizeof(clk));
                cui_tone bt = e->level == CLASH_LOG_ERROR ? CUI_TONE_DANGER
                            : (e->level == CLASH_LOG_WARNING ? CUI_TONE_WARNING
                            : (e->level == CLASH_LOG_DEBUG ? CUI_TONE_NEUTRAL : CUI_TONE_ACCENT));
                cui_row(ui, .width = CUI_FILL, .gap = 10, .align = CUI_ALIGN_CENTER) {
                    cui_box(ui, .width = CUI_PX(64)) {
                        cui_text(ui, clk, .font = CUI_FONT_MONO, .size = 11, .color = CUI_COLOR_TEXT_SECONDARY, .nowrap = true);
                    }
                    cui_box(ui, .width = CUI_PX(68)) {
                        cui_badge(ui, clash_log_level_name(e->level), .tone = bt);
                    }
                    cui_text(ui, e->message, .font = CUI_FONT_MONO, .size = 12, .width = CUI_FILL, .nowrap = true);
                }
                matched++;
            }
            if (matched == 0) {
                cui_text(ui, "暂无匹配日志。", .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
            }
        }
    }
}

/* --- Page 6: TUN Virtual NIC (Wintun + TAP-Windows6 + POSIX TUN + Fake-IP DNS) --- */

static void draw_tun(cui_ctx* ui, PulseUIState* s) {
    bool tun_running = clash_engine_is_tun_running(s->engine);
    char tun_status[256] = {0};
    clash_engine_get_tun_status(s->engine, tun_status, sizeof(tun_status));

    /* GeoIP status strip */
    ClashConfig* cfg = clash_engine_lock_config(s->engine);
    bool has_mmdb = cfg && cfg->mmdb_handle != NULL;
    clash_engine_unlock_config(s->engine);

    cui_card(ui, .dir = CUI_ROW, .width = CUI_FILL, .pad_x = 14, .pad_y = 10, .gap = 10, .align = CUI_ALIGN_CENTER, .wrap = true) {
        cui_badge(ui, has_mmdb ? "Country.mmdb 就绪" : "GeoIP 未加载",
                  .tone = has_mmdb ? CUI_TONE_SUCCESS : CUI_TONE_WARNING, .dot = true);
        cui_text(ui, s->store.mmdb_path[0] ? s->store.mmdb_path : "未检测到 Country.mmdb，点击右侧按钮下载",
                 .size = 12, .color = CUI_COLOR_TEXT_SECONDARY, .width = CUI_FILL, .nowrap = true);
        if (!has_mmdb) {
            bool dl_mmdb = s->async_job.active && s->async_job.kind == ASYNC_JOB_DOWNLOAD_MMDB;
            if (cui_button(ui, dl_mmdb ? "下载中..." : "下载 Country.mmdb",
                           .icon = CUI_ICON_DOWNLOAD, .size = CUI_SIZE_SM, .variant = CUI_BUTTON_OUTLINE,
                           .loading = dl_mmdb, .disabled = s->async_job.active && !dl_mmdb)) {
                snprintf(s->async_job.mmdb_dst, sizeof(s->async_job.mmdb_dst), "%s/Country.mmdb", s->store.data_dir);
                s->async_job.use_proxy = clash_engine_is_running(s->engine);
                s->async_job.mixed_port = s->store.mixed_port;
                launch_async_job(s, ASYNC_JOB_DOWNLOAD_MMDB, "正在下载 GeoIP 数据库 Country.mmdb ...");
            }
        }
    }

    /* Administrator / UAC elevation card */
    if (!s->is_admin) {
        cui_card(ui, .dir = CUI_ROW, .width = CUI_FILL, .pad = 14, .gap = 12, .align = CUI_ALIGN_CENTER, .wrap = true) {
            cui_badge(ui, "需要管理员权限", .tone = CUI_TONE_WARNING, .dot = true);
            cui_text(ui, "创建 Wintun / TAP-Windows6 虚拟网卡与系统路由需要管理员权限（UAC）",
                     .size = 12, .width = CUI_FILL, .nowrap = true);
#if PLATFORM_IS_WINDOWS
            if (cui_button(ui, "以管理员身份重启 (UAC)", .icon = CUI_ICON_SHIELD, .variant = CUI_BUTTON_PRIMARY, .size = CUI_SIZE_SM)) {
                clash_single_instance_release();
                if (clash_relaunch_as_admin() == 0) {
                    s->quit_app_requested = true;
                    cui_app_quit(s->app);
                } else {
                    clash_single_instance_acquire("PulseC");
                    set_status(s, CUI_TONE_DANGER, "UAC 提权已取消或失败");
                }
            }
#endif
        }
    }

    /* Main TUN Configuration Card */
    cui_card(ui, .width = CUI_FILL, .pad = 18, .gap = 14) {
        cui_row(ui, .width = CUI_FILL, .align = CUI_ALIGN_CENTER, .gap = 10) {
            cui_heading(ui, "TUN 虚拟网卡 (纯 C TCP/IP + Fake-IP DNS 栈)", 4);
            cui_spacer(ui);
            cui_badge(ui, tun_running ? "已激活" : "未运行",
                      .tone = tun_running ? CUI_TONE_SUCCESS : CUI_TONE_NEUTRAL, .dot = true);
        }

        if (tun_status[0]) {
            cui_text(ui, tun_status, .font = CUI_FONT_MONO, .size = 12,
                     .color = tun_running ? CUI_COLOR_SUCCESS : CUI_COLOR_TEXT_SECONDARY,
                     .width = CUI_FILL, .nowrap = true);
        }

        bool tun_en = s->store.tun.enable;
        if (cui_switch(ui,
#if defined(__ANDROID__)
                       "启用 Android VPN 全局接管模式（免 Root，纯 C TUN 接管全机 TCP/UDP 与 DNS）",
#else
                       "启用 TUN 全局接管模式（需管理员权限，自动接管全系统 TCP/UDP 与 DNS）",
#endif
                       &tun_en)) {
            request_tun_toggle(s, tun_en);
        }

#if defined(__ANDROID__)
        cui_card(ui, .width = CUI_FILL, .pad = 14, .gap = 6, .selected = true) {
            cui_row(ui, .gap = 8, .align = CUI_ALIGN_CENTER) {
                cui_text(ui, "Android VpnService 模式", .font = CUI_FONT_MEDIUM, .size = 14);
                cui_badge(ui, "免 Root", .tone = CUI_TONE_SUCCESS);
            }
            cui_text(ui, "使用系统标准 VpnService 建立虚拟 TUN 通道，自动排除 Pulse C 自身流量防回环，零 Root 接管全机 TCP/UDP 与 DNS。",
                     .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
        }
#else
        /* Two Clean Selectable Driver Cards: Wintun vs TAP-Windows6 */
        cui_text(ui, "TUN 驱动模式", .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
        bool is_tap = strcmp(s->store.tun.driver, "tap") == 0;
        cui_row(ui, .width = CUI_FILL, .gap = 12, .wrap = true) {
            cui_box(ui, .width = CUI_GROW(1), .min_width = 280) {
                bool pick_wintun = cui_card_begin(ui, &(cui_card_opts){
                    .pad = 14, .gap = 6, .width = CUI_FILL, .hoverable = true, .selected = !is_tap
                });
                cui_row(ui, .gap = 8, .align = CUI_ALIGN_CENTER) {
                    cui_text(ui, "Wintun 模式", .font = CUI_FONT_MEDIUM, .size = 14);
                    cui_badge(ui, "推荐", .tone = CUI_TONE_SUCCESS);
                }
                cui_text(ui, "高性能纯三层虚拟网卡，内置官方签名 wintun.dll 自动解压，低延迟免单独安装。",
                         .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
                cui_card_end(ui);
                if (pick_wintun && is_tap) {
                    snprintf(s->store.tun.driver, sizeof(s->store.tun.driver), "wintun");
                    clash_store_save(&s->store);
                    if (s->store.tun.enable) clash_engine_set_tun_config(s->engine, &s->store.tun, NULL, 0);
                }
            }
            cui_box(ui, .width = CUI_GROW(1), .min_width = 280) {
                bool pick_tap = cui_card_begin(ui, &(cui_card_opts){
                    .pad = 14, .gap = 6, .width = CUI_FILL, .hoverable = true, .selected = is_tap
                });
                cui_row(ui, .gap = 8, .align = CUI_ALIGN_CENTER) {
                    cui_text(ui, "TAP-Windows6 模式", .font = CUI_FONT_MEDIUM, .size = 14);
                    cui_badge(ui, "OpenVPN", .tone = CUI_TONE_ACCENT);
                }
                cui_text(ui, "兼容型虚拟网卡方案，内置 OpenVPN WHQL 签名驱动自动安装，适合受限网络环境。",
                         .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
                cui_card_end(ui);
                if (pick_tap && !is_tap) {
                    snprintf(s->store.tun.driver, sizeof(s->store.tun.driver), "tap");
                    clash_store_save(&s->store);
                    if (s->store.tun.enable) clash_engine_set_tun_config(s->engine, &s->store.tun, NULL, 0);
                }
            }
        }

        /* Auto-route & Auto-detect-interface switches */
        cui_row(ui, .width = CUI_FILL, .gap = 24, .wrap = true) {
            bool ar = s->store.tun.auto_route;
            if (cui_switch(ui, "自动配置系统默认路由 (auto-route)", &ar)) {
                s->store.tun.auto_route = ar;
                clash_store_save(&s->store);
            }
            bool ad = s->store.tun.auto_detect_interface;
            if (cui_switch(ui, "自动检测物理出口网卡（防止回环）", &ad)) {
                s->store.tun.auto_detect_interface = ad;
                clash_store_save(&s->store);
            }
        }

        /* Outbound Interface Dropdown */
        const char* if_items[CLASH_MAX_NET_INTERFACES + 1];
        char if_labels[CLASH_MAX_NET_INTERFACES + 1][192];
        snprintf(if_labels[0], sizeof(if_labels[0]), "自动检测物理出口网卡");
        if_items[0] = if_labels[0];
        int selected_if = 0;
        for (int i = 0; i < s->net_iface_count && i < CLASH_MAX_NET_INTERFACES; ++i) {
            snprintf(if_labels[i + 1], sizeof(if_labels[i + 1]), "%s (%s)",
                     s->net_ifaces[i].name, s->net_ifaces[i].ipv4);
            if_items[i + 1] = if_labels[i + 1];
            if (s->store.tun.outbound_interface[0] &&
                strcmp(s->store.tun.outbound_interface, s->net_ifaces[i].name) == 0) {
                selected_if = i + 1;
            }
        }
        cui_row(ui, .width = CUI_FILL, .gap = 10, .align = CUI_ALIGN_END) {
            cui_box(ui, .width = CUI_GROW(1)) {
                if (cui_select(ui, "tun_outbound_if", if_items, s->net_iface_count + 1, &selected_if,
                               .label = "物理出口网卡 (留空自动检测)")) {
                    if (selected_if == 0) s->store.tun.outbound_interface[0] = '\0';
                    else snprintf(s->store.tun.outbound_interface, sizeof(s->store.tun.outbound_interface),
                                  "%s", s->net_ifaces[selected_if - 1].name);
                    clash_store_save(&s->store);
                }
            }
            if (cui_button(ui, "刷新网卡", .icon = CUI_ICON_REFRESH_CW, .size = CUI_SIZE_SM, .variant = CUI_BUTTON_OUTLINE)) {
                s->net_iface_count = clash_list_network_interfaces(s->net_ifaces, CLASH_MAX_NET_INTERFACES);
            }
        }
#endif
    }

    /* Advanced TUN Parameters */
    cui_card(ui, .width = CUI_FILL, .pad = 18, .gap = 12) {
        cui_label(ui, "高级参数");
        cui_row(ui, .width = CUI_FILL, .gap = 12, .wrap = true) {
            cui_box(ui, .width = CUI_GROW(1), .min_width = 160) {
                cui_input(ui, "tun_dev", s->tun_device_buf, sizeof(s->tun_device_buf), .label = "虚拟网卡名称", .placeholder = "Pulse");
            }
            cui_box(ui, .width = CUI_GROW(1), .min_width = 180) {
                cui_input(ui, "tun_cidr", s->tun_inet4_buf, sizeof(s->tun_inet4_buf), .label = "IPv4 地址 (CIDR)", .placeholder = "198.18.0.1/30");
            }
            cui_box(ui, .width = CUI_GROW(1), .min_width = 120) {
                cui_input(ui, "tun_mtu", s->tun_mtu_buf, sizeof(s->tun_mtu_buf), .label = "MTU", .placeholder = "9000");
            }
        }
        cui_input(ui, "tun_dns", s->tun_dns_buf, sizeof(s->tun_dns_buf),
                  .label = "DNS 劫持规则 (dns-hijack，逗号分隔，内置 Fake-IP 响应)", .placeholder = "any:53");
        if (cui_button(ui, "保存并应用 TUN 配置", .icon = CUI_ICON_CHECK, .variant = CUI_BUTTON_PRIMARY, .size = CUI_SIZE_SM)) {
            if (s->tun_device_buf[0]) snprintf(s->store.tun.device, sizeof(s->store.tun.device), "%s", s->tun_device_buf);
            if (s->tun_inet4_buf[0]) snprintf(s->store.tun.inet4_address, sizeof(s->store.tun.inet4_address), "%s", s->tun_inet4_buf);
            int mtu_v = atoi(s->tun_mtu_buf);
            if (mtu_v >= 576 && mtu_v <= 65535) s->store.tun.mtu = mtu_v;
            if (s->tun_dns_buf[0]) snprintf(s->store.tun.dns_hijack, sizeof(s->store.tun.dns_hijack), "%s", s->tun_dns_buf);
            clash_store_save(&s->store);
#if defined(__ANDROID__)
            if (s->store.tun.enable) {
                request_tun_toggle(s, true);
            } else {
                set_status(s, CUI_TONE_SUCCESS, "VPN / TUN 参数已保存");
            }
#else
            char err[256] = {0};
            if (clash_engine_set_tun_config(s->engine, &s->store.tun, err, sizeof(err)) == 0) {
                set_status(s, CUI_TONE_SUCCESS, "TUN 配置已保存并应用");
            } else {
                set_status(s, CUI_TONE_DANGER, err[0] ? err : "应用 TUN 配置失败");
            }
#endif
        }
    }
}

/* --- Page 7: Settings --- */

static void draw_settings(cui_ctx* ui, PulseUIState* s) {
    /* 1. Core & Network Settings */
    cui_card(ui, .width = CUI_FILL, .pad = 18, .gap = 14) {
        cui_label(ui, "核心与代理设置（内置纯 C 内核）");
        cui_row(ui, .width = CUI_FILL, .gap = 14, .wrap = true) {
            cui_box(ui, .width = CUI_GROW(1), .min_width = 180) {
                cui_input(ui, "set_port", s->port_buf, sizeof(s->port_buf),
                          .label = "混合代理端口 (HTTP + SOCKS5)", .placeholder = "7890");
            }
            cui_box(ui, .width = CUI_GROW(2), .min_width = 240) {
                cui_input(ui, "set_delay_url", s->delay_url_buf, sizeof(s->delay_url_buf),
                          .label = "节点测速地址 (Delay Test URL)", .placeholder = "http://cp.cloudflare.com/generate_204");
            }
            cui_box(ui, .width = CUI_GROW(1), .min_width = 150) {
                static const char* ll_items[5] = { "debug", "info", "warning", "error", "silent" };
                int ll_idx = (int)s->store.log_level;
                if (cui_select(ui, "set_ll", ll_items, 5, &ll_idx, .label = "日志级别")) {
                    s->store.log_level = (ClashLogLevel)ll_idx;
                }
            }
        }

        cui_row(ui, .width = CUI_FILL, .gap = 10, .align = CUI_ALIGN_END) {
            cui_box(ui, .width = CUI_GROW(1)) {
                cui_input(ui, "set_mmdb", s->mmdb_buf, sizeof(s->mmdb_buf),
                          .label = "Country.mmdb GeoIP 数据库路径", .placeholder = "自动发现或选择路径...");
            }
            if (cui_button(ui, "浏览...", .icon = CUI_ICON_FOLDER_OPEN, .variant = CUI_BUTTON_OUTLINE, .size = CUI_SIZE_SM)) {
                char chosen[CONFIG_PATH_LEN] = {0};
                if (cui_app_file_dialog(s->app, &(cui_file_dialog_opts){
                        .kind = CUI_FILE_OPEN, .title = "选择 Country.mmdb",
                        .filter_name = "MMDB", .filter = "mmdb"
                    }, chosen, sizeof(chosen))) {
                    snprintf(s->mmdb_buf, sizeof(s->mmdb_buf), "%s", chosen);
                }
            }
            {
                bool dl_mmdb = s->async_job.active && s->async_job.kind == ASYNC_JOB_DOWNLOAD_MMDB;
                if (cui_button(ui, dl_mmdb ? "下载中..." : "下载",
                               .icon = CUI_ICON_DOWNLOAD, .variant = CUI_BUTTON_OUTLINE, .size = CUI_SIZE_SM,
                               .loading = dl_mmdb, .disabled = s->async_job.active && !dl_mmdb)) {
                    snprintf(s->async_job.mmdb_dst, sizeof(s->async_job.mmdb_dst), "%s/Country.mmdb", s->store.data_dir);
                    s->async_job.use_proxy = clash_engine_is_running(s->engine);
                    s->async_job.mixed_port = s->store.mixed_port;
                    launch_async_job(s, ASYNC_JOB_DOWNLOAD_MMDB, "正在下载 GeoIP 数据库 Country.mmdb ...");
                }
            }
        }

        cui_row(ui, .width = CUI_FILL, .gap = 20, .wrap = true, .align = CUI_ALIGN_CENTER) {
            cui_switch(ui, "启动软件时自动启动核心", &s->store.auto_start_core);
            cui_switch(ui, "开机自动启动", &s->store.auto_start_os);
            cui_switch(ui, "允许局域网连接", &s->store.allow_lan);
        }

        static const char* close_items[2] = { "最小化到托盘 (释放UI内存)", "直接退出程序" };
        cui_row(ui, .width = CUI_FILL, .gap = 12, .align = CUI_ALIGN_CENTER) {
            cui_text(ui, "点击关闭窗口时:", .size = 13);
            if (cui_segmented(ui, "set_close_beh", close_items, 2, &s->store.close_behavior, .size = CUI_SIZE_SM)) {
                cui_app_set_intercept_close(s->app, s->tray != NULL && s->store.close_behavior == 0);
                clash_store_save(&s->store);
            }
        }
    }

    /* 2. Optional External HTTP Controller (OFF by default!) */
    cui_card(ui, .width = CUI_FILL, .pad = 18, .gap = 12) {
        cui_row(ui, .width = CUI_FILL, .align = CUI_ALIGN_CENTER, .gap = 8) {
            cui_label(ui, "可选外部控制端 API (默认关闭)");
            cui_badge(ui, s->store.controller_enabled ? "已开启" : "已关闭 · 零控制端口",
                      .tone = s->store.controller_enabled ? CUI_TONE_ACCENT : CUI_TONE_SUCCESS);
        }
        cui_text(ui, "UI 已直接与纯 C 代理内核在同一进程运行，正常使用完全不需要控制端口。仅在需要对接外部面板或浏览器流式日志时开启。",
                 .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
        cui_switch(ui, "启用 Clash 兼容 HTTP REST API 控制端", &s->store.controller_enabled);
        if (s->store.controller_enabled) {
            cui_row(ui, .width = CUI_FILL, .gap = 14, .wrap = true) {
                cui_box(ui, .width = CUI_GROW(1), .min_width = 200) {
                    cui_input(ui, "set_ctrl", s->ctrl_buf, sizeof(s->ctrl_buf),
                              .label = "外部控制端监听地址", .placeholder = "127.0.0.1:9090");
                }
                cui_box(ui, .width = CUI_GROW(1), .min_width = 200) {
                    cui_input(ui, "set_secret", s->secret_buf, sizeof(s->secret_buf),
                              .label = "控制端 Secret (留空不鉴权)", .placeholder = "可选鉴权密钥");
                }
            }
        }
    }

    /* 3. Appearance & WebDAV Sync */
    cui_row(ui, .width = CUI_FILL, .gap = 16, .wrap = true, .align = CUI_ALIGN_STRETCH) {
        cui_card(ui, .width = CUI_GROW(1), .min_width = 300, .pad = 18, .gap = 12) {
            cui_label(ui, "界面外观");
            static const char* theme_items[3] = { "跟随系统", "浅色", "深色" };
            if (cui_segmented(ui, "set_theme", theme_items, 3, &s->store.theme_mode, .size = CUI_SIZE_SM)) {
                apply_theme_from_store(ui, s);
                clash_store_save(&s->store);
            }
            static const char* accent_items[4] = { "默认灰", "紫罗兰", "蔚蓝", "翠绿" };
            int acc_idx = s->store.accent_index;
            if (acc_idx < 0 || acc_idx >= 4) acc_idx = 2;
            if (cui_segmented(ui, "set_accent", accent_items, 4, &acc_idx, .size = CUI_SIZE_SM)) {
                s->store.accent_index = acc_idx;
                apply_theme_from_store(ui, s);
                clash_store_save(&s->store);
            }
            cui_separator(ui);
            cui_row(ui, .gap = 8, .wrap = true) {
                if (cui_button(ui, "打开数据目录", .icon = CUI_ICON_FOLDER_OPEN, .variant = CUI_BUTTON_OUTLINE, .size = CUI_SIZE_SM)) {
                    clash_open_directory(s->store.data_dir);
                }
#if PLATFORM_IS_WINDOWS
                if (!s->is_admin && cui_button(ui, "管理员重启 (UAC)", .icon = CUI_ICON_SHIELD, .variant = CUI_BUTTON_OUTLINE, .size = CUI_SIZE_SM)) {
                    clash_single_instance_release();
                    if (clash_relaunch_as_admin() == 0) {
                        s->quit_app_requested = true;
                        cui_app_quit(s->app);
                    } else {
                        clash_single_instance_acquire("PulseC");
                    }
                }
#endif
            }
        }

        cui_card(ui, .width = CUI_GROW(1), .min_width = 300, .pad = 18, .gap = 10) {
            cui_label(ui, "WebDAV 配置同步");
            cui_input(ui, "wd_url", s->webdav_url_buf, sizeof(s->webdav_url_buf), .placeholder = "https://dav.example.com/pulse/");
            cui_row(ui, .width = CUI_FILL, .gap = 8) {
                cui_box(ui, .width = CUI_GROW(1)) {
                    cui_input(ui, "wd_user", s->webdav_user_buf, sizeof(s->webdav_user_buf), .placeholder = "用户名");
                }
                cui_box(ui, .width = CUI_GROW(1)) {
                    cui_input(ui, "wd_pass", s->webdav_pass_buf, sizeof(s->webdav_pass_buf), .placeholder = "密码", .password = true);
                }
            }
            cui_row(ui, .gap = 8) {
                bool wd_up = s->async_job.active && s->async_job.kind == ASYNC_JOB_WEBDAV_UPLOAD;
                bool wd_dn = s->async_job.active && s->async_job.kind == ASYNC_JOB_WEBDAV_DOWNLOAD;
                if (cui_button(ui, wd_up ? "上传中..." : "上传备份",
                               .icon = CUI_ICON_UPLOAD, .size = CUI_SIZE_SM, .variant = CUI_BUTTON_OUTLINE,
                               .loading = wd_up, .disabled = s->async_job.active && !wd_up)) {
                    snprintf(s->store.webdav_url, sizeof(s->store.webdav_url), "%s", s->webdav_url_buf);
                    snprintf(s->store.webdav_user, sizeof(s->store.webdav_user), "%s", s->webdav_user_buf);
                    snprintf(s->store.webdav_pass, sizeof(s->store.webdav_pass), "%s", s->webdav_pass_buf);
                    clash_store_save(&s->store);
                    s->async_job.webdav_cfg = s->store;
                    s->async_job.webdav_cfg.profiles = NULL;
                    s->async_job.webdav_cfg.profile_count = 0;
                    s->async_job.webdav_cfg.profile_cap = 0;
                    s->async_job.use_proxy = clash_engine_is_running(s->engine);
                    launch_async_job(s, ASYNC_JOB_WEBDAV_UPLOAD, "正在上传配置备份到 WebDAV ...");
                }
                if (cui_button(ui, wd_dn ? "恢复中..." : "恢复备份",
                               .icon = CUI_ICON_DOWNLOAD, .size = CUI_SIZE_SM, .variant = CUI_BUTTON_OUTLINE,
                               .loading = wd_dn, .disabled = s->async_job.active && !wd_dn)) {
                    snprintf(s->store.webdav_url, sizeof(s->store.webdav_url), "%s", s->webdav_url_buf);
                    snprintf(s->store.webdav_user, sizeof(s->store.webdav_user), "%s", s->webdav_user_buf);
                    snprintf(s->store.webdav_pass, sizeof(s->store.webdav_pass), "%s", s->webdav_pass_buf);
                    s->async_job.webdav_cfg = s->store;
                    s->async_job.webdav_cfg.profiles = NULL;
                    s->async_job.webdav_cfg.profile_count = 0;
                    s->async_job.webdav_cfg.profile_cap = 0;
                    s->async_job.use_proxy = clash_engine_is_running(s->engine);
                    launch_async_job(s, ASYNC_JOB_WEBDAV_DOWNLOAD, "正在从 WebDAV 恢复配置备份 ...");
                }
            }
        }
    }

    if (cui_button(ui, "保存并应用全部设置", .icon = CUI_ICON_CHECK, .variant = CUI_BUTTON_PRIMARY)) {
        int new_port = atoi(s->port_buf);
        if (new_port > 0 && new_port <= 65535) s->store.mixed_port = new_port;
        if (s->delay_url_buf[0]) snprintf(s->store.delay_test_url, sizeof(s->store.delay_test_url), "%s", s->delay_url_buf);
        snprintf(s->store.external_controller, sizeof(s->store.external_controller), "%s", s->ctrl_buf);
        snprintf(s->store.secret, sizeof(s->store.secret), "%s", s->secret_buf);
        snprintf(s->store.mmdb_path, sizeof(s->store.mmdb_path), "%s", s->mmdb_buf);
        snprintf(s->store.webdav_url, sizeof(s->store.webdav_url), "%s", s->webdav_url_buf);
        snprintf(s->store.webdav_user, sizeof(s->store.webdav_user), "%s", s->webdav_user_buf);
        snprintf(s->store.webdav_pass, sizeof(s->store.webdav_pass), "%s", s->webdav_pass_buf);
        clash_autostart_set(s->store.auto_start_os);
        cui_app_set_intercept_close(s->app, s->tray != NULL && s->store.close_behavior == 0);
        clash_store_save(&s->store);
        apply_store_to_engine(s);
        if (clash_engine_is_running(s->engine)) {
            clash_engine_stop(s->engine);
            load_active_profile_into_engine(s);
            char err[256] = {0};
            if (clash_engine_start(s->engine, err, sizeof(err)) != 0) {
                set_status(s, CUI_TONE_DANGER, err[0] ? err : "重启核心失败");
                return;
            }
        }
        set_status(s, CUI_TONE_SUCCESS, "全部设置已保存并应用");
    }
}

/* --- Modals (Add Node, Create Relay Chain, Group Manager, YAML Editor, Custom Rules, Rename) --- */

static void draw_modals(cui_ctx* ui, PulseUIState* s) {
    const ClashProfileItem* active_p = clash_store_active_profile(&s->store);

    /* 1. Add Custom Proxy Node Modal */
    if (s->show_add_node_modal) {
        static const char* proto_names[10] = {
            "Shadowsocks", "VMess", "VLESS", "Trojan", "Hysteria2",
            "AnyTLS", "SOCKS5", "HTTP", "ShadowsocksR", "TUIC"
        };
        static const char* net_names[2] = { "tcp", "ws" };

        /* Snapshot group names for target group multi-select */
        char gnames[64][ENDPOINT_LABEL_LEN];
        int gcount = 0;
        ClashConfig* cfg = clash_engine_lock_config(s->engine);
        for (int i = 0; cfg && i < cfg->group_count && gcount < 64; ++i) {
            if (strcmp(cfg->groups[i].name, "GLOBAL") == 0) continue;
            snprintf(gnames[gcount++], sizeof(gnames[0]), "%s", cfg->groups[i].name);
        }
        clash_engine_unlock_config(s->engine);

        cui_dialog(ui, "添加自定义代理节点", &s->show_add_node_modal, .width = 560) {
            cui_row(ui, .width = CUI_FILL, .gap = 10) {
                cui_box(ui, .width = CUI_GROW(2)) {
                    cui_input(ui, "an_name", s->node_name, sizeof(s->node_name), .label = "节点名称", .placeholder = "例如 My-Trojan-HK");
                }
                cui_box(ui, .width = CUI_GROW(1)) {
                    cui_select(ui, "an_proto", proto_names, 10, &s->node_proto_idx, .label = "协议类型");
                }
            }
            cui_row(ui, .width = CUI_FILL, .gap = 10) {
                cui_box(ui, .width = CUI_GROW(3)) {
                    cui_input(ui, "an_srv", s->node_server, sizeof(s->node_server), .label = "服务器地址", .placeholder = "server.example.com");
                }
                cui_box(ui, .width = CUI_GROW(1)) {
                    cui_input(ui, "an_port", s->node_port, sizeof(s->node_port), .label = "端口", .placeholder = "443");
                }
            }
            if (s->node_proto_idx == 1 || s->node_proto_idx == 2 || s->node_proto_idx == 9) {
                cui_input(ui, "an_uuid", s->node_uuid, sizeof(s->node_uuid), .label = "UUID", .placeholder = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx");
            }
            if (s->node_proto_idx != 1 && s->node_proto_idx != 2) {
                cui_input(ui, "an_pw", s->node_password, sizeof(s->node_password), .label = "密码 (Password)");
            }
            if (s->node_proto_idx == 0 || s->node_proto_idx == 1 || s->node_proto_idx == 8) {
                cui_input(ui, "an_cipher", s->node_cipher, sizeof(s->node_cipher), .label = "加密方式 (Cipher)", .placeholder = "aes-256-gcm");
            }
            if (s->node_proto_idx == 6 || s->node_proto_idx == 7) {
                cui_input(ui, "an_user", s->node_username, sizeof(s->node_username), .label = "用户名 (可选)");
            }
            cui_row(ui, .width = CUI_FILL, .gap = 10) {
                cui_box(ui, .width = CUI_GROW(1)) {
                    cui_input(ui, "an_sni", s->node_sni, sizeof(s->node_sni), .label = "SNI / ServerName (可选)");
                }
                cui_box(ui, .width = CUI_PX(120)) {
                    cui_select(ui, "an_net", net_names, 2, &s->node_net_idx, .label = "传输层");
                }
            }
            if (s->node_net_idx == 1) {
                cui_row(ui, .width = CUI_FILL, .gap = 10) {
                    cui_box(ui, .width = CUI_GROW(1)) {
                        cui_input(ui, "an_wsp", s->node_ws_path, sizeof(s->node_ws_path), .label = "WS Path", .placeholder = "/ws");
                    }
                    cui_box(ui, .width = CUI_GROW(1)) {
                        cui_input(ui, "an_wsh", s->node_ws_host, sizeof(s->node_ws_host), .label = "WS Host");
                    }
                }
            }
            cui_input(ui, "an_dp", s->node_dialer, sizeof(s->node_dialer), .label = "前置代理 (dialer-proxy，可选)");
            cui_row(ui, .gap = 18, .wrap = true) {
                cui_checkbox(ui, "启用 TLS", &s->node_tls);
                cui_checkbox(ui, "跳过证书验证", &s->node_skip_verify);
                cui_checkbox(ui, "启用 UDP", &s->node_udp);
            }
            if (gcount > 0) {
                cui_text(ui, "同时添加到以下代理分组:", .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
                cui_row(ui, .width = CUI_FILL, .gap = 6, .wrap = true) {
                    for (int i = 0; i < gcount; ++i) {
                        cui_chip(ui, gnames[i], &s->node_target_groups[i]);
                    }
                }
            }
            cui_dialog_footer(ui) {
                if (cui_button(ui, "取消", .variant = CUI_BUTTON_OUTLINE, .size = CUI_SIZE_SM)) {
                    s->show_add_node_modal = false;
                }
                if (cui_button(ui, "保存节点", .variant = CUI_BUTTON_PRIMARY, .size = CUI_SIZE_SM)) {
                    int prt = atoi(s->node_port);
                    if (!active_p) {
                        set_status(s, CUI_TONE_WARNING, "请先导入或创建一个配置文件");
                    } else if (!s->node_name[0] || !s->node_server[0] || prt <= 0) {
                        set_status(s, CUI_TONE_WARNING, "请填写节点名称、服务器和有效端口");
                    } else {
                        static const EndpointType ptypes[10] = {
                            ENDPOINT_TYPE_SHADOWSOCKS, ENDPOINT_TYPE_VMESS, ENDPOINT_TYPE_VLESS,
                            ENDPOINT_TYPE_TROJAN, ENDPOINT_TYPE_HYSTERIA2, ENDPOINT_TYPE_ANYTLS,
                            ENDPOINT_TYPE_SOCKS5, ENDPOINT_TYPE_HTTP, ENDPOINT_TYPE_SHADOWSOCKSR,
                            ENDPOINT_TYPE_TUIC
                        };
                        EndpointConfig ep;
                        memset(&ep, 0, sizeof(ep));
                        ep.enabled = true;
                        ep.type = ptypes[s->node_proto_idx];
                        snprintf(ep.name, sizeof(ep.name), "%s", s->node_name);
                        snprintf(ep.key, sizeof(ep.key), "%s", s->node_name);
                        snprintf(ep.server, sizeof(ep.server), "%s", s->node_server);
                        ep.port = prt;
                        ep.udp = s->node_udp;
                        ep.skip_cert_verify = s->node_skip_verify;
                        snprintf(ep.dialer_proxy, sizeof(ep.dialer_proxy), "%s", s->node_dialer);
                        const char* net_s = s->node_net_idx == 1 ? "ws" : "tcp";
                        switch (ep.type) {
                            case ENDPOINT_TYPE_SHADOWSOCKS:
                                ep.shadowsocks.enabled = true;
                                snprintf(ep.shadowsocks.method, sizeof(ep.shadowsocks.method), "%s", s->node_cipher[0] ? s->node_cipher : "aes-256-gcm");
                                snprintf(ep.shadowsocks.password, sizeof(ep.shadowsocks.password), "%s", s->node_password);
                                break;
                            case ENDPOINT_TYPE_VMESS:
                                ep.vmess.enabled = true;
                                snprintf(ep.vmess.uuid, sizeof(ep.vmess.uuid), "%s", s->node_uuid);
                                snprintf(ep.vmess.security, sizeof(ep.vmess.security), "%s", s->node_cipher[0] ? s->node_cipher : "auto");
                                ep.vmess.tls = s->node_tls;
                                snprintf(ep.vmess.servername, sizeof(ep.vmess.servername), "%s", s->node_sni);
                                snprintf(ep.vmess.network, sizeof(ep.vmess.network), "%s", net_s);
                                snprintf(ep.vmess.ws.path, sizeof(ep.vmess.ws.path), "%s", s->node_ws_path);
                                snprintf(ep.vmess.ws.host, sizeof(ep.vmess.ws.host), "%s", s->node_ws_host);
                                break;
                            case ENDPOINT_TYPE_VLESS:
                                ep.vless.enabled = true;
                                snprintf(ep.vless.uuid, sizeof(ep.vless.uuid), "%s", s->node_uuid);
                                ep.vless.tls = s->node_tls;
                                snprintf(ep.vless.servername, sizeof(ep.vless.servername), "%s", s->node_sni);
                                snprintf(ep.vless.network, sizeof(ep.vless.network), "%s", net_s);
                                snprintf(ep.vless.ws.path, sizeof(ep.vless.ws.path), "%s", s->node_ws_path);
                                snprintf(ep.vless.ws.host, sizeof(ep.vless.ws.host), "%s", s->node_ws_host);
                                break;
                            case ENDPOINT_TYPE_TROJAN:
                                ep.trojan.enabled = true;
                                snprintf(ep.trojan.password, sizeof(ep.trojan.password), "%s", s->node_password);
                                ep.trojan.tls = true;
                                snprintf(ep.trojan.servername, sizeof(ep.trojan.servername), "%s", s->node_sni);
                                snprintf(ep.trojan.network, sizeof(ep.trojan.network), "%s", net_s);
                                snprintf(ep.trojan.ws.path, sizeof(ep.trojan.ws.path), "%s", s->node_ws_path);
                                snprintf(ep.trojan.ws.host, sizeof(ep.trojan.ws.host), "%s", s->node_ws_host);
                                break;
                            case ENDPOINT_TYPE_HYSTERIA2:
                                ep.hysteria2.enabled = true;
                                snprintf(ep.hysteria2.password, sizeof(ep.hysteria2.password), "%s", s->node_password);
                                snprintf(ep.hysteria2.sni, sizeof(ep.hysteria2.sni), "%s", s->node_sni);
                                break;
                            case ENDPOINT_TYPE_ANYTLS:
                                ep.anytls.enabled = true;
                                snprintf(ep.anytls.password, sizeof(ep.anytls.password), "%s", s->node_password);
                                ep.anytls.tls = true;
                                snprintf(ep.anytls.servername, sizeof(ep.anytls.servername), "%s", s->node_sni);
                                break;
                            case ENDPOINT_TYPE_SOCKS5:
                                ep.socks5.enabled = true;
                                snprintf(ep.socks5.username, sizeof(ep.socks5.username), "%s", s->node_username);
                                snprintf(ep.socks5.password, sizeof(ep.socks5.password), "%s", s->node_password);
                                ep.socks5.tls = s->node_tls;
                                break;
                            case ENDPOINT_TYPE_HTTP:
                                ep.http.enabled = true;
                                snprintf(ep.http.username, sizeof(ep.http.username), "%s", s->node_username);
                                snprintf(ep.http.password, sizeof(ep.http.password), "%s", s->node_password);
                                ep.http.tls = s->node_tls;
                                break;
                            case ENDPOINT_TYPE_SHADOWSOCKSR:
                                ep.shadowsocksr.enabled = true;
                                snprintf(ep.shadowsocksr.method, sizeof(ep.shadowsocksr.method), "%s", s->node_cipher[0] ? s->node_cipher : "aes-256-cfb");
                                snprintf(ep.shadowsocksr.password, sizeof(ep.shadowsocksr.password), "%s", s->node_password);
                                break;
                            case ENDPOINT_TYPE_TUIC:
                                ep.tuic.enabled = true;
                                snprintf(ep.tuic.uuid, sizeof(ep.tuic.uuid), "%s", s->node_uuid);
                                snprintf(ep.tuic.password, sizeof(ep.tuic.password), "%s", s->node_password);
                                snprintf(ep.tuic.sni, sizeof(ep.tuic.sni), "%s", s->node_sni);
                                break;
                            default: break;
                        }
                        char tgroups[512] = {0};
                        for (int i = 0; i < gcount; ++i) {
                            if (!s->node_target_groups[i]) continue;
                            if (tgroups[0]) strncat(tgroups, "|", sizeof(tgroups) - strlen(tgroups) - 1);
                            strncat(tgroups, gnames[i], sizeof(tgroups) - strlen(tgroups) - 1);
                        }
                        clash_store_add_custom_node(&s->store, active_p->id, &ep, tgroups);
                        load_active_profile_into_engine(s);
                        s->show_add_node_modal = false;
                        s->node_name[0] = '\0';
                        set_status(s, CUI_TONE_SUCCESS, "自定义节点已保存并实时生效");
                    }
                }
            }
        }
    }

    /* 2. Create Relay Chain Modal */
    if (s->show_relay_modal) {
        char pnames[256][ENDPOINT_LABEL_LEN];
        const char* pitems[256];
        int pcount = 0;
        char gnames[64][ENDPOINT_LABEL_LEN];
        int gcount = 0;

        ClashConfig* cfg = clash_engine_lock_config(s->engine);
        for (int i = 0; cfg && i < cfg->proxy_count && pcount < 256; ++i) {
            snprintf(pnames[pcount], sizeof(pnames[0]), "%s", cfg->proxies[i].name);
            pitems[pcount] = pnames[pcount];
            pcount++;
        }
        for (int i = 0; cfg && i < cfg->group_count && gcount < 64; ++i) {
            if (strcmp(cfg->groups[i].name, "GLOBAL") == 0) continue;
            snprintf(gnames[gcount++], sizeof(gnames[0]), "%s", cfg->groups[i].name);
        }
        clash_engine_unlock_config(s->engine);

        cui_dialog(ui, "创建代理链 (Relay Chain)", &s->show_relay_modal, .width = 520) {
            cui_input(ui, "rl_name", s->relay_name, sizeof(s->relay_name), .label = "代理链名称", .placeholder = "例如 HK-to-US-Chain");
            if (pcount > 0) {
                if (s->relay_node1_idx >= pcount) s->relay_node1_idx = 0;
                if (s->relay_node2_idx >= pcount) s->relay_node2_idx = pcount > 1 ? 1 : 0;
                cui_select(ui, "rl_n1", pitems, pcount, &s->relay_node1_idx, .label = "第一跳 (入口前置节点)", .searchable = true);
                cui_select(ui, "rl_n2", pitems, pcount, &s->relay_node2_idx, .label = "第二跳 (落地出口节点)", .searchable = true);
            } else {
                cui_text(ui, "当前配置无可用节点。", .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
            }
            if (gcount > 0) {
                cui_text(ui, "将此代理链添加到目标分组:", .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
                cui_row(ui, .width = CUI_FILL, .gap = 6, .wrap = true) {
                    for (int i = 0; i < gcount; ++i) {
                        cui_chip(ui, gnames[i], &s->relay_target_groups[i]);
                    }
                }
            }
            cui_dialog_footer(ui) {
                if (cui_button(ui, "取消", .variant = CUI_BUTTON_OUTLINE, .size = CUI_SIZE_SM)) {
                    s->show_relay_modal = false;
                }
                if (cui_button(ui, "创建代理链", .variant = CUI_BUTTON_PRIMARY, .size = CUI_SIZE_SM)) {
                    if (active_p && pcount > 0 && s->relay_name[0]) {
                        ClashRelayChain rc;
                        memset(&rc, 0, sizeof(rc));
                        snprintf(rc.name, sizeof(rc.name), "%s", s->relay_name);
                        snprintf(rc.node1, sizeof(rc.node1), "%s", pnames[s->relay_node1_idx]);
                        snprintf(rc.node2, sizeof(rc.node2), "%s", pnames[s->relay_node2_idx]);
                        for (int i = 0; i < gcount; ++i) {
                            if (!s->relay_target_groups[i]) continue;
                            if (rc.target_groups[0]) strncat(rc.target_groups, "|", sizeof(rc.target_groups) - strlen(rc.target_groups) - 1);
                            strncat(rc.target_groups, gnames[i], sizeof(rc.target_groups) - strlen(rc.target_groups) - 1);
                        }
                        clash_store_add_relay_chain(&s->store, active_p->id, &rc);
                        load_active_profile_into_engine(s);
                        s->show_relay_modal = false;
                        s->relay_name[0] = '\0';
                        set_status(s, CUI_TONE_SUCCESS, "代理链已创建并注入目标分组");
                    } else {
                        set_status(s, CUI_TONE_WARNING, "请输入代理链名称并选择节点");
                    }
                }
            }
        }
    }

    /* 3. Manage Group Members Modal (add any proxy or relay chain into current group!) */
    if (s->show_group_mgr_modal) {
        char cand_names[256][ENDPOINT_LABEL_LEN];
        const char* cand_items[256];
        int cand_n = 0;
        ClashConfig* cfg = clash_engine_lock_config(s->engine);
        for (int i = 0; cfg && i < cfg->group_count && cand_n < 256; ++i) {
            if (strcmp(cfg->groups[i].name, s->group_mgr_name) == 0 || strcmp(cfg->groups[i].name, "GLOBAL") == 0) continue;
            snprintf(cand_names[cand_n], sizeof(cand_names[0]), "%s", cfg->groups[i].name);
            cand_items[cand_n] = cand_names[cand_n];
            cand_n++;
        }
        for (int i = 0; cfg && i < cfg->proxy_count && cand_n < 256; ++i) {
            snprintf(cand_names[cand_n], sizeof(cand_names[0]), "%s", cfg->proxies[i].name);
            cand_items[cand_n] = cand_names[cand_n];
            cand_n++;
        }
        clash_engine_unlock_config(s->engine);

        cui_dialog(ui, "管理分组节点与代理链", &s->show_group_mgr_modal, .width = 500) {
            cui_textf(ui, "目标分组: %s", s->group_mgr_name);
            if (cand_n > 0) {
                if (s->group_mgr_pick_idx >= cand_n) s->group_mgr_pick_idx = 0;
                cui_row(ui, .width = CUI_FILL, .gap = 8, .align = CUI_ALIGN_END) {
                    cui_box(ui, .width = CUI_GROW(1)) {
                        cui_select(ui, "gm_pick", cand_items, cand_n, &s->group_mgr_pick_idx,
                                   .label = "选择要加入该分组的节点或代理链", .searchable = true);
                    }
                    if (cui_button(ui, "添加", .icon = CUI_ICON_PLUS, .variant = CUI_BUTTON_PRIMARY, .size = CUI_SIZE_SM)) {
                        if (active_p) {
                            clash_store_add_group_member(&s->store, active_p->id, s->group_mgr_name, cand_names[s->group_mgr_pick_idx]);
                            load_active_profile_into_engine(s);
                            set_status(s, CUI_TONE_SUCCESS, "已添加到分组");
                        }
                    }
                }
            }
            cui_dialog_footer(ui) {
                if (cui_button(ui, "完成", .variant = CUI_BUTTON_PRIMARY, .size = CUI_SIZE_SM)) {
                    s->show_group_mgr_modal = false;
                }
            }
        }
    }

    /* 4. YAML Source Code Editor Modal */
    if (s->show_yaml_modal && s->yaml_editor_buf) {
        cui_dialog(ui, s->yaml_modal_is_new ? "新建 / 粘贴 Clash YAML 配置" : "编辑配置 YAML 源码",
                   &s->show_yaml_modal, .width = 760) {
            if (s->yaml_modal_is_new) {
                cui_input(ui, "ym_name", s->yaml_modal_name, sizeof(s->yaml_modal_name), .label = "配置名称");
            }
            cui_code_editor(ui, "yaml_code_ed", s->yaml_editor_buf, YAML_EDITOR_CAP,
                            .lang = "text", .height = 420);
            cui_dialog_footer(ui) {
                if (cui_button(ui, "取消", .variant = CUI_BUTTON_OUTLINE, .size = CUI_SIZE_SM)) {
                    s->show_yaml_modal = false;
                }
                if (cui_button(ui, "校验并保存", .icon = CUI_ICON_CHECK, .variant = CUI_BUTTON_PRIMARY, .size = CUI_SIZE_SM)) {
                    char err[256] = {0};
                    int rc = s->yaml_modal_is_new
                           ? clash_store_import_yaml_text(&s->store, s->yaml_modal_name, s->yaml_editor_buf, err, sizeof(err))
                           : clash_store_save_profile_yaml(&s->store, s->yaml_modal_profile_id, s->yaml_editor_buf, err, sizeof(err));
                    if (rc == 0) {
                        load_active_profile_into_engine(s);
                        s->show_yaml_modal = false;
                        set_status(s, CUI_TONE_SUCCESS, "YAML 已保存并热重载");
                    } else {
                        set_status(s, CUI_TONE_DANGER, err[0] ? err : "YAML 校验失败");
                    }
                }
            }
        }
    }

    /* 5. Custom Rules Editor Modal */
    if (s->show_rules_modal) {
        static const char* rtypes[9] = {
            "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6",
            "GEOIP", "DST-PORT", "PROCESS-NAME", "MATCH"
        };
        cui_dialog(ui, "自定义分流规则（优先于订阅内置规则）", &s->show_rules_modal, .width = 760) {
            cui_scroll(ui, .id = "crules_scroll", .width = CUI_FILL, .height = CUI_PX(340), .gap = 8) {
                int remove_idx = -1, move_up = -1, move_dn = -1;
                for (int i = 0; i < s->edit_rule_count; ++i) {
                    ClashCustomRule* r = &s->edit_rules[i];
                    int rt_idx = 1;
                    for (int k = 0; k < 9; ++k) if (strcmp(r->type, rtypes[k]) == 0) { rt_idx = k; break; }
                    char rid[32];
                    snprintf(rid, sizeof(rid), "cr_%d", i);
                    cui_push_id(ui, rid);
                    cui_row(ui, .width = CUI_FILL, .gap = 6, .align = CUI_ALIGN_CENTER) {
                        cui_box(ui, .width = CUI_PX(145)) {
                            if (cui_select(ui, "rt", rtypes, 9, &rt_idx)) {
                                snprintf(r->type, sizeof(r->type), "%s", rtypes[rt_idx]);
                            }
                        }
                        cui_box(ui, .width = CUI_GROW(2)) {
                            cui_input(ui, "rp", r->payload, sizeof(r->payload), .placeholder = "域名 / CIDR / CN");
                        }
                        cui_box(ui, .width = CUI_GROW(1)) {
                            cui_input(ui, "rx", r->proxy, sizeof(r->proxy), .placeholder = "DIRECT / 策略组");
                        }
                        cui_checkbox(ui, "no-res", &r->no_resolve);
                        if (cui_icon_button(ui, CUI_ICON_ARROW_UP, .size = CUI_SIZE_SM)) move_up = i;
                        if (cui_icon_button(ui, CUI_ICON_ARROW_DOWN, .size = CUI_SIZE_SM)) move_dn = i;
                        if (cui_icon_button(ui, CUI_ICON_TRASH_2, .size = CUI_SIZE_SM)) remove_idx = i;
                    }
                    cui_pop_id(ui);
                }
                if (move_up > 0) {
                    ClashCustomRule tmp = s->edit_rules[move_up];
                    s->edit_rules[move_up] = s->edit_rules[move_up - 1];
                    s->edit_rules[move_up - 1] = tmp;
                } else if (move_dn >= 0 && move_dn + 1 < s->edit_rule_count) {
                    ClashCustomRule tmp = s->edit_rules[move_dn];
                    s->edit_rules[move_dn] = s->edit_rules[move_dn + 1];
                    s->edit_rules[move_dn + 1] = tmp;
                } else if (remove_idx >= 0) {
                    if (remove_idx + 1 < s->edit_rule_count) {
                        memmove(&s->edit_rules[remove_idx], &s->edit_rules[remove_idx + 1],
                                (size_t)(s->edit_rule_count - remove_idx - 1) * sizeof(ClashCustomRule));
                    }
                    s->edit_rule_count--;
                }
                if (s->edit_rule_count == 0) {
                    cui_text(ui, "尚未添加自定义规则，点击下方「新增规则」添加。", .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
                }
            }
            if (s->edit_rule_count < MAX_CUSTOM_RULES_EDIT &&
                cui_button(ui, "新增规则", .icon = CUI_ICON_PLUS, .variant = CUI_BUTTON_OUTLINE, .size = CUI_SIZE_SM)) {
                ClashCustomRule* nr = &s->edit_rules[s->edit_rule_count++];
                memset(nr, 0, sizeof(*nr));
                snprintf(nr->type, sizeof(nr->type), "DOMAIN-SUFFIX");
                snprintf(nr->proxy, sizeof(nr->proxy), "DIRECT");
            }
            cui_dialog_footer(ui) {
                if (cui_button(ui, "取消", .variant = CUI_BUTTON_OUTLINE, .size = CUI_SIZE_SM)) {
                    s->show_rules_modal = false;
                }
                if (cui_button(ui, "保存并应用规则", .icon = CUI_ICON_CHECK, .variant = CUI_BUTTON_PRIMARY, .size = CUI_SIZE_SM)) {
                    clash_store_save_custom_rules(&s->store, s->rules_modal_profile_id, s->edit_rules, s->edit_rule_count);
                    load_active_profile_into_engine(s);
                    s->show_rules_modal = false;
                    set_status(s, CUI_TONE_SUCCESS, "自定义规则已保存并热重载");
                }
            }
        }
    }

    /* 6. Rename / Edit Profile URL Modal */
    if (s->show_rename_modal) {
        cui_dialog(ui, "重命名与编辑订阅链接", &s->show_rename_modal, .width = 460) {
            cui_input(ui, "rn_name", s->rename_name_buf, sizeof(s->rename_name_buf), .label = "配置名称");
            cui_input(ui, "rn_url", s->rename_url_buf, sizeof(s->rename_url_buf), .label = "订阅链接 (可选)");
            cui_dialog_footer(ui) {
                if (cui_button(ui, "取消", .variant = CUI_BUTTON_OUTLINE, .size = CUI_SIZE_SM)) {
                    s->show_rename_modal = false;
                }
                if (cui_button(ui, "保存", .variant = CUI_BUTTON_PRIMARY, .size = CUI_SIZE_SM)) {
                    clash_store_rename_profile(&s->store, s->rename_profile_id, s->rename_name_buf);
                    clash_store_update_profile_url(&s->store, s->rename_profile_id, s->rename_url_buf);
                    s->show_rename_modal = false;
                    set_status(s, CUI_TONE_SUCCESS, "配置信息已更新");
                }
            }
        }
    }
}

/* --- Main Frame Callback --- */

static void pulse_frame(cui_ctx* ui, void* user) {
    PulseUIState* s = (PulseUIState*)user;
    s->ui_minimized = (cui_app_window_state(s->app) == CUI_WINDOW_MINIMIZED) ? 1 : 0;

    /* Pick up finished background download / update / delay test results on UI thread */
    poll_async_job_completion(s);
    maybe_flush_delay_cache(s, false);

    /* Handle tray events & close interception */
    if (s->tray) {
        ClashTrayEvent tev = clash_tray_poll_event(s->tray);
        if (tev == CLASH_TRAY_EVENT_SHOW) {
            clash_tray_show_window(s->tray);
        } else if (tev == CLASH_TRAY_EVENT_HIDE) {
            s->hide_to_tray_requested = true;
            cui_app_quit(s->app);
        } else if (tev == CLASH_TRAY_EVENT_TOGGLE_CORE) {
            toggle_core(s);
        } else if (tev == CLASH_TRAY_EVENT_TOGGLE_SYSPROXY) {
            s->store.system_proxy = !s->store.system_proxy;
            if (clash_engine_is_running(s->engine)) {
                clash_sysproxy_set(s->store.system_proxy, "127.0.0.1", s->store.mixed_port);
            }
            clash_store_save(&s->store);
            sync_tray_status(s);
        } else if (tev == CLASH_TRAY_EVENT_TOGGLE_TUN) {
            s->store.tun.enable = !s->store.tun.enable;
            char terr[256] = {0};
            if (clash_engine_set_tun_config(s->engine, &s->store.tun, terr, sizeof(terr)) != 0) {
                s->store.tun.enable = false;
                set_status(s, CUI_TONE_WARNING, terr[0] ? terr : "开启 TUN 需要管理员权限");
            }
            clash_store_save(&s->store);
            sync_tray_status(s);
        } else if (tev == CLASH_TRAY_EVENT_QUIT) {
            s->quit_app_requested = true;
            cui_app_quit(s->app);
        }
        if (cui_app_close_requested(s->app)) {
            if (s->store.close_behavior == 0) {
                s->hide_to_tray_requested = true;
                cui_app_quit(s->app);
            } else {
                s->quit_app_requested = true;
                cui_app_quit(s->app);
            }
        }
    }

    float vw = cui_viewport_size(ui).x;
    bool narrow = vw < 780;
    bool mobile = vw < 600;
    int inset_top = 0, inset_bottom = 0;
#if defined(__ANDROID__)
    clash_android_get_insets(&inset_top, &inset_bottom);
#endif
    cui_column(ui, .width = CUI_FILL, .height = CUI_FILL, .bg = CUI_COLOR_BACKGROUND,
               .pad_top = (float)inset_top, .pad_bottom = (float)inset_bottom) {
        cui_row(ui, .width = CUI_FILL, .height = CUI_FILL) {
            if (!narrow || s->drawer_open) {
                draw_sidebar(ui, s);
            }

            cui_column(ui, .width = CUI_FILL, .min_width = 0, .height = CUI_FILL) {
                draw_topbar(ui, s);

                cui_scroll(ui, .id = "main_content_scroll", .width = CUI_FILL, .height = CUI_FILL,
                           .pad = mobile ? 12 : 22, .gap = mobile ? 12 : 16) {
                    if (s->async_job.active) {
                        cui_card(ui, .width = CUI_FILL, .pad_x = 16, .pad_y = 12, .gap = 8) {
                            cui_row(ui, .width = CUI_FILL, .align = CUI_ALIGN_CENTER, .gap = 10) {
                                cui_spinner(ui, 18);
                                cui_text(ui, s->async_job.label, .font = CUI_FONT_MEDIUM, .size = 13,
                                         .width = CUI_FILL, .nowrap = true);
                                cui_badge(ui, "后台处理中", .tone = CUI_TONE_ACCENT, .dot = true);
                            }
                            cui_progress(ui, 0.0f, .indeterminate = true, .tone = CUI_TONE_ACCENT, .height = 4);
                        }
                    }
                    if (s->status_msg[0] && now_ms_ui() < s->status_expire_ms) {
                        cui_alert(ui, s->status_msg, .tone = s->status_tone);
                    }

                    switch (s->page) {
                        case PAGE_DASHBOARD:   draw_dashboard(ui, s); break;
                        case PAGE_PROXIES:     draw_proxies(ui, s); break;
                        case PAGE_PROFILES:    draw_profiles(ui, s); break;
                        case PAGE_RULES:       draw_rules(ui, s); break;
                        case PAGE_CONNECTIONS: draw_connections(ui, s); break;
                        case PAGE_LOGS:        draw_logs(ui, s); break;
                        case PAGE_TUN:         draw_tun(ui, s); break;
                        case PAGE_SETTINGS:    draw_settings(ui, s); break;
                        default: break;
                    }
                }
            }
        }
        if (mobile) {
            draw_mobile_bottom_nav(ui, s);
        }
    }

    draw_modals(ui, s);
}

/* --- Headless PNG screenshot helper for visual UI verification --- */

#if defined(PULSE_HAVE_ZLIB)
static void write_be32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFF);
    p[1] = (uint8_t)((v >> 16) & 0xFF);
    p[2] = (uint8_t)((v >> 8) & 0xFF);
    p[3] = (uint8_t)(v & 0xFF);
}

static void write_png_chunk(FILE* f, const char type[4], const uint8_t* data, uint32_t len) {
    uint8_t hdr[8];
    write_be32(hdr, len);
    memcpy(hdr + 4, type, 4);
    fwrite(hdr, 1, 8, f);
    if (len > 0) fwrite(data, 1, len, f);
    uLong crc = crc32(0L, Z_NULL, 0);
    crc = crc32(crc, (const Bytef*)type, 4);
    if (len > 0) crc = crc32(crc, data, len);
    uint8_t crc_buf[4];
    write_be32(crc_buf, (uint32_t)crc);
    fwrite(crc_buf, 1, 4, f);
}

static int save_rgba_png(const char* path, const uint8_t* rgba, int w, int h) {
    size_t raw_sz = (size_t)h * (1 + (size_t)w * 4);
    uint8_t* raw = (uint8_t*)malloc(raw_sz);
    if (!raw) return -1;
    for (int y = 0; y < h; ++y) {
        raw[(size_t)y * (1 + (size_t)w * 4)] = 0;
        memcpy(raw + (size_t)y * (1 + (size_t)w * 4) + 1, rgba + (size_t)y * (size_t)w * 4, (size_t)w * 4);
    }
    uLongf comp_sz = compressBound((uLong)raw_sz);
    uint8_t* comp = (uint8_t*)malloc((size_t)comp_sz);
    if (!comp) { free(raw); return -1; }
    if (compress2(comp, &comp_sz, raw, (uLong)raw_sz, 6) != Z_OK) {
        free(comp); free(raw); return -1;
    }
    free(raw);
    FILE* f = fopen(path, "wb");
    if (!f) { free(comp); return -1; }
    static const uint8_t sig[8] = {137, 80, 78, 71, 13, 10, 26, 10};
    fwrite(sig, 1, 8, f);
    uint8_t ihdr[13];
    write_be32(ihdr, (uint32_t)w);
    write_be32(ihdr + 4, (uint32_t)h);
    ihdr[8] = 8; ihdr[9] = 6; ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
    write_png_chunk(f, "IHDR", ihdr, 13);
    write_png_chunk(f, "IDAT", comp, (uint32_t)comp_sz);
    write_png_chunk(f, "IEND", NULL, 0);
    fclose(f);
    free(comp);
    return 0;
}
#endif

static bool create_ui_window(PulseUIState* state, bool headless, bool force_software) {
    cui_app_desc desc;
    memset(&desc, 0, sizeof(desc));
    desc.title = "Pulse C - Pure C Clash Client";
    desc.width = 1220;
    desc.height = 780;
    desc.min_width = 780;
    desc.min_height = 540;
    desc.load_system_cjk = true;
    desc.follow_system_theme = (state->store.theme_mode == 0);
    desc.theme = (state->store.theme_mode == 2) ? CUI_THEME_DARK : CUI_THEME_LIGHT;
    desc.accent = (cui_accent)(state->store.accent_index < CUI_ACCENT_COUNT ? state->store.accent_index : CUI_ACCENT_BLUE);
    if (!headless && state->tray_has_placement) {
        desc.placement = &state->tray_saved_placement;
    }
    if (headless) {
        desc.hidden = true;
        desc.continuous = true;
    }
    if (force_software) {
        desc.renderer = CUI_RENDERER_SOFTWARE;
    }

    state->app = cui_app_create(&desc);
    if (!state->app) return false;
    state->ui_minimized = 0;

    if (!headless) {
        if (state->tray) {
            clash_tray_set_window(state->tray, cui_app_native_window(state->app));
        }
        cui_app_set_intercept_close(state->app, state->tray != NULL && state->store.close_behavior == 0);
    }

    clash_engine_set_wake_callback(state->engine, wake_ui_callback, state);
    cui_app_set_live_frame(state->app, pulse_frame, state);
    sync_tray_status(state);
    return true;
}

static void destroy_ui_window_for_tray(PulseUIState* state) {
    if (!state) return;
    maybe_flush_delay_cache(state, true);
    if (state->app) {
        if (cui_app_placement(state->app, &state->tray_saved_placement)) {
            state->tray_has_placement = true;
        }
        clash_engine_set_wake_callback(state->engine, NULL, NULL);
        if (state->tray) {
            clash_tray_set_window(state->tray, NULL);
        }
        cui_app_destroy(state->app);
        state->app = NULL;
    }
    if (!state->show_yaml_modal && state->yaml_editor_buf) {
        free(state->yaml_editor_buf);
        state->yaml_editor_buf = NULL;
    }
    clash_trim_process_memory();
    sync_tray_status(state);
}

int main(int argc, char** argv) {
    const char* screenshot_dir = NULL;
    const char* tray_mem_report = NULL;
    const char* preload_config = NULL;
    const char* data_dir = NULL;
    bool dark_override = false;

    for (int i = 1; i < argc && argv; ++i) {
        if (strcmp(argv[i], "--screenshot-dir") == 0 && i + 1 < argc) {
            screenshot_dir = argv[++i];
        } else if (strcmp(argv[i], "--test-tray-memory") == 0 && i + 1 < argc) {
            tray_mem_report = argv[++i];
        } else if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
            preload_config = argv[++i];
        } else if (strcmp(argv[i], "--data-dir") == 0 && i + 1 < argc) {
            data_dir = argv[++i];
        } else if (strcmp(argv[i], "--dark") == 0) {
            dark_override = true;
        }
    }

    bool headless_mode = (screenshot_dir != NULL || tray_mem_report != NULL);
    if (!headless_mode && !clash_single_instance_acquire("PulseC")) {
        return 0;
    }

    PulseUIState* state = (PulseUIState*)calloc(1, sizeof(PulseUIState));
    if (!state) return 1;

    state->is_admin = clash_is_administrator();
    clash_store_init(&state->store, data_dir);
    clash_store_load(&state->store);
#if defined(__ANDROID__)
    /* On Android, VpnService is explicitly toggled by the user after UI is live (never block cold launch). */
    state->store.tun.enable = false;
#endif
    if (dark_override) state->store.theme_mode = 2;
    sync_settings_buffers(state);
    state->net_iface_count = clash_list_network_interfaces(state->net_ifaces, CLASH_MAX_NET_INTERFACES);

    state->engine = clash_engine_create();
    if (!state->engine) {
        clash_store_free(&state->store);
        free(state);
        return 1;
    }
    clash_engine_set_data_dir(state->engine, state->store.data_dir);

    if (preload_config && preload_config[0]) {
        char err[256] = {0};
        clash_store_import_file(&state->store, preload_config, NULL, err, sizeof(err));
    }
    load_active_profile_into_engine(state);

    /* Automated zero-render tray sleep / recreate memory verification */
    if (tray_mem_report) {
        uint64_t mem_before_ui = clash_get_process_memory_bytes();
        bool ok1 = create_ui_window(state, true, false);
        if (ok1) {
            for (int f = 0; f < 16; ++f) {
                if (!cui_app_frame(state->app)) break;
                pulse_frame(cui_app_ui(state->app), state);
            }
        }
        uint64_t mem_ui_open_1 = clash_get_process_memory_bytes();
        destroy_ui_window_for_tray(state);
        uint64_t mem_tray_sleep_1 = clash_get_process_memory_bytes();

        bool ok2 = create_ui_window(state, true, false);
        if (ok2) {
            for (int f = 0; f < 16; ++f) {
                if (!cui_app_frame(state->app)) break;
                pulse_frame(cui_app_ui(state->app), state);
            }
        }
        uint64_t mem_ui_restored = clash_get_process_memory_bytes();
        destroy_ui_window_for_tray(state);
        uint64_t mem_tray_sleep_2 = clash_get_process_memory_bytes();

        FILE* rf = (strcmp(tray_mem_report, "-") == 0) ? stdout : fopen(tray_mem_report, "w");
        if (rf) {
            fprintf(rf, "create1=%d create2=%d\n", ok1 ? 1 : 0, ok2 ? 1 : 0);
            fprintf(rf, "mem_before_ui_bytes=%llu (%.2f MB)\n", (unsigned long long)mem_before_ui, (double)mem_before_ui / (1024.0 * 1024.0));
            fprintf(rf, "mem_ui_open_1_bytes=%llu (%.2f MB)\n", (unsigned long long)mem_ui_open_1, (double)mem_ui_open_1 / (1024.0 * 1024.0));
            fprintf(rf, "mem_tray_sleep_1_bytes=%llu (%.2f MB)\n", (unsigned long long)mem_tray_sleep_1, (double)mem_tray_sleep_1 / (1024.0 * 1024.0));
            fprintf(rf, "mem_ui_restored_bytes=%llu (%.2f MB)\n", (unsigned long long)mem_ui_restored, (double)mem_ui_restored / (1024.0 * 1024.0));
            fprintf(rf, "mem_tray_sleep_2_bytes=%llu (%.2f MB)\n", (unsigned long long)mem_tray_sleep_2, (double)mem_tray_sleep_2 / (1024.0 * 1024.0));
            if (rf != stdout) fclose(rf);
        }

        clash_engine_stop(state->engine);
        clash_engine_destroy(state->engine);
        clash_store_free(&state->store);
        free(state->yaml_editor_buf);
        free(state);
        return (ok1 && ok2) ? 0 : 1;
    }

    /* Start in-process core automatically if configured (ZERO controller port bound!) */
    if (!screenshot_dir && state->store.auto_start_core && state->store.profile_count > 0) {
        char err[256] = {0};
        if (clash_engine_start(state->engine, err, sizeof(err)) == 0 && state->store.system_proxy) {
            clash_sysproxy_set(true, "127.0.0.1", state->store.mixed_port);
        }
    }

#if defined(PULSE_HAVE_ZLIB)
    if (screenshot_dir) {
        if (!create_ui_window(state, true, true)) {
            clash_engine_destroy(state->engine);
            clash_store_free(&state->store);
            free(state);
            return 1;
        }
        static const char* page_names[PAGE_COUNT] = {
            "dashboard", "proxies", "profiles", "rules", "connections", "logs", "tun", "settings"
        };
        clash_engine_log(state->engine, CLASH_LOG_INFO, "clash", "In-process Pure-C Clash core initialized (no controller port needed)");
        clash_engine_log(state->engine, CLASH_LOG_INFO, "clash", "[TCP] 127.0.0.1:51420 (chrome.exe) --> www.google.com:443 match DomainKeyword(google) using Bitz Net");
        clash_engine_log(state->engine, CLASH_LOG_INFO, "tun", "Pure-C TUN stack ready (Wintun & TAP-Windows6 drivers bundled)");

        int w = 1220, h = 780;
        uint8_t* rgba = (uint8_t*)malloc((size_t)w * (size_t)h * 4);
        if (rgba) {
            for (int p = 0; p < PAGE_COUNT; ++p) {
                state->page = (PulsePage)p;
                for (int f = 0; f < 24; ++f) {
                    if (!cui_app_frame(state->app)) break;
                    pulse_frame(cui_app_ui(state->app), state);
                }
                if (cui_app_screenshot(state->app, rgba, w, h)) {
                    char out_path[CONFIG_PATH_LEN];
                    snprintf(out_path, sizeof(out_path), "%s/pulse_cui_%s.png", screenshot_dir, page_names[p]);
                    save_rgba_png(out_path, rgba, w, h);
                }
            }
            free(rgba);
        }
        clash_engine_set_wake_callback(state->engine, NULL, NULL);
        clash_engine_stop(state->engine);
        cui_app_destroy(state->app);
        clash_engine_destroy(state->engine);
        clash_store_free(&state->store);
        free(state->yaml_editor_buf);
        free(state);
        return 0;
    }
#endif

    /* Create persistent system tray icon once for the entire process lifetime */
    state->tray = clash_tray_create(NULL, "Pulse C - Pure C Clash");
    sync_tray_status(state);

    /*
     * Outer lifecycle loop:
     *   - While window is visible: normal event-driven CUI frame loop.
     *   - When hidden to tray: completely destroy cui_app (freeing CJK font ~20 MB,
     *     OpenGL/GDI framebuffer, glyph atlas & UI arenas), trim working set, and
     *     block in Win32 GetMessageW (0% CPU, 0 frames rendered) while the pure-C
     *     Clash proxy core & TUN keep running seamlessly!
     *   - Clicking tray icon recreates cui_app at its saved window placement in ~15 ms.
     */
    bool restoring_from_tray = false;
    while (!state->quit_app_requested) {
        if (!create_ui_window(state, false, false)) {
            break;
        }
        if (restoring_from_tray && state->tray) {
            clash_tray_show_window(state->tray);
            restoring_from_tray = false;
        }

        while (cui_app_frame(state->app)) {
            pulse_frame(cui_app_ui(state->app), state);
        }

        if (state->hide_to_tray_requested && !state->quit_app_requested && state->tray) {
            state->hide_to_tray_requested = false;
            destroy_ui_window_for_tray(state);
            clash_engine_log(state->engine, CLASH_LOG_INFO, "ui",
                             "Minimized to system tray: UI destroyed (0 rendering, memory trimmed)");

            bool restore_ui = false;
            while (!state->quit_app_requested && !restore_ui) {
                ClashTrayEvent tev = clash_tray_wait_event(state->tray);
                if (tev == CLASH_TRAY_EVENT_SHOW) {
                    restore_ui = true;
                    restoring_from_tray = true;
                } else if (tev == CLASH_TRAY_EVENT_TOGGLE_CORE) {
                    toggle_core(state);
                    clash_trim_process_memory();
                } else if (tev == CLASH_TRAY_EVENT_TOGGLE_SYSPROXY) {
                    state->store.system_proxy = !state->store.system_proxy;
                    if (clash_engine_is_running(state->engine)) {
                        clash_sysproxy_set(state->store.system_proxy, "127.0.0.1", state->store.mixed_port);
                    }
                    clash_store_save(&state->store);
                    sync_tray_status(state);
                } else if (tev == CLASH_TRAY_EVENT_TOGGLE_TUN) {
                    state->store.tun.enable = !state->store.tun.enable;
                    char terr[256] = {0};
                    if (clash_engine_set_tun_config(state->engine, &state->store.tun, terr, sizeof(terr)) != 0) {
                        state->store.tun.enable = false;
                    }
                    clash_store_save(&state->store);
                    sync_tray_status(state);
                } else if (tev == CLASH_TRAY_EVENT_QUIT) {
                    state->quit_app_requested = true;
                }
            }
        } else {
            state->quit_app_requested = true;
        }
    }

    maybe_flush_delay_cache(state, true);
    if (state->store.system_proxy && clash_engine_is_running(state->engine)) {
        clash_sysproxy_set(false, "127.0.0.1", state->store.mixed_port);
    }
    clash_engine_set_wake_callback(state->engine, NULL, NULL);
    clash_engine_stop(state->engine);
    clash_tray_destroy(state->tray);
    if (state->app) {
        cui_app_destroy(state->app);
        state->app = NULL;
    }
    clash_engine_destroy(state->engine);
    clash_store_free(&state->store);
    clash_sub_download_free(&state->async_job.sub_dl);
    free(state->yaml_editor_buf);
    if (!state->async_job.active) {
        free(state);
    }
    clash_single_instance_release();
    return 0;
}

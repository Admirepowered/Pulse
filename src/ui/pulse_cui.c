/*
 * Pulse C - Cross-platform Clash proxy desktop client written in pure C99/C11 with CUI.
 * Zero browser, zero WebView, native Win32 / Cocoa / X11 + embedded C Clash engine.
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

typedef enum {
    PAGE_DASHBOARD = 0,
    PAGE_PROXIES,
    PAGE_PROFILES,
    PAGE_RULES,
    PAGE_CONNECTIONS,
    PAGE_LOGS,
    PAGE_SETTINGS,
    PAGE_COUNT
} PulsePage;

typedef struct {
    cui_app* app;
    ClashEngine* engine;
    ClashAppStore store;

    PulsePage page;
    bool drawer_open;

    /* Proxy page state */
    int selected_group_idx;
    char proxy_search[128];

    /* Profile page state */
    char sub_url_input[512];
    char sub_name_input[128];
    bool sub_use_proxy;

    /* Rules page state */
    char rule_search[128];
    char rule_test_host[256];
    char rule_test_result[512];

    /* Connections page state */
    char conn_search[128];

    /* Logs page state */
    int log_level_filter; /* 0=All, 1=Info, 2=Warn, 3=Error, 4=Debug */
    char log_search[128];
    bool log_paused;
    ClashLogEntry frozen_logs[500];
    int frozen_log_count;
    ClashLogEntry live_logs[500];
    ClashConnection live_conns[256];

    /* Settings draft buffers */
    char port_buf[16];
    char ctrl_buf[128];
    char secret_buf[128];
    char mmdb_buf[CONFIG_PATH_LEN];

    /* Transient status message */
    char status_msg[256];
    cui_tone status_tone;
    int64_t status_expire_ms;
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

static void set_status(PulseUIState* s, cui_tone tone, const char* msg) {
    snprintf(s->status_msg, sizeof(s->status_msg), "%s", msg ? msg : "");
    s->status_tone = tone;
    s->status_expire_ms = now_ms_ui() + 4500;
}

static void sync_settings_buffers(PulseUIState* s) {
    snprintf(s->port_buf, sizeof(s->port_buf), "%d", s->store.mixed_port);
    snprintf(s->ctrl_buf, sizeof(s->ctrl_buf), "%s", s->store.external_controller);
    snprintf(s->secret_buf, sizeof(s->secret_buf), "%s", s->store.secret);
    snprintf(s->mmdb_buf, sizeof(s->mmdb_buf), "%s", s->store.mmdb_path);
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
    if (acc < 0 || acc >= CUI_ACCENT_COUNT) acc = CUI_ACCENT_GREEN;
    cui_set_accent(ui, (cui_accent)acc);
}

static void apply_store_to_engine(PulseUIState* s) {
    clash_engine_set_mixed_port(s->engine, s->store.mixed_port);
    clash_engine_set_allow_lan(s->engine, s->store.allow_lan);
    clash_engine_set_mode(s->engine, s->store.mode);
    clash_engine_set_log_level(s->engine, s->store.log_level);
    clash_engine_set_controller(s->engine, s->store.external_controller, s->store.secret);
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
    apply_store_to_engine(s);
    return true;
}

static void toggle_core(PulseUIState* s) {
    if (clash_engine_is_running(s->engine)) {
        if (s->store.system_proxy) {
            clash_sysproxy_set(false, "127.0.0.1", s->store.mixed_port);
        }
        clash_engine_stop(s->engine);
        set_status(s, CUI_TONE_NEUTRAL, "核心已停止");
    } else {
        if (!load_active_profile_into_engine(s)) {
            if (s->store.profile_count == 0) {
                set_status(s, CUI_TONE_WARNING, "请先在「配置」页导入一个 Clash YAML 订阅或配置文件");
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
        set_status(s, CUI_TONE_SUCCESS, "Clash C 核心已启动");
    }
}

static void wake_ui_callback(void* user) {
    PulseUIState* s = (PulseUIState*)user;
    if (s && s->app) {
        cui_app_wake(s->app);
    }
}

/* --- Sidebar --- */

static void draw_sidebar(cui_ctx* ui, PulseUIState* s) {
    bool running = clash_engine_is_running(s->engine);
    const ClashProfileItem* active = clash_store_active_profile(&s->store);

    cui_column(ui, .width = CUI_PX(224), .height = CUI_FILL, .bg = CUI_COLOR_SURFACE_MUTED, .pad = 14, .gap = 4) {
        /* Brand Header */
        cui_row(ui, .gap = 10, .pad_x = 6, .pad_top = 4, .pad_bottom = 14, .align = CUI_ALIGN_CENTER) {
            cui_box(ui, .width = CUI_PX(32), .height = CUI_PX(32), .radius = 9,
                    .bg = running ? CUI_COLOR_SUCCESS : CUI_COLOR_ACCENT,
                    .dir = CUI_STACK, .align = CUI_ALIGN_CENTER, .justify = CUI_JUSTIFY_CENTER) {
                cui_text(ui, "P", .font = CUI_FONT_DISPLAY, .size = 16, .color = CUI_COLOR_BACKGROUND);
            }
            cui_column(ui, .gap = 1, .width = CUI_FILL) {
                cui_text(ui, "Pulse C", .font = CUI_FONT_MEDIUM, .size = 15, .nowrap = true);
                cui_text(ui, running ? "Clash Core 运行中" : "已停止", .size = 11,
                         .color = running ? CUI_COLOR_SUCCESS : CUI_COLOR_TEXT_SECONDARY, .nowrap = true);
            }
        }

        static const char* labels[PAGE_COUNT] = {
            "仪表盘", "代理", "配置", "规则", "连接", "日志", "设置"
        };
        static const char* icons[PAGE_COUNT] = {
            CUI_ICON_LAYOUT_DASHBOARD,
            CUI_ICON_GLOBE,
            CUI_ICON_FILE_TEXT,
            CUI_ICON_LIST_CHECKS,
            CUI_ICON_ACTIVITY,
            CUI_ICON_TERMINAL,
            CUI_ICON_SETTINGS
        };

        for (int i = 0; i < PAGE_COUNT; ++i) {
            if (cui_nav_item(ui, labels[i], .icon = icons[i], .selected = (int)s->page == i)) {
                s->page = (PulsePage)i;
                s->drawer_open = false;
            }
        }

        cui_spacer(ui);

        /* Bottom status card */
        cui_card(ui, .pad = 12, .gap = 8) {
            cui_row(ui, .align = CUI_ALIGN_CENTER, .gap = 6, .width = CUI_FILL) {
                cui_text(ui, "当前配置", .size = 11, .color = CUI_COLOR_TEXT_SECONDARY);
                cui_spacer(ui);
                cui_badge(ui, clash_mode_name(s->store.mode), .tone = CUI_TONE_ACCENT);
            }
            cui_text(ui, active ? active->name : "未导入配置", .font = CUI_FONT_MEDIUM, .size = 13, .nowrap = true);
            cui_textf(ui, "Mixed :%d  |  API %s", s->store.mixed_port, s->store.external_controller);
        }
    }
}

/* --- Top Header Bar --- */

static void draw_topbar(cui_ctx* ui, PulseUIState* s) {
    bool running = clash_engine_is_running(s->engine);
    bool narrow = cui_viewport_size(ui).x < 780;

    static const char* page_titles[PAGE_COUNT] = {
        "仪表盘", "代理节点", "订阅与配置", "分流规则", "活动连接", "实时日志", "偏好设置"
    };

    cui_row(ui, .width = CUI_FILL, .pad_x = 24, .pad_y = 14, .gap = 12, .align = CUI_ALIGN_CENTER) {
        if (narrow && cui_icon_button(ui, CUI_ICON_LIST, .tooltip = "菜单")) {
            s->drawer_open = !s->drawer_open;
        }
        cui_heading(ui, page_titles[s->page], 3);
        cui_badge(ui, running ? "运行中" : "已停止",
                  .tone = running ? CUI_TONE_SUCCESS : CUI_TONE_NEUTRAL, .dot = true);
        cui_spacer(ui);

        /* Quick Mode Switcher */
        static const char* mode_items[3] = { "规则", "全局", "直连" };
        int mode_idx = (int)s->store.mode;
        if (cui_segmented(ui, "top_mode", mode_items, 3, &mode_idx, .size = CUI_SIZE_SM)) {
            s->store.mode = (ClashMode)mode_idx;
            clash_engine_set_mode(s->engine, s->store.mode);
            clash_store_save(&s->store);
        }

        /* Start / Stop Button */
        if (running) {
            if (cui_button(ui, "停止核心", .icon = CUI_ICON_SQUARE, .variant = CUI_BUTTON_DANGER, .size = CUI_SIZE_SM)) {
                toggle_core(s);
            }
        } else {
            if (cui_button(ui, "启动核心", .icon = CUI_ICON_PLAY, .variant = CUI_BUTTON_PRIMARY, .size = CUI_SIZE_SM)) {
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
    }
    cui_separator(ui);
}

/* --- Page 0: Dashboard --- */

static void draw_dashboard(cui_ctx* ui, PulseUIState* s) {
    ClashTrafficStats stats;
    float up_hist[CLASH_TRAFFIC_HISTORY_LEN] = {0};
    float dn_hist[CLASH_TRAFFIC_HISTORY_LEN] = {0};
    int hist_n = 0;
    clash_engine_get_traffic(s->engine, &stats, up_hist, dn_hist, CLASH_TRAFFIC_HISTORY_LEN, &hist_n);

    ClashConnection conns[64];
    int active_conns = clash_engine_get_connections(s->engine, conns, 64);

    ClashConfig* cfg = clash_engine_lock_config(s->engine);
    int proxy_count = cfg ? cfg->proxy_count : 0;
    int group_count = cfg ? cfg->group_count : 0;
    int rule_count = cfg ? cfg->rule_count : 0;
    bool has_mmdb = cfg && cfg->mmdb_handle != NULL;
    clash_engine_unlock_config(s->engine);

    char up_s[48], dn_s[48], tot_up[48], tot_dn[48];
    format_speed(stats.up_bps, up_s, sizeof(up_s));
    format_speed(stats.down_bps, dn_s, sizeof(dn_s));
    format_bytes(stats.up_total, tot_up, sizeof(tot_up));
    format_bytes(stats.down_total, tot_dn, sizeof(tot_dn));

    /* KPI Strip */
    cui_card(ui, .dir = CUI_ROW, .width = CUI_FILL, .pad = 16, .gap = 16, .wrap = true) {
        cui_column(ui, .width = CUI_GROW(1), .min_width = 150, .gap = 4) {
            cui_text(ui, "下载速率", .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
            cui_text(ui, dn_s, .font = CUI_FONT_DISPLAY, .size = 22, .tabular = true);
            cui_textf(ui, "累计 %s", tot_dn);
        }
        cui_separator(ui);
        cui_column(ui, .width = CUI_GROW(1), .min_width = 150, .gap = 4) {
            cui_text(ui, "上传速率", .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
            cui_text(ui, up_s, .font = CUI_FONT_DISPLAY, .size = 22, .tabular = true);
            cui_textf(ui, "累计 %s", tot_up);
        }
        cui_separator(ui);
        cui_column(ui, .width = CUI_GROW(1), .min_width = 140, .gap = 4) {
            cui_text(ui, "活动连接", .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
            char cn[32];
            snprintf(cn, sizeof(cn), "%d", active_conns);
            cui_text(ui, cn, .font = CUI_FONT_DISPLAY, .size = 22, .tabular = true);
            cui_text(ui, clash_engine_is_running(s->engine) ? "实时转发中" : "等待启动",
                     .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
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

    /* Quick Controls + Traffic Chart */
    cui_row(ui, .width = CUI_FILL, .gap = 16, .align = CUI_ALIGN_STRETCH, .wrap = true) {
        cui_card(ui, .width = CUI_GROW(2), .min_width = 360, .pad = 16, .gap = 12) {
            cui_row(ui, .width = CUI_FILL, .align = CUI_ALIGN_CENTER) {
                cui_column(ui, .gap = 2, .width = CUI_FILL) {
                    cui_label(ui, "实时流量趋势 (KB/s)");
                    cui_text(ui, "最近 60 秒上传 / 下载吞吐", .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
                }
                cui_badge(ui, "Pure C Core", .tone = CUI_TONE_ACCENT);
            }
            static float zero_buf[8] = {0};
            cui_series series[2] = {
                { "下载", hist_n >= 2 ? dn_hist : zero_buf, hist_n >= 2 ? hist_n : 8, {0} },
                { "上传", hist_n >= 2 ? up_hist : zero_buf, hist_n >= 2 ? hist_n : 8, {0} }
            };
            cui_line_chart(ui, "dash_traffic", series, 2, .area = true, .smooth = true,
                           .height = 190, .format = "%.1f KB/s");
        }

        cui_card(ui, .width = CUI_GROW(1), .min_width = 250, .pad = 16, .gap = 12) {
            cui_label(ui, "快捷开关");
            bool sys_proxy = s->store.system_proxy;
            if (cui_switch(ui, "系统代理 (HTTP/SOCKS)", &sys_proxy)) {
                s->store.system_proxy = sys_proxy;
                if (clash_engine_is_running(s->engine)) {
                    clash_sysproxy_set(sys_proxy, "127.0.0.1", s->store.mixed_port);
                }
                clash_store_save(&s->store);
                set_status(s, CUI_TONE_SUCCESS, sys_proxy ? "已开启系统代理" : "已关闭系统代理");
            }
            bool lan = s->store.allow_lan;
            if (cui_switch(ui, "允许局域网连接", &lan)) {
                s->store.allow_lan = lan;
                clash_engine_set_allow_lan(s->engine, lan);
                clash_store_save(&s->store);
            }
            cui_separator(ui);
            cui_text(ui, "代理监听地址", .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
            char addr_line[128];
            snprintf(addr_line, sizeof(addr_line), "http://127.0.0.1:%d", s->store.mixed_port);
            cui_row(ui, .gap = 8, .align = CUI_ALIGN_CENTER, .width = CUI_FILL) {
                cui_text(ui, addr_line, .font = CUI_FONT_MONO, .size = 12, .nowrap = true);
                cui_spacer(ui);
                if (cui_button(ui, "复制", .icon = CUI_ICON_COPY, .size = CUI_SIZE_SM, .variant = CUI_BUTTON_OUTLINE)) {
                    cui_set_clipboard_text(ui, addr_line);
                    set_status(s, CUI_TONE_SUCCESS, "已复制代理地址");
                }
            }
            cui_text(ui, "控制端 HTTP 日志流", .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
            char log_url[256];
            if (s->store.secret[0]) {
                snprintf(log_url, sizeof(log_url), "http://%s/logs/recent?stream=1&token=%s",
                         s->store.external_controller, s->store.secret);
            } else {
                snprintf(log_url, sizeof(log_url), "http://%s/logs/recent?stream=1", s->store.external_controller);
            }
            cui_row(ui, .gap = 8, .width = CUI_FILL) {
                if (cui_button(ui, "打开日志流", .icon = CUI_ICON_EXTERNAL_LINK, .size = CUI_SIZE_SM, .variant = CUI_BUTTON_OUTLINE)) {
                    cui_app_open_url(log_url);
                }
                if (cui_button(ui, "重载配置", .icon = CUI_ICON_REFRESH_CW, .size = CUI_SIZE_SM, .variant = CUI_BUTTON_OUTLINE)) {
                    if (load_active_profile_into_engine(s)) {
                        set_status(s, CUI_TONE_SUCCESS, "配置已热重载");
                    }
                }
            }
        }
    }

    /* Recent logs preview */
    cui_card(ui, .width = CUI_FILL, .pad = 16, .gap = 8) {
        cui_row(ui, .width = CUI_FILL, .align = CUI_ALIGN_CENTER) {
            cui_label(ui, "最新日志");
            cui_spacer(ui);
            if (cui_button(ui, "查看全部日志", .variant = CUI_BUTTON_GHOST, .size = CUI_SIZE_SM)) {
                s->page = PAGE_LOGS;
            }
        }
        ClashLogEntry recent[8];
        int rn = clash_engine_get_logs(s->engine, recent, 8);
        if (rn == 0) {
            cui_text(ui, "暂无日志。启动核心后这里会实时显示连接与路由日志。", .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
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

/* --- Page 1: Proxies --- */

static void draw_proxies(cui_ctx* ui, PulseUIState* s) {
    ClashConfig* cfg = clash_engine_lock_config(s->engine);
    if (!cfg || cfg->group_count == 0) {
        clash_engine_unlock_config(s->engine);
        cui_empty_state(ui, "尚未加载任何代理分组",
                        .description = "请前往「配置」页面导入 Clash YAML 订阅或本地文件。",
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
    snprintf(grp_url_copy, sizeof(grp_url_copy), "%s", grp->test_url);

    /* Toolbar for active group */
    bool trigger_group_test = false;
    cui_row(ui, .width = CUI_FILL, .gap = 10, .align = CUI_ALIGN_CENTER, .wrap = true) {
        cui_badge(ui, clash_group_type_name(grp->type), .tone = CUI_TONE_ACCENT);
        cui_textf(ui, "%d 个节点", grp->member_count);
        cui_spacer(ui);
        cui_box(ui, .width = CUI_PX(240)) {
            cui_search(ui, "proxy_search", s->proxy_search, sizeof(s->proxy_search), .placeholder = "搜索节点名称...");
        }
        if (cui_button(ui, "全部测速", .icon = CUI_ICON_ZAP, .size = CUI_SIZE_SM, .variant = CUI_BUTTON_SECONDARY)) {
            trigger_group_test = true;
        }
    }

    /* Copy visible node summaries before unlocking so clicking/testing never deadlocks */
    int cols = cui_viewport_size(ui).x >= 1120 ? 3 : (cui_viewport_size(ui).x >= 760 ? 2 : 1);
    char clicked_member[ENDPOINT_LABEL_LEN] = {0};
    char test_single_member[ENDPOINT_LABEL_LEN] = {0};

    cui_box(ui, .dir = CUI_GRID, .columns = cols, .width = CUI_FILL, .gap = 10) {
        for (int m = 0; m < grp->member_count; ++m) {
            const char* mname = grp->members[m];
            if (!str_contains_ci(mname, s->proxy_search)) continue;

            bool is_selected = (m == grp->selected_index);
            int pi = clash_config_find_proxy(cfg, mname);
            int gi_sub = clash_config_find_group(cfg, mname);
            const char* proto = "DIRECT";
            int delay_ms = 0;
            if (pi >= 0) {
                proto = clash_endpoint_type_name(cfg->proxies[pi].type);
                delay_ms = cfg->proxies[pi].delay_ms;
            } else if (gi_sub >= 0) {
                proto = clash_group_type_name(cfg->groups[gi_sub].type);
            } else if (strcmp(mname, "REJECT") == 0) {
                proto = "REJECT";
            }

            char card_id[300];
            snprintf(card_id, sizeof(card_id), "node_%d_%d", s->selected_group_idx, m);
            cui_push_id(ui, card_id);
            bool card_clicked = cui_card_begin(ui, &(cui_card_opts){
                .pad = 12, .gap = 8, .width = CUI_FILL, .hoverable = true, .selected = is_selected
            });
            cui_row(ui, .width = CUI_FILL, .align = CUI_ALIGN_CENTER, .gap = 6) {
                cui_text(ui, mname, .font = CUI_FONT_MEDIUM, .size = 13, .nowrap = true);
            }
            cui_row(ui, .width = CUI_FILL, .align = CUI_ALIGN_CENTER, .gap = 6) {
                cui_badge(ui, proto, .tone = is_selected ? CUI_TONE_ACCENT : CUI_TONE_NEUTRAL);
                cui_spacer(ui);
                if (delay_ms > 0) {
                    char dtxt[32];
                    snprintf(dtxt, sizeof(dtxt), "%d ms", delay_ms);
                    cui_tone dt = delay_ms < 250 ? CUI_TONE_SUCCESS
                                : (delay_ms < 700 ? CUI_TONE_WARNING : CUI_TONE_DANGER);
                    cui_badge(ui, dtxt, .tone = dt);
                } else if (delay_ms < 0) {
                    cui_badge(ui, "超时", .tone = CUI_TONE_DANGER);
                }
                if (pi >= 0) {
                    if (cui_icon_button(ui, CUI_ICON_ZAP, .size = CUI_SIZE_SM, .tooltip = "测试此节点延迟")) {
                        snprintf(test_single_member, sizeof(test_single_member), "%s", mname);
                    }
                }
            }
            cui_card_end(ui);
            cui_pop_id(ui);

            if (card_clicked && !test_single_member[0]) {
                snprintf(clicked_member, sizeof(clicked_member), "%s", mname);
            }
        }
    }

    clash_engine_unlock_config(s->engine);

    if (trigger_group_test) {
        clash_engine_test_group_async(s->engine, grp_name_copy, grp_url_copy, 4500);
        set_status(s, CUI_TONE_ACCENT, "正在后台并发测速...");
    }
    if (clicked_member[0]) {
        clash_engine_select_proxy(s->engine, grp_name_copy, clicked_member);
    }
    if (test_single_member[0]) {
        int ms = clash_engine_test_proxy_delay(s->engine, test_single_member, grp_url_copy, 4500);
        char msg[256];
        if (ms > 0) {
            snprintf(msg, sizeof(msg), "%s 延迟: %d ms", test_single_member, ms);
            set_status(s, CUI_TONE_SUCCESS, msg);
        } else {
            snprintf(msg, sizeof(msg), "%s 测速超时", test_single_member);
            set_status(s, CUI_TONE_WARNING, msg);
        }
    }
}

/* --- Page 2: Profiles --- */

static void draw_profiles(cui_ctx* ui, PulseUIState* s) {
    /* Import Subscription Card */
    cui_card(ui, .width = CUI_FILL, .pad = 16, .gap = 12) {
        cui_label(ui, "导入 Clash 订阅或本地 YAML");
        cui_row(ui, .width = CUI_FILL, .gap = 10, .wrap = true, .align = CUI_ALIGN_CENTER) {
            cui_box(ui, .width = CUI_GROW(3), .min_width = 260) {
                cui_input(ui, "sub_url", s->sub_url_input, sizeof(s->sub_url_input),
                          .placeholder = "https://example.com/clash/subscribe...");
            }
            cui_box(ui, .width = CUI_GROW(1), .min_width = 140) {
                cui_input(ui, "sub_name", s->sub_name_input, sizeof(s->sub_name_input),
                          .placeholder = "配置名称 (可选)");
            }
            if (cui_button(ui, "下载订阅", .icon = CUI_ICON_DOWNLOAD, .variant = CUI_BUTTON_PRIMARY)) {
                char err[256] = {0};
                if (clash_store_import_url(&s->store, s->sub_url_input, s->sub_name_input,
                                           s->sub_use_proxy, "127.0.0.1", s->store.mixed_port,
                                           err, sizeof(err)) == 0) {
                    s->sub_url_input[0] = '\0';
                    s->sub_name_input[0] = '\0';
                    load_active_profile_into_engine(s);
                    set_status(s, CUI_TONE_SUCCESS, "订阅导入成功并已设为当前配置");
                } else {
                    set_status(s, CUI_TONE_DANGER, err[0] ? err : "订阅下载失败");
                }
            }
            if (cui_button(ui, "导入本地 YAML", .icon = CUI_ICON_FOLDER_OPEN, .variant = CUI_BUTTON_OUTLINE)) {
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
        }
        cui_switch(ui, "通过当前本地代理下载订阅", &s->sub_use_proxy);
    }

    /* Profile List */
    if (s->store.profile_count == 0) {
        cui_empty_state(ui, "还没有配置文件",
                        .description = "在上方粘贴订阅链接，或点击「导入本地 YAML」加载已有配置。",
                        .icon = CUI_ICON_FILE_TEXT);
        return;
    }

    char delete_id[64] = {0};
    char activate_id[64] = {0};
    char update_id[64] = {0};

    cui_column(ui, .width = CUI_FILL, .gap = 10) {
        for (int i = 0; i < s->store.profile_count; ++i) {
            const ClashProfileItem* p = &s->store.profiles[i];
            bool is_active = strcmp(s->store.active_profile_id, p->id) == 0;

            cui_push_id(ui, p->id);
            cui_card(ui, .width = CUI_FILL, .pad = 14, .gap = 8, .selected = is_active) {
                cui_row(ui, .width = CUI_FILL, .align = CUI_ALIGN_CENTER, .gap = 10, .wrap = true) {
                    cui_column(ui, .width = CUI_FILL, .min_width = 220, .gap = 2) {
                        cui_row(ui, .gap = 8, .align = CUI_ALIGN_CENTER) {
                            cui_text(ui, p->name, .font = CUI_FONT_MEDIUM, .size = 15);
                            if (is_active) cui_badge(ui, "使用中", .tone = CUI_TONE_SUCCESS, .dot = true);
                        }
                        cui_text(ui, p->url[0] ? p->url : p->file_path,
                                 .size = 11, .color = CUI_COLOR_TEXT_SECONDARY, .width = CUI_FILL, .nowrap = true);
                    }
                    if (!is_active) {
                        if (cui_button(ui, "切换使用", .size = CUI_SIZE_SM, .variant = CUI_BUTTON_PRIMARY)) {
                            snprintf(activate_id, sizeof(activate_id), "%s", p->id);
                        }
                    }
                    if (p->url[0]) {
                        if (cui_button(ui, "更新订阅", .icon = CUI_ICON_REFRESH_CW, .size = CUI_SIZE_SM, .variant = CUI_BUTTON_OUTLINE)) {
                            snprintf(update_id, sizeof(update_id), "%s", p->id);
                        }
                    }
                    if (cui_icon_button(ui, CUI_ICON_TRASH_2, .size = CUI_SIZE_SM, .tooltip = "删除配置")) {
                        snprintf(delete_id, sizeof(delete_id), "%s", p->id);
                    }
                }

                if (p->sub_total > 0) {
                    uint64_t used = p->sub_upload + p->sub_download;
                    float ratio = (float)((double)used / (double)p->sub_total);
                    if (ratio > 1.0f) ratio = 1.0f;
                    char u_s[32], t_s[32];
                    format_bytes(used, u_s, sizeof(u_s));
                    format_bytes(p->sub_total, t_s, sizeof(t_s));
                    cui_progress(ui, ratio);
                    cui_textf(ui, "已用流量 %s / %s", u_s, t_s);
                }
            }
            cui_pop_id(ui);
        }
    }

    if (activate_id[0]) {
        snprintf(s->store.active_profile_id, sizeof(s->store.active_profile_id), "%s", activate_id);
        clash_store_save(&s->store);
        if (load_active_profile_into_engine(s)) {
            set_status(s, CUI_TONE_SUCCESS, "已切换并热重载配置");
        }
    }
    if (update_id[0]) {
        char err[256] = {0};
        if (clash_store_update_profile(&s->store, update_id, s->sub_use_proxy,
                                       "127.0.0.1", s->store.mixed_port, err, sizeof(err)) == 0) {
            if (strcmp(s->store.active_profile_id, update_id) == 0) {
                load_active_profile_into_engine(s);
            }
            set_status(s, CUI_TONE_SUCCESS, "订阅已更新");
        } else {
            set_status(s, CUI_TONE_DANGER, err[0] ? err : "订阅更新失败");
        }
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
                          .placeholder = "输入域名测试命中，例如 google.com / baidu.com");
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
        }
        if (s->rule_test_result[0]) {
            cui_text(ui, s->rule_test_result, .font = CUI_FONT_MONO, .size = 12, .color = CUI_COLOR_ACCENT);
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

/* --- Page 4: Connections --- */

static void draw_connections(cui_ctx* ui, PulseUIState* s) {
    ClashConnection* conns = s->live_conns;
    int n = clash_engine_get_connections(s->engine, conns, 256);

    cui_row(ui, .width = CUI_FILL, .align = CUI_ALIGN_CENTER, .gap = 10) {
        cui_textf(ui, "活动连接: %d", n);
        cui_spacer(ui);
        cui_box(ui, .width = CUI_PX(240)) {
            cui_search(ui, "conn_search", s->conn_search, sizeof(s->conn_search), .placeholder = "搜索目标 / 代理链...");
        }
        if (cui_button(ui, "断开全部", .icon = CUI_ICON_TRASH_2, .variant = CUI_BUTTON_DANGER, .size = CUI_SIZE_SM)) {
            clash_engine_close_all_connections(s->engine);
            set_status(s, CUI_TONE_NEUTRAL, "已请求断开所有活动连接");
        }
    }

    if (n == 0) {
        cui_empty_state(ui, "当前没有活动连接",
                        .description = "代理流量经过本地混合端口时，活动会话会实时显示在这里。",
                        .icon = CUI_ICON_ACTIVITY);
        return;
    }

    uint64_t close_id = 0;
    cui_card(ui, .width = CUI_FILL, .pad = 0) {
        cui_table_column cols[] = {
            { "目标地址", CUI_FILL, CUI_TEXT_LEFT, false },
            { "规则", CUI_PX(150), CUI_TEXT_LEFT, false },
            { "代理链", CUI_PX(200), CUI_TEXT_LEFT, false },
            { "上传 / 下载", CUI_PX(140), CUI_TEXT_RIGHT, false },
            { "操作", CUI_PX(70), CUI_TEXT_CENTER, false }
        };
        cui_table(ui, "conns_tbl", cols, 5, .height = CUI_PX(460), .striped = true, .plain = true) {
            for (int i = 0; i < n; ++i) {
                char dst[320];
                snprintf(dst, sizeof(dst), "%s:%u",
                         conns[i].host[0] ? conns[i].host : conns[i].dst_ip,
                         (unsigned)conns[i].dst_port);
                if (!str_contains_ci(dst, s->conn_search) && !str_contains_ci(conns[i].chain, s->conn_search)) {
                    continue;
                }
                char u_s[32], d_s[32], io_s[72];
                format_bytes(conns[i].upload_bytes, u_s, sizeof(u_s));
                format_bytes(conns[i].download_bytes, d_s, sizeof(d_s));
                snprintf(io_s, sizeof(io_s), "%s / %s", u_s, d_s);

                char cid_s[32];
                snprintf(cid_s, sizeof(cid_s), "conn_%llu", (unsigned long long)conns[i].id);
                cui_push_id(ui, cid_s);
                cui_table_row(ui, false);
                cui_table_cell_text(ui, dst);
                cui_table_cell_text(ui, conns[i].rule_type);
                cui_table_cell_text(ui, conns[i].chain);
                cui_table_cell_text(ui, io_s);
                cui_table_cell(ui);
                if (cui_icon_button(ui, CUI_ICON_TRASH_2, .size = CUI_SIZE_SM, .tooltip = "断开此连接")) {
                    close_id = conns[i].id;
                }
                cui_pop_id(ui);
            }
        }
    }
    if (close_id > 0) {
        clash_engine_close_connection(s->engine, close_id);
    }
}

/* --- Page 5: Real-time Streaming Logs --- */

static void draw_logs(cui_ctx* ui, PulseUIState* s) {
    /* Shared Controller HTTP Streaming Log Bar */
    char display_url[256];
    char open_url[384];
    snprintf(display_url, sizeof(display_url), "http://%s/logs/recent?stream=1", s->store.external_controller);
    if (s->store.secret[0]) {
        snprintf(open_url, sizeof(open_url), "http://%s/logs/recent?stream=1&token=%s",
                 s->store.external_controller, s->store.secret);
    } else {
        snprintf(open_url, sizeof(open_url), "%s", display_url);
    }

    cui_card(ui, .dir = CUI_ROW, .width = CUI_FILL, .pad_x = 14, .pad_y = 10, .gap = 10, .align = CUI_ALIGN_CENTER, .wrap = true) {
        cui_badge(ui, "HTTP 流式日志", .tone = CUI_TONE_SUCCESS, .dot = true);
        cui_text(ui, display_url, .font = CUI_FONT_MONO, .size = 12, .nowrap = true);
        cui_spacer(ui);
        if (cui_button(ui, "复制地址", .icon = CUI_ICON_COPY, .size = CUI_SIZE_SM, .variant = CUI_BUTTON_OUTLINE)) {
            cui_set_clipboard_text(ui, open_url);
            set_status(s, CUI_TONE_SUCCESS, "已复制流式日志地址");
        }
        if (cui_button(ui, "浏览器打开", .icon = CUI_ICON_EXTERNAL_LINK, .size = CUI_SIZE_SM, .variant = CUI_BUTTON_PRIMARY)) {
            cui_app_open_url(open_url);
        }
    }

    /* Filter & Stream Controls */
    static const char* lvl_items[5] = { "全部", "Info", "Warn", "Error", "Debug" };
    cui_row(ui, .width = CUI_FILL, .gap = 10, .align = CUI_ALIGN_CENTER, .wrap = true) {
        cui_segmented(ui, "log_lvl", lvl_items, 5, &s->log_level_filter, .size = CUI_SIZE_SM);
        cui_box(ui, .width = CUI_GROW(1), .min_width = 180) {
            cui_search(ui, "log_search", s->log_search, sizeof(s->log_search), .placeholder = "筛选域名 / 节点 / 关键字...");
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
                if (!str_contains_ci(e->message, s->log_search)) continue;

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
                cui_text(ui, "暂无匹配的日志记录", .size = 13, .color = CUI_COLOR_TEXT_SECONDARY);
            }
        }
    }
}

/* --- Page 6: Settings --- */

static void draw_settings(cui_ctx* ui, PulseUIState* s) {
    cui_card(ui, .width = CUI_FILL, .max_width = 760, .pad = 18, .gap = 14) {
        cui_label(ui, "核心网络设置");

        cui_row(ui, .width = CUI_FILL, .gap = 16, .wrap = true) {
            cui_column(ui, .width = CUI_GROW(1), .min_width = 200, .gap = 4) {
                cui_text(ui, "混合代理端口 (HTTP + SOCKS5)", .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
                cui_input(ui, "set_port", s->port_buf, sizeof(s->port_buf), .placeholder = "7890");
            }
            cui_column(ui, .width = CUI_GROW(1), .min_width = 220, .gap = 4) {
                cui_text(ui, "外部控制端地址 (REST API & 日志流)", .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
                cui_input(ui, "set_ctrl", s->ctrl_buf, sizeof(s->ctrl_buf), .placeholder = "127.0.0.1:9090");
            }
        }

        cui_row(ui, .width = CUI_FILL, .gap = 16, .wrap = true) {
            cui_column(ui, .width = CUI_GROW(1), .min_width = 220, .gap = 4) {
                cui_text(ui, "控制端 Secret (留空不鉴权)", .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
                cui_input(ui, "set_secret", s->secret_buf, sizeof(s->secret_buf), .placeholder = "可选鉴权密钥");
            }
            cui_column(ui, .width = CUI_GROW(1), .min_width = 220, .gap = 4) {
                cui_text(ui, "日志级别", .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
                static const char* ll_names[5] = { "debug", "info", "warning", "error", "silent" };
                int ll_idx = (int)s->store.log_level;
                if (cui_select(ui, "set_loglevel", ll_names, 5, &ll_idx)) {
                    s->store.log_level = (ClashLogLevel)ll_idx;
                }
            }
        }

        cui_column(ui, .width = CUI_FILL, .gap = 4) {
            cui_text(ui, "Country.mmdb GeoIP 数据库路径", .size = 12, .color = CUI_COLOR_TEXT_SECONDARY);
            cui_row(ui, .width = CUI_FILL, .gap = 8) {
                cui_box(ui, .width = CUI_FILL) {
                    cui_input(ui, "set_mmdb", s->mmdb_buf, sizeof(s->mmdb_buf), .placeholder = "Country.mmdb");
                }
                if (cui_button(ui, "浏览...", .icon = CUI_ICON_FOLDER_OPEN, .variant = CUI_BUTTON_OUTLINE)) {
                    char chosen[CONFIG_PATH_LEN] = {0};
                    if (cui_app_file_dialog(s->app, &(cui_file_dialog_opts){
                            .kind = CUI_FILE_OPEN, .title = "选择 Country.mmdb",
                            .filter_name = "MMDB", .filter = "mmdb"
                        }, chosen, sizeof(chosen))) {
                        snprintf(s->mmdb_buf, sizeof(s->mmdb_buf), "%s", chosen);
                    }
                }
            }
        }

        cui_row(ui, .width = CUI_FILL, .gap = 24, .wrap = true) {
            cui_switch(ui, "启动软件时自动启动核心", &s->store.auto_start_core);
            cui_switch(ui, "允许局域网连接", &s->store.allow_lan);
        }

        cui_separator(ui);
        cui_label(ui, "界面外观");
        cui_row(ui, .width = CUI_FILL, .gap = 16, .wrap = true, .align = CUI_ALIGN_CENTER) {
            static const char* theme_opts[3] = { "跟随系统", "浅色", "深色" };
            if (cui_segmented(ui, "set_theme", theme_opts, 3, &s->store.theme_mode, .size = CUI_SIZE_SM)) {
                apply_theme_from_store(ui, s);
            }
            static const char* accent_opts[4] = { "默认灰", "紫罗兰", "蔚蓝", "翠绿" };
            int acc = s->store.accent_index;
            if (acc > 3) acc = 3;
            if (cui_segmented(ui, "set_accent", accent_opts, 4, &acc, .size = CUI_SIZE_SM)) {
                s->store.accent_index = acc;
                apply_theme_from_store(ui, s);
            }
        }

        cui_row(ui, .width = CUI_FILL, .gap = 10) {
            if (cui_button(ui, "保存并应用设置", .icon = CUI_ICON_CHECK, .variant = CUI_BUTTON_PRIMARY)) {
                int p = atoi(s->port_buf);
                if (p > 0 && p <= 65535) s->store.mixed_port = p;
                snprintf(s->store.external_controller, sizeof(s->store.external_controller), "%s", s->ctrl_buf);
                snprintf(s->store.secret, sizeof(s->store.secret), "%s", s->secret_buf);
                snprintf(s->store.mmdb_path, sizeof(s->store.mmdb_path), "%s", s->mmdb_buf);
                clash_store_save(&s->store);
                apply_store_to_engine(s);
                if (clash_engine_is_running(s->engine)) {
                    clash_engine_stop(s->engine);
                    char err[256] = {0};
                    if (clash_engine_start(s->engine, err, sizeof(err)) != 0) {
                        set_status(s, CUI_TONE_DANGER, err[0] ? err : "重启核心失败");
                    } else {
                        set_status(s, CUI_TONE_SUCCESS, "设置已保存并重启核心生效");
                    }
                } else {
                    set_status(s, CUI_TONE_SUCCESS, "设置已保存");
                }
            }
        }
    }
}

/* --- Main Frame Callback --- */

static void pulse_frame(cui_ctx* ui, void* user) {
    PulseUIState* s = (PulseUIState*)user;
    bool narrow = cui_viewport_size(ui).x < 780;

    cui_row(ui, .width = CUI_FILL, .height = CUI_FILL, .bg = CUI_COLOR_BACKGROUND) {
        if (!narrow || s->drawer_open) {
            draw_sidebar(ui, s);
        }

        cui_column(ui, .width = CUI_FILL, .min_width = 0, .height = CUI_FILL) {
            draw_topbar(ui, s);

            cui_scroll(ui, .id = "main_content_scroll", .width = CUI_FILL, .height = CUI_FILL, .pad = 22, .gap = 16) {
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
                    case PAGE_SETTINGS:    draw_settings(ui, s); break;
                    default: break;
                }
            }
        }
    }
}

/* --- Optional minimal PNG screenshot writer for automated UI verification --- */

static void write_be32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFF);
    p[1] = (uint8_t)((v >> 16) & 0xFF);
    p[2] = (uint8_t)((v >> 8) & 0xFF);
    p[3] = (uint8_t)(v & 0xFF);
}

#if defined(PULSE_HAVE_ZLIB)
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
        raw[(size_t)y * (1 + (size_t)w * 4)] = 0; /* Filter None */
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
    ihdr[8] = 8; /* 8-bit */
    ihdr[9] = 6; /* RGBA */
    ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
    write_png_chunk(f, "IHDR", ihdr, 13);
    write_png_chunk(f, "IDAT", comp, (uint32_t)comp_sz);
    write_png_chunk(f, "IEND", NULL, 0);
    fclose(f);
    free(comp);
    return 0;
}
#endif

int main(int argc, char** argv) {
    const char* screenshot_dir = NULL;
    const char* preload_config = NULL;
    const char* data_dir = NULL;
    bool dark_override = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--screenshot-dir") == 0 && i + 1 < argc) {
            screenshot_dir = argv[++i];
        } else if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
            preload_config = argv[++i];
        } else if (strcmp(argv[i], "--data-dir") == 0 && i + 1 < argc) {
            data_dir = argv[++i];
        } else if (strcmp(argv[i], "--dark") == 0) {
            dark_override = true;
        }
    }

    PulseUIState* state = (PulseUIState*)calloc(1, sizeof(PulseUIState));
    if (!state) return 1;
    clash_store_init(&state->store, data_dir);
    clash_store_load(&state->store);
    if (dark_override) state->store.theme_mode = 2;
    sync_settings_buffers(state);

    state->engine = clash_engine_create();
    if (!state->engine) {
        clash_store_free(&state->store);
        free(state);
        return 1;
    }

    if (preload_config && preload_config[0]) {
        char err[256] = {0};
        clash_store_import_file(&state->store, preload_config, NULL, err, sizeof(err));
    }
    load_active_profile_into_engine(state);

    if (!screenshot_dir && state->store.auto_start_core && state->store.profile_count > 0) {
        char err[256] = {0};
        clash_engine_start(state->engine, err, sizeof(err));
    }

    cui_app_desc desc;
    memset(&desc, 0, sizeof(desc));
    desc.title = "Pulse C - Pure C Clash Client";
    desc.width = 1180;
    desc.height = 760;
    desc.min_width = 760;
    desc.min_height = 520;
    desc.load_system_cjk = true;
    desc.follow_system_theme = (state->store.theme_mode == 0);
    desc.theme = (state->store.theme_mode == 2) ? CUI_THEME_DARK : CUI_THEME_LIGHT;
    desc.accent = (cui_accent)(state->store.accent_index < CUI_ACCENT_COUNT ? state->store.accent_index : CUI_ACCENT_GREEN);
    if (screenshot_dir) {
        desc.hidden = true;
        desc.continuous = true;
        desc.renderer = CUI_RENDERER_SOFTWARE;
    }

    state->app = cui_app_create(&desc);
    if (!state->app) {
        clash_engine_destroy(state->engine);
        clash_store_free(&state->store);
        free(state);
        return 1;
    }

    clash_engine_set_wake_callback(state->engine, wake_ui_callback, state);
    cui_app_set_live_frame(state->app, pulse_frame, state);

#if defined(PULSE_HAVE_ZLIB)
    if (screenshot_dir) {
        static const char* page_names[PAGE_COUNT] = {
            "dashboard", "proxies", "profiles", "rules", "connections", "logs", "settings"
        };
        /* Populate sample logs for screenshot clarity */
        clash_engine_log(state->engine, CLASH_LOG_INFO, "clash", "RESTful API listening at http://127.0.0.1:9090");
        clash_engine_log(state->engine, CLASH_LOG_INFO, "clash", "[TCP] 127.0.0.1:51420 --> www.google.com:443 match DomainKeyword(google) using Bitz Net");
        clash_engine_log(state->engine, CLASH_LOG_WARNING, "clash", "Latency check completed for active group");

        int w = desc.width, h = desc.height;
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
        free(state);
        return 0;
    }
#endif

    while (cui_app_frame(state->app)) {
        pulse_frame(cui_app_ui(state->app), state);
    }

    if (state->store.system_proxy && clash_engine_is_running(state->engine)) {
        clash_sysproxy_set(false, "127.0.0.1", state->store.mixed_port);
    }
    clash_engine_set_wake_callback(state->engine, NULL, NULL);
    clash_engine_stop(state->engine);
    cui_app_destroy(state->app);
    clash_engine_destroy(state->engine);
    clash_store_free(&state->store);
    free(state);
    return 0;
}

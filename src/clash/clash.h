#ifndef PULSE_CLASH_H
#define PULSE_CLASH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "core/platform.h"
#include "core/pulse.h"
#include "core/mmdb.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CLASH_VERSION_STRING "Pulse-C-Clash 2.0.0"
#define CLASH_MAX_LOG_ENTRIES 2000
#define CLASH_TRAFFIC_HISTORY_LEN 60
#define CLASH_MAX_CONNECTIONS 512
#define CLASH_MAX_CLOSED_CONNECTIONS 200
#define CLASH_MAX_HOST_IPS 8
#define CLASH_MAX_CHAIN_DEPTH 16
#define CLASH_MAX_SUB_RULES 16
#define CLASH_MAX_NET_INTERFACES 32

typedef enum {
    CLASH_MODE_RULE = 0,
    CLASH_MODE_GLOBAL = 1,
    CLASH_MODE_DIRECT = 2
} ClashMode;

typedef enum {
    CLASH_LOG_DEBUG = 0,
    CLASH_LOG_INFO = 1,
    CLASH_LOG_WARNING = 2,
    CLASH_LOG_ERROR = 3,
    CLASH_LOG_SILENT = 4
} ClashLogLevel;

typedef enum {
    CLASH_GROUP_SELECT = 0,
    CLASH_GROUP_URL_TEST,
    CLASH_GROUP_FALLBACK,
    CLASH_GROUP_LOAD_BALANCE,
    CLASH_GROUP_RELAY
} ClashGroupType;

typedef enum {
    CLASH_RULE_DOMAIN = 0,
    CLASH_RULE_DOMAIN_SUFFIX,
    CLASH_RULE_DOMAIN_KEYWORD,
    CLASH_RULE_IP_CIDR,
    CLASH_RULE_IP_CIDR6,
    CLASH_RULE_SRC_IP_CIDR,
    CLASH_RULE_GEOIP,
    CLASH_RULE_DST_PORT,
    CLASH_RULE_SRC_PORT,
    CLASH_RULE_NETWORK,
    CLASH_RULE_PROCESS_NAME,
    CLASH_RULE_AND,
    CLASH_RULE_OR,
    CLASH_RULE_NOT,
    CLASH_RULE_MATCH
} ClashRuleType;

typedef struct {
    char pattern[256];
    uint8_t ips[CLASH_MAX_HOST_IPS][16];
    int ip_families[CLASH_MAX_HOST_IPS];
    int ip_count;
    char alias_domain[256];
} ClashHostEntry;

typedef struct {
    char name[ENDPOINT_LABEL_LEN];
    ClashGroupType type;
    char** members;
    int member_count;
    int member_cap;
    int selected_index;
    char test_url[256];
    int interval;
    int tolerance;
    uint32_t rr_cursor;
} ClashProxyGroup;

typedef struct ClashRule ClashRule;
struct ClashRule {
    ClashRuleType type;
    char payload[256];
    char target[ENDPOINT_LABEL_LEN];
    bool no_resolve;

    int ip_family;
    uint8_t ip_bytes[16];
    int prefix_len;
    uint16_t port_min;
    uint16_t port_max;
    int network_is_udp; /* 0 = tcp, 1 = udp */

    ClashRule** sub_rules;
    int sub_rule_count;
};

typedef struct {
    bool enable;
    char driver[32];             /* "wintun" or "tap" (on Windows), "tun" (POSIX) */
    char device[64];             /* default "Pulse" */
    int mtu;                     /* default 9000 */
    char inet4_address[32];      /* default "198.18.0.1/30" */
    bool auto_route;             /* default true */
    bool auto_detect_interface;  /* default true */
    char outbound_interface[128];/* empty = auto detect */
    char dns_hijack[256];        /* default "any:53" */
} ClashTunConfig;

typedef struct {
    char name[128];
    char display_name[128];
    char ipv4[32];
    uint32_t ipv4_be;
    uint32_t if_index;
    bool is_up;
} ClashNetInterface;

typedef struct {
    int mixed_port;
    int http_port;
    int socks_port;
    bool allow_lan;
    char bind_address[64];
    ClashMode mode;
    ClashLogLevel log_level;
    char external_controller[128];
    char secret[128];
    bool dns_enable;
    bool dns_use_hosts;
    char dns_listen[64];
    char dns_enhanced_mode[32];
    char dns_upstream[128];
    ClashTunConfig tun;

    EndpointConfig* proxies;
    int proxy_count;
    int proxy_cap;

    ClashProxyGroup* groups;
    int group_count;
    int group_cap;

    ClashRule** rules;
    int rule_count;
    int rule_cap;

    ClashHostEntry* hosts;
    int host_count;
    int host_cap;

    char mmdb_path[CONFIG_PATH_LEN];
    mmdb* mmdb_handle;
    char source_path[CONFIG_PATH_LEN];
} ClashConfig;

typedef struct {
    uint64_t id;
    bool active;
    char host[256];
    char dst_ip[64];
    uint16_t dst_port;
    char src_ip[64];
    uint16_t src_port;
    char network[8];       /* "tcp" / "udp" */
    char inbound_type[16]; /* "HTTP" / "SOCKS5" / "TUN" */
    char process_name[128];
    char rule_type[32];
    char rule_payload[256];
    char chain[512];
    uint64_t upload_bytes;
    uint64_t download_bytes;
    uint64_t last_up_bytes;
    uint64_t last_down_bytes;
    uint64_t up_bps;
    uint64_t down_bps;
    int64_t start_time_ms;
    int64_t closed_time_ms;
    SOCKET client_socket;
    SOCKET remote_socket;
} ClashConnection;

typedef struct {
    int64_t time_sec;
    ClashLogLevel level;
    char source[16]; /* "clash", "tun", "dns", "service" */
    char message[512];
} ClashLogEntry;

typedef struct {
    uint64_t up_bps;
    uint64_t down_bps;
    uint64_t up_total;
    uint64_t down_total;
    uint64_t memory_bytes;
} ClashTrafficStats;

typedef struct {
    char rule_type[32];
    char rule_payload[256];
    char target[ENDPOINT_LABEL_LEN];
    char chain[512];
    RouteAction action;
    int proxy_index; /* index in config->proxies, or -1 */
    int relay_indices[CLASH_MAX_CHAIN_DEPTH];
    int relay_count;
} ClashMatchResult;

typedef struct ClashEngine ClashEngine;
typedef struct ClashTunRuntime ClashTunRuntime;

typedef void (*ClashEventCallback)(void* user_data);

/* --- String / enum helpers --- */
const char* clash_mode_name(ClashMode mode);
ClashMode clash_mode_from_string(const char* s);
const char* clash_log_level_name(ClashLogLevel level);
ClashLogLevel clash_log_level_from_string(const char* s);
const char* clash_group_type_name(ClashGroupType type);
const char* clash_rule_type_name(ClashRuleType type);
const char* clash_endpoint_type_name(EndpointType type);
void clash_tun_config_defaults(ClashTunConfig* cfg);

/* --- Config lifecycle & YAML parser --- */
ClashConfig* clash_config_create(void);
void clash_config_destroy(ClashConfig* cfg);
int clash_config_load_yaml_string(ClashConfig* cfg, const char* yaml_text, char* err_buf, size_t err_size);
int clash_config_load_yaml_file(ClashConfig* cfg, const char* path, char* err_buf, size_t err_size);
int clash_config_open_mmdb(ClashConfig* cfg, const char* path);
int clash_config_find_proxy(const ClashConfig* cfg, const char* name);
int clash_config_find_group(const ClashConfig* cfg, const char* name);
int clash_config_add_proxy(ClashConfig* cfg, const EndpointConfig* ep);
bool clash_config_remove_proxy(ClashConfig* cfg, const char* name);
ClashProxyGroup* clash_config_add_group(ClashConfig* cfg, const char* name, ClashGroupType type);
int clash_group_add_member(ClashProxyGroup* group, const char* member);
int clash_group_add_member_unique(ClashProxyGroup* group, const char* member);
bool clash_group_remove_member(ClashProxyGroup* group, const char* member);
int clash_config_add_host(ClashConfig* cfg, const char* pattern, const char* value);
int clash_config_add_rule_line(ClashConfig* cfg, const char* line, char* err_buf, size_t err_size);
int clash_config_prepend_rule_line(ClashConfig* cfg, const char* line, char* err_buf, size_t err_size);
void clash_config_ensure_global_group(ClashConfig* cfg);

/* --- Hosts resolver --- */
bool clash_hosts_resolve(const ClashConfig* cfg, const char* host,
                         char* out_ip, size_t out_ip_size,
                         char* out_alias, size_t out_alias_size);

/* --- Rule parser & matcher --- */
ClashRule* clash_rule_parse_line(const char* line, char* err_buf, size_t err_size);
void clash_rule_destroy(ClashRule* rule);
bool clash_rule_match(const ClashConfig* cfg, const ClashRule* rule,
                      const char* host, const char* dst_ip, uint16_t dst_port,
                      const char* src_ip, uint16_t src_port, bool is_udp,
                      const char* process_name);
void clash_config_resolve_policy(ClashConfig* cfg, const char* policy_name, ClashMatchResult* out);
void clash_config_match(ClashConfig* cfg, const char* host, const char* dst_ip, uint16_t dst_port,
                        const char* src_ip, uint16_t src_port, bool is_udp,
                        const char* process_name, ClashMatchResult* out);

/* --- Runtime hooks (used by stream.c / protocol_helpers.c / socket_io.c) --- */
void clash_runtime_set_active_engine(ClashEngine* engine);
bool clash_runtime_resolve_host(const char* host, char* out, size_t out_size);
void clash_runtime_tls_set_conn(ClashConnection* conn);
ClashConnection* clash_runtime_tls_get_conn(void);
void clash_runtime_tls_set_dial_socket(SOCKET sock);
SOCKET clash_runtime_tls_take_dial_socket(void);
void clash_runtime_add_traffic(uint64_t up_delta, uint64_t down_delta);
void clash_runtime_set_outbound_interface(const char* iface_name, uint32_t ipv4_be, uint32_t if_index);
void clash_runtime_bind_outbound_socket(SOCKET sock, int family);

/* --- Built-in Pure-C DNS & Fake-IP engine (src/clash/dns.c) --- */
bool clash_dns_is_fakeip(uint32_t ipv4_be);
bool clash_dns_lookup_fakeip(ClashEngine* engine, uint32_t ipv4_be, char* host_out, size_t host_sz);
uint32_t clash_dns_alloc_fakeip(ClashEngine* engine, const char* host);
int clash_dns_handle_query(ClashEngine* engine, const uint8_t* req, size_t req_len,
                           uint8_t* resp, size_t resp_cap);

/* --- Pure-C TUN Stack & Virtual NIC Drivers (src/clash/tun_stack.c, tun_device_*.c) --- */
int clash_list_network_interfaces(ClashNetInterface* out, int max_count);
bool clash_detect_default_interface(const char* exclude_name, ClashNetInterface* out);
int clash_engine_set_tun_config(ClashEngine* engine, const ClashTunConfig* cfg, char* err_buf, size_t err_size);
void clash_engine_get_tun_config(ClashEngine* engine, ClashTunConfig* out);
bool clash_engine_is_tun_running(ClashEngine* engine);
void clash_engine_get_tun_status(ClashEngine* engine, char* status_out, size_t status_sz);
/* Entrypoint called by tun_stack.c for each accepted TUN TCP connection */
void clash_engine_handle_tun_tcp(ClashEngine* engine, SOCKET app_sock,
                                 const char* src_ip, uint16_t src_port,
                                 uint32_t dst_ipv4_be, uint16_t dst_port);

/* In-memory TUN stack API (used by tun_device_* and unit tests) */
typedef int (*ClashTunWritePacketFn)(const uint8_t* pkt, size_t len, void* user);
typedef struct ClashTunStack ClashTunStack;
ClashTunStack* clash_tun_stack_create(ClashEngine* engine, ClashTunWritePacketFn write_fn, void* write_user,
                                      uint32_t local_ip_be, int mtu, const char* dns_hijack);
void clash_tun_stack_destroy(ClashTunStack* stack);
void clash_tun_stack_input_packet(ClashTunStack* stack, const uint8_t* pkt, size_t len);
void clash_tun_stack_tick(ClashTunStack* stack);

/* --- Engine lifecycle --- */
ClashEngine* clash_engine_create(void);
void clash_engine_destroy(ClashEngine* engine);
void clash_engine_set_wake_callback(ClashEngine* engine, ClashEventCallback cb, void* user_data);
void clash_engine_set_data_dir(ClashEngine* engine, const char* data_dir);

int clash_engine_load_file(ClashEngine* engine, const char* yaml_path, const char* mmdb_path,
                           char* err_buf, size_t err_size);
int clash_engine_load_yaml(ClashEngine* engine, const char* yaml_text, const char* mmdb_path,
                           char* err_buf, size_t err_size);
int clash_engine_start(ClashEngine* engine, char* err_buf, size_t err_size);
void clash_engine_stop(ClashEngine* engine);
bool clash_engine_is_running(ClashEngine* engine);
int clash_engine_reload_file(ClashEngine* engine, const char* yaml_path, char* err_buf, size_t err_size);

/* --- Runtime settings & control (all work in-process with zero controller port!) --- */
void clash_engine_set_mode(ClashEngine* engine, ClashMode mode);
ClashMode clash_engine_get_mode(ClashEngine* engine);
void clash_engine_set_allow_lan(ClashEngine* engine, bool allow_lan);
bool clash_engine_get_allow_lan(ClashEngine* engine);
void clash_engine_set_log_level(ClashEngine* engine, ClashLogLevel level);
ClashLogLevel clash_engine_get_log_level(ClashEngine* engine);
int clash_engine_get_mixed_port(ClashEngine* engine);
void clash_engine_set_mixed_port(ClashEngine* engine, int port);
void clash_engine_set_controller_enabled(ClashEngine* engine, bool enabled);
bool clash_engine_get_controller_enabled(ClashEngine* engine);
void clash_engine_set_controller(ClashEngine* engine, const char* addr, const char* secret);
void clash_engine_get_controller(ClashEngine* engine, char* addr_out, size_t addr_sz,
                                 char* secret_out, size_t secret_sz);
bool clash_engine_select_proxy(ClashEngine* engine, const char* group_name, const char* member_name);
int clash_engine_test_proxy_delay(ClashEngine* engine, const char* proxy_name,
                                  const char* test_url, int timeout_ms);
void clash_engine_test_group_async(ClashEngine* engine, const char* group_name,
                                   const char* test_url, int timeout_ms);
uint64_t clash_engine_get_delay_revision(ClashEngine* engine);

/* --- Snapshots for UI & optional REST Controller --- */
void clash_engine_log(ClashEngine* engine, ClashLogLevel level, const char* source, const char* fmt, ...);
int clash_engine_get_logs(ClashEngine* engine, ClashLogEntry* out, int max_count);
void clash_engine_clear_logs(ClashEngine* engine);

void clash_engine_get_traffic(ClashEngine* engine, ClashTrafficStats* stats,
                              float* up_history_kbps, float* down_history_kbps, int max_points, int* out_points);
int clash_engine_get_connections(ClashEngine* engine, ClashConnection* out, int max_count);
int clash_engine_get_closed_connections(ClashEngine* engine, ClashConnection* out, int max_count);
void clash_engine_clear_closed_connections(ClashEngine* engine);
int clash_engine_close_connection(ClashEngine* engine, uint64_t conn_id);
void clash_engine_close_all_connections(ClashEngine* engine);

ClashConfig* clash_engine_lock_config(ClashEngine* engine);
void clash_engine_unlock_config(ClashEngine* engine);

/* --- Optional Controller API (only started when controller_enabled == true) --- */
int clash_controller_start(ClashEngine* engine, const char* listen_addr, const char* secret);
void clash_controller_stop(ClashEngine* engine);
bool clash_controller_is_running(ClashEngine* engine);

/* --- Profile Store, Custom Nodes/Relays/Rules, WebDAV & GeoData --- */
typedef struct {
    char id[64];
    char name[128];
    char url[512];
    char file_path[CONFIG_PATH_LEN];
    int64_t updated_at;
    uint64_t sub_upload;
    uint64_t sub_download;
    uint64_t sub_total;
    int64_t sub_expire;
} ClashProfileItem;

typedef struct {
    char type[32];
    char payload[256];
    char proxy[ENDPOINT_LABEL_LEN];
    bool no_resolve;
} ClashCustomRule;

typedef struct {
    char name[ENDPOINT_LABEL_LEN];
    char node1[ENDPOINT_LABEL_LEN];
    char node2[ENDPOINT_LABEL_LEN];
    char target_groups[512]; /* '|' separated target group names */
} ClashRelayChain;

typedef struct {
    char group_name[ENDPOINT_LABEL_LEN];
    char member_name[ENDPOINT_LABEL_LEN];
} ClashGroupMemberAdd;

typedef struct {
    EndpointConfig* nodes;
    int node_count;
    int node_cap;
    ClashRelayChain* relays;
    int relay_count;
    int relay_cap;
    ClashGroupMemberAdd* group_adds;
    int group_add_count;
    int group_add_cap;
} ClashProfileCustomNodes;

typedef struct {
    char data_dir[CONFIG_PATH_LEN];
    char mmdb_path[CONFIG_PATH_LEN];
    char active_profile_id[64];
    int mixed_port;
    bool allow_lan;
    bool auto_start_core;
    bool auto_start_os;
    bool system_proxy;
    bool subscription_proxy;
    ClashMode mode;
    ClashLogLevel log_level;
    char delay_test_url[256];
    int close_behavior; /* 0 = minimize to tray, 1 = exit directly */

    /* Optional external HTTP controller (disabled by default in CUI desktop!) */
    bool controller_enabled;
    char external_controller[128];
    char secret[128];

    /* TUN settings */
    ClashTunConfig tun;

    /* Appearance */
    int theme_mode;   /* 0=system, 1=light, 2=dark */
    int accent_index; /* 0..N */
    int language;     /* 0=zh-CN, 1=en-US */

    /* WebDAV backup sync */
    bool webdav_enabled;
    char webdav_url[512];
    char webdav_user[128];
    char webdav_pass[128];

    ClashProfileItem* profiles;
    int profile_count;
    int profile_cap;
} ClashAppStore;

void clash_store_init(ClashAppStore* store, const char* custom_data_dir);
void clash_store_free(ClashAppStore* store);
int clash_store_load(ClashAppStore* store);
int clash_store_save(const ClashAppStore* store);
int clash_store_import_file(ClashAppStore* store, const char* src_path, const char* display_name,
                            char* err_buf, size_t err_size);
int clash_store_import_yaml_text(ClashAppStore* store, const char* display_name, const char* yaml_text,
                                 char* err_buf, size_t err_size);
int clash_store_import_url(ClashAppStore* store, const char* url, const char* display_name,
                           bool use_proxy, const char* proxy_host, int proxy_port,
                           char* err_buf, size_t err_size);
int clash_store_update_profile(ClashAppStore* store, const char* profile_id,
                               bool use_proxy, const char* proxy_host, int proxy_port,
                               char* err_buf, size_t err_size);

/* Thread-safe split subscription download (fetch on worker thread, commit on UI thread) */
typedef struct {
    char* body;
    size_t body_len;
    uint64_t upload;
    uint64_t download;
    uint64_t total;
    int64_t expire;
} ClashSubDownload;

int clash_http_fetch_subscription(const char* url, bool use_proxy, const char* proxy_host, int proxy_port,
                                  ClashSubDownload* out, char* err_buf, size_t err_size);
void clash_sub_download_free(ClashSubDownload* dl);
int clash_store_commit_downloaded_subscription(ClashAppStore* store, const char* url, const char* display_name,
                                               const ClashSubDownload* dl, char* err_buf, size_t err_size);
int clash_store_commit_updated_profile(ClashAppStore* store, const char* profile_id,
                                       const ClashSubDownload* dl, char* err_buf, size_t err_size);
int clash_store_rename_profile(ClashAppStore* store, const char* profile_id, const char* new_name);
int clash_store_update_profile_url(ClashAppStore* store, const char* profile_id, const char* new_url);
int clash_store_delete_profile(ClashAppStore* store, const char* profile_id);
const ClashProfileItem* clash_store_active_profile(const ClashAppStore* store);
char* clash_store_read_profile_yaml(const ClashAppStore* store, const char* profile_id, size_t* out_len);
int clash_store_save_profile_yaml(const ClashAppStore* store, const char* profile_id, const char* yaml_text,
                                  char* err_buf, size_t err_size);

/* Per-profile custom rules */
int clash_store_load_custom_rules(const ClashAppStore* store, const char* profile_id,
                                  ClashCustomRule** out_rules, int* out_count);
int clash_store_save_custom_rules(const ClashAppStore* store, const char* profile_id,
                                  const ClashCustomRule* rules, int count);

/* Per-profile custom nodes, relay chains & group member additions */
void clash_custom_nodes_free(ClashProfileCustomNodes* cn);
int clash_store_load_custom_nodes(const ClashAppStore* store, const char* profile_id, ClashProfileCustomNodes* out);
int clash_store_save_custom_nodes(const ClashAppStore* store, const char* profile_id, const ClashProfileCustomNodes* cn);
int clash_store_add_custom_node(const ClashAppStore* store, const char* profile_id,
                                const EndpointConfig* ep, const char* target_groups_pipe);
int clash_store_remove_custom_node(const ClashAppStore* store, const char* profile_id, const char* node_name);
int clash_store_add_relay_chain(const ClashAppStore* store, const char* profile_id, const ClashRelayChain* relay);
int clash_store_remove_relay_chain(const ClashAppStore* store, const char* profile_id, const char* relay_name);
int clash_store_add_group_member(const ClashAppStore* store, const char* profile_id,
                                 const char* group_name, const char* member_name);
int clash_store_remove_group_member(const ClashAppStore* store, const char* profile_id,
                                    const char* group_name, const char* member_name);
void clash_store_apply_profile_customizations(const ClashAppStore* store, const char* profile_id, ClashConfig* cfg);

/* Per-profile cached proxy latency (delay_ms) persistence */
int clash_store_save_delays(const ClashAppStore* store, const char* profile_id, const ClashConfig* cfg);
int clash_store_load_delays(const ClashAppStore* store, const char* profile_id, ClashConfig* cfg);

/* GeoData & WebDAV */
void clash_store_discover_mmdb(ClashAppStore* store);
int clash_geodata_download_mmdb(const char* dest_path, bool use_proxy, const char* proxy_host, int proxy_port,
                                char* err_buf, size_t err_size);
int clash_webdav_upload(const ClashAppStore* store, bool use_proxy, char* err_buf, size_t err_size);
int clash_webdav_download(ClashAppStore* store, bool use_proxy, char* err_buf, size_t err_size);

/* --- Cross-platform System Integration (sysproxy, autostart, UAC, process, tray, dir) --- */
int clash_sysproxy_set(bool enable, const char* host, int port);
bool clash_is_administrator(void);
int clash_relaunch_as_admin(void);
int clash_autostart_set(bool enable);
bool clash_autostart_get(void);
void clash_open_directory(const char* path);
bool clash_lookup_process_by_port(uint16_t local_port, char* out, size_t out_sz);
uint64_t clash_get_process_memory_bytes(void);
void clash_trim_process_memory(void);

typedef struct ClashTray ClashTray;
typedef enum {
    CLASH_TRAY_EVENT_NONE = 0,
    CLASH_TRAY_EVENT_SHOW = 1,
    CLASH_TRAY_EVENT_HIDE = 2,
    CLASH_TRAY_EVENT_TOGGLE_CORE = 3,
    CLASH_TRAY_EVENT_TOGGLE_SYSPROXY = 4,
    CLASH_TRAY_EVENT_TOGGLE_TUN = 5,
    CLASH_TRAY_EVENT_QUIT = 6
} ClashTrayEvent;

ClashTray* clash_tray_create(void* native_window, const char* tooltip);
void clash_tray_destroy(ClashTray* tray);
void clash_tray_set_window(ClashTray* tray, void* native_window);
void clash_tray_set_status(ClashTray* tray, bool ui_visible, bool core_running,
                           bool sysproxy_on, bool tun_on, int mixed_port);
void clash_tray_hide_window(ClashTray* tray);
void clash_tray_show_window(ClashTray* tray);
ClashTrayEvent clash_tray_poll_event(ClashTray* tray);
ClashTrayEvent clash_tray_wait_event(ClashTray* tray);
bool clash_single_instance_acquire(const char* app_name);
void clash_single_instance_release(void);

#ifdef __cplusplus
}
#endif

#endif /* PULSE_CLASH_H */

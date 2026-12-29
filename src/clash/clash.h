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

#define CLASH_VERSION_STRING "Pulse-C-Clash 1.0.0"
#define CLASH_MAX_LOG_ENTRIES 2000
#define CLASH_TRAFFIC_HISTORY_LEN 60
#define CLASH_MAX_CONNECTIONS 512
#define CLASH_MAX_HOST_IPS 8
#define CLASH_MAX_CHAIN_DEPTH 16
#define CLASH_MAX_SUB_RULES 16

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

    /* Pre-parsed fields for fast matching */
    int ip_family;
    uint8_t ip_bytes[16];
    int prefix_len;
    uint16_t port_min;
    uint16_t port_max;
    int network_is_udp; /* 0 = tcp, 1 = udp */

    /* Compound logic sub-rules for AND / OR / NOT */
    ClashRule** sub_rules;
    int sub_rule_count;
};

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
    char inbound_type[16]; /* "HTTP" / "SOCKS5" */
    char rule_type[32];
    char rule_payload[256];
    char chain[512];
    uint64_t upload_bytes;
    uint64_t download_bytes;
    int64_t start_time_ms;
    SOCKET client_socket;
    SOCKET remote_socket;
} ClashConnection;

typedef struct {
    int64_t time_sec;
    ClashLogLevel level;
    char source[16]; /* "clash" or "service" */
    char message[512];
} ClashLogEntry;

typedef struct {
    uint64_t up_bps;
    uint64_t down_bps;
    uint64_t up_total;
    uint64_t down_total;
} ClashTrafficStats;

typedef struct {
    char rule_type[32];
    char rule_payload[256];
    char target[ENDPOINT_LABEL_LEN];
    char chain[512];
    RouteAction action;
    int proxy_index; /* index in config->proxies, or -1 */
    /* For relay chains: sequence of proxy indices */
    int relay_indices[CLASH_MAX_CHAIN_DEPTH];
    int relay_count;
} ClashMatchResult;

typedef struct ClashEngine ClashEngine;

typedef void (*ClashEventCallback)(void* user_data);

/* --- String / enum helpers --- */
const char* clash_mode_name(ClashMode mode);
ClashMode clash_mode_from_string(const char* s);
const char* clash_log_level_name(ClashLogLevel level);
ClashLogLevel clash_log_level_from_string(const char* s);
const char* clash_group_type_name(ClashGroupType type);
const char* clash_rule_type_name(ClashRuleType type);
const char* clash_endpoint_type_name(EndpointType type);

/* --- Config lifecycle & YAML parser --- */
ClashConfig* clash_config_create(void);
void clash_config_destroy(ClashConfig* cfg);
int clash_config_load_yaml_string(ClashConfig* cfg, const char* yaml_text, char* err_buf, size_t err_size);
int clash_config_load_yaml_file(ClashConfig* cfg, const char* path, char* err_buf, size_t err_size);
int clash_config_open_mmdb(ClashConfig* cfg, const char* path);
int clash_config_find_proxy(const ClashConfig* cfg, const char* name);
int clash_config_find_group(const ClashConfig* cfg, const char* name);
int clash_config_add_proxy(ClashConfig* cfg, const EndpointConfig* ep);
ClashProxyGroup* clash_config_add_group(ClashConfig* cfg, const char* name, ClashGroupType type);
int clash_group_add_member(ClashProxyGroup* group, const char* member);
int clash_config_add_host(ClashConfig* cfg, const char* pattern, const char* value);
int clash_config_add_rule_line(ClashConfig* cfg, const char* line, char* err_buf, size_t err_size);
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

/* --- Runtime hooks (used by stream.c / protocol_helpers.c) --- */
void clash_runtime_set_active_engine(ClashEngine* engine);
bool clash_runtime_resolve_host(const char* host, char* out, size_t out_size);
void clash_runtime_tls_set_conn(ClashConnection* conn);
ClashConnection* clash_runtime_tls_get_conn(void);
void clash_runtime_add_traffic(uint64_t up_delta, uint64_t down_delta);

/* --- Engine lifecycle --- */
ClashEngine* clash_engine_create(void);
void clash_engine_destroy(ClashEngine* engine);
void clash_engine_set_wake_callback(ClashEngine* engine, ClashEventCallback cb, void* user_data);

int clash_engine_load_file(ClashEngine* engine, const char* yaml_path, const char* mmdb_path,
                           char* err_buf, size_t err_size);
int clash_engine_load_yaml(ClashEngine* engine, const char* yaml_text, const char* mmdb_path,
                           char* err_buf, size_t err_size);
int clash_engine_start(ClashEngine* engine, char* err_buf, size_t err_size);
void clash_engine_stop(ClashEngine* engine);
bool clash_engine_is_running(ClashEngine* engine);
int clash_engine_reload_file(ClashEngine* engine, const char* yaml_path, char* err_buf, size_t err_size);

/* --- Runtime settings & control --- */
void clash_engine_set_mode(ClashEngine* engine, ClashMode mode);
ClashMode clash_engine_get_mode(ClashEngine* engine);
void clash_engine_set_allow_lan(ClashEngine* engine, bool allow_lan);
bool clash_engine_get_allow_lan(ClashEngine* engine);
void clash_engine_set_log_level(ClashEngine* engine, ClashLogLevel level);
ClashLogLevel clash_engine_get_log_level(ClashEngine* engine);
int clash_engine_get_mixed_port(ClashEngine* engine);
void clash_engine_set_mixed_port(ClashEngine* engine, int port);
void clash_engine_set_controller(ClashEngine* engine, const char* addr, const char* secret);
void clash_engine_get_controller(ClashEngine* engine, char* addr_out, size_t addr_sz,
                                 char* secret_out, size_t secret_sz);
bool clash_engine_select_proxy(ClashEngine* engine, const char* group_name, const char* member_name);
int clash_engine_test_proxy_delay(ClashEngine* engine, const char* proxy_name,
                                  const char* test_url, int timeout_ms);
void clash_engine_test_group_async(ClashEngine* engine, const char* group_name,
                                   const char* test_url, int timeout_ms);

/* --- Snapshots for UI & REST Controller --- */
void clash_engine_log(ClashEngine* engine, ClashLogLevel level, const char* source, const char* fmt, ...);
int clash_engine_get_logs(ClashEngine* engine, ClashLogEntry* out, int max_count);
void clash_engine_clear_logs(ClashEngine* engine);

void clash_engine_get_traffic(ClashEngine* engine, ClashTrafficStats* stats,
                              float* up_history_kbps, float* down_history_kbps, int max_points, int* out_points);
int clash_engine_get_connections(ClashEngine* engine, ClashConnection* out, int max_count);
int clash_engine_close_connection(ClashEngine* engine, uint64_t conn_id);
void clash_engine_close_all_connections(ClashEngine* engine);

/* Locking helpers for UI/Controller config inspection */
ClashConfig* clash_engine_lock_config(ClashEngine* engine);
void clash_engine_unlock_config(ClashEngine* engine);

/* --- Controller & Log streaming internal API --- */
int clash_controller_start(ClashEngine* engine, const char* listen_addr, const char* secret);
void clash_controller_stop(ClashEngine* engine);
bool clash_controller_is_running(ClashEngine* engine);

/* --- Profile Store & Subscription downloader --- */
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
    char data_dir[CONFIG_PATH_LEN];
    char mmdb_path[CONFIG_PATH_LEN];
    char active_profile_id[64];
    int mixed_port;
    bool allow_lan;
    bool auto_start_core;
    bool system_proxy;
    ClashMode mode;
    ClashLogLevel log_level;
    char external_controller[128];
    char secret[128];
    int theme_mode;   /* 0=system, 1=light, 2=dark */
    int accent_index; /* 0..N */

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
int clash_store_import_url(ClashAppStore* store, const char* url, const char* display_name,
                           bool use_proxy, const char* proxy_host, int proxy_port,
                           char* err_buf, size_t err_size);
int clash_store_update_profile(ClashAppStore* store, const char* profile_id,
                               bool use_proxy, const char* proxy_host, int proxy_port,
                               char* err_buf, size_t err_size);
int clash_store_delete_profile(ClashAppStore* store, const char* profile_id);
const ClashProfileItem* clash_store_active_profile(const ClashAppStore* store);
void clash_store_discover_mmdb(ClashAppStore* store);

/* --- Cross-platform System Proxy --- */
int clash_sysproxy_set(bool enable, const char* host, int port);

#ifdef __cplusplus
}
#endif

#endif /* PULSE_CLASH_H */

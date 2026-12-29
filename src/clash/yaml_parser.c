#include "clash/clash.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !PLATFORM_IS_WINDOWS
#include <strings.h>
#endif

static int strcasecmp_y(const char* a, const char* b) {
#if PLATFORM_IS_WINDOWS
    return _stricmp(a, b);
#else
    return strcasecmp(a, b);
#endif
}

const char* clash_mode_name(ClashMode mode) {
    switch (mode) {
        case CLASH_MODE_GLOBAL: return "global";
        case CLASH_MODE_DIRECT: return "direct";
        default: return "rule";
    }
}

ClashMode clash_mode_from_string(const char* s) {
    if (!s) return CLASH_MODE_RULE;
    if (strcasecmp_y(s, "global") == 0) return CLASH_MODE_GLOBAL;
    if (strcasecmp_y(s, "direct") == 0) return CLASH_MODE_DIRECT;
    return CLASH_MODE_RULE;
}

const char* clash_log_level_name(ClashLogLevel level) {
    switch (level) {
        case CLASH_LOG_DEBUG: return "debug";
        case CLASH_LOG_INFO: return "info";
        case CLASH_LOG_WARNING: return "warning";
        case CLASH_LOG_ERROR: return "error";
        case CLASH_LOG_SILENT: return "silent";
        default: return "info";
    }
}

ClashLogLevel clash_log_level_from_string(const char* s) {
    if (!s) return CLASH_LOG_INFO;
    if (strcasecmp_y(s, "debug") == 0) return CLASH_LOG_DEBUG;
    if (strcasecmp_y(s, "warn") == 0 || strcasecmp_y(s, "warning") == 0) return CLASH_LOG_WARNING;
    if (strcasecmp_y(s, "error") == 0) return CLASH_LOG_ERROR;
    if (strcasecmp_y(s, "silent") == 0) return CLASH_LOG_SILENT;
    return CLASH_LOG_INFO;
}

const char* clash_group_type_name(ClashGroupType type) {
    switch (type) {
        case CLASH_GROUP_SELECT: return "Selector";
        case CLASH_GROUP_URL_TEST: return "URLTest";
        case CLASH_GROUP_FALLBACK: return "Fallback";
        case CLASH_GROUP_LOAD_BALANCE: return "LoadBalance";
        case CLASH_GROUP_RELAY: return "Relay";
        default: return "Selector";
    }
}

const char* clash_rule_type_name(ClashRuleType type) {
    switch (type) {
        case CLASH_RULE_DOMAIN: return "Domain";
        case CLASH_RULE_DOMAIN_SUFFIX: return "DomainSuffix";
        case CLASH_RULE_DOMAIN_KEYWORD: return "DomainKeyword";
        case CLASH_RULE_IP_CIDR: return "IPCIDR";
        case CLASH_RULE_IP_CIDR6: return "IPCIDR6";
        case CLASH_RULE_SRC_IP_CIDR: return "SrcIPCIDR";
        case CLASH_RULE_GEOIP: return "GeoIP";
        case CLASH_RULE_DST_PORT: return "DstPort";
        case CLASH_RULE_SRC_PORT: return "SrcPort";
        case CLASH_RULE_NETWORK: return "Network";
        case CLASH_RULE_PROCESS_NAME: return "Process";
        case CLASH_RULE_AND: return "AND";
        case CLASH_RULE_OR: return "OR";
        case CLASH_RULE_NOT: return "NOT";
        case CLASH_RULE_MATCH: return "Match";
        default: return "Unknown";
    }
}

const char* clash_endpoint_type_name(EndpointType type) {
    switch (type) {
        case ENDPOINT_TYPE_VLESS: return "VLESS";
        case ENDPOINT_TYPE_HYSTERIA2: return "Hysteria2";
        case ENDPOINT_TYPE_SHADOWSOCKS: return "Shadowsocks";
        case ENDPOINT_TYPE_SHADOWSOCKSR: return "ShadowsocksR";
        case ENDPOINT_TYPE_VMESS: return "VMess";
        case ENDPOINT_TYPE_TROJAN: return "Trojan";
        case ENDPOINT_TYPE_TUIC: return "TUIC";
        case ENDPOINT_TYPE_ANYTLS: return "AnyTLS";
        case ENDPOINT_TYPE_SOCKS5: return "Socks5";
        case ENDPOINT_TYPE_HTTP: return "HTTP";
        default: return "Unknown";
    }
}

void clash_tun_config_defaults(ClashTunConfig* cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->enable = false;
#if PLATFORM_IS_WINDOWS
    snprintf(cfg->driver, sizeof(cfg->driver), "wintun");
#else
    snprintf(cfg->driver, sizeof(cfg->driver), "tun");
#endif
    snprintf(cfg->device, sizeof(cfg->device), "Pulse");
    cfg->mtu = 9000;
    snprintf(cfg->inet4_address, sizeof(cfg->inet4_address), "198.18.0.1/30");
    cfg->auto_route = true;
    cfg->auto_detect_interface = true;
    snprintf(cfg->dns_hijack, sizeof(cfg->dns_hijack), "any:53");
}

/* --- Config lifecycle --- */

ClashConfig* clash_config_create(void) {
    ClashConfig* cfg = (ClashConfig*)calloc(1, sizeof(ClashConfig));
    if (!cfg) return NULL;
    cfg->mixed_port = 7890;
    cfg->allow_lan = false;
    snprintf(cfg->bind_address, sizeof(cfg->bind_address), "127.0.0.1");
    cfg->mode = CLASH_MODE_RULE;
    cfg->log_level = CLASH_LOG_INFO;
    snprintf(cfg->external_controller, sizeof(cfg->external_controller), "127.0.0.1:9090");
    cfg->dns_use_hosts = true;
    snprintf(cfg->dns_upstream, sizeof(cfg->dns_upstream), "223.5.5.5:53");
    clash_tun_config_defaults(&cfg->tun);
    return cfg;
}

void clash_config_destroy(ClashConfig* cfg) {
    if (!cfg) return;
    if (cfg->mmdb_handle) {
        mmdb_close(cfg->mmdb_handle);
        cfg->mmdb_handle = NULL;
    }
    free(cfg->proxies);
    for (int i = 0; i < cfg->group_count; ++i) {
        for (int j = 0; j < cfg->groups[i].member_count; ++j) {
            free(cfg->groups[i].members[j]);
        }
        free(cfg->groups[i].members);
    }
    free(cfg->groups);
    for (int i = 0; i < cfg->rule_count; ++i) {
        clash_rule_destroy(cfg->rules[i]);
    }
    free(cfg->rules);
    free(cfg->hosts);
    free(cfg);
}

int clash_config_open_mmdb(ClashConfig* cfg, const char* path) {
    if (!cfg || !path || !path[0]) return -1;
    if (cfg->mmdb_handle) {
        mmdb_close(cfg->mmdb_handle);
        cfg->mmdb_handle = NULL;
    }
    mmdb* db = NULL;
    if (mmdb_open(path, &db) != 0) {
        return -1;
    }
    cfg->mmdb_handle = db;
    snprintf(cfg->mmdb_path, sizeof(cfg->mmdb_path), "%s", path);
    return 0;
}

int clash_config_find_proxy(const ClashConfig* cfg, const char* name) {
    if (!cfg || !name || !name[0]) return -1;
    for (int i = 0; i < cfg->proxy_count; ++i) {
        if (strcmp(cfg->proxies[i].name, name) == 0) {
            return i;
        }
    }
    return -1;
}

int clash_config_find_group(const ClashConfig* cfg, const char* name) {
    if (!cfg || !name || !name[0]) return -1;
    for (int i = 0; i < cfg->group_count; ++i) {
        if (strcmp(cfg->groups[i].name, name) == 0) {
            return i;
        }
    }
    return -1;
}

int clash_config_add_proxy(ClashConfig* cfg, const EndpointConfig* ep) {
    if (!cfg || !ep || !ep->name[0]) return -1;
    int existing = clash_config_find_proxy(cfg, ep->name);
    if (existing >= 0) {
        cfg->proxies[existing] = *ep;
        return existing;
    }
    if (cfg->proxy_count >= cfg->proxy_cap) {
        int next = cfg->proxy_cap == 0 ? 32 : cfg->proxy_cap * 2;
        EndpointConfig* grown = (EndpointConfig*)realloc(cfg->proxies, (size_t)next * sizeof(EndpointConfig));
        if (!grown) return -1;
        cfg->proxies = grown;
        cfg->proxy_cap = next;
    }
    int idx = cfg->proxy_count++;
    cfg->proxies[idx] = *ep;
    return idx;
}

bool clash_config_remove_proxy(ClashConfig* cfg, const char* name) {
    if (!cfg || !name || !name[0]) return false;
    int idx = clash_config_find_proxy(cfg, name);
    if (idx < 0) return false;
    if (idx + 1 < cfg->proxy_count) {
        memmove(&cfg->proxies[idx], &cfg->proxies[idx + 1],
                (size_t)(cfg->proxy_count - idx - 1) * sizeof(EndpointConfig));
    }
    cfg->proxy_count--;
    return true;
}

ClashProxyGroup* clash_config_add_group(ClashConfig* cfg, const char* name, ClashGroupType type) {
    if (!cfg || !name || !name[0]) return NULL;
    int existing = clash_config_find_group(cfg, name);
    if (existing >= 0) {
        return &cfg->groups[existing];
    }
    if (cfg->group_count >= cfg->group_cap) {
        int next = cfg->group_cap == 0 ? 16 : cfg->group_cap * 2;
        ClashProxyGroup* grown = (ClashProxyGroup*)realloc(cfg->groups, (size_t)next * sizeof(ClashProxyGroup));
        if (!grown) return NULL;
        cfg->groups = grown;
        cfg->group_cap = next;
    }
    ClashProxyGroup* g = &cfg->groups[cfg->group_count++];
    memset(g, 0, sizeof(*g));
    snprintf(g->name, sizeof(g->name), "%s", name);
    g->type = type;
    snprintf(g->test_url, sizeof(g->test_url), "http://www.gstatic.com/generate_204");
    g->interval = 300;
    g->tolerance = 150;
    return g;
}

int clash_group_add_member(ClashProxyGroup* group, const char* member) {
    if (!group || !member || !member[0]) return -1;
    if (group->member_count >= group->member_cap) {
        int next = group->member_cap == 0 ? 16 : group->member_cap * 2;
        char** grown = (char**)realloc(group->members, (size_t)next * sizeof(char*));
        if (!grown) return -1;
        group->members = grown;
        group->member_cap = next;
    }
    size_t len = strlen(member);
    char* dup = (char*)malloc(len + 1);
    if (!dup) return -1;
    memcpy(dup, member, len + 1);
    group->members[group->member_count++] = dup;
    return 0;
}

int clash_group_add_member_unique(ClashProxyGroup* group, const char* member) {
    if (!group || !member || !member[0]) return -1;
    for (int i = 0; i < group->member_count; ++i) {
        if (strcmp(group->members[i], member) == 0) return 0;
    }
    return clash_group_add_member(group, member);
}

bool clash_group_remove_member(ClashProxyGroup* group, const char* member) {
    if (!group || !member || !member[0]) return false;
    for (int i = 0; i < group->member_count; ++i) {
        if (strcmp(group->members[i], member) == 0) {
            free(group->members[i]);
            if (i + 1 < group->member_count) {
                memmove(&group->members[i], &group->members[i + 1],
                        (size_t)(group->member_count - i - 1) * sizeof(char*));
            }
            group->member_count--;
            if (group->selected_index >= group->member_count) {
                group->selected_index = group->member_count > 0 ? 0 : 0;
            }
            return true;
        }
    }
    return false;
}

int clash_config_add_rule_line(ClashConfig* cfg, const char* line, char* err_buf, size_t err_size) {
    if (!cfg || !line || !line[0]) return -1;
    ClashRule* r = clash_rule_parse_line(line, err_buf, err_size);
    if (!r) return -1;
    if (cfg->rule_count >= cfg->rule_cap) {
        int next = cfg->rule_cap == 0 ? 64 : cfg->rule_cap * 2;
        ClashRule** grown = (ClashRule**)realloc(cfg->rules, (size_t)next * sizeof(ClashRule*));
        if (!grown) {
            clash_rule_destroy(r);
            return -1;
        }
        cfg->rules = grown;
        cfg->rule_cap = next;
    }
    cfg->rules[cfg->rule_count++] = r;
    return 0;
}

int clash_config_prepend_rule_line(ClashConfig* cfg, const char* line, char* err_buf, size_t err_size) {
    if (!cfg || !line || !line[0]) return -1;
    ClashRule* r = clash_rule_parse_line(line, err_buf, err_size);
    if (!r) return -1;
    if (cfg->rule_count >= cfg->rule_cap) {
        int next = cfg->rule_cap == 0 ? 64 : cfg->rule_cap * 2;
        ClashRule** grown = (ClashRule**)realloc(cfg->rules, (size_t)next * sizeof(ClashRule*));
        if (!grown) {
            clash_rule_destroy(r);
            return -1;
        }
        cfg->rules = grown;
        cfg->rule_cap = next;
    }
    if (cfg->rule_count > 0) {
        memmove(&cfg->rules[1], &cfg->rules[0], (size_t)cfg->rule_count * sizeof(ClashRule*));
    }
    cfg->rules[0] = r;
    cfg->rule_count++;
    return 0;
}

void clash_config_ensure_global_group(ClashConfig* cfg) {
    if (!cfg) return;
    if (clash_config_find_group(cfg, "GLOBAL") >= 0) return;
    ClashProxyGroup* g = clash_config_add_group(cfg, "GLOBAL", CLASH_GROUP_SELECT);
    if (!g) return;
    clash_group_add_member(g, "DIRECT");
    clash_group_add_member(g, "REJECT");
    for (int i = 0; i < cfg->group_count; ++i) {
        if (strcmp(cfg->groups[i].name, "GLOBAL") != 0) {
            clash_group_add_member(g, cfg->groups[i].name);
        }
    }
    for (int i = 0; i < cfg->proxy_count; ++i) {
        clash_group_add_member(g, cfg->proxies[i].name);
    }
    if (g->member_count > 2) {
        g->selected_index = 2; /* Default GLOBAL to first non-DIRECT group/proxy */
    }
}

/* --- UTF-8 / YAML string unescaping helpers --- */

static size_t encode_utf8(uint32_t cp, char* out) {
    if (cp <= 0x7F) {
        out[0] = (char)cp;
        return 1;
    } else if (cp <= 0x7FF) {
        out[0] = (char)(0xC0 | (cp >> 6));
        out[1] = (char)(0x80 | (cp & 0x3F));
        return 2;
    } else if (cp <= 0xFFFF) {
        out[0] = (char)(0xE0 | (cp >> 12));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    } else if (cp <= 0x10FFFF) {
        out[0] = (char)(0xF0 | (cp >> 18));
        out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
        out[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[3] = (char)(0x80 | (cp & 0x3F));
        return 4;
    }
    return 0;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool parse_hex_u32(const char* p, int digits, uint32_t* out) {
    uint32_t v = 0;
    for (int i = 0; i < digits; ++i) {
        int h = hex_val(p[i]);
        if (h < 0) return false;
        v = (v << 4) | (uint32_t)h;
    }
    *out = v;
    return true;
}

/* Trim whitespace, strip unquoted inline comments, and decode YAML quotes & \U/\u escapes. */
static void yaml_decode_scalar(const char* src, size_t len, char* out, size_t out_size) {
    if (!out || out_size == 0) return;
    out[0] = '\0';
    if (!src || len == 0) return;

    while (len > 0 && isspace((unsigned char)*src)) { src++; len--; }
    while (len > 0 && isspace((unsigned char)src[len - 1])) { len--; }
    if (len == 0) return;

    /* Single-quoted YAML string: '' -> ' */
    if (src[0] == '\'' && len >= 2 && src[len - 1] == '\'') {
        size_t o = 0;
        for (size_t i = 1; i + 1 < len && o + 1 < out_size; ++i) {
            if (src[i] == '\'' && i + 2 < len && src[i + 1] == '\'') {
                out[o++] = '\'';
                ++i;
            } else {
                out[o++] = src[i];
            }
        }
        out[o] = '\0';
        return;
    }

    /* Double-quoted YAML string with escape sequences (\UXXXXXXXX, \uXXXX, \n, \t, \", \\) */
    if (src[0] == '"' && len >= 2 && src[len - 1] == '"') {
        size_t o = 0;
        for (size_t i = 1; i + 1 < len && o + 1 < out_size; ++i) {
            if (src[i] == '\\' && i + 2 < len) {
                char esc = src[++i];
                if (esc == 'n') out[o++] = '\n';
                else if (esc == 'r') out[o++] = '\r';
                else if (esc == 't') out[o++] = '\t';
                else if (esc == '"' || esc == '\\' || esc == '/') out[o++] = esc;
                else if (esc == 'u' && i + 4 < len - 1) {
                    uint32_t cp = 0;
                    if (parse_hex_u32(src + i + 1, 4, &cp) && o + 4 < out_size) {
                        o += encode_utf8(cp, out + o);
                        i += 4;
                    }
                } else if (esc == 'U' && i + 8 < len - 1) {
                    uint32_t cp = 0;
                    if (parse_hex_u32(src + i + 1, 8, &cp) && o + 4 < out_size) {
                        o += encode_utf8(cp, out + o);
                        i += 8;
                    }
                } else {
                    out[o++] = esc;
                }
            } else {
                out[o++] = src[i];
            }
        }
        out[o] = '\0';
        return;
    }

    /* Unquoted scalar: strip trailing comment (" # ...") */
    for (size_t i = 0; i < len; ++i) {
        if (src[i] == '#' && i > 0 && isspace((unsigned char)src[i - 1])) {
            len = i;
            break;
        }
    }
    while (len > 0 && isspace((unsigned char)src[len - 1])) { len--; }
    if (len >= out_size) len = out_size - 1;
    memcpy(out, src, len);
    out[len] = '\0';
}

static bool parse_yaml_bool(const char* s) {
    return strcasecmp_y(s, "true") == 0 || strcasecmp_y(s, "yes") == 0 || strcmp(s, "1") == 0;
}

/* Split key: value at the first colon outside quotes followed by whitespace or end-of-line. */
static bool split_yaml_kv(const char* line, char* key_out, size_t key_sz,
                          const char** val_ptr, size_t* val_len) {
    bool in_squote = false;
    bool in_dquote = false;
    const char* colon = NULL;

    for (const char* p = line; *p; ++p) {
        if (*p == '\'' && !in_dquote) in_squote = !in_squote;
        else if (*p == '"' && !in_squote && (p == line || p[-1] != '\\')) in_dquote = !in_dquote;
        else if (*p == ':' && !in_squote && !in_dquote) {
            if (p[1] == '\0' || isspace((unsigned char)p[1])) {
                colon = p;
                break;
            }
        }
    }
    if (!colon) return false;

    yaml_decode_scalar(line, (size_t)(colon - line), key_out, key_sz);
    const char* v = colon + 1;
    while (*v && isspace((unsigned char)*v)) v++;
    size_t vlen = strlen(v);
    while (vlen > 0 && isspace((unsigned char)v[vlen - 1])) vlen--;
    *val_ptr = v;
    *val_len = vlen;
    return key_out[0] != '\0';
}

/* --- Proxy builder helpers --- */

typedef struct {
    EndpointConfig ep;
    bool active;
    char raw_type[32];
    char sni[256];
    char password[128];
    char username[128];
    char uuid[64];
    char cipher[64];
    char network[32];
    char ws_path[256];
    char ws_host[256];
    char flow[64];
    char fingerprint[64];
    char alpn[64];
    char ssr_protocol[64];
    char ssr_protocol_param[128];
    char ssr_obfs[64];
    char ssr_obfs_param[128];
    int alter_id;
    bool tls_set;
    bool tls_val;
} ProxyBuilder;

static void proxy_builder_reset(ProxyBuilder* b) {
    memset(b, 0, sizeof(*b));
    b->ep.enabled = true;
    b->ep.udp = true;
}

static void proxy_builder_apply_kv(ProxyBuilder* b, const char* key, const char* val) {
    if (!b || !key || !val) return;
    if (strcasecmp_y(key, "name") == 0) {
        snprintf(b->ep.name, sizeof(b->ep.name), "%s", val);
        snprintf(b->ep.key, sizeof(b->ep.key), "%s", val);
    } else if (strcasecmp_y(key, "type") == 0) {
        snprintf(b->raw_type, sizeof(b->raw_type), "%s", val);
    } else if (strcasecmp_y(key, "server") == 0) {
        snprintf(b->ep.server, sizeof(b->ep.server), "%s", val);
    } else if (strcasecmp_y(key, "port") == 0) {
        b->ep.port = atoi(val);
    } else if (strcasecmp_y(key, "udp") == 0) {
        b->ep.udp = parse_yaml_bool(val);
    } else if (strcasecmp_y(key, "skip-cert-verify") == 0) {
        b->ep.skip_cert_verify = parse_yaml_bool(val);
    } else if (strcasecmp_y(key, "dialer-proxy") == 0) {
        snprintf(b->ep.dialer_proxy, sizeof(b->ep.dialer_proxy), "%s", val);
    } else if (strcasecmp_y(key, "password") == 0) {
        snprintf(b->password, sizeof(b->password), "%s", val);
    } else if (strcasecmp_y(key, "username") == 0) {
        snprintf(b->username, sizeof(b->username), "%s", val);
    } else if (strcasecmp_y(key, "uuid") == 0) {
        snprintf(b->uuid, sizeof(b->uuid), "%s", val);
    } else if (strcasecmp_y(key, "cipher") == 0 || strcasecmp_y(key, "security") == 0) {
        snprintf(b->cipher, sizeof(b->cipher), "%s", val);
    } else if (strcasecmp_y(key, "alterId") == 0) {
        b->alter_id = atoi(val);
    } else if (strcasecmp_y(key, "tls") == 0) {
        b->tls_set = true;
        b->tls_val = parse_yaml_bool(val);
    } else if (strcasecmp_y(key, "sni") == 0 || strcasecmp_y(key, "servername") == 0) {
        snprintf(b->sni, sizeof(b->sni), "%s", val);
    } else if (strcasecmp_y(key, "network") == 0) {
        snprintf(b->network, sizeof(b->network), "%s", val);
    } else if (strcasecmp_y(key, "ws-path") == 0 || strcasecmp_y(key, "path") == 0) {
        snprintf(b->ws_path, sizeof(b->ws_path), "%s", val);
    } else if (strcasecmp_y(key, "Host") == 0 || strcasecmp_y(key, "host") == 0) {
        snprintf(b->ws_host, sizeof(b->ws_host), "%s", val);
    } else if (strcasecmp_y(key, "flow") == 0) {
        snprintf(b->flow, sizeof(b->flow), "%s", val);
    } else if (strcasecmp_y(key, "client-fingerprint") == 0) {
        snprintf(b->fingerprint, sizeof(b->fingerprint), "%s", val);
    } else if (strcasecmp_y(key, "alpn") == 0) {
        snprintf(b->alpn, sizeof(b->alpn), "%s", val);
    } else if (strcasecmp_y(key, "protocol") == 0) {
        snprintf(b->ssr_protocol, sizeof(b->ssr_protocol), "%s", val);
    } else if (strcasecmp_y(key, "protocol-param") == 0) {
        snprintf(b->ssr_protocol_param, sizeof(b->ssr_protocol_param), "%s", val);
    } else if (strcasecmp_y(key, "obfs") == 0) {
        snprintf(b->ssr_obfs, sizeof(b->ssr_obfs), "%s", val);
    } else if (strcasecmp_y(key, "obfs-param") == 0) {
        snprintf(b->ssr_obfs_param, sizeof(b->ssr_obfs_param), "%s", val);
    }
}

static void proxy_builder_commit(ClashConfig* cfg, ProxyBuilder* b) {
    if (!b->active || !b->ep.name[0] || !b->ep.server[0] || b->ep.port <= 0) {
        proxy_builder_reset(b);
        return;
    }

    if (strcasecmp_y(b->raw_type, "ss") == 0 || strcasecmp_y(b->raw_type, "shadowsocks") == 0) {
        b->ep.type = ENDPOINT_TYPE_SHADOWSOCKS;
        b->ep.shadowsocks.enabled = true;
        snprintf(b->ep.shadowsocks.method, sizeof(b->ep.shadowsocks.method), "%s",
                 b->cipher[0] ? b->cipher : "aes-256-gcm");
        snprintf(b->ep.shadowsocks.password, sizeof(b->ep.shadowsocks.password), "%s", b->password);
    } else if (strcasecmp_y(b->raw_type, "vmess") == 0) {
        b->ep.type = ENDPOINT_TYPE_VMESS;
        b->ep.vmess.enabled = true;
        snprintf(b->ep.vmess.uuid, sizeof(b->ep.vmess.uuid), "%s", b->uuid);
        b->ep.vmess.alter_id = b->alter_id;
        snprintf(b->ep.vmess.security, sizeof(b->ep.vmess.security), "%s",
                 b->cipher[0] ? b->cipher : "auto");
        b->ep.vmess.tls = b->tls_set ? b->tls_val : false;
        snprintf(b->ep.vmess.servername, sizeof(b->ep.vmess.servername), "%s", b->sni);
        snprintf(b->ep.vmess.network, sizeof(b->ep.vmess.network), "%s",
                 b->network[0] ? b->network : "tcp");
        snprintf(b->ep.vmess.ws.path, sizeof(b->ep.vmess.ws.path), "%s", b->ws_path);
        snprintf(b->ep.vmess.ws.host, sizeof(b->ep.vmess.ws.host), "%s", b->ws_host);
        snprintf(b->ep.vmess.client_fingerprint, sizeof(b->ep.vmess.client_fingerprint), "%s", b->fingerprint);
    } else if (strcasecmp_y(b->raw_type, "vless") == 0) {
        b->ep.type = ENDPOINT_TYPE_VLESS;
        b->ep.vless.enabled = true;
        snprintf(b->ep.vless.uuid, sizeof(b->ep.vless.uuid), "%s", b->uuid);
        b->ep.vless.tls = b->tls_set ? b->tls_val : false;
        snprintf(b->ep.vless.flow, sizeof(b->ep.vless.flow), "%s", b->flow);
        snprintf(b->ep.vless.servername, sizeof(b->ep.vless.servername), "%s", b->sni);
        snprintf(b->ep.vless.network, sizeof(b->ep.vless.network), "%s",
                 b->network[0] ? b->network : "tcp");
        snprintf(b->ep.vless.ws.path, sizeof(b->ep.vless.ws.path), "%s", b->ws_path);
        snprintf(b->ep.vless.ws.host, sizeof(b->ep.vless.ws.host), "%s", b->ws_host);
        snprintf(b->ep.vless.client_fingerprint, sizeof(b->ep.vless.client_fingerprint), "%s", b->fingerprint);
    } else if (strcasecmp_y(b->raw_type, "trojan") == 0) {
        b->ep.type = ENDPOINT_TYPE_TROJAN;
        b->ep.trojan.enabled = true;
        snprintf(b->ep.trojan.password, sizeof(b->ep.trojan.password), "%s", b->password);
        b->ep.trojan.tls = b->tls_set ? b->tls_val : true; /* Trojan defaults to TLS */
        snprintf(b->ep.trojan.servername, sizeof(b->ep.trojan.servername), "%s", b->sni);
        snprintf(b->ep.trojan.network, sizeof(b->ep.trojan.network), "%s",
                 b->network[0] ? b->network : "tcp");
        snprintf(b->ep.trojan.ws.path, sizeof(b->ep.trojan.ws.path), "%s", b->ws_path);
        snprintf(b->ep.trojan.ws.host, sizeof(b->ep.trojan.ws.host), "%s", b->ws_host);
        snprintf(b->ep.trojan.client_fingerprint, sizeof(b->ep.trojan.client_fingerprint), "%s", b->fingerprint);
    } else if (strcasecmp_y(b->raw_type, "hysteria2") == 0 || strcasecmp_y(b->raw_type, "hy2") == 0) {
        b->ep.type = ENDPOINT_TYPE_HYSTERIA2;
        b->ep.hysteria2.enabled = true;
        snprintf(b->ep.hysteria2.password, sizeof(b->ep.hysteria2.password), "%s", b->password);
        snprintf(b->ep.hysteria2.sni, sizeof(b->ep.hysteria2.sni), "%s", b->sni);
    } else if (strcasecmp_y(b->raw_type, "anytls") == 0) {
        b->ep.type = ENDPOINT_TYPE_ANYTLS;
        b->ep.anytls.enabled = true;
        snprintf(b->ep.anytls.password, sizeof(b->ep.anytls.password), "%s", b->password);
        b->ep.anytls.tls = b->tls_set ? b->tls_val : true;
        snprintf(b->ep.anytls.servername, sizeof(b->ep.anytls.servername), "%s", b->sni);
        snprintf(b->ep.anytls.client_fingerprint, sizeof(b->ep.anytls.client_fingerprint), "%s", b->fingerprint);
    } else if (strcasecmp_y(b->raw_type, "socks5") == 0) {
        b->ep.type = ENDPOINT_TYPE_SOCKS5;
        b->ep.socks5.enabled = true;
        snprintf(b->ep.socks5.username, sizeof(b->ep.socks5.username), "%s", b->username);
        snprintf(b->ep.socks5.password, sizeof(b->ep.socks5.password), "%s", b->password);
        b->ep.socks5.tls = b->tls_set ? b->tls_val : false;
        snprintf(b->ep.socks5.servername, sizeof(b->ep.socks5.servername), "%s", b->sni);
    } else if (strcasecmp_y(b->raw_type, "http") == 0) {
        b->ep.type = ENDPOINT_TYPE_HTTP;
        b->ep.http.enabled = true;
        snprintf(b->ep.http.username, sizeof(b->ep.http.username), "%s", b->username);
        snprintf(b->ep.http.password, sizeof(b->ep.http.password), "%s", b->password);
        b->ep.http.tls = b->tls_set ? b->tls_val : false;
        snprintf(b->ep.http.servername, sizeof(b->ep.http.servername), "%s", b->sni);
    } else if (strcasecmp_y(b->raw_type, "tuic") == 0) {
        b->ep.type = ENDPOINT_TYPE_TUIC;
        b->ep.tuic.enabled = true;
        snprintf(b->ep.tuic.uuid, sizeof(b->ep.tuic.uuid), "%s", b->uuid);
        snprintf(b->ep.tuic.password, sizeof(b->ep.tuic.password), "%s", b->password);
        snprintf(b->ep.tuic.sni, sizeof(b->ep.tuic.sni), "%s", b->sni);
        snprintf(b->ep.tuic.alpn, sizeof(b->ep.tuic.alpn), "%s", b->alpn);
    } else if (strcasecmp_y(b->raw_type, "ssr") == 0) {
        b->ep.type = ENDPOINT_TYPE_SHADOWSOCKSR;
        b->ep.shadowsocksr.enabled = true;
        snprintf(b->ep.shadowsocksr.method, sizeof(b->ep.shadowsocksr.method), "%s", b->cipher);
        snprintf(b->ep.shadowsocksr.password, sizeof(b->ep.shadowsocksr.password), "%s", b->password);
        snprintf(b->ep.shadowsocksr.protocol, sizeof(b->ep.shadowsocksr.protocol), "%s", b->ssr_protocol);
        snprintf(b->ep.shadowsocksr.protocol_param, sizeof(b->ep.shadowsocksr.protocol_param), "%s", b->ssr_protocol_param);
        snprintf(b->ep.shadowsocksr.obfs, sizeof(b->ep.shadowsocksr.obfs), "%s", b->ssr_obfs);
        snprintf(b->ep.shadowsocksr.obfs_param, sizeof(b->ep.shadowsocksr.obfs_param), "%s", b->ssr_obfs_param);
    } else {
        proxy_builder_reset(b);
        return;
    }

    clash_config_add_proxy(cfg, &b->ep);
    proxy_builder_reset(b);
}

/* --- Flow-style map/list parser ({ k: v, list: [a, b], sub: { k2: v2 } }) --- */

typedef void (*FlowKVCallback)(const char* key, const char* val_raw, size_t val_len, void* ctx);
typedef void (*FlowItemCallback)(const char* item_raw, size_t item_len, void* ctx);

static void parse_flow_list(const char* src, size_t len, FlowItemCallback cb, void* ctx) {
    while (len > 0 && isspace((unsigned char)*src)) { src++; len--; }
    while (len > 0 && isspace((unsigned char)src[len - 1])) { len--; }
    if (len < 2 || src[0] != '[' || src[len - 1] != ']') return;
    src++;
    len -= 2;

    bool in_sq = false, in_dq = false;
    int depth = 0;
    size_t start = 0;
    for (size_t i = 0; i <= len; ++i) {
        char c = (i < len) ? src[i] : ',';
        if (i < len) {
            if (c == '\'' && !in_dq) {
                if (in_sq && i + 1 < len && src[i + 1] == '\'') { i++; continue; }
                in_sq = !in_sq;
                continue;
            }
            if (c == '"' && !in_sq && (i == 0 || src[i - 1] != '\\')) {
                in_dq = !in_dq;
                continue;
            }
            if (!in_sq && !in_dq) {
                if (c == '[' || c == '{') depth++;
                else if (c == ']' || c == '}') { if (depth > 0) depth--; }
            }
        }
        if (c == ',' && !in_sq && !in_dq && depth == 0) {
            const char* item = src + start;
            size_t ilen = i - start;
            while (ilen > 0 && isspace((unsigned char)*item)) { item++; ilen--; }
            while (ilen > 0 && isspace((unsigned char)item[ilen - 1])) { ilen--; }
            if (ilen > 0) cb(item, ilen, ctx);
            start = i + 1;
        }
    }
}

static void parse_flow_map(const char* src, size_t len, FlowKVCallback cb, void* ctx) {
    while (len > 0 && isspace((unsigned char)*src)) { src++; len--; }
    while (len > 0 && isspace((unsigned char)src[len - 1])) { len--; }
    if (len < 2 || src[0] != '{' || src[len - 1] != '}') return;
    src++;
    len -= 2;

    bool in_sq = false, in_dq = false;
    int depth = 0;
    size_t start = 0;
    for (size_t i = 0; i <= len; ++i) {
        char c = (i < len) ? src[i] : ',';
        if (i < len) {
            if (c == '\'' && !in_dq) {
                if (in_sq && i + 1 < len && src[i + 1] == '\'') { i++; continue; }
                in_sq = !in_sq;
                continue;
            }
            if (c == '"' && !in_sq && (i == 0 || src[i - 1] != '\\')) {
                in_dq = !in_dq;
                continue;
            }
            if (!in_sq && !in_dq) {
                if (c == '[' || c == '{') depth++;
                else if (c == ']' || c == '}') { if (depth > 0) depth--; }
            }
        }
        if (c == ',' && !in_sq && !in_dq && depth == 0) {
            const char* seg = src + start;
            size_t slen = i - start;
            /* Find first ':' outside quotes/brackets */
            bool ksq = false, kdq = false;
            size_t colon = slen;
            for (size_t j = 0; j < slen; ++j) {
                char ch = seg[j];
                if (ch == '\'' && !kdq) ksq = !ksq;
                else if (ch == '"' && !ksq && (j == 0 || seg[j - 1] != '\\')) kdq = !kdq;
                else if (ch == ':' && !ksq && !kdq) {
                    colon = j;
                    break;
                }
            }
            if (colon < slen) {
                char kbuf[128];
                yaml_decode_scalar(seg, colon, kbuf, sizeof(kbuf));
                const char* v = seg + colon + 1;
                size_t vlen = slen - colon - 1;
                while (vlen > 0 && isspace((unsigned char)*v)) { v++; vlen--; }
                while (vlen > 0 && isspace((unsigned char)v[vlen - 1])) { vlen--; }
                if (kbuf[0]) cb(kbuf, v, vlen, ctx);
            }
            start = i + 1;
        }
    }
}

static void proxy_flow_kv_cb(const char* key, const char* val_raw, size_t val_len, void* ctx) {
    ProxyBuilder* b = (ProxyBuilder*)ctx;
    if (val_len >= 2 && val_raw[0] == '{' && val_raw[val_len - 1] == '}') {
        /* Recurse into nested ws-opts / ws-headers / headers */
        parse_flow_map(val_raw, val_len, proxy_flow_kv_cb, ctx);
        return;
    }
    char vbuf[512];
    yaml_decode_scalar(val_raw, val_len, vbuf, sizeof(vbuf));
    proxy_builder_apply_kv(b, key, vbuf);
}

typedef struct {
    char name[ENDPOINT_LABEL_LEN];
    ClashGroupType type;
    char test_url[256];
    int interval;
    int tolerance;
    char** members;
    int member_count;
    int member_cap;
    bool active;
} GroupBuilder;

static void group_builder_reset(GroupBuilder* gb) {
    for (int i = 0; i < gb->member_count; ++i) free(gb->members[i]);
    free(gb->members);
    memset(gb, 0, sizeof(*gb));
    snprintf(gb->test_url, sizeof(gb->test_url), "http://www.gstatic.com/generate_204");
    gb->interval = 300;
    gb->tolerance = 150;
}

static void group_builder_add_member(GroupBuilder* gb, const char* member) {
    if (!member || !member[0]) return;
    if (gb->member_count >= gb->member_cap) {
        int next = gb->member_cap == 0 ? 16 : gb->member_cap * 2;
        char** grown = (char**)realloc(gb->members, (size_t)next * sizeof(char*));
        if (!grown) return;
        gb->members = grown;
        gb->member_cap = next;
    }
    size_t l = strlen(member);
    char* dup = (char*)malloc(l + 1);
    if (!dup) return;
    memcpy(dup, member, l + 1);
    gb->members[gb->member_count++] = dup;
}

static ClashGroupType parse_group_type(const char* s) {
    if (strcasecmp_y(s, "url-test") == 0) return CLASH_GROUP_URL_TEST;
    if (strcasecmp_y(s, "fallback") == 0) return CLASH_GROUP_FALLBACK;
    if (strcasecmp_y(s, "load-balance") == 0) return CLASH_GROUP_LOAD_BALANCE;
    if (strcasecmp_y(s, "relay") == 0) return CLASH_GROUP_RELAY;
    return CLASH_GROUP_SELECT;
}

static void group_flow_member_cb(const char* item_raw, size_t item_len, void* ctx) {
    GroupBuilder* gb = (GroupBuilder*)ctx;
    char mbuf[256];
    yaml_decode_scalar(item_raw, item_len, mbuf, sizeof(mbuf));
    if (mbuf[0]) group_builder_add_member(gb, mbuf);
}

static void group_flow_kv_cb(const char* key, const char* val_raw, size_t val_len, void* ctx) {
    GroupBuilder* gb = (GroupBuilder*)ctx;
    if (strcasecmp_y(key, "proxies") == 0 && val_len >= 2 && val_raw[0] == '[') {
        parse_flow_list(val_raw, val_len, group_flow_member_cb, gb);
        return;
    }
    char vbuf[512];
    yaml_decode_scalar(val_raw, val_len, vbuf, sizeof(vbuf));
    if (strcasecmp_y(key, "name") == 0) snprintf(gb->name, sizeof(gb->name), "%s", vbuf);
    else if (strcasecmp_y(key, "type") == 0) gb->type = parse_group_type(vbuf);
    else if (strcasecmp_y(key, "url") == 0 && vbuf[0]) snprintf(gb->test_url, sizeof(gb->test_url), "%s", vbuf);
    else if (strcasecmp_y(key, "interval") == 0 && atoi(vbuf) > 0) gb->interval = atoi(vbuf);
    else if (strcasecmp_y(key, "tolerance") == 0 && atoi(vbuf) > 0) gb->tolerance = atoi(vbuf);
}

static void group_builder_commit(ClashConfig* cfg, GroupBuilder* gb) {
    if (!gb->active || !gb->name[0]) {
        group_builder_reset(gb);
        return;
    }
    ClashProxyGroup* g = clash_config_add_group(cfg, gb->name, gb->type);
    if (g) {
        snprintf(g->test_url, sizeof(g->test_url), "%s", gb->test_url);
        g->interval = gb->interval > 0 ? gb->interval : 300;
        g->tolerance = gb->tolerance > 0 ? gb->tolerance : 150;
        for (int i = 0; i < gb->member_count; ++i) {
            clash_group_add_member(g, gb->members[i]);
        }
    }
    group_builder_reset(gb);
}

typedef enum {
    SEC_ROOT = 0,
    SEC_PROXIES,
    SEC_PROXY_GROUPS,
    SEC_RULES,
    SEC_HOSTS,
    SEC_DNS,
    SEC_TUN,
    SEC_OTHER
} YamlSection;

int clash_config_load_yaml_string(ClashConfig* cfg, const char* yaml_text, char* err_buf, size_t err_size) {
    if (!cfg || !yaml_text) {
        if (err_buf) snprintf(err_buf, err_size, "empty yaml input");
        return -1;
    }

    /* Strip UTF-8 BOM if present */
    if ((unsigned char)yaml_text[0] == 0xEF &&
        (unsigned char)yaml_text[1] == 0xBB &&
        (unsigned char)yaml_text[2] == 0xBF) {
        yaml_text += 3;
    }

    YamlSection section = SEC_ROOT;
    ProxyBuilder pb;
    GroupBuilder gb;
    memset(&pb, 0, sizeof(pb));
    memset(&gb, 0, sizeof(gb));
    proxy_builder_reset(&pb);
    group_builder_reset(&gb);

    int item_indent = -1;
    bool in_group_proxies_list = false;
    char current_host_key[256] = {0};

    const char* cursor = yaml_text;
    while (*cursor) {
        const char* eol = strchr(cursor, '\n');
        size_t line_len = eol ? (size_t)(eol - cursor) : strlen(cursor);
        if (line_len > 0 && cursor[line_len - 1] == '\r') line_len--;

        /* Copy line into buffer (heap-backed for long flow-style proxy-group lines) */
        char stack_buf[4096];
        char* line = stack_buf;
        if (line_len >= sizeof(stack_buf)) {
            line = (char*)malloc(line_len + 1);
            if (!line) {
                cursor = eol ? eol + 1 : cursor + strlen(cursor);
                continue;
            }
        }
        memcpy(line, cursor, line_len);
        line[line_len] = '\0';
        cursor = eol ? eol + 1 : cursor + strlen(cursor);

        /* Compute indentation */
        int indent = 0;
        while (line[indent] == ' ') indent++;
        if (line[indent] == '\t') {
            while (line[indent] == ' ' || line[indent] == '\t') indent++;
        }
        const char* trimmed = line + indent;
        if (trimmed[0] == '\0' || trimmed[0] == '#') {
            if (line != stack_buf) free(line);
            continue;
        }

        /* Top-level key (indent == 0) */
        if (indent == 0 && trimmed[0] != '-') {
            if (pb.active) proxy_builder_commit(cfg, &pb);
            if (gb.active) group_builder_commit(cfg, &gb);
            in_group_proxies_list = false;
            current_host_key[0] = '\0';
            item_indent = -1;

            char key[128];
            const char* vp = NULL;
            size_t vl = 0;
            if (split_yaml_kv(trimmed, key, sizeof(key), &vp, &vl)) {
                char val[512];
                yaml_decode_scalar(vp, vl, val, sizeof(val));

                if (strcasecmp_y(key, "proxies") == 0) {
                    section = SEC_PROXIES;
                } else if (strcasecmp_y(key, "proxy-groups") == 0) {
                    section = SEC_PROXY_GROUPS;
                } else if (strcasecmp_y(key, "rules") == 0) {
                    section = SEC_RULES;
                } else if (strcasecmp_y(key, "hosts") == 0) {
                    section = SEC_HOSTS;
                } else if (strcasecmp_y(key, "dns") == 0) {
                    section = SEC_DNS;
                } else if (strcasecmp_y(key, "tun") == 0) {
                    section = SEC_TUN;
                } else if (vl == 0) {
                    section = SEC_OTHER;
                } else {
                    section = SEC_ROOT;
                    if (strcasecmp_y(key, "mixed-port") == 0) cfg->mixed_port = atoi(val);
                    else if (strcasecmp_y(key, "port") == 0) cfg->http_port = atoi(val);
                    else if (strcasecmp_y(key, "socks-port") == 0) cfg->socks_port = atoi(val);
                    else if (strcasecmp_y(key, "allow-lan") == 0) cfg->allow_lan = parse_yaml_bool(val);
                    else if (strcasecmp_y(key, "bind-address") == 0) snprintf(cfg->bind_address, sizeof(cfg->bind_address), "%s", val);
                    else if (strcasecmp_y(key, "mode") == 0) cfg->mode = clash_mode_from_string(val);
                    else if (strcasecmp_y(key, "log-level") == 0) cfg->log_level = clash_log_level_from_string(val);
                    else if (strcasecmp_y(key, "external-controller") == 0) snprintf(cfg->external_controller, sizeof(cfg->external_controller), "%s", val);
                    else if (strcasecmp_y(key, "secret") == 0) snprintf(cfg->secret, sizeof(cfg->secret), "%s", val);
                }
            }
            if (line != stack_buf) free(line);
            continue;
        }

        /* Section body handling */
        if (section == SEC_PROXIES) {
            if (trimmed[0] == '-' && (trimmed[1] == ' ' || trimmed[1] == '\0' || trimmed[1] == '\t')) {
                if (item_indent < 0 || indent <= item_indent) {
                    if (pb.active) proxy_builder_commit(cfg, &pb);
                    proxy_builder_reset(&pb);
                    pb.active = true;
                    item_indent = indent;

                    const char* after = trimmed + 1;
                    while (*after && isspace((unsigned char)*after)) after++;
                    size_t alen = strlen(after);
                    while (alen > 0 && isspace((unsigned char)after[alen - 1])) alen--;

                    if (alen >= 2 && after[0] == '{') {
                        parse_flow_map(after, alen, proxy_flow_kv_cb, &pb);
                        proxy_builder_commit(cfg, &pb);
                    } else if (alen > 0) {
                        char k[128];
                        const char* vp = NULL;
                        size_t vl = 0;
                        if (split_yaml_kv(after, k, sizeof(k), &vp, &vl)) {
                            if (vl >= 2 && vp[0] == '{') {
                                parse_flow_map(vp, vl, proxy_flow_kv_cb, &pb);
                            } else {
                                char v[512];
                                yaml_decode_scalar(vp, vl, v, sizeof(v));
                                proxy_builder_apply_kv(&pb, k, v);
                            }
                        }
                    }
                }
            } else if (pb.active) {
                char k[128];
                const char* vp = NULL;
                size_t vl = 0;
                if (split_yaml_kv(trimmed, k, sizeof(k), &vp, &vl)) {
                    if (vl >= 2 && vp[0] == '{') {
                        parse_flow_map(vp, vl, proxy_flow_kv_cb, &pb);
                    } else if (vl > 0) {
                        char v[512];
                        yaml_decode_scalar(vp, vl, v, sizeof(v));
                        proxy_builder_apply_kv(&pb, k, v);
                    }
                }
            }
        } else if (section == SEC_PROXY_GROUPS) {
            if (trimmed[0] == '-' && (trimmed[1] == ' ' || trimmed[1] == '\0' || trimmed[1] == '\t')) {
                if (item_indent < 0 || indent <= item_indent) {
                    if (gb.active) group_builder_commit(cfg, &gb);
                    group_builder_reset(&gb);
                    gb.active = true;
                    item_indent = indent;
                    in_group_proxies_list = false;

                    const char* after = trimmed + 1;
                    while (*after && isspace((unsigned char)*after)) after++;
                    size_t alen = strlen(after);
                    while (alen > 0 && isspace((unsigned char)after[alen - 1])) alen--;

                    if (alen >= 2 && after[0] == '{') {
                        parse_flow_map(after, alen, group_flow_kv_cb, &gb);
                        group_builder_commit(cfg, &gb);
                    } else if (alen > 0) {
                        char k[128];
                        const char* vp = NULL;
                        size_t vl = 0;
                        if (split_yaml_kv(after, k, sizeof(k), &vp, &vl)) {
                            group_flow_kv_cb(k, vp, vl, &gb);
                            if (strcasecmp_y(k, "proxies") == 0 && vl == 0) {
                                in_group_proxies_list = true;
                            }
                        }
                    }
                } else if (gb.active && in_group_proxies_list) {
                    const char* after = trimmed + 1;
                    char member[256];
                    yaml_decode_scalar(after, strlen(after), member, sizeof(member));
                    if (member[0]) group_builder_add_member(&gb, member);
                }
            } else if (gb.active) {
                char k[128];
                const char* vp = NULL;
                size_t vl = 0;
                if (split_yaml_kv(trimmed, k, sizeof(k), &vp, &vl)) {
                    if (strcasecmp_y(k, "proxies") == 0) {
                        if (vl >= 2 && vp[0] == '[') {
                            parse_flow_list(vp, vl, group_flow_member_cb, &gb);
                            in_group_proxies_list = false;
                        } else {
                            in_group_proxies_list = true;
                        }
                    } else {
                        in_group_proxies_list = false;
                        group_flow_kv_cb(k, vp, vl, &gb);
                    }
                }
            }
        } else if (section == SEC_RULES) {
            if (trimmed[0] == '-' && (trimmed[1] == ' ' || trimmed[1] == '\t')) {
                const char* after = trimmed + 1;
                char rule_str[1024];
                yaml_decode_scalar(after, strlen(after), rule_str, sizeof(rule_str));
                if (rule_str[0]) {
                    /* Tolerate unsupported exotic Meta rules (like RULE-SET/GEOSITE) by skipping rather than crashing load */
                    clash_config_add_rule_line(cfg, rule_str, NULL, 0);
                }
            }
        } else if (section == SEC_HOSTS) {
            if (trimmed[0] == '-' && (trimmed[1] == ' ' || trimmed[1] == '\t') && current_host_key[0]) {
                char hval[256];
                yaml_decode_scalar(trimmed + 1, strlen(trimmed + 1), hval, sizeof(hval));
                if (hval[0]) clash_config_add_host(cfg, current_host_key, hval);
            } else {
                char hkey[256];
                const char* vp = NULL;
                size_t vl = 0;
                if (split_yaml_kv(trimmed, hkey, sizeof(hkey), &vp, &vl)) {
                    snprintf(current_host_key, sizeof(current_host_key), "%s", hkey);
                    if (vl >= 2 && vp[0] == '[') {
                        /* Flow list of IPs/domains */
                        const char* p = vp + 1;
                        size_t rem = vl - 2;
                        size_t st = 0;
                        for (size_t i = 0; i <= rem; ++i) {
                            if (i == rem || p[i] == ',') {
                                char hval[256];
                                yaml_decode_scalar(p + st, i - st, hval, sizeof(hval));
                                if (hval[0]) clash_config_add_host(cfg, hkey, hval);
                                st = i + 1;
                            }
                        }
                    } else if (vl > 0) {
                        char hval[256];
                        yaml_decode_scalar(vp, vl, hval, sizeof(hval));
                        if (hval[0]) clash_config_add_host(cfg, hkey, hval);
                    }
                }
            }
        } else if (section == SEC_DNS) {
            char k[128];
            const char* vp = NULL;
            size_t vl = 0;
            if (split_yaml_kv(trimmed, k, sizeof(k), &vp, &vl) && vl > 0) {
                char v[256];
                yaml_decode_scalar(vp, vl, v, sizeof(v));
                if (strcasecmp_y(k, "enable") == 0) cfg->dns_enable = parse_yaml_bool(v);
                else if (strcasecmp_y(k, "use-hosts") == 0) cfg->dns_use_hosts = parse_yaml_bool(v);
                else if (strcasecmp_y(k, "listen") == 0) snprintf(cfg->dns_listen, sizeof(cfg->dns_listen), "%s", v);
                else if (strcasecmp_y(k, "enhanced-mode") == 0) snprintf(cfg->dns_enhanced_mode, sizeof(cfg->dns_enhanced_mode), "%s", v);
            }
        } else if (section == SEC_TUN) {
            char k[128];
            const char* vp = NULL;
            size_t vl = 0;
            if (split_yaml_kv(trimmed, k, sizeof(k), &vp, &vl) && vl > 0) {
                char v[256];
                yaml_decode_scalar(vp, vl, v, sizeof(v));
                if (strcasecmp_y(k, "enable") == 0) cfg->tun.enable = parse_yaml_bool(v);
                else if (strcasecmp_y(k, "driver") == 0) snprintf(cfg->tun.driver, sizeof(cfg->tun.driver), "%s", v);
                else if (strcasecmp_y(k, "device") == 0) snprintf(cfg->tun.device, sizeof(cfg->tun.device), "%s", v);
                else if (strcasecmp_y(k, "mtu") == 0 && atoi(v) > 0) cfg->tun.mtu = atoi(v);
                else if (strcasecmp_y(k, "inet4-address") == 0) snprintf(cfg->tun.inet4_address, sizeof(cfg->tun.inet4_address), "%s", v);
                else if (strcasecmp_y(k, "auto-route") == 0) cfg->tun.auto_route = parse_yaml_bool(v);
                else if (strcasecmp_y(k, "auto-detect-interface") == 0) cfg->tun.auto_detect_interface = parse_yaml_bool(v);
            }
        }

        if (line != stack_buf) free(line);
    }

    if (pb.active) proxy_builder_commit(cfg, &pb);
    if (gb.active) group_builder_commit(cfg, &gb);
    group_builder_reset(&gb);

    clash_config_ensure_global_group(cfg);

    /* Ensure at least localhost is in hosts */
    clash_config_add_host(cfg, "localhost", "127.0.0.1");

    return 0;
}

int clash_config_load_yaml_file(ClashConfig* cfg, const char* path, char* err_buf, size_t err_size) {
    if (!cfg || !path || !path[0]) {
        if (err_buf) snprintf(err_buf, err_size, "invalid yaml file path");
        return -1;
    }
    FILE* f = fopen(path, "rb");
    if (!f) {
        if (err_buf) snprintf(err_buf, err_size, "cannot open file: %s", path);
        return -1;
    }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0 || sz > 32 * 1024 * 1024) {
        fclose(f);
        if (err_buf) snprintf(err_buf, err_size, "invalid file size: %ld", sz);
        return -1;
    }
    char* buf = (char*)malloc((size_t)sz + 1);
    if (!buf) {
        fclose(f);
        return -1;
    }
    size_t read_n = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[read_n] = '\0';

    snprintf(cfg->source_path, sizeof(cfg->source_path), "%s", path);
    int rc = clash_config_load_yaml_string(cfg, buf, err_buf, err_size);
    free(buf);
    return rc;
}

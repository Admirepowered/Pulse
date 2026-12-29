#include "clash/clash.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !PLATFORM_IS_WINDOWS
#include <arpa/inet.h>
#include <netdb.h>
#include <strings.h>
#endif

static int strcasecmp_r(const char* a, const char* b) {
#if PLATFORM_IS_WINDOWS
    return _stricmp(a, b);
#else
    return strcasecmp(a, b);
#endif
}

static bool contains_ci(const char* haystack, const char* needle) {
    if (!haystack || !needle || !needle[0]) return false;
    size_t nlen = strlen(needle);
    for (const char* p = haystack; *p; ++p) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            ++i;
        }
        if (i == nlen) return true;
    }
    return false;
}

static char* trim_ws(char* s) {
    while (*s && isspace((unsigned char)*s)) s++;
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) {
        s[--len] = '\0';
    }
    return s;
}

/* Split a rule line by top-level commas, preserving commas inside parentheses. */
static int split_rule_line(const char* line, char parts[][512], int max_parts) {
    int count = 0;
    int depth = 0;
    const char* start = line;
    const char* p = line;

    while (*p && count < max_parts) {
        if (*p == '(') {
            depth++;
        } else if (*p == ')') {
            if (depth > 0) depth--;
        } else if (*p == ',' && depth == 0) {
            size_t len = (size_t)(p - start);
            if (len >= 512) len = 511;
            memcpy(parts[count], start, len);
            parts[count][len] = '\0';
            char* t = trim_ws(parts[count]);
            if (t != parts[count]) memmove(parts[count], t, strlen(t) + 1);
            count++;
            start = p + 1;
        }
        p++;
    }
    if (count < max_parts) {
        size_t len = (size_t)(p - start);
        if (len >= 512) len = 511;
        memcpy(parts[count], start, len);
        parts[count][len] = '\0';
        char* t = trim_ws(parts[count]);
        if (t != parts[count]) memmove(parts[count], t, strlen(t) + 1);
        count++;
    }
    return count;
}

static bool parse_cidr(const char* text, int* out_family, uint8_t out_addr[16], int* out_prefix) {
    char buf[128];
    snprintf(buf, sizeof(buf), "%s", text);
    char* slash = strchr(buf, '/');
    int prefix = -1;
    if (slash) {
        *slash = '\0';
        prefix = atoi(slash + 1);
    }
    memset(out_addr, 0, 16);
    if (inet_pton(AF_INET, buf, out_addr) == 1) {
        if (prefix < 0) prefix = 32;
        if (prefix > 32) return false;
        *out_family = AF_INET;
        *out_prefix = prefix;
        return true;
    }
    if (inet_pton(AF_INET6, buf, out_addr) == 1) {
        if (prefix < 0) prefix = 128;
        if (prefix > 128) return false;
        *out_family = AF_INET6;
        *out_prefix = prefix;
        return true;
    }
    return false;
}

static bool cidr_contains(int family, const uint8_t net_addr[16], int prefix_len,
                          int ip_family, const uint8_t ip_addr[16]) {
    if (family != ip_family) return false;
    int full_bytes = prefix_len / 8;
    int rem_bits = prefix_len % 8;
    if (full_bytes > 0 && memcmp(net_addr, ip_addr, (size_t)full_bytes) != 0) {
        return false;
    }
    if (rem_bits > 0) {
        uint8_t mask = (uint8_t)(0xFFu << (8 - rem_bits));
        if ((net_addr[full_bytes] & mask) != (ip_addr[full_bytes] & mask)) {
            return false;
        }
    }
    return true;
}

static bool parse_port_range(const char* text, uint16_t* min_p, uint16_t* max_p) {
    const char* dash = strchr(text, '-');
    if (dash) {
        int a = atoi(text);
        int b = atoi(dash + 1);
        if (a <= 0 || a > 65535 || b <= 0 || b > 65535 || a > b) return false;
        *min_p = (uint16_t)a;
        *max_p = (uint16_t)b;
        return true;
    }
    int p = atoi(text);
    if (p <= 0 || p > 65535) return false;
    *min_p = (uint16_t)p;
    *max_p = (uint16_t)p;
    return true;
}

void clash_rule_destroy(ClashRule* rule) {
    if (!rule) return;
    for (int i = 0; i < rule->sub_rule_count; ++i) {
        clash_rule_destroy(rule->sub_rules[i]);
    }
    free(rule->sub_rules);
    free(rule);
}

static ClashRule* parse_rule_parts(const char* type_str, const char* payload,
                                   const char* target, char params[][512], int param_count,
                                   char* err_buf, size_t err_size) {
    ClashRule* r = (ClashRule*)calloc(1, sizeof(ClashRule));
    if (!r) return NULL;
    snprintf(r->payload, sizeof(r->payload), "%s", payload ? payload : "");
    snprintf(r->target, sizeof(r->target), "%s", target ? target : "");

    for (int i = 0; i < param_count; ++i) {
        if (strcasecmp_r(params[i], "no-resolve") == 0) {
            r->no_resolve = true;
        }
    }

    if (strcasecmp_r(type_str, "DOMAIN") == 0) {
        r->type = CLASH_RULE_DOMAIN;
    } else if (strcasecmp_r(type_str, "DOMAIN-SUFFIX") == 0) {
        r->type = CLASH_RULE_DOMAIN_SUFFIX;
    } else if (strcasecmp_r(type_str, "DOMAIN-KEYWORD") == 0) {
        r->type = CLASH_RULE_DOMAIN_KEYWORD;
    } else if (strcasecmp_r(type_str, "IP-CIDR") == 0 || strcasecmp_r(type_str, "IP-CIDR6") == 0) {
        r->type = (strcasecmp_r(type_str, "IP-CIDR6") == 0) ? CLASH_RULE_IP_CIDR6 : CLASH_RULE_IP_CIDR;
        if (!parse_cidr(r->payload, &r->ip_family, r->ip_bytes, &r->prefix_len)) {
            if (err_buf) snprintf(err_buf, err_size, "invalid CIDR: %s", r->payload);
            clash_rule_destroy(r);
            return NULL;
        }
    } else if (strcasecmp_r(type_str, "SRC-IP-CIDR") == 0) {
        r->type = CLASH_RULE_SRC_IP_CIDR;
        r->no_resolve = true;
        if (!parse_cidr(r->payload, &r->ip_family, r->ip_bytes, &r->prefix_len)) {
            if (err_buf) snprintf(err_buf, err_size, "invalid SRC-IP-CIDR: %s", r->payload);
            clash_rule_destroy(r);
            return NULL;
        }
    } else if (strcasecmp_r(type_str, "GEOIP") == 0) {
        r->type = CLASH_RULE_GEOIP;
    } else if (strcasecmp_r(type_str, "DST-PORT") == 0) {
        r->type = CLASH_RULE_DST_PORT;
        if (!parse_port_range(r->payload, &r->port_min, &r->port_max)) {
            if (err_buf) snprintf(err_buf, err_size, "invalid DST-PORT: %s", r->payload);
            clash_rule_destroy(r);
            return NULL;
        }
    } else if (strcasecmp_r(type_str, "SRC-PORT") == 0) {
        r->type = CLASH_RULE_SRC_PORT;
        if (!parse_port_range(r->payload, &r->port_min, &r->port_max)) {
            if (err_buf) snprintf(err_buf, err_size, "invalid SRC-PORT: %s", r->payload);
            clash_rule_destroy(r);
            return NULL;
        }
    } else if (strcasecmp_r(type_str, "NETWORK") == 0) {
        r->type = CLASH_RULE_NETWORK;
        if (strcasecmp_r(r->payload, "udp") == 0) {
            r->network_is_udp = 1;
        } else if (strcasecmp_r(r->payload, "tcp") == 0) {
            r->network_is_udp = 0;
        } else {
            if (err_buf) snprintf(err_buf, err_size, "invalid NETWORK: %s", r->payload);
            clash_rule_destroy(r);
            return NULL;
        }
    } else if (strcasecmp_r(type_str, "PROCESS-NAME") == 0 || strcasecmp_r(type_str, "PROCESS-PATH") == 0) {
        r->type = CLASH_RULE_PROCESS_NAME;
    } else if (strcasecmp_r(type_str, "MATCH") == 0 || strcasecmp_r(type_str, "FINAL") == 0) {
        r->type = CLASH_RULE_MATCH;
    } else if (strcasecmp_r(type_str, "AND") == 0 ||
               strcasecmp_r(type_str, "OR") == 0 ||
               strcasecmp_r(type_str, "NOT") == 0) {
        if (strcasecmp_r(type_str, "AND") == 0) r->type = CLASH_RULE_AND;
        else if (strcasecmp_r(type_str, "OR") == 0) r->type = CLASH_RULE_OR;
        else r->type = CLASH_RULE_NOT;

        size_t plen = strlen(r->payload);
        if (plen < 2 || r->payload[0] != '(' || r->payload[plen - 1] != ')') {
            if (err_buf) snprintf(err_buf, err_size, "invalid logic rule payload: %s", r->payload);
            clash_rule_destroy(r);
            return NULL;
        }
        char inner[512];
        size_t inner_len = plen - 2;
        if (inner_len >= sizeof(inner)) inner_len = sizeof(inner) - 1;
        memcpy(inner, r->payload + 1, inner_len);
        inner[inner_len] = '\0';

        char sub_raw[CLASH_MAX_SUB_RULES][512];
        int sub_n = split_rule_line(inner, sub_raw, CLASH_MAX_SUB_RULES);
        if (sub_n <= 0 || (r->type == CLASH_RULE_NOT && sub_n != 1)) {
            if (err_buf) snprintf(err_buf, err_size, "invalid sub-rule count in %s", type_str);
            clash_rule_destroy(r);
            return NULL;
        }

        r->sub_rules = (ClashRule**)calloc((size_t)sub_n, sizeof(ClashRule*));
        if (!r->sub_rules) {
            clash_rule_destroy(r);
            return NULL;
        }
        for (int i = 0; i < sub_n; ++i) {
            size_t slen = strlen(sub_raw[i]);
            if (slen < 2 || sub_raw[i][0] != '(' || sub_raw[i][slen - 1] != ')') {
                if (err_buf) snprintf(err_buf, err_size, "malformed sub-rule: %s", sub_raw[i]);
                clash_rule_destroy(r);
                return NULL;
            }
            char sub_inner[512];
            size_t silen = slen - 2;
            if (silen >= sizeof(sub_inner)) silen = sizeof(sub_inner) - 1;
            memcpy(sub_inner, sub_raw[i] + 1, silen);
            sub_inner[silen] = '\0';

            char toks[8][512];
            int tn = split_rule_line(sub_inner, toks, 8);
            if (tn < 2) {
                if (err_buf) snprintf(err_buf, err_size, "invalid sub-rule tokens: %s", sub_inner);
                clash_rule_destroy(r);
                return NULL;
            }
            ClashRule* child = parse_rule_parts(toks[0], toks[1], "", toks + 2, tn - 2, err_buf, err_size);
            if (!child) {
                clash_rule_destroy(r);
                return NULL;
            }
            r->sub_rules[r->sub_rule_count++] = child;
        }
    } else {
        if (err_buf) snprintf(err_buf, err_size, "unsupported rule type: %s", type_str);
        clash_rule_destroy(r);
        return NULL;
    }

    return r;
}

ClashRule* clash_rule_parse_line(const char* line, char* err_buf, size_t err_size) {
    if (!line || !line[0]) return NULL;
    char parts[8][512];
    int n = split_rule_line(line, parts, 8);
    if (n == 2) {
        return parse_rule_parts(parts[0], "", parts[1], NULL, 0, err_buf, err_size);
    }
    if (n >= 3) {
        return parse_rule_parts(parts[0], parts[1], parts[2], parts + 3, n - 3, err_buf, err_size);
    }
    if (err_buf) snprintf(err_buf, err_size, "invalid rule format: %s", line);
    return NULL;
}

static bool resolve_ip_for_rule(const ClashConfig* cfg, const char* host, const char* dst_ip,
                                bool no_resolve, int* out_family, uint8_t out_addr[16]) {
    if (dst_ip && dst_ip[0]) {
        if (inet_pton(AF_INET, dst_ip, out_addr) == 1) {
            *out_family = AF_INET;
            return true;
        }
        if (inet_pton(AF_INET6, dst_ip, out_addr) == 1) {
            *out_family = AF_INET6;
            return true;
        }
    }
    if (host && host[0]) {
        if (inet_pton(AF_INET, host, out_addr) == 1) {
            *out_family = AF_INET;
            return true;
        }
        if (inet_pton(AF_INET6, host, out_addr) == 1) {
            *out_family = AF_INET6;
            return true;
        }
        /* Check static hosts first */
        char host_ip[64] = {0};
        char host_alias[256] = {0};
        const char* lookup_host = host;
        if (clash_hosts_resolve(cfg, host, host_ip, sizeof(host_ip), host_alias, sizeof(host_alias))) {
            if (host_ip[0]) {
                if (inet_pton(AF_INET, host_ip, out_addr) == 1) {
                    *out_family = AF_INET;
                    return true;
                }
                if (inet_pton(AF_INET6, host_ip, out_addr) == 1) {
                    *out_family = AF_INET6;
                    return true;
                }
            }
            if (host_alias[0]) lookup_host = host_alias;
        }
        if (no_resolve) return false;

        struct addrinfo hints;
        struct addrinfo* res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(lookup_host, NULL, &hints, &res) == 0 && res) {
            bool ok = false;
            for (struct addrinfo* cur = res; cur; cur = cur->ai_next) {
                if (cur->ai_family == AF_INET) {
                    struct sockaddr_in* sin = (struct sockaddr_in*)cur->ai_addr;
                    memcpy(out_addr, &sin->sin_addr, 4);
                    *out_family = AF_INET;
                    ok = true;
                    break;
                }
            }
            if (!ok) {
                for (struct addrinfo* cur = res; cur; cur = cur->ai_next) {
                    if (cur->ai_family == AF_INET6) {
                        struct sockaddr_in6* sin6 = (struct sockaddr_in6*)cur->ai_addr;
                        memcpy(out_addr, &sin6->sin6_addr, 16);
                        *out_family = AF_INET6;
                        ok = true;
                        break;
                    }
                }
            }
            freeaddrinfo(res);
            return ok;
        }
    }
    return false;
}

bool clash_rule_match(const ClashConfig* cfg, const ClashRule* rule,
                      const char* host, const char* dst_ip, uint16_t dst_port,
                      const char* src_ip, uint16_t src_port, bool is_udp,
                      const char* process_name) {
    if (!rule) return false;
    switch (rule->type) {
        case CLASH_RULE_MATCH:
            return true;
        case CLASH_RULE_DOMAIN:
            return host && host[0] && strcasecmp_r(host, rule->payload) == 0;
        case CLASH_RULE_DOMAIN_SUFFIX: {
            if (!host || !host[0]) return false;
            size_t hlen = strlen(host);
            size_t slen = strlen(rule->payload);
            if (slen == 0) return false;
            if (strcasecmp_r(host, rule->payload) == 0) return true;
            return hlen > slen && host[hlen - slen - 1] == '.' &&
                   strcasecmp_r(host + (hlen - slen), rule->payload) == 0;
        }
        case CLASH_RULE_DOMAIN_KEYWORD:
            return host && contains_ci(host, rule->payload);
        case CLASH_RULE_IP_CIDR:
        case CLASH_RULE_IP_CIDR6: {
            int fam = 0;
            uint8_t ip[16];
            if (!resolve_ip_for_rule(cfg, host, dst_ip, rule->no_resolve, &fam, ip)) {
                return false;
            }
            return cidr_contains(rule->ip_family, rule->ip_bytes, rule->prefix_len, fam, ip);
        }
        case CLASH_RULE_SRC_IP_CIDR: {
            if (!src_ip || !src_ip[0]) return false;
            int fam = 0;
            uint8_t ip[16];
            if (inet_pton(AF_INET, src_ip, ip) == 1) fam = AF_INET;
            else if (inet_pton(AF_INET6, src_ip, ip) == 1) fam = AF_INET6;
            else return false;
            return cidr_contains(rule->ip_family, rule->ip_bytes, rule->prefix_len, fam, ip);
        }
        case CLASH_RULE_GEOIP: {
            if (!cfg || !cfg->mmdb_handle) return false;
            int fam = 0;
            uint8_t ip[16];
            if (!resolve_ip_for_rule(cfg, host, dst_ip, rule->no_resolve, &fam, ip)) {
                return false;
            }
            char code[16] = {0};
            if (mmdb_lookup_country_code(cfg->mmdb_handle, fam, ip, code, sizeof(code)) != 0) {
                return false;
            }
            return strcasecmp_r(code, rule->payload) == 0;
        }
        case CLASH_RULE_DST_PORT:
            return dst_port >= rule->port_min && dst_port <= rule->port_max;
        case CLASH_RULE_SRC_PORT:
            return src_port >= rule->port_min && src_port <= rule->port_max;
        case CLASH_RULE_NETWORK:
            return (is_udp ? 1 : 0) == rule->network_is_udp;
        case CLASH_RULE_PROCESS_NAME:
            return process_name && process_name[0] && strcasecmp_r(process_name, rule->payload) == 0;
        case CLASH_RULE_AND:
            if (rule->sub_rule_count == 0) return false;
            for (int i = 0; i < rule->sub_rule_count; ++i) {
                if (!clash_rule_match(cfg, rule->sub_rules[i], host, dst_ip, dst_port,
                                      src_ip, src_port, is_udp, process_name)) {
                    return false;
                }
            }
            return true;
        case CLASH_RULE_OR:
            for (int i = 0; i < rule->sub_rule_count; ++i) {
                if (clash_rule_match(cfg, rule->sub_rules[i], host, dst_ip, dst_port,
                                     src_ip, src_port, is_udp, process_name)) {
                    return true;
                }
            }
            return false;
        case CLASH_RULE_NOT:
            if (rule->sub_rule_count == 0) return false;
            return !clash_rule_match(cfg, rule->sub_rules[0], host, dst_ip, dst_port,
                                     src_ip, src_port, is_udp, process_name);
        default:
            return false;
    }
}

static void append_chain_label(char* chain, size_t chain_sz, const char* part) {
    if (!part || !part[0]) return;
    size_t cur = strlen(chain);
    if (cur == 0) {
        snprintf(chain, chain_sz, "%s", part);
    } else if (cur + 4 < chain_sz) {
        snprintf(chain + cur, chain_sz - cur, " -> %s", part);
    }
}

static int pick_group_member_index(ClashConfig* cfg, ClashProxyGroup* g) {
    if (!g || g->member_count <= 0) return -1;
    switch (g->type) {
        case CLASH_GROUP_SELECT:
            if (g->selected_index >= 0 && g->selected_index < g->member_count) {
                return g->selected_index;
            }
            return 0;
        case CLASH_GROUP_URL_TEST: {
            int best_idx = -1;
            int best_ms = 0x7FFFFFFF;
            for (int i = 0; i < g->member_count; ++i) {
                int pi = clash_config_find_proxy(cfg, g->members[i]);
                if (pi >= 0 && cfg->proxies[pi].delay_ms > 0 && cfg->proxies[pi].delay_ms < best_ms) {
                    best_ms = cfg->proxies[pi].delay_ms;
                    best_idx = i;
                }
            }
            if (best_idx >= 0) {
                g->selected_index = best_idx;
                return best_idx;
            }
            return (g->selected_index >= 0 && g->selected_index < g->member_count) ? g->selected_index : 0;
        }
        case CLASH_GROUP_FALLBACK: {
            for (int i = 0; i < g->member_count; ++i) {
                int pi = clash_config_find_proxy(cfg, g->members[i]);
                if (pi >= 0 && cfg->proxies[pi].delay_ms > 0) {
                    g->selected_index = i;
                    return i;
                }
            }
            return (g->selected_index >= 0 && g->selected_index < g->member_count) ? g->selected_index : 0;
        }
        case CLASH_GROUP_LOAD_BALANCE: {
            int idx = (int)(g->rr_cursor++ % (uint32_t)g->member_count);
            g->selected_index = idx;
            return idx;
        }
        default:
            return 0;
    }
}

void clash_config_resolve_policy(ClashConfig* cfg, const char* policy_name, ClashMatchResult* out) {
    out->action = ROUTE_ACTION_DIRECT;
    out->proxy_index = -1;
    out->relay_count = 0;
    out->chain[0] = '\0';

    if (!cfg || !policy_name || !policy_name[0]) {
        append_chain_label(out->chain, sizeof(out->chain), "DIRECT");
        return;
    }

    const char* current = policy_name;
    for (int depth = 0; depth < CLASH_MAX_CHAIN_DEPTH; ++depth) {
        if (strcasecmp_r(current, "DIRECT") == 0) {
            append_chain_label(out->chain, sizeof(out->chain), "DIRECT");
            out->action = ROUTE_ACTION_DIRECT;
            out->proxy_index = -1;
            return;
        }
        if (strcasecmp_r(current, "REJECT") == 0 || strcasecmp_r(current, "REJECT-DROP") == 0) {
            append_chain_label(out->chain, sizeof(out->chain), "REJECT");
            out->action = ROUTE_ACTION_REJECT;
            out->proxy_index = -1;
            return;
        }

        int pi = clash_config_find_proxy(cfg, current);
        if (pi >= 0) {
            append_chain_label(out->chain, sizeof(out->chain), cfg->proxies[pi].name);
            out->action = ROUTE_ACTION_PROXY;
            out->proxy_index = pi;
            return;
        }

        int gi = clash_config_find_group(cfg, current);
        if (gi < 0) {
            append_chain_label(out->chain, sizeof(out->chain), "DIRECT");
            out->action = ROUTE_ACTION_DIRECT;
            return;
        }

        ClashProxyGroup* g = &cfg->groups[gi];
        append_chain_label(out->chain, sizeof(out->chain), g->name);

        if (g->type == CLASH_GROUP_RELAY) {
            for (int m = 0; m < g->member_count && out->relay_count < CLASH_MAX_CHAIN_DEPTH; ++m) {
                ClashMatchResult sub;
                memset(&sub, 0, sizeof(sub));
                clash_config_resolve_policy(cfg, g->members[m], &sub);
                if (sub.action == ROUTE_ACTION_PROXY && sub.proxy_index >= 0) {
                    out->relay_indices[out->relay_count++] = sub.proxy_index;
                    append_chain_label(out->chain, sizeof(out->chain), cfg->proxies[sub.proxy_index].name);
                }
            }
            if (out->relay_count > 0) {
                out->action = ROUTE_ACTION_PROXY;
                out->proxy_index = out->relay_indices[out->relay_count - 1];
            } else {
                out->action = ROUTE_ACTION_DIRECT;
            }
            return;
        }

        int midx = pick_group_member_index(cfg, g);
        if (midx < 0 || midx >= g->member_count) {
            out->action = ROUTE_ACTION_DIRECT;
            return;
        }
        current = g->members[midx];
    }

    out->action = ROUTE_ACTION_DIRECT;
}

void clash_config_match(ClashConfig* cfg, const char* host, const char* dst_ip, uint16_t dst_port,
                        const char* src_ip, uint16_t src_port, bool is_udp,
                        const char* process_name, ClashMatchResult* out) {
    memset(out, 0, sizeof(*out));
    out->proxy_index = -1;

    if (!cfg) {
        snprintf(out->rule_type, sizeof(out->rule_type), "Direct");
        snprintf(out->target, sizeof(out->target), "DIRECT");
        snprintf(out->chain, sizeof(out->chain), "DIRECT");
        out->action = ROUTE_ACTION_DIRECT;
        return;
    }

    if (cfg->mode == CLASH_MODE_DIRECT) {
        snprintf(out->rule_type, sizeof(out->rule_type), "DirectMode");
        snprintf(out->target, sizeof(out->target), "DIRECT");
        snprintf(out->chain, sizeof(out->chain), "DIRECT");
        out->action = ROUTE_ACTION_DIRECT;
        return;
    }

    if (cfg->mode == CLASH_MODE_GLOBAL) {
        snprintf(out->rule_type, sizeof(out->rule_type), "Global");
        snprintf(out->target, sizeof(out->target), "GLOBAL");
        clash_config_resolve_policy(cfg, "GLOBAL", out);
        return;
    }

    for (int i = 0; i < cfg->rule_count; ++i) {
        const ClashRule* rule = cfg->rules[i];
        if (clash_rule_match(cfg, rule, host, dst_ip, dst_port, src_ip, src_port, is_udp, process_name)) {
            snprintf(out->rule_type, sizeof(out->rule_type), "%s", clash_rule_type_name(rule->type));
            snprintf(out->rule_payload, sizeof(out->rule_payload), "%s", rule->payload);
            snprintf(out->target, sizeof(out->target), "%s", rule->target);
            clash_config_resolve_policy(cfg, rule->target, out);
            return;
        }
    }

    snprintf(out->rule_type, sizeof(out->rule_type), "Final");
    snprintf(out->target, sizeof(out->target), "DIRECT");
    snprintf(out->chain, sizeof(out->chain), "DIRECT");
    out->action = ROUTE_ACTION_DIRECT;
}

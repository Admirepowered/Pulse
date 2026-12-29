#include "clash/clash.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !PLATFORM_IS_WINDOWS
#include <arpa/inet.h>
#include <strings.h>
#endif

static int strcasecmp_portable(const char* a, const char* b) {
#if PLATFORM_IS_WINDOWS
    return _stricmp(a, b);
#else
    return strcasecmp(a, b);
#endif
}

static bool host_pattern_matches(const char* pattern, const char* host) {
    if (!pattern || !host || !pattern[0] || !host[0]) {
        return false;
    }
    if (pattern[0] == '+' && pattern[1] == '.') {
        const char* suffix = pattern + 2;
        size_t hlen = strlen(host);
        size_t slen = strlen(suffix);
        if (strcasecmp_portable(host, suffix) == 0) {
            return true;
        }
        if (hlen > slen && host[hlen - slen - 1] == '.' &&
            strcasecmp_portable(host + (hlen - slen), suffix) == 0) {
            return true;
        }
        return false;
    }
    if (pattern[0] == '*' && pattern[1] == '.') {
        const char* suffix = pattern + 2;
        size_t hlen = strlen(host);
        size_t slen = strlen(suffix);
        if (hlen > slen && host[hlen - slen - 1] == '.' &&
            strcasecmp_portable(host + (hlen - slen), suffix) == 0) {
            /* Single-label wildcard: ensure no extra dots before suffix */
            size_t prefix_len = hlen - slen - 1;
            for (size_t i = 0; i < prefix_len; ++i) {
                if (host[i] == '.') return false;
            }
            return true;
        }
        return false;
    }
    if (pattern[0] == '.') {
        const char* suffix = pattern + 1;
        size_t hlen = strlen(host);
        size_t slen = strlen(suffix);
        return hlen > slen && host[hlen - slen - 1] == '.' &&
               strcasecmp_portable(host + (hlen - slen), suffix) == 0;
    }
    return strcasecmp_portable(pattern, host) == 0;
}

static const ClashHostEntry* find_host_entry(const ClashConfig* cfg, const char* host) {
    if (!cfg || !host) return NULL;
    /* Exact match takes precedence over wildcard/suffix matches */
    for (int i = 0; i < cfg->host_count; ++i) {
        if (cfg->hosts[i].pattern[0] != '+' &&
            cfg->hosts[i].pattern[0] != '*' &&
            cfg->hosts[i].pattern[0] != '.' &&
            strcasecmp_portable(cfg->hosts[i].pattern, host) == 0) {
            return &cfg->hosts[i];
        }
    }
    for (int i = 0; i < cfg->host_count; ++i) {
        if (host_pattern_matches(cfg->hosts[i].pattern, host)) {
            return &cfg->hosts[i];
        }
    }
    return NULL;
}

static void trim_trailing_dot(char* s) {
    size_t len = strlen(s);
    while (len > 0 && s[len - 1] == '.') {
        s[--len] = '\0';
    }
}

int clash_config_add_host(ClashConfig* cfg, const char* pattern, const char* value) {
    if (!cfg || !pattern || !value) return -1;
    while (*value && isspace((unsigned char)*value)) value++;
    if (strncmp(value, "domain:", 7) == 0) value += 7;

    char clean_pat[256];
    char clean_val[256];
    snprintf(clean_pat, sizeof(clean_pat), "%s", pattern);
    snprintf(clean_val, sizeof(clean_val), "%s", value);
    trim_trailing_dot(clean_pat);
    trim_trailing_dot(clean_val);
    if (!clean_pat[0] || !clean_val[0]) return -1;

    /* Find existing entry for pattern so multi-IP lists append cleanly */
    ClashHostEntry* entry = NULL;
    for (int i = 0; i < cfg->host_count; ++i) {
        if (strcasecmp_portable(cfg->hosts[i].pattern, clean_pat) == 0) {
            entry = &cfg->hosts[i];
            break;
        }
    }
    if (!entry) {
        if (cfg->host_count >= cfg->host_cap) {
            int next_cap = cfg->host_cap == 0 ? 16 : cfg->host_cap * 2;
            ClashHostEntry* grown = (ClashHostEntry*)realloc(cfg->hosts, (size_t)next_cap * sizeof(ClashHostEntry));
            if (!grown) return -1;
            cfg->hosts = grown;
            cfg->host_cap = next_cap;
        }
        entry = &cfg->hosts[cfg->host_count++];
        memset(entry, 0, sizeof(*entry));
        snprintf(entry->pattern, sizeof(entry->pattern), "%s", clean_pat);
    }

    uint8_t ipbuf[16];
    if (inet_pton(AF_INET, clean_val, ipbuf) == 1) {
        if (entry->ip_count < CLASH_MAX_HOST_IPS) {
            memcpy(entry->ips[entry->ip_count], ipbuf, 4);
            entry->ip_families[entry->ip_count] = AF_INET;
            entry->ip_count++;
        }
        return 0;
    }
    if (inet_pton(AF_INET6, clean_val, ipbuf) == 1) {
        if (entry->ip_count < CLASH_MAX_HOST_IPS) {
            memcpy(entry->ips[entry->ip_count], ipbuf, 16);
            entry->ip_families[entry->ip_count] = AF_INET6;
            entry->ip_count++;
        }
        return 0;
    }

    /* Domain alias (CNAME) */
    if (entry->alias_domain[0] == '\0') {
        snprintf(entry->alias_domain, sizeof(entry->alias_domain), "%s", clean_val);
    }
    return 0;
}

bool clash_hosts_resolve(const ClashConfig* cfg, const char* host,
                         char* out_ip, size_t out_ip_size,
                         char* out_alias, size_t out_alias_size) {
    if (out_ip && out_ip_size > 0) out_ip[0] = '\0';
    if (out_alias && out_alias_size > 0) out_alias[0] = '\0';
    if (!cfg || !host || !host[0] || cfg->host_count == 0) return false;

    char current[256];
    snprintf(current, sizeof(current), "%s", host);
    trim_trailing_dot(current);

    char visited[8][256];
    int visited_count = 0;

    for (int depth = 0; depth < 8; ++depth) {
        for (int i = 0; i < visited_count; ++i) {
            if (strcasecmp_portable(visited[i], current) == 0) {
                if (depth > 0 && out_alias && out_alias_size > 0) {
                    snprintf(out_alias, out_alias_size, "%s", current);
                    return true;
                }
                return false;
            }
        }
        snprintf(visited[visited_count++], sizeof(visited[0]), "%s", current);

        const ClashHostEntry* entry = find_host_entry(cfg, current);
        if (!entry) {
            if (depth == 0) return false;
            if (out_alias && out_alias_size > 0) {
                snprintf(out_alias, out_alias_size, "%s", current);
            }
            return true;
        }

        if (entry->ip_count > 0) {
            /* Prefer IPv4 first */
            int chosen = 0;
            for (int i = 0; i < entry->ip_count; ++i) {
                if (entry->ip_families[i] == AF_INET) {
                    chosen = i;
                    break;
                }
            }
            if (out_ip && out_ip_size > 0) {
                inet_ntop(entry->ip_families[chosen], entry->ips[chosen], out_ip, (socklen_t)out_ip_size);
            }
            return true;
        }

        if (entry->alias_domain[0] == '\0') {
            return depth > 0;
        }
        snprintf(current, sizeof(current), "%s", entry->alias_domain);
        trim_trailing_dot(current);
    }

    if (out_alias && out_alias_size > 0) {
        snprintf(out_alias, out_alias_size, "%s", current);
    }
    return true;
}

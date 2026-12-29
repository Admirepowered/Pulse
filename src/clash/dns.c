/*
 * Pure-C Clash DNS Engine & Fake-IP Pool (198.18.0.10 - 198.18.15.250).
 * Handles RFC 1035 wire queries directly in-process for TUN DNS hijack (any:53),
 * resolves static hosts, issues deterministic Fake-IPs for domain rule matching,
 * and forwards non-A queries to upstream UDP DNS bound to the physical NIC.
 */
#include "clash/engine_internal.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !PLATFORM_IS_WINDOWS
#include <arpa/inet.h>
#include <strings.h>
#endif

static int dns_strcasecmp(const char* a, const char* b) {
#if PLATFORM_IS_WINDOWS
    return _stricmp(a, b);
#else
    return strcasecmp(a, b);
#endif
}

/* Fake-IP range: 198.18.0.10 .. 198.18.16.9 (host byte order 0xC612000A .. 0xC6121009) */
#define FAKEIP_BASE_HOST 0xC612000Au

bool clash_dns_is_fakeip(uint32_t ipv4_be) {
    uint32_t h = ntohl(ipv4_be);
    return h >= FAKEIP_BASE_HOST && h < (FAKEIP_BASE_HOST + CLASH_FAKEIP_POOL_SIZE);
}

uint32_t clash_dns_alloc_fakeip(ClashEngine* engine, const char* host) {
    if (!engine || !host || !host[0]) return 0;

    char clean[256];
    snprintf(clean, sizeof(clean), "%s", host);
    size_t len = strlen(clean);
    while (len > 0 && clean[len - 1] == '.') clean[--len] = '\0';
    for (size_t i = 0; i < len; ++i) clean[i] = (char)tolower((unsigned char)clean[i]);

    clash_mutex_lock(&engine->dns_lock);

    /* Check if host already has a Fake-IP */
    for (int i = 0; i < CLASH_FAKEIP_POOL_SIZE; ++i) {
        if (engine->fakeip_entries[i].host[0] &&
            dns_strcasecmp(engine->fakeip_entries[i].host, clean) == 0) {
            engine->fakeip_entries[i].last_used_ms = clash_now_ms();
            uint32_t ip_be = engine->fakeip_entries[i].ipv4_be;
            clash_mutex_unlock(&engine->dns_lock);
            return ip_be;
        }
    }

    int slot = engine->fakeip_next_slot;
    engine->fakeip_next_slot = (engine->fakeip_next_slot + 1) % CLASH_FAKEIP_POOL_SIZE;
    uint32_t ip_be = htonl(FAKEIP_BASE_HOST + (uint32_t)slot);

    engine->fakeip_entries[slot].ipv4_be = ip_be;
    snprintf(engine->fakeip_entries[slot].host, sizeof(engine->fakeip_entries[slot].host), "%s", clean);
    engine->fakeip_entries[slot].last_used_ms = clash_now_ms();

    clash_mutex_unlock(&engine->dns_lock);
    return ip_be;
}

bool clash_dns_lookup_fakeip(ClashEngine* engine, uint32_t ipv4_be, char* host_out, size_t host_sz) {
    if (host_out && host_sz > 0) host_out[0] = '\0';
    if (!engine || !clash_dns_is_fakeip(ipv4_be)) return false;

    uint32_t idx = ntohl(ipv4_be) - FAKEIP_BASE_HOST;
    if (idx >= CLASH_FAKEIP_POOL_SIZE) return false;

    bool found = false;
    clash_mutex_lock(&engine->dns_lock);
    if (engine->fakeip_entries[idx].ipv4_be == ipv4_be && engine->fakeip_entries[idx].host[0]) {
        if (host_out && host_sz > 0) {
            snprintf(host_out, host_sz, "%s", engine->fakeip_entries[idx].host);
        }
        found = true;
    }
    clash_mutex_unlock(&engine->dns_lock);
    return found;
}

/* Parse RFC 1035 domain name from DNS packet starting at offset *off. */
static bool dns_parse_qname(const uint8_t* pkt, size_t pkt_len, size_t* off, char* out, size_t out_sz) {
    size_t pos = *off;
    size_t o = 0;
    bool jumped = false;
    int hops = 0;

    while (pos < pkt_len && hops < 32) {
        uint8_t lab = pkt[pos];
        if (lab == 0) {
            if (!jumped) *off = pos + 1;
            out[o] = '\0';
            return true;
        }
        if ((lab & 0xC0u) == 0xC0u) {
            if (pos + 1 >= pkt_len) return false;
            uint16_t ptr = (uint16_t)(((lab & 0x3Fu) << 8) | pkt[pos + 1]);
            if (ptr >= pkt_len) return false;
            if (!jumped) {
                *off = pos + 2;
                jumped = true;
            }
            pos = ptr;
            hops++;
            continue;
        }
        pos++;
        if (pos + lab > pkt_len) return false;
        if (o > 0 && o + 1 < out_sz) out[o++] = '.';
        for (uint8_t i = 0; i < lab && o + 1 < out_sz; ++i) {
            out[o++] = (char)pkt[pos + i];
        }
        pos += lab;
    }
    return false;
}

static int dns_build_a_response(const uint8_t* req, size_t qend, uint32_t ipv4_be, uint32_t ttl,
                                uint8_t* resp, size_t resp_cap) {
    if (qend + 16 > resp_cap) return -1;
    memcpy(resp, req, qend);
    /* Header flags: QR=1, Opcode=0, AA=0, TC=0, RD=req.RD, RA=1, RCODE=0 */
    resp[2] = (uint8_t)(0x80u | (req[2] & 0x01u));
    resp[3] = 0x80u;
    /* QDCOUNT=1, ANCOUNT=1, NSCOUNT=0, ARCOUNT=0 */
    resp[4] = 0; resp[5] = 1;
    resp[6] = 0; resp[7] = 1;
    resp[8] = 0; resp[9] = 0;
    resp[10] = 0; resp[11] = 0;

    size_t p = qend;
    resp[p++] = 0xC0; resp[p++] = 0x0C; /* Name pointer to question at offset 12 */
    resp[p++] = 0x00; resp[p++] = 0x01; /* TYPE A */
    resp[p++] = 0x00; resp[p++] = 0x01; /* CLASS IN */
    resp[p++] = (uint8_t)((ttl >> 24) & 0xFF);
    resp[p++] = (uint8_t)((ttl >> 16) & 0xFF);
    resp[p++] = (uint8_t)((ttl >> 8) & 0xFF);
    resp[p++] = (uint8_t)(ttl & 0xFF);
    resp[p++] = 0x00; resp[p++] = 0x04; /* RDLENGTH 4 */
    memcpy(resp + p, &ipv4_be, 4);
    p += 4;
    return (int)p;
}

static int dns_build_empty_noerror(const uint8_t* req, size_t qend, uint8_t* resp, size_t resp_cap) {
    if (qend > resp_cap) return -1;
    memcpy(resp, req, qend);
    resp[2] = (uint8_t)(0x80u | (req[2] & 0x01u));
    resp[3] = 0x80u;
    resp[4] = 0; resp[5] = 1;
    resp[6] = 0; resp[7] = 0;
    resp[8] = 0; resp[9] = 0;
    resp[10] = 0; resp[11] = 0;
    return (int)qend;
}

static int dns_forward_upstream_udp(const char* upstream_addr, const uint8_t* req, size_t req_len,
                                    uint8_t* resp, size_t resp_cap) {
    char host[128] = "223.5.5.5";
    int port = 53;
    if (upstream_addr && upstream_addr[0]) {
        snprintf(host, sizeof(host), "%s", upstream_addr);
        char* colon = strrchr(host, ':');
        if (colon) {
            *colon = '\0';
            int p = atoi(colon + 1);
            if (p > 0 && p <= 65535) port = p;
        }
    }

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &dst.sin_addr) != 1) {
        inet_pton(AF_INET, "223.5.5.5", &dst.sin_addr);
    }

    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return -1;
    clash_runtime_bind_outbound_socket(s, AF_INET);

    if (sendto(s, (const char*)req, (int)req_len, 0, (struct sockaddr*)&dst, (int)sizeof(dst)) <= 0) {
        closesocket(s);
        return -1;
    }

    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(s, &rfds);
    struct timeval tv = {2, 0};
    int r = -1;
    if (select((int)(s + 1), &rfds, NULL, NULL, &tv) > 0) {
        r = recv(s, (char*)resp, (int)resp_cap, 0);
    }
    closesocket(s);
    return r;
}

static bool is_local_or_bypass_domain(const char* qname) {
    if (!qname || !qname[0]) return true;
    if (dns_strcasecmp(qname, "localhost") == 0) return true;
    if (strchr(qname, '.') == NULL) return true; /* Single-label LAN host */
    size_t n = strlen(qname);
    if (n > 6 && dns_strcasecmp(qname + n - 6, ".local") == 0) return true;
    if (n > 5 && dns_strcasecmp(qname + n - 5, ".arpa") == 0) return true;
    return false;
}

int clash_dns_handle_query(ClashEngine* engine, const uint8_t* req, size_t req_len,
                           uint8_t* resp, size_t resp_cap) {
    if (!engine || !req || req_len < 12 || !resp || resp_cap < 64) return -1;
    uint16_t qdcount = (uint16_t)((req[4] << 8) | req[5]);
    if (qdcount == 0) return -1;

    size_t off = 12;
    char qname[256] = {0};
    if (!dns_parse_qname(req, req_len, &off, qname, sizeof(qname))) return -1;
    if (off + 4 > req_len) return -1;

    uint16_t qtype = (uint16_t)((req[off] << 8) | req[off + 1]);
    size_t qend = off + 4;

    /* 1. Check static Clash hosts table first */
    char host_ip[64] = {0}, host_alias[256] = {0};
    char upstream[128] = "223.5.5.5:53";
    bool resolved_host = false;

    clash_mutex_lock(&engine->lock);
    if (engine->config) {
        if (engine->config->dns_upstream[0]) {
            snprintf(upstream, sizeof(upstream), "%s", engine->config->dns_upstream);
        }
        if (engine->config->dns_use_hosts) {
            resolved_host = clash_hosts_resolve(engine->config, qname,
                                                host_ip, sizeof(host_ip),
                                                host_alias, sizeof(host_alias));
        }
    }
    clash_mutex_unlock(&engine->lock);

    if (qtype == 1 && resolved_host && host_ip[0]) {
        uint32_t ip_be = 0;
        if (inet_pton(AF_INET, host_ip, &ip_be) == 1) {
            return dns_build_a_response(req, qend, ip_be, 60, resp, resp_cap);
        }
    }

    /* 2. Fake-IP for A queries (enables full domain/suffix/keyword Clash rules in TUN mode!) */
    if (qtype == 1 && !is_local_or_bypass_domain(qname)) {
        uint32_t fake_be = clash_dns_alloc_fakeip(engine, qname);
        if (fake_be != 0) {
            return dns_build_a_response(req, qend, fake_be, 1, resp, resp_cap);
        }
    }

    /* 3. Suppress AAAA for Fake-IP domains so IPv4 TUN intercepts cleanly */
    if (qtype == 28 && !is_local_or_bypass_domain(qname)) {
        return dns_build_empty_noerror(req, qend, resp, resp_cap);
    }

    /* 4. Forward to upstream UDP DNS bound to physical NIC */
    int n = dns_forward_upstream_udp(upstream, req, req_len, resp, resp_cap);
    if (n > 0) return n;
    return dns_build_empty_noerror(req, qend, resp, resp_cap);
}

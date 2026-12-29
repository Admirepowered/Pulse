/*
 * Pure-C User-Space L3/L4 TCP/IP + UDP + ICMP Stack for Clash TUN Mode.
 * Zero Go / zero gVisor / zero lwIP external dependency.
 *
 * Accepts raw IPv4 packets from Wintun, TAP-Windows6, Linux /dev/net/tun, or macOS utun:
 *   - ICMP Echo Request -> instant Echo Reply
 *   - UDP DNS (matching dns-hijack, e.g. any:53) -> in-process Clash Fake-IP DNS resolver
 *   - UDP general -> physical-interface-bound NAT relay
 *   - TCP -> full RFC 793 state machine (SYN/SYN-ACK/ESTABLISHED/PSH-ACK/FIN/RST + RTO
 *     retransmit queue) bridging each flow via loopback pair into ClashEngine routing!
 */
#include "clash/engine_internal.h"
#include "core/proxy.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if PLATFORM_IS_WINDOWS
#include <process.h>
#else
#include <arpa/inet.h>
#include <strings.h>
#include <unistd.h>
#endif

#define TUN_MAX_TCP_FLOWS 256
#define TUN_MAX_UDP_FLOWS 128
#define TUN_RETX_SLOTS 32
#define TUN_DEFAULT_MSS 1460
#define TUN_RTO_MS 350
#define TUN_MAX_RETRIES 8
#define TUN_IDLE_TIMEOUT_MS 120000
#define TUN_TIMEWAIT_MS 3000

/* TCP flags */
#define TCP_FIN 0x01u
#define TCP_SYN 0x02u
#define TCP_RST 0x04u
#define TCP_PSH 0x08u
#define TCP_ACK 0x10u

typedef enum {
    TCP_ST_CLOSED = 0,
    TCP_ST_SYN_RCVD,
    TCP_ST_ESTABLISHED,
    TCP_ST_FIN_WAIT_1,
    TCP_ST_CLOSE_WAIT,
    TCP_ST_LAST_ACK,
    TCP_ST_TIME_WAIT
} TunTcpState;

typedef struct {
    bool in_use;
    uint32_t seq;
    uint32_t end_seq;
    uint8_t flags;
    uint8_t* data;
    size_t len;
    int64_t sent_ms;
    int retries;
} TunRetxSeg;

typedef struct {
    bool active;
    TunTcpState state;
    uint32_t src_ip_be;
    uint16_t src_port;
    uint32_t dst_ip_be;
    uint16_t dst_port;

    uint32_t snd_una;
    uint32_t snd_nxt;
    uint32_t rcv_nxt;
    uint16_t peer_wnd;
    uint16_t mss;

    SOCKET bridge_sock; /* loopback end owned by TUN stack; peer end runs ClashEngine */
    bool peer_eof;      /* received FIN from TUN client */
    bool app_eof;       /* received EOF from Clash outbound proxy */
    int64_t last_activity_ms;
    int64_t state_enter_ms;

    TunRetxSeg retx[TUN_RETX_SLOTS];
} TunTcpFlow;

typedef struct {
    bool active;
    uint32_t src_ip_be;
    uint16_t src_port;
    uint32_t dst_ip_be;
    uint16_t dst_port;
    SOCKET udp_sock;
    int64_t last_activity_ms;
} TunUdpFlow;

struct ClashTunStack {
    ClashEngine* engine;
    ClashTunWritePacketFn write_fn;
    void* write_user;
    uint32_t local_ip_be;
    int mtu;
    char dns_hijack[256];

    ClashMutex lock;
    TunTcpFlow tcp_flows[TUN_MAX_TCP_FLOWS];
    TunUdpFlow udp_flows[TUN_MAX_UDP_FLOWS];
    uint16_t ip_id_counter;
    uint32_t isn_counter;

    volatile bool stop;
    bool io_thread_running;
    ClashThread io_thread;
};

/* --- RFC 1071 Checksums --- */

static uint32_t checksum_acc(const uint8_t* data, size_t len, uint32_t sum) {
    while (len >= 2) {
        sum += (uint32_t)(((uint32_t)data[0] << 8) | data[1]);
        data += 2;
        len -= 2;
    }
    if (len == 1) {
        sum += (uint32_t)((uint32_t)data[0] << 8);
    }
    return sum;
}

static uint16_t checksum_finish(uint32_t sum) {
    while (sum >> 16) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xFFFFu);
}

static uint16_t ipv4_checksum(const uint8_t* hdr, size_t ihl) {
    return checksum_finish(checksum_acc(hdr, ihl, 0));
}

static uint16_t transport_checksum(uint32_t src_ip_be, uint32_t dst_ip_be, uint8_t proto,
                                   const uint8_t* seg, size_t seg_len) {
    uint8_t pseudo[12];
    memcpy(pseudo, &src_ip_be, 4);
    memcpy(pseudo + 4, &dst_ip_be, 4);
    pseudo[8] = 0;
    pseudo[9] = proto;
    pseudo[10] = (uint8_t)((seg_len >> 8) & 0xFF);
    pseudo[11] = (uint8_t)(seg_len & 0xFF);
    uint32_t sum = checksum_acc(pseudo, 12, 0);
    sum = checksum_acc(seg, seg_len, sum);
    return checksum_finish(sum);
}

static uint16_t read_be16(const uint8_t* p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t read_be32(const uint8_t* p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void write_be16(uint8_t* p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFF);
    p[1] = (uint8_t)(v & 0xFF);
}

static void write_be32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFF);
    p[1] = (uint8_t)((v >> 16) & 0xFF);
    p[2] = (uint8_t)((v >> 8) & 0xFF);
    p[3] = (uint8_t)(v & 0xFF);
}

static bool seq_lt(uint32_t a, uint32_t b) { return (int32_t)(a - b) < 0; }
static bool seq_le(uint32_t a, uint32_t b) { return (int32_t)(a - b) <= 0; }

/* --- Raw IPv4 packet emitters --- */

static void emit_ipv4_udp(ClashTunStack* st, uint32_t src_ip_be, uint16_t src_port,
                          uint32_t dst_ip_be, uint16_t dst_port,
                          const uint8_t* payload, size_t payload_len) {
    size_t udp_len = 8 + payload_len;
    size_t total_len = 20 + udp_len;
    if (total_len > 65535 || !st->write_fn) return;

    uint8_t* pkt = (uint8_t*)malloc(total_len);
    if (!pkt) return;
    memset(pkt, 0, 28);

    pkt[0] = 0x45;
    write_be16(pkt + 2, (uint16_t)total_len);
    write_be16(pkt + 4, ++st->ip_id_counter);
    pkt[6] = 0x40; /* DF */
    pkt[8] = 64;   /* TTL */
    pkt[9] = 17;   /* UDP */
    memcpy(pkt + 12, &src_ip_be, 4);
    memcpy(pkt + 16, &dst_ip_be, 4);
    write_be16(pkt + 10, ipv4_checksum(pkt, 20));

    write_be16(pkt + 20, src_port);
    write_be16(pkt + 22, dst_port);
    write_be16(pkt + 24, (uint16_t)udp_len);
    if (payload_len > 0) memcpy(pkt + 28, payload, payload_len);
    uint16_t ucs = transport_checksum(src_ip_be, dst_ip_be, 17, pkt + 20, udp_len);
    write_be16(pkt + 26, ucs == 0 ? 0xFFFFu : ucs);

    st->write_fn(pkt, total_len, st->write_user);
    free(pkt);
}

static void emit_ipv4_tcp(ClashTunStack* st, uint32_t src_ip_be, uint16_t src_port,
                          uint32_t dst_ip_be, uint16_t dst_port,
                          uint32_t seq, uint32_t ack, uint8_t flags, uint16_t wnd,
                          uint16_t syn_mss, const uint8_t* payload, size_t payload_len) {
    size_t opt_len = (flags & TCP_SYN) ? 4u : 0u;
    size_t tcp_hdr_len = 20u + opt_len;
    size_t tcp_len = tcp_hdr_len + payload_len;
    size_t total_len = 20u + tcp_len;
    if (total_len > 65535 || !st->write_fn) return;

    uint8_t stack_pkt[2048];
    uint8_t* pkt = total_len <= sizeof(stack_pkt) ? stack_pkt : (uint8_t*)malloc(total_len);
    if (!pkt) return;
    memset(pkt, 0, 20 + tcp_hdr_len);

    pkt[0] = 0x45;
    write_be16(pkt + 2, (uint16_t)total_len);
    write_be16(pkt + 4, ++st->ip_id_counter);
    pkt[6] = 0x40; /* DF */
    pkt[8] = 64;
    pkt[9] = 6; /* TCP */
    memcpy(pkt + 12, &src_ip_be, 4);
    memcpy(pkt + 16, &dst_ip_be, 4);
    write_be16(pkt + 10, ipv4_checksum(pkt, 20));

    uint8_t* t = pkt + 20;
    write_be16(t + 0, src_port);
    write_be16(t + 2, dst_port);
    write_be32(t + 4, seq);
    write_be32(t + 8, ack);
    t[12] = (uint8_t)((tcp_hdr_len / 4u) << 4);
    t[13] = flags;
    write_be16(t + 14, wnd);
    if (opt_len == 4) {
        t[20] = 2; /* MSS option kind */
        t[21] = 4; /* length */
        write_be16(t + 22, syn_mss > 0 ? syn_mss : TUN_DEFAULT_MSS);
    }
    if (payload_len > 0) {
        memcpy(t + tcp_hdr_len, payload, payload_len);
    }
    write_be16(t + 16, transport_checksum(src_ip_be, dst_ip_be, 6, t, tcp_len));

    st->write_fn(pkt, total_len, st->write_user);
    if (pkt != stack_pkt) free(pkt);
}

/* --- TCP flow management --- */

static void tcp_flow_clear_retx(TunTcpFlow* f) {
    for (int i = 0; i < TUN_RETX_SLOTS; ++i) {
        if (f->retx[i].in_use) {
            free(f->retx[i].data);
            f->retx[i].data = NULL;
            f->retx[i].in_use = false;
        }
    }
}

static void tcp_flow_destroy_locked(TunTcpFlow* f) {
    if (!f->active) return;
    tcp_flow_clear_retx(f);
    if (f->bridge_sock != INVALID_SOCKET) {
        shutdown(f->bridge_sock, SD_BOTH);
        closesocket(f->bridge_sock);
        f->bridge_sock = INVALID_SOCKET;
    }
    f->active = false;
    f->state = TCP_ST_CLOSED;
}

static void tcp_flow_queue_and_send(ClashTunStack* st, TunTcpFlow* f,
                                    uint8_t flags, const uint8_t* data, size_t len) {
    uint32_t seq = f->snd_nxt;
    uint32_t consumed = (uint32_t)len;
    if (flags & TCP_SYN) consumed += 1;
    if (flags & TCP_FIN) consumed += 1;
    f->snd_nxt += consumed;

    emit_ipv4_tcp(st, f->dst_ip_be, f->dst_port, f->src_ip_be, f->src_port,
                  seq, f->rcv_nxt, flags, 65535, f->mss, data, len);

    if (consumed > 0) {
        for (int i = 0; i < TUN_RETX_SLOTS; ++i) {
            if (!f->retx[i].in_use) {
                f->retx[i].in_use = true;
                f->retx[i].seq = seq;
                f->retx[i].end_seq = f->snd_nxt;
                f->retx[i].flags = flags;
                f->retx[i].len = len;
                f->retx[i].data = NULL;
                if (len > 0) {
                    f->retx[i].data = (uint8_t*)malloc(len);
                    if (f->retx[i].data) memcpy(f->retx[i].data, data, len);
                }
                f->retx[i].sent_ms = clash_now_ms();
                f->retx[i].retries = 0;
                break;
            }
        }
    }
}

static int tcp_flow_inflight_bytes(const TunTcpFlow* f) {
    return (int)(f->snd_nxt - f->snd_una);
}

static int tcp_flow_retx_used(const TunTcpFlow* f) {
    int c = 0;
    for (int i = 0; i < TUN_RETX_SLOTS; ++i) if (f->retx[i].in_use) c++;
    return c;
}

static TunTcpFlow* find_tcp_flow_locked(ClashTunStack* st, uint32_t src_ip, uint16_t src_port,
                                        uint32_t dst_ip, uint16_t dst_port) {
    for (int i = 0; i < TUN_MAX_TCP_FLOWS; ++i) {
        TunTcpFlow* f = &st->tcp_flows[i];
        if (f->active &&
            f->src_ip_be == src_ip && f->src_port == src_port &&
            f->dst_ip_be == dst_ip && f->dst_port == dst_port) {
            return f;
        }
    }
    return NULL;
}

static TunTcpFlow* alloc_tcp_flow_locked(ClashTunStack* st) {
    for (int i = 0; i < TUN_MAX_TCP_FLOWS; ++i) {
        if (!st->tcp_flows[i].active) {
            memset(&st->tcp_flows[i], 0, sizeof(TunTcpFlow));
            st->tcp_flows[i].bridge_sock = INVALID_SOCKET;
            return &st->tcp_flows[i];
        }
    }
    return NULL;
}

static uint16_t parse_tcp_mss(const uint8_t* tcp_hdr, size_t tcp_hdr_len, int mtu) {
    uint16_t max_mss = (mtu > 64 && mtu < 65535) ? (uint16_t)(mtu - 40) : TUN_DEFAULT_MSS;
    if (max_mss > TUN_DEFAULT_MSS) max_mss = TUN_DEFAULT_MSS;
    uint16_t mss = max_mss;
    size_t i = 20;
    while (i < tcp_hdr_len) {
        uint8_t kind = tcp_hdr[i];
        if (kind == 0) break;
        if (kind == 1) { i++; continue; }
        if (i + 1 >= tcp_hdr_len) break;
        uint8_t olen = tcp_hdr[i + 1];
        if (olen < 2 || i + olen > tcp_hdr_len) break;
        if (kind == 2 && olen == 4) {
            uint16_t peer_mss = read_be16(tcp_hdr + i + 2);
            if (peer_mss >= 536 && peer_mss < mss) mss = peer_mss;
        }
        i += olen;
    }
    return mss;
}

static void handle_ipv4_tcp(ClashTunStack* st, uint32_t src_ip_be, uint32_t dst_ip_be,
                            const uint8_t* tcp, size_t tcp_len) {
    if (tcp_len < 20) return;
    size_t data_off = (size_t)((tcp[12] >> 4) * 4u);
    if (data_off < 20 || data_off > tcp_len) return;

    uint16_t src_port = read_be16(tcp + 0);
    uint16_t dst_port = read_be16(tcp + 2);
    uint32_t seq = read_be32(tcp + 4);
    uint32_t ack = read_be32(tcp + 8);
    uint8_t flags = tcp[13];
    uint16_t wnd = read_be16(tcp + 14);
    const uint8_t* payload = tcp + data_off;
    size_t payload_len = tcp_len - data_off;

    int64_t now = clash_now_ms();
    SOCKET new_app_sock = INVALID_SOCKET;
    char new_src_ip_str[64] = {0};

    clash_mutex_lock(&st->lock);
    TunTcpFlow* f = find_tcp_flow_locked(st, src_ip_be, src_port, dst_ip_be, dst_port);

    if (flags & TCP_RST) {
        if (f) tcp_flow_destroy_locked(f);
        clash_mutex_unlock(&st->lock);
        return;
    }

    /* New connection SYN */
    if (!f) {
        if ((flags & TCP_SYN) && !(flags & TCP_ACK)) {
            f = alloc_tcp_flow_locked(st);
            if (!f) {
                clash_mutex_unlock(&st->lock);
                emit_ipv4_tcp(st, dst_ip_be, dst_port, src_ip_be, src_port, 0, seq + 1, TCP_RST | TCP_ACK, 0, 0, NULL, 0);
                return;
            }
            SOCKET pair[2];
            if (clash_create_loopback_pair(pair) != 0) {
                clash_mutex_unlock(&st->lock);
                emit_ipv4_tcp(st, dst_ip_be, dst_port, src_ip_be, src_port, 0, seq + 1, TCP_RST | TCP_ACK, 0, 0, NULL, 0);
                return;
            }
            f->active = true;
            f->state = TCP_ST_SYN_RCVD;
            f->src_ip_be = src_ip_be;
            f->src_port = src_port;
            f->dst_ip_be = dst_ip_be;
            f->dst_port = dst_port;
            f->mss = parse_tcp_mss(tcp, data_off, st->mtu);
            f->peer_wnd = wnd > 0 ? wnd : 32768;
            f->rcv_nxt = seq + 1;
            st->isn_counter += 64000u;
            f->snd_una = 0x10000000u + st->isn_counter;
            f->snd_nxt = f->snd_una;
            f->bridge_sock = pair[0];
            f->last_activity_ms = now;
            f->state_enter_ms = now;
            new_app_sock = pair[1];
            inet_ntop(AF_INET, &src_ip_be, new_src_ip_str, (socklen_t)sizeof(new_src_ip_str));

            tcp_flow_queue_and_send(st, f, TCP_SYN | TCP_ACK, NULL, 0);
        } else if (!(flags & TCP_RST)) {
            uint32_t rst_seq = (flags & TCP_ACK) ? ack : 0;
            emit_ipv4_tcp(st, dst_ip_be, dst_port, src_ip_be, src_port, rst_seq, seq + (uint32_t)payload_len,
                          TCP_RST | TCP_ACK, 0, 0, NULL, 0);
        }
        clash_mutex_unlock(&st->lock);

        if (new_app_sock != INVALID_SOCKET && st->engine) {
            clash_engine_handle_tun_tcp(st->engine, new_app_sock, new_src_ip_str, src_port, dst_ip_be, dst_port);
        } else if (new_app_sock != INVALID_SOCKET) {
            closesocket(new_app_sock);
        }
        return;
    }

    f->last_activity_ms = now;
    if (wnd > 0) f->peer_wnd = wnd;

    /* Duplicate SYN while in SYN_RCVD -> re-send SYN+ACK */
    if ((flags & TCP_SYN) && f->state == TCP_ST_SYN_RCVD) {
        emit_ipv4_tcp(st, f->dst_ip_be, f->dst_port, f->src_ip_be, f->src_port,
                      f->snd_una, f->rcv_nxt, TCP_SYN | TCP_ACK, 65535, f->mss, NULL, 0);
        clash_mutex_unlock(&st->lock);
        return;
    }

    /* Process ACK */
    if (flags & TCP_ACK) {
        if (seq_lt(f->snd_una, ack) && seq_le(ack, f->snd_nxt)) {
            f->snd_una = ack;
            for (int i = 0; i < TUN_RETX_SLOTS; ++i) {
                if (f->retx[i].in_use && seq_le(f->retx[i].end_seq, f->snd_una)) {
                    free(f->retx[i].data);
                    f->retx[i].data = NULL;
                    f->retx[i].in_use = false;
                }
            }
            if (f->state == TCP_ST_SYN_RCVD) {
                f->state = TCP_ST_ESTABLISHED;
                f->state_enter_ms = now;
            } else if (f->state == TCP_ST_LAST_ACK && f->snd_una == f->snd_nxt) {
                tcp_flow_destroy_locked(f);
                clash_mutex_unlock(&st->lock);
                return;
            } else if (f->state == TCP_ST_FIN_WAIT_1 && f->snd_una == f->snd_nxt && f->peer_eof) {
                f->state = TCP_ST_TIME_WAIT;
                f->state_enter_ms = now;
            }
        }
    }

    /* Process inbound payload in order */
    bool need_ack = false;
    if (payload_len > 0 && (f->state == TCP_ST_ESTABLISHED || f->state == TCP_ST_FIN_WAIT_1)) {
        if (seq == f->rcv_nxt) {
            if (f->bridge_sock != INVALID_SOCKET) {
                if (send_all_socket(f->bridge_sock, payload, payload_len) != 0) {
                    emit_ipv4_tcp(st, f->dst_ip_be, f->dst_port, f->src_ip_be, f->src_port,
                                  f->snd_nxt, f->rcv_nxt, TCP_RST | TCP_ACK, 0, 0, NULL, 0);
                    tcp_flow_destroy_locked(f);
                    clash_mutex_unlock(&st->lock);
                    return;
                }
            }
            f->rcv_nxt += (uint32_t)payload_len;
            need_ack = true;
        } else if (seq_lt(seq, f->rcv_nxt)) {
            /* Duplicate/partially overlapping segment */
            uint32_t dup = f->rcv_nxt - seq;
            if (dup < payload_len) {
                size_t fresh = payload_len - dup;
                if (f->bridge_sock != INVALID_SOCKET) {
                    send_all_socket(f->bridge_sock, payload + dup, fresh);
                }
                f->rcv_nxt += (uint32_t)fresh;
            }
            need_ack = true;
        } else {
            /* Out-of-order: send dup ACK for rcv_nxt so peer retransmits */
            need_ack = true;
        }
    }

    /* Process FIN */
    if ((flags & TCP_FIN) && seq + (uint32_t)payload_len == f->rcv_nxt) {
        f->rcv_nxt += 1;
        f->peer_eof = true;
        need_ack = true;
        if (f->bridge_sock != INVALID_SOCKET) {
            shutdown(f->bridge_sock, SD_SEND);
        }
        if (f->state == TCP_ST_ESTABLISHED) {
            f->state = TCP_ST_CLOSE_WAIT;
            f->state_enter_ms = now;
        } else if (f->state == TCP_ST_FIN_WAIT_1) {
            f->state = TCP_ST_TIME_WAIT;
            f->state_enter_ms = now;
        }
    }

    if (need_ack) {
        emit_ipv4_tcp(st, f->dst_ip_be, f->dst_port, f->src_ip_be, f->src_port,
                      f->snd_nxt, f->rcv_nxt, TCP_ACK, 65535, 0, NULL, 0);
    }

    clash_mutex_unlock(&st->lock);
}

/* --- UDP DNS Hijack & General UDP NAT --- */

static bool should_hijack_dns_port(const char* rules, uint32_t dst_ip_be, uint16_t dst_port) {
    if (!rules || !rules[0]) return dst_port == 53;
    char dst_ip_str[32];
    inet_ntop(AF_INET, &dst_ip_be, dst_ip_str, (socklen_t)sizeof(dst_ip_str));

    char copy[256];
    snprintf(copy, sizeof(copy), "%s", rules);
    char* p = copy;
    while (*p) {
        while (*p && (isspace((unsigned char)*p) || *p == ',' || *p == ';')) p++;
        if (!*p) break;
        char* end = p;
        while (*end && !isspace((unsigned char)*end) && *end != ',' && *end != ';') end++;
        char saved = *end;
        *end = '\0';

        const char* item = p;
        if (strncmp(item, "udp://", 6) == 0) item += 6;
        const char* colon = strrchr(item, ':');
        if (colon) {
            int want_port = atoi(colon + 1);
            if (want_port == (int)dst_port) {
                size_t hlen = (size_t)(colon - item);
                if (hlen == 0 ||
                    (hlen == 3 && strncmp(item, "any", 3) == 0) ||
                    (hlen == 7 && strncmp(item, "0.0.0.0", 7) == 0) ||
                    (hlen == strlen(dst_ip_str) && strncmp(item, dst_ip_str, hlen) == 0)) {
                    return true;
                }
            }
        }
        if (!saved) break;
        p = end + 1;
    }
    return false;
}

static void handle_ipv4_udp(ClashTunStack* st, uint32_t src_ip_be, uint32_t dst_ip_be,
                            const uint8_t* udp, size_t udp_len) {
    if (udp_len < 8) return;
    uint16_t src_port = read_be16(udp + 0);
    uint16_t dst_port = read_be16(udp + 2);
    uint16_t dgram_len = read_be16(udp + 4);
    if (dgram_len < 8 || dgram_len > udp_len) dgram_len = (uint16_t)udp_len;
    const uint8_t* payload = udp + 8;
    size_t payload_len = (size_t)(dgram_len - 8);

    /* Fast-path: DNS Hijack -> in-process Clash Fake-IP DNS */
    if (st->engine && should_hijack_dns_port(st->dns_hijack, dst_ip_be, dst_port)) {
        uint8_t dns_resp[1500];
        int rn = clash_dns_handle_query(st->engine, payload, payload_len, dns_resp, sizeof(dns_resp));
        if (rn > 0) {
            emit_ipv4_udp(st, dst_ip_be, dst_port, src_ip_be, src_port, dns_resp, (size_t)rn);
        }
        return;
    }

    /* Ignore Fake-IP non-DNS UDP or broadcast/multicast */
    if (clash_dns_is_fakeip(dst_ip_be) || (ntohl(dst_ip_be) >> 28) >= 0xE) return;

    /* General UDP NAT via physical-interface-bound socket */
    int64_t now = clash_now_ms();
    clash_mutex_lock(&st->lock);
    TunUdpFlow* uf = NULL;
    for (int i = 0; i < TUN_MAX_UDP_FLOWS; ++i) {
        if (st->udp_flows[i].active &&
            st->udp_flows[i].src_ip_be == src_ip_be && st->udp_flows[i].src_port == src_port &&
            st->udp_flows[i].dst_ip_be == dst_ip_be && st->udp_flows[i].dst_port == dst_port) {
            uf = &st->udp_flows[i];
            break;
        }
    }
    if (!uf) {
        for (int i = 0; i < TUN_MAX_UDP_FLOWS; ++i) {
            if (!st->udp_flows[i].active) {
                uf = &st->udp_flows[i];
                memset(uf, 0, sizeof(*uf));
                SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
                if (s == INVALID_SOCKET) { uf = NULL; break; }
                clash_runtime_bind_outbound_socket(s, AF_INET);
                uf->active = true;
                uf->src_ip_be = src_ip_be;
                uf->src_port = src_port;
                uf->dst_ip_be = dst_ip_be;
                uf->dst_port = dst_port;
                uf->udp_sock = s;
                break;
            }
        }
    }
    if (uf) {
        uf->last_activity_ms = now;
        struct sockaddr_in dst;
        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        dst.sin_addr.s_addr = dst_ip_be;
        dst.sin_port = htons(dst_port);
        sendto(uf->udp_sock, (const char*)payload, (int)payload_len, 0, (struct sockaddr*)&dst, (int)sizeof(dst));
    }
    clash_mutex_unlock(&st->lock);
}

/* --- ICMP Echo Reply --- */

static void handle_ipv4_icmp(ClashTunStack* st, const uint8_t* pkt, size_t pkt_len, size_t ihl) {
    if (pkt_len < ihl + 8) return;
    if (pkt[ihl] != 8) return; /* Only Echo Request (type 8) */
    uint8_t* reply = (uint8_t*)malloc(pkt_len);
    if (!reply) return;
    memcpy(reply, pkt, pkt_len);
    /* Swap src & dst IP */
    memcpy(reply + 12, pkt + 16, 4);
    memcpy(reply + 16, pkt + 12, 4);
    reply[8] = 64;
    write_be16(reply + 10, 0);
    write_be16(reply + 10, ipv4_checksum(reply, ihl));
    /* ICMP type 0 (Echo Reply) */
    reply[ihl] = 0;
    write_be16(reply + ihl + 2, 0);
    write_be16(reply + ihl + 2, ipv4_checksum(reply + ihl, pkt_len - ihl));
    if (st->write_fn) st->write_fn(reply, pkt_len, st->write_user);
    free(reply);
}

/* --- Public packet input entrypoint --- */

void clash_tun_stack_input_packet(ClashTunStack* st, const uint8_t* pkt, size_t len) {
    if (!st || !pkt || len < 20) return;
    uint8_t ver = (uint8_t)(pkt[0] >> 4);
    if (ver != 4) return; /* IPv4 stack */
    size_t ihl = (size_t)((pkt[0] & 0x0Fu) * 4u);
    if (ihl < 20 || ihl > len) return;
    size_t total_len = read_be16(pkt + 2);
    if (total_len < ihl || total_len > len) total_len = len;

    uint8_t proto = pkt[9];
    uint32_t src_ip_be = 0, dst_ip_be = 0;
    memcpy(&src_ip_be, pkt + 12, 4);
    memcpy(&dst_ip_be, pkt + 16, 4);

    if (proto == 6) {
        handle_ipv4_tcp(st, src_ip_be, dst_ip_be, pkt + ihl, total_len - ihl);
    } else if (proto == 17) {
        handle_ipv4_udp(st, src_ip_be, dst_ip_be, pkt + ihl, total_len - ihl);
    } else if (proto == 1) {
        handle_ipv4_icmp(st, pkt, total_len, ihl);
    }
}

/* --- Stack I/O & Timer Tick (reads outbound proxy data + UDP replies + TCP RTO) --- */

void clash_tun_stack_tick(ClashTunStack* st) {
    if (!st) return;
    int64_t now = clash_now_ms();

    fd_set rfds;
    FD_ZERO(&rfds);
    SOCKET max_fd = 0;
    int fd_count = 0;

    clash_mutex_lock(&st->lock);

    /* 1. TCP timers & collect readable bridge sockets */
    for (int i = 0; i < TUN_MAX_TCP_FLOWS; ++i) {
        TunTcpFlow* f = &st->tcp_flows[i];
        if (!f->active) continue;

        if (f->state == TCP_ST_TIME_WAIT && now - f->state_enter_ms > TUN_TIMEWAIT_MS) {
            tcp_flow_destroy_locked(f);
            continue;
        }
        if (now - f->last_activity_ms > TUN_IDLE_TIMEOUT_MS) {
            tcp_flow_destroy_locked(f);
            continue;
        }

        /* Retransmit unacked segments past RTO */
        bool failed = false;
        for (int r = 0; r < TUN_RETX_SLOTS; ++r) {
            TunRetxSeg* s = &f->retx[r];
            if (!s->in_use) continue;
            int64_t rto = (int64_t)TUN_RTO_MS << (s->retries < 4 ? s->retries : 4);
            if (now - s->sent_ms >= rto) {
                if (s->retries >= TUN_MAX_RETRIES) {
                    failed = true;
                    break;
                }
                emit_ipv4_tcp(st, f->dst_ip_be, f->dst_port, f->src_ip_be, f->src_port,
                              s->seq, f->rcv_nxt, s->flags, 65535, f->mss, s->data, s->len);
                s->sent_ms = now;
                s->retries++;
            }
        }
        if (failed) {
            tcp_flow_destroy_locked(f);
            continue;
        }

        if ((f->state == TCP_ST_ESTABLISHED || f->state == TCP_ST_CLOSE_WAIT) &&
            !f->app_eof && f->bridge_sock != INVALID_SOCKET &&
            tcp_flow_inflight_bytes(f) < (int)(f->peer_wnd > 0 ? f->peer_wnd : 32768) &&
            tcp_flow_retx_used(f) < TUN_RETX_SLOTS - 2) {
            FD_SET(f->bridge_sock, &rfds);
            if (f->bridge_sock > max_fd) max_fd = f->bridge_sock;
            fd_count++;
        }
    }

    /* 2. UDP timeouts & collect readable UDP sockets */
    for (int i = 0; i < TUN_MAX_UDP_FLOWS; ++i) {
        TunUdpFlow* uf = &st->udp_flows[i];
        if (!uf->active) continue;
        if (now - uf->last_activity_ms > 30000) {
            closesocket(uf->udp_sock);
            uf->active = false;
            continue;
        }
        FD_SET(uf->udp_sock, &rfds);
        if (uf->udp_sock > max_fd) max_fd = uf->udp_sock;
        fd_count++;
    }
    clash_mutex_unlock(&st->lock);

    if (fd_count == 0) {
        clash_sleep_ms(10);
        return;
    }

    struct timeval tv = {0, 10000}; /* 10 ms */
    int sel = select((int)(max_fd + 1), &rfds, NULL, NULL, &tv);
    if (sel <= 0) return;

    uint8_t buf[2048];
    clash_mutex_lock(&st->lock);

    for (int i = 0; i < TUN_MAX_TCP_FLOWS; ++i) {
        TunTcpFlow* f = &st->tcp_flows[i];
        if (!f->active || f->app_eof || f->bridge_sock == INVALID_SOCKET) continue;
        if (!FD_ISSET(f->bridge_sock, &rfds)) continue;

        size_t chunk_max = f->mss > 0 && f->mss <= sizeof(buf) ? f->mss : TUN_DEFAULT_MSS;
        int n = recv(f->bridge_sock, (char*)buf, (int)chunk_max, 0);
        if (n > 0) {
            f->last_activity_ms = clash_now_ms();
            tcp_flow_queue_and_send(st, f, TCP_PSH | TCP_ACK, buf, (size_t)n);
        } else {
            f->app_eof = true;
            if (f->state == TCP_ST_ESTABLISHED) {
                f->state = TCP_ST_FIN_WAIT_1;
                f->state_enter_ms = clash_now_ms();
                tcp_flow_queue_and_send(st, f, TCP_FIN | TCP_ACK, NULL, 0);
            } else if (f->state == TCP_ST_CLOSE_WAIT) {
                f->state = TCP_ST_LAST_ACK;
                f->state_enter_ms = clash_now_ms();
                tcp_flow_queue_and_send(st, f, TCP_FIN | TCP_ACK, NULL, 0);
            }
        }
    }

    for (int i = 0; i < TUN_MAX_UDP_FLOWS; ++i) {
        TunUdpFlow* uf = &st->udp_flows[i];
        if (!uf->active || !FD_ISSET(uf->udp_sock, &rfds)) continue;
        int n = recv(uf->udp_sock, (char*)buf, sizeof(buf), 0);
        if (n > 0) {
            uf->last_activity_ms = clash_now_ms();
            emit_ipv4_udp(st, uf->dst_ip_be, uf->dst_port, uf->src_ip_be, uf->src_port, buf, (size_t)n);
        }
    }

    clash_mutex_unlock(&st->lock);
}

#if PLATFORM_IS_WINDOWS
static unsigned __stdcall tun_stack_io_thread(void* raw)
#else
static void* tun_stack_io_thread(void* raw)
#endif
{
    ClashTunStack* st = (ClashTunStack*)raw;
    while (!st->stop) {
        clash_tun_stack_tick(st);
    }
#if PLATFORM_IS_WINDOWS
    return 0;
#else
    return NULL;
#endif
}

ClashTunStack* clash_tun_stack_create(ClashEngine* engine, ClashTunWritePacketFn write_fn, void* write_user,
                                      uint32_t local_ip_be, int mtu, const char* dns_hijack) {
    ClashTunStack* st = (ClashTunStack*)calloc(1, sizeof(ClashTunStack));
    if (!st) return NULL;
    st->engine = engine;
    st->write_fn = write_fn;
    st->write_user = write_user;
    st->local_ip_be = local_ip_be;
    st->mtu = mtu > 576 ? mtu : 9000;
    snprintf(st->dns_hijack, sizeof(st->dns_hijack), "%s", (dns_hijack && dns_hijack[0]) ? dns_hijack : "any:53");
    clash_mutex_init(&st->lock);
    st->isn_counter = (uint32_t)(clash_now_ms() & 0x0FFFFFFFu);

#if PLATFORM_IS_WINDOWS
    st->io_thread = (HANDLE)_beginthreadex(NULL, 0, tun_stack_io_thread, st, 0, NULL);
    st->io_thread_running = (st->io_thread != NULL);
#else
    st->io_thread_running = (pthread_create(&st->io_thread, NULL, tun_stack_io_thread, st) == 0);
#endif
    return st;
}

void clash_tun_stack_destroy(ClashTunStack* st) {
    if (!st) return;
    st->stop = true;
    if (st->io_thread_running) {
#if PLATFORM_IS_WINDOWS
        WaitForSingleObject(st->io_thread, 2000);
        CloseHandle(st->io_thread);
#else
        pthread_join(st->io_thread, NULL);
#endif
        st->io_thread_running = false;
    }
    clash_mutex_lock(&st->lock);
    for (int i = 0; i < TUN_MAX_TCP_FLOWS; ++i) {
        tcp_flow_destroy_locked(&st->tcp_flows[i]);
    }
    for (int i = 0; i < TUN_MAX_UDP_FLOWS; ++i) {
        if (st->udp_flows[i].active) {
            closesocket(st->udp_flows[i].udp_sock);
            st->udp_flows[i].active = false;
        }
    }
    clash_mutex_unlock(&st->lock);
    clash_mutex_destroy(&st->lock);
    free(st);
}

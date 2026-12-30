#include "clash/clash.h"
#include "core/proxy.h"
#include "outbounds/stream.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                                        \
    do {                                                                                   \
        if (!(cond)) {                                                                     \
            fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond);     \
            exit(1);                                                                       \
        }                                                                                  \
    } while (0)

#if PLATFORM_IS_WINDOWS
#include <process.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <pthread.h>
#include <unistd.h>
#endif

static void sleep_ms(int ms) {
#if PLATFORM_IS_WINDOWS
    Sleep((DWORD)ms);
#else
    usleep((useconds_t)ms * 1000);
#endif
}

static int http_raw_request(const char* host, int port, const char* req, char* out, size_t out_sz) {
    SOCKET s = connect_tcp_socket(host, port);
    if (s == INVALID_SOCKET) return -1;
    if (send_all_socket(s, (const uint8_t*)req, strlen(req)) != 0) {
        closesocket(s);
        return -1;
    }
    size_t total = 0;
    while (total + 1 < out_sz) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s, &rfds);
        struct timeval tv = {2, 0};
        if (select((int)(s + 1), &rfds, NULL, NULL, &tv) <= 0) break;
        int r = recv(s, out + total, (int)(out_sz - 1 - total), 0);
        if (r <= 0) break;
        total += (size_t)r;
    }
    out[total] = '\0';
    closesocket(s);
    return (int)total;
}

static void test_yaml_and_hosts(void) {
    printf("[TEST] test_yaml_and_hosts...\n");
    const char* yaml =
        "mixed-port: 48990\n"
        "allow-lan: true\n"
        "mode: rule\n"
        "log-level: info\n"
        "hosts:\n"
        "  68dab4cf.bntennode.com: 4db5b140.bntennode.com\n"
        "  static.local: 10.20.30.40\n"
        "  chain.local: domain:static.local.\n"
        "  cycle-a.local: cycle-b.local\n"
        "  cycle-b.local: cycle-a.local\n"
        "proxies:\n"
        "  - name: \"\\U0001F1ED\\U0001F1F0 香港-BGP\"\n"
        "    type: trojan\n"
        "    server: 68dab4cf.bntennode.com\n"
        "    port: \"32040\"\n"
        "    password: secret-pass\n"
        "    sni: cdn.example.com\n"
        "    skip-cert-verify: true\n"
        "  - { name: 'US-HY2', type: hysteria2, server: 1.2.3.4, port: 443, password: hy2pw, sni: hy2.example.com }\n"
        "  - name: LocalSocks\n"
        "    type: socks5\n"
        "    server: 127.0.0.1\n"
        "    port: 1080\n"
        "proxy-groups:\n"
        "  - name: Proxy\n"
        "    type: select\n"
        "    proxies:\n"
        "      - Auto\n"
        "      - \"\\U0001F1ED\\U0001F1F0 香港-BGP\"\n"
        "      - US-HY2\n"
        "  - { name: Auto, type: url-test, proxies: ['US-HY2', LocalSocks] }\n"
        "rules:\n"
        "  - DOMAIN,exact.example.com,DIRECT\n"
        "  - DOMAIN-SUFFIX,google.com,Proxy\n"
        "  - DOMAIN-KEYWORD,openai,Proxy\n"
        "  - 'AND,((DST-PORT,443),(NETWORK,UDP)),REJECT'\n"
        "  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n"
        "  - MATCH,Proxy\n";

    ClashConfig* cfg = clash_config_create();
    CHECK(cfg != NULL);
    char err[256] = {0};
    CHECK(clash_config_load_yaml_string(cfg, yaml, err, sizeof(err)) == 0);
    CHECK(cfg->mixed_port == 48990);
    CHECK(cfg->allow_lan == true);
    CHECK(cfg->proxy_count == 3);
    CHECK(cfg->proxies[0].type == ENDPOINT_TYPE_TROJAN);
    CHECK(cfg->proxies[0].port == 32040);
    CHECK(cfg->proxies[0].trojan.tls == true);
    CHECK(strstr(cfg->proxies[0].name, "香港-BGP") != NULL);
    CHECK(cfg->proxies[1].type == ENDPOINT_TYPE_HYSTERIA2);
    CHECK(cfg->proxies[2].type == ENDPOINT_TYPE_SOCKS5);
    CHECK(cfg->group_count >= 3); /* Proxy, Auto, GLOBAL */
    CHECK(cfg->rule_count == 6);

    /* Hosts CNAME alias */
    char ip[64], alias[256];
    CHECK(clash_hosts_resolve(cfg, "68dab4cf.bntennode.com", ip, sizeof(ip), alias, sizeof(alias)));
    CHECK(ip[0] == '\0' && strcmp(alias, "4db5b140.bntennode.com") == 0);

    /* Hosts chained alias -> static IP */
    CHECK(clash_hosts_resolve(cfg, "chain.local", ip, sizeof(ip), alias, sizeof(alias)));
    CHECK(strcmp(ip, "10.20.30.40") == 0);

    /* Cycle protection must terminate cleanly */
    CHECK(clash_hosts_resolve(cfg, "cycle-a.local", ip, sizeof(ip), alias, sizeof(alias)));

    /* Rule matching */
    ClashMatchResult m;
    clash_config_match(cfg, "exact.example.com", "", 443, "127.0.0.1", 0, false, NULL, &m);
    CHECK(m.action == ROUTE_ACTION_DIRECT);

    clash_config_match(cfg, "www.google.com", "", 443, "127.0.0.1", 0, false, NULL, &m);
    CHECK(m.action == ROUTE_ACTION_PROXY && m.proxy_index >= 0);

    /* Logic AND rule: UDP:443 -> REJECT, TCP:443 -> MATCH(Proxy) */
    clash_config_match(cfg, "quic.test.org", "", 443, "127.0.0.1", 0, true, NULL, &m);
    CHECK(m.action == ROUTE_ACTION_REJECT);
    clash_config_match(cfg, "quic.test.org", "", 443, "127.0.0.1", 0, false, NULL, &m);
    CHECK(m.action == ROUTE_ACTION_PROXY);

    /* IP-CIDR no-resolve */
    clash_config_match(cfg, "", "192.168.1.55", 80, "127.0.0.1", 0, false, NULL, &m);
    CHECK(m.action == ROUTE_ACTION_DIRECT);

    /* URL-Test picks lowest delay node */
    cfg->proxies[1].delay_ms = 250;
    cfg->proxies[2].delay_ms = 45;
    clash_config_match(cfg, "chat.openai.com", "", 443, "127.0.0.1", 0, false, NULL, &m);
    CHECK(m.proxy_index == 2);

    /* Mode DIRECT bypasses rules */
    cfg->mode = CLASH_MODE_DIRECT;
    clash_config_match(cfg, "www.google.com", "", 443, "127.0.0.1", 0, false, NULL, &m);
    CHECK(m.action == ROUTE_ACTION_DIRECT);

    clash_config_destroy(cfg);
    printf("[PASS] test_yaml_and_hosts\n");
}

/* Tiny local mock HTTP server to verify real end-to-end proxy forwarding */
typedef struct {
    SOCKET listen_sock;
    volatile int stop;
} MockOrigin;

#if PLATFORM_IS_WINDOWS
static unsigned __stdcall mock_origin_thread(void* raw)
#else
static void* mock_origin_thread(void* raw)
#endif
{
    MockOrigin* mo = (MockOrigin*)raw;
    while (!mo->stop) {
        SOCKET c = accept(mo->listen_sock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        char buf[1024];
        int r = recv(c, buf, sizeof(buf) - 1, 0);
        if (r > 0) {
            const char* resp = "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello-pulse";
            send_all_socket(c, (const uint8_t*)resp, strlen(resp));
        }
        shutdown(c, SD_BOTH);
        closesocket(c);
    }
#if PLATFORM_IS_WINDOWS
    return 0;
#else
    return NULL;
#endif
}

static void test_engine_controller_and_proxy(void) {
    printf("[TEST] test_engine_controller_and_proxy...\n");
    platform_init_network();

    /* Start mock HTTP origin */
    MockOrigin mo = { INVALID_SOCKET, 0 };
    mo.listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(mo.listen_sock != INVALID_SOCKET);
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    CHECK(bind(mo.listen_sock, (struct sockaddr*)&sin, (int)sizeof(sin)) == 0);
    CHECK(listen(mo.listen_sock, 4) == 0);
    socklen_t slen = (socklen_t)sizeof(sin);
    CHECK(getsockname(mo.listen_sock, (struct sockaddr*)&sin, &slen) == 0);
    int origin_port = ntohs(sin.sin_port);

#if PLATFORM_IS_WINDOWS
    HANDLE moh = (HANDLE)_beginthreadex(NULL, 0, mock_origin_thread, &mo, 0, NULL);
#else
    pthread_t mot;
    pthread_create(&mot, NULL, mock_origin_thread, &mo);
#endif

    const char* yaml =
        "mixed-port: 48997\n"
        "external-controller: 127.0.0.1:19291\n"
        "secret: test-token\n"
        "mode: rule\n"
        "proxies:\n"
        "  - name: DummyNode\n"
        "    type: socks5\n"
        "    server: 127.0.0.1\n"
        "    port: 19999\n"
        "proxy-groups:\n"
        "  - name: Proxy\n"
        "    type: select\n"
        "    proxies:\n"
        "      - DIRECT\n"
        "      - DummyNode\n"
        "rules:\n"
        "  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n"
        "  - MATCH,Proxy\n";

    ClashEngine* engine = clash_engine_create();
    CHECK(engine != NULL);
    /* Verify zero-controller-port default (embedded UI mode) */
    CHECK(!clash_engine_get_controller_enabled(engine));
    char err[256] = {0};
    CHECK(clash_engine_load_yaml(engine, yaml, NULL, err, sizeof(err)) == 0);
    CHECK(clash_engine_start(engine, err, sizeof(err)) == 0);
    sleep_ms(120);

    /* Controller port 19291 must NOT be bound when controller_enabled == false */
    char resp[4096];
    CHECK(!clash_controller_is_running(engine));
    CHECK(http_raw_request("127.0.0.1", 19291,
           "GET /version HTTP/1.1\r\nHost: 127.0.0.1:19291\r\nConnection: close\r\n\r\n",
           resp, sizeof(resp)) < 0);

    /* Direct proxy forwarding & in-process control work with ZERO controller port */
    CHECK(clash_engine_select_proxy(engine, "Proxy", "DummyNode"));
    char proxy_req[512];
    snprintf(proxy_req, sizeof(proxy_req),
             "GET http://127.0.0.1:%d/ping HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n\r\n",
             origin_port, origin_port);
    CHECK(http_raw_request("127.0.0.1", 48997, proxy_req, resp, sizeof(resp)) > 0);
    CHECK(strstr(resp, "hello-pulse") != NULL);

    /* Closed connections history recorded in-process */
    sleep_ms(80);
    ClashConnection closed_list[16];
    CHECK(clash_engine_get_closed_connections(engine, closed_list, 16) >= 1);

    /* Now explicitly enable optional HTTP controller on 19291 and test REST API */
    clash_engine_set_controller_enabled(engine, true);
    sleep_ms(120);
    CHECK(clash_controller_is_running(engine));

    /* 1. Unauthorized without token */
    CHECK(http_raw_request("127.0.0.1", 19291,
           "GET /version HTTP/1.1\r\nHost: 127.0.0.1:19291\r\nConnection: close\r\n\r\n",
           resp, sizeof(resp)) > 0);
    CHECK(strstr(resp, "401 Unauthorized") != NULL);

    /* 2. Authorized /version */
    CHECK(http_raw_request("127.0.0.1", 19291,
           "GET /version HTTP/1.1\r\nHost: 127.0.0.1:19291\r\nAuthorization: Bearer test-token\r\nConnection: close\r\n\r\n",
           resp, sizeof(resp)) > 0);
    CHECK(strstr(resp, "200 OK") != NULL && strstr(resp, CLASH_VERSION_STRING) != NULL);

    /* 3. GET /proxies + PUT /proxies/Proxy */
    CHECK(http_raw_request("127.0.0.1", 19291,
           "GET /proxies HTTP/1.1\r\nHost: 127.0.0.1:19291\r\nAuthorization: Bearer test-token\r\nConnection: close\r\n\r\n",
           resp, sizeof(resp)) > 0);
    CHECK(strstr(resp, "\"DummyNode\"") != NULL);

    CHECK(http_raw_request("127.0.0.1", 19291,
           "PUT /proxies/Proxy HTTP/1.1\r\nHost: 127.0.0.1:19291\r\nAuthorization: Bearer test-token\r\nContent-Length: 20\r\nConnection: close\r\n\r\n{\"name\":\"DummyNode\"}",
           resp, sizeof(resp)) > 0);
    CHECK(strstr(resp, "204 No Content") != NULL);

    /* 5. Verify traffic counters incremented */
    ClashTrafficStats st;
    clash_engine_get_traffic(engine, &st, NULL, NULL, 0, NULL);
    CHECK(st.down_total >= 11);

    /* 6. Verify /logs/recent?token=... plain snapshot has [TCP] log */
    CHECK(http_raw_request("127.0.0.1", 19291,
           "GET /logs/recent?token=test-token HTTP/1.1\r\nHost: 127.0.0.1:19291\r\nConnection: close\r\n\r\n",
           resp, sizeof(resp)) > 0);
    CHECK(strstr(resp, "200 OK") != NULL && strstr(resp, "[TCP]") != NULL);

    /* 7. Verify streaming /logs/recent?stream=1&token=... receives live pushed line */
    SOCKET ss = connect_tcp_socket("127.0.0.1", 19291);
    CHECK(ss != INVALID_SOCKET);
    const char* sreq = "GET /logs/recent?stream=1&token=test-token HTTP/1.1\r\nHost: 127.0.0.1:19291\r\n\r\n";
    CHECK(send_all_socket(ss, (const uint8_t*)sreq, strlen(sreq)) == 0);
    sleep_ms(100);
    clash_engine_log(engine, CLASH_LOG_INFO, "service", "LIVE_STREAM_MARKER_42");
    sleep_ms(200);
    char sbuf[4096];
    int sn = 0;
    for (int tries = 0; tries < 5 && sn < (int)sizeof(sbuf) - 1; ++tries) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(ss, &rfds);
        struct timeval tv = {0, 200000};
        if (select((int)(ss + 1), &rfds, NULL, NULL, &tv) <= 0) break;
        int r = recv(ss, sbuf + sn, (int)(sizeof(sbuf) - 1 - sn), 0);
        if (r <= 0) break;
        sn += r;
        sbuf[sn] = '\0';
        if (strstr(sbuf, "LIVE_STREAM_MARKER_42")) break;
    }
    closesocket(ss);
    CHECK(strstr(sbuf, "LIVE_STREAM_MARKER_42") != NULL);

    /* 8. Stop & restart cleanly */
    clash_engine_stop(engine);
    CHECK(!clash_engine_is_running(engine));
    CHECK(clash_engine_start(engine, err, sizeof(err)) == 0);
    CHECK(clash_engine_is_running(engine));
    clash_engine_stop(engine);
    clash_engine_destroy(engine);

    mo.stop = 1;
    shutdown(mo.listen_sock, SD_BOTH);
    closesocket(mo.listen_sock);
#if PLATFORM_IS_WINDOWS
    WaitForSingleObject(moh, 2000);
    CloseHandle(moh);
#else
    pthread_join(mot, NULL);
#endif
    printf("[PASS] test_engine_controller_and_proxy\n");
}

static void test_mmdb_and_relay(void) {
    printf("[TEST] test_mmdb_and_relay...\n");
    const char* yaml =
        "proxies:\n"
        "  - { name: Hop1, type: socks5, server: 127.0.0.1, port: 1081 }\n"
        "  - { name: Hop2, type: http, server: 127.0.0.1, port: 1082 }\n"
        "proxy-groups:\n"
        "  - { name: Chain, type: relay, proxies: [Hop1, Hop2] }\n"
        "rules:\n"
        "  - GEOIP,CN,DIRECT,no-resolve\n"
        "  - MATCH,Chain\n";

    ClashConfig* cfg = clash_config_create();
    CHECK(cfg != NULL);
    CHECK(clash_config_load_yaml_string(cfg, yaml, NULL, 0) == 0);

    ClashMatchResult m;
    clash_config_match(cfg, "example.org", "", 443, "127.0.0.1", 0, false, NULL, &m);
    CHECK(m.action == ROUTE_ACTION_PROXY);
    CHECK(m.relay_count == 2);
    CHECK(m.relay_indices[0] == 0 && m.relay_indices[1] == 1);

    /* If a real Country.mmdb is installed on the host, test real MaxMind DB v2 GeoIP lookup */
    ClashAppStore st;
    clash_store_init(&st, NULL);
    if (st.mmdb_path[0] && clash_config_open_mmdb(cfg, st.mmdb_path) == 0) {
        clash_config_match(cfg, "", "114.114.114.114", 53, "127.0.0.1", 0, false, NULL, &m);
        CHECK(m.action == ROUTE_ACTION_DIRECT);
        CHECK(strcmp(m.rule_type, "GeoIP") == 0);

        clash_config_match(cfg, "", "8.8.8.8", 53, "127.0.0.1", 0, false, NULL, &m);
        CHECK(m.action == ROUTE_ACTION_PROXY);
        printf("  [OK] Real Country.mmdb GeoIP verified (%s)\n", st.mmdb_path);
    }
    clash_store_free(&st);
    clash_config_destroy(cfg);
    printf("[PASS] test_mmdb_and_relay\n");
}

/* --- Synthetic Pure-C TUN Stack E2E Test (ICMP + Fake-IP DNS + Full TCP HTTP Relay) --- */

typedef struct {
    bool got_icmp_reply;
    bool got_dns_reply;
    uint32_t dns_fakeip_be;
    bool got_syn_ack;
    uint32_t server_isn;
    uint32_t server_ack;
    char http_payload[2048];
    size_t http_payload_len;
} TunCapture;

static int tun_test_write_cb(const uint8_t* pkt, size_t len, void* user) {
    TunCapture* cap = (TunCapture*)user;
    if (len < 20 || (pkt[0] >> 4) != 4) return 0;
    size_t ihl = (size_t)((pkt[0] & 0x0Fu) * 4u);
    uint8_t proto = pkt[9];
    if (proto == 1 && len >= ihl + 8 && pkt[ihl] == 0) {
        cap->got_icmp_reply = true;
    } else if (proto == 17 && len >= ihl + 8 + 12) {
        const uint8_t* dns = pkt + ihl + 8;
        size_t dlen = len - ihl - 8;
        if ((dns[2] & 0x80u) && dns[7] >= 1 && dlen >= 16) {
            cap->got_dns_reply = true;
            memcpy(&cap->dns_fakeip_be, dns + dlen - 4, 4);
        }
    } else if (proto == 6 && len >= ihl + 20) {
        const uint8_t* tcp = pkt + ihl;
        size_t doff = (size_t)((tcp[12] >> 4) * 4u);
        uint8_t flags = tcp[13];
        uint32_t seq = ((uint32_t)tcp[4] << 24) | ((uint32_t)tcp[5] << 16) | ((uint32_t)tcp[6] << 8) | tcp[7];
        uint32_t ack = ((uint32_t)tcp[8] << 24) | ((uint32_t)tcp[9] << 16) | ((uint32_t)tcp[10] << 8) | tcp[11];
        if ((flags & 0x12u) == 0x12u) { /* SYN+ACK */
            cap->got_syn_ack = true;
            cap->server_isn = seq;
            cap->server_ack = ack;
        }
        if (len > ihl + doff) {
            size_t plen = len - ihl - doff;
            if (cap->http_payload_len + plen < sizeof(cap->http_payload)) {
                memcpy(cap->http_payload + cap->http_payload_len, tcp + doff, plen);
                cap->http_payload_len += plen;
                cap->http_payload[cap->http_payload_len] = '\0';
            }
        }
    }
    return 0;
}

static void build_test_ipv4_hdr(uint8_t* pkt, size_t total_len, uint8_t proto, uint32_t src_be, uint32_t dst_be) {
    memset(pkt, 0, 20);
    pkt[0] = 0x45;
    pkt[2] = (uint8_t)((total_len >> 8) & 0xFF);
    pkt[3] = (uint8_t)(total_len & 0xFF);
    pkt[8] = 64;
    pkt[9] = proto;
    memcpy(pkt + 12, &src_be, 4);
    memcpy(pkt + 16, &dst_be, 4);
}

static void test_tun_stack_and_customizations(void) {
    printf("[TEST] test_tun_stack_and_customizations...\n");
    platform_init_network();

    /* 1. Network interface enumeration */
    ClashNetInterface ifaces[CLASH_MAX_NET_INTERFACES];
    int ifn = clash_list_network_interfaces(ifaces, CLASH_MAX_NET_INTERFACES);
    CHECK(ifn >= 1);

    /* 2. Start local mock HTTP origin for TUN TCP E2E */
    MockOrigin mo = { INVALID_SOCKET, 0 };
    mo.listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(mo.listen_sock != INVALID_SOCKET);
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    CHECK(bind(mo.listen_sock, (struct sockaddr*)&sin, (int)sizeof(sin)) == 0);
    CHECK(listen(mo.listen_sock, 4) == 0);
    socklen_t slen = (socklen_t)sizeof(sin);
    CHECK(getsockname(mo.listen_sock, (struct sockaddr*)&sin, &slen) == 0);
    uint16_t origin_port = ntohs(sin.sin_port);
#if PLATFORM_IS_WINDOWS
    HANDLE moh = (HANDLE)_beginthreadex(NULL, 0, mock_origin_thread, &mo, 0, NULL);
#else
    pthread_t mot;
    pthread_create(&mot, NULL, mock_origin_thread, &mo);
#endif

    const char* yaml =
        "mixed-port: 48995\n"
        "mode: rule\n"
        "hosts:\n"
        "  tun-origin.test: 127.0.0.1\n"
        "proxies:\n"
        "  - { name: BaseNode, type: socks5, server: 127.0.0.1, port: 19998 }\n"
        "proxy-groups:\n"
        "  - { name: Proxy, type: select, proxies: [BaseNode, DIRECT] }\n"
        "rules:\n"
        "  - DOMAIN,tun-origin.test,DIRECT\n"
        "  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n"
        "  - MATCH,Proxy\n";

    ClashEngine* engine = clash_engine_create();
    CHECK(engine != NULL);
    CHECK(clash_engine_load_yaml(engine, yaml, NULL, NULL, 0) == 0);
    clash_runtime_set_active_engine(engine);

    TunCapture cap;
    memset(&cap, 0, sizeof(cap));
    uint32_t tun_ip_be = 0, dns_ip_be = 0, lo_ip_be = 0;
    inet_pton(AF_INET, "198.18.0.1", &tun_ip_be);
    inet_pton(AF_INET, "198.18.0.2", &dns_ip_be);
    inet_pton(AF_INET, "127.0.0.1", &lo_ip_be);

    ClashTunStack* stack = clash_tun_stack_create(engine, tun_test_write_cb, &cap, tun_ip_be, 1500, "any:53");
    CHECK(stack != NULL);

    /* 2a. ICMP Echo Request -> Echo Reply */
    uint8_t icmp_pkt[28];
    build_test_ipv4_hdr(icmp_pkt, sizeof(icmp_pkt), 1, tun_ip_be, dns_ip_be);
    memset(icmp_pkt + 20, 0, 8);
    icmp_pkt[20] = 8; /* Echo Request */
    clash_tun_stack_input_packet(stack, icmp_pkt, sizeof(icmp_pkt));
    CHECK(cap.got_icmp_reply);

    /* 2b. UDP DNS Hijack -> Fake-IP A response + reverse domain recovery */
    uint8_t dns_q[] = {
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        3, 'w','w','w', 6, 'g','o','o','g','l','e', 3, 'c','o','m', 0,
        0x00, 0x01, 0x00, 0x01
    };
    uint8_t udp_pkt[20 + 8 + sizeof(dns_q)];
    build_test_ipv4_hdr(udp_pkt, sizeof(udp_pkt), 17, tun_ip_be, dns_ip_be);
    udp_pkt[20] = 0xC0; udp_pkt[21] = 0x01; /* src port 49153 */
    udp_pkt[22] = 0x00; udp_pkt[23] = 53;   /* dst port 53 */
    uint16_t ulen = (uint16_t)(8 + sizeof(dns_q));
    udp_pkt[24] = (uint8_t)(ulen >> 8); udp_pkt[25] = (uint8_t)(ulen & 0xFF);
    udp_pkt[26] = 0; udp_pkt[27] = 0;
    memcpy(udp_pkt + 28, dns_q, sizeof(dns_q));
    clash_tun_stack_input_packet(stack, udp_pkt, sizeof(udp_pkt));
    CHECK(cap.got_dns_reply);
    CHECK(clash_dns_is_fakeip(cap.dns_fakeip_be));
    char recovered[128] = {0};
    CHECK(clash_dns_lookup_fakeip(engine, cap.dns_fakeip_be, recovered, sizeof(recovered)));
    CHECK(strcmp(recovered, "www.google.com") == 0);

    /* 2c. Full TUN TCP 3-way handshake + HTTP GET forwarded through ClashEngine -> MockOrigin! */
    uint8_t syn_pkt[40];
    build_test_ipv4_hdr(syn_pkt, sizeof(syn_pkt), 6, tun_ip_be, lo_ip_be);
    memset(syn_pkt + 20, 0, 20);
    syn_pkt[20] = 0xD0; syn_pkt[21] = 0x01; /* src port 53249 */
    syn_pkt[22] = (uint8_t)(origin_port >> 8); syn_pkt[23] = (uint8_t)(origin_port & 0xFF);
    syn_pkt[27] = 100; /* client ISN = 100 */
    syn_pkt[32] = 0x50; /* data off 20 */
    syn_pkt[33] = 0x02; /* SYN */
    syn_pkt[34] = 0xFF; syn_pkt[35] = 0xFF;
    clash_tun_stack_input_packet(stack, syn_pkt, sizeof(syn_pkt));
    CHECK(cap.got_syn_ack);
    CHECK(cap.server_ack == 101);

    /* Send ACK + HTTP GET payload */
    const char* get_req = "GET /tun-ping HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    size_t glen = strlen(get_req);
    uint8_t data_pkt[256];
    build_test_ipv4_hdr(data_pkt, 40 + glen, 6, tun_ip_be, lo_ip_be);
    memset(data_pkt + 20, 0, 20);
    data_pkt[20] = 0xD0; data_pkt[21] = 0x01;
    data_pkt[22] = (uint8_t)(origin_port >> 8); data_pkt[23] = (uint8_t)(origin_port & 0xFF);
    uint32_t cseq = 101, cack = cap.server_isn + 1;
    data_pkt[24] = (uint8_t)(cseq >> 24); data_pkt[25] = (uint8_t)(cseq >> 16); data_pkt[26] = (uint8_t)(cseq >> 8); data_pkt[27] = (uint8_t)cseq;
    data_pkt[28] = (uint8_t)(cack >> 24); data_pkt[29] = (uint8_t)(cack >> 16); data_pkt[30] = (uint8_t)(cack >> 8); data_pkt[31] = (uint8_t)cack;
    data_pkt[32] = 0x50;
    data_pkt[33] = 0x18; /* PSH | ACK */
    data_pkt[34] = 0xFF; data_pkt[35] = 0xFF;
    memcpy(data_pkt + 40, get_req, glen);
    clash_tun_stack_input_packet(stack, data_pkt, 40 + glen);

    for (int i = 0; i < 40 && !strstr(cap.http_payload, "hello-pulse"); ++i) {
        sleep_ms(25);
    }
    CHECK(strstr(cap.http_payload, "hello-pulse") != NULL);

    clash_tun_stack_destroy(stack);
    clash_engine_destroy(engine);

    mo.stop = 1;
    shutdown(mo.listen_sock, SD_BOTH);
    closesocket(mo.listen_sock);
#if PLATFORM_IS_WINDOWS
    WaitForSingleObject(moh, 2000);
    CloseHandle(moh);
#else
    pthread_join(mot, NULL);
#endif

    /* 3. Custom Nodes + Relay Chain + Group Injection + Custom Rules persistence */
    ClashAppStore store;
    clash_store_init(&store, "build-test-store");
    CHECK(clash_store_import_yaml_text(&store, "UnitProf", yaml, NULL, 0) == 0);
    const ClashProfileItem* ap = clash_store_active_profile(&store);
    CHECK(ap != NULL);

    EndpointConfig custom_ep;
    memset(&custom_ep, 0, sizeof(custom_ep));
    custom_ep.enabled = true;
    custom_ep.type = ENDPOINT_TYPE_SOCKS5;
    snprintf(custom_ep.name, sizeof(custom_ep.name), "CustomNode1");
    snprintf(custom_ep.server, sizeof(custom_ep.server), "127.0.0.1");
    custom_ep.port = 1088;
    CHECK(clash_store_add_custom_node(&store, ap->id, &custom_ep, "Proxy") == 0);

    ClashRelayChain rc;
    memset(&rc, 0, sizeof(rc));
    snprintf(rc.name, sizeof(rc.name), "MyRelayChain");
    snprintf(rc.node1, sizeof(rc.node1), "CustomNode1");
    snprintf(rc.node2, sizeof(rc.node2), "BaseNode");
    snprintf(rc.target_groups, sizeof(rc.target_groups), "Proxy");
    CHECK(clash_store_add_relay_chain(&store, ap->id, &rc) == 0);

    ClashCustomRule cr;
    memset(&cr, 0, sizeof(cr));
    snprintf(cr.type, sizeof(cr.type), "DOMAIN");
    snprintf(cr.payload, sizeof(cr.payload), "custom-override.test");
    snprintf(cr.proxy, sizeof(cr.proxy), "DIRECT");
    CHECK(clash_store_save_custom_rules(&store, ap->id, &cr, 1) == 0);

    ClashConfig* merged = clash_config_create();
    CHECK(clash_config_load_yaml_file(merged, ap->file_path, NULL, 0) == 0);
    clash_store_apply_profile_customizations(&store, ap->id, merged);

    CHECK(clash_config_find_proxy(merged, "CustomNode1") >= 0);
    int rgi = clash_config_find_group(merged, "MyRelayChain");
    CHECK(rgi >= 0 && merged->groups[rgi].type == CLASH_GROUP_RELAY);
    /* Verify MyRelayChain was injected into Proxy group */
    int pgi = clash_config_find_group(merged, "Proxy");
    bool found_in_proxy = false;
    for (int i = 0; pgi >= 0 && i < merged->groups[pgi].member_count; ++i) {
        if (strcmp(merged->groups[pgi].members[i], "MyRelayChain") == 0) found_in_proxy = true;
    }
    CHECK(found_in_proxy);

    /* Verify prepended custom rule takes highest priority */
    ClashMatchResult cm;
    clash_config_match(merged, "custom-override.test", "", 443, "127.0.0.1", 0, false, NULL, &cm);
    CHECK(cm.action == ROUTE_ACTION_DIRECT);

    /* Verify persistent proxy delay cache survives fresh reload */
    int bi = clash_config_find_proxy(merged, "BaseNode");
    int ci = clash_config_find_proxy(merged, "CustomNode1");
    CHECK(bi >= 0 && ci >= 0);
    merged->proxies[bi].delay_ms = 88;
    merged->proxies[ci].delay_ms = -1;
    CHECK(clash_store_save_delays(&store, ap->id, merged) == 0);

    ClashConfig* reloaded = clash_config_create();
    CHECK(clash_config_load_yaml_file(reloaded, ap->file_path, NULL, 0) == 0);
    clash_store_apply_profile_customizations(&store, ap->id, reloaded);
    int rbi = clash_config_find_proxy(reloaded, "BaseNode");
    int rci = clash_config_find_proxy(reloaded, "CustomNode1");
    CHECK(rbi >= 0 && reloaded->proxies[rbi].delay_ms == 88);
    CHECK(rci >= 0 && reloaded->proxies[rci].delay_ms == -1);
    clash_config_destroy(reloaded);

    clash_config_destroy(merged);
    clash_store_free(&store);
    printf("[PASS] test_tun_stack_and_customizations\n");
}

/* Mock subscription HTTP server: relative 302 redirect + UTF-8 BOM + Content-Length keep-alive */
#if PLATFORM_IS_WINDOWS
static unsigned __stdcall mock_sub_server_thread(void* raw)
#else
static void* mock_sub_server_thread(void* raw)
#endif
{
    MockOrigin* mo = (MockOrigin*)raw;
    const char* yaml_body =
        "\xEF\xBB\xBF"
        "mixed-port: 7890\n"
        "mode: rule\n"
        "proxies:\n"
        "  - { name: SubNode-HK, type: socks5, server: 127.0.0.1, port: 1080 }\n"
        "proxy-groups:\n"
        "  - { name: Proxy, type: select, proxies: [SubNode-HK, DIRECT] }\n"
        "rules:\n"
        "  - MATCH,Proxy\n";

    while (!mo->stop) {
        SOCKET c = accept(mo->listen_sock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        char req[1024] = {0};
        int r = recv(c, req, sizeof(req) - 1, 0);
        if (r > 0) {
            if (strncmp(req, "GET /redir ", 11) == 0) {
                const char* redir =
                    "HTTP/1.1 302 Found\r\n"
                    "Location: /real-sub\r\n"
                    "Content-Length: 0\r\n\r\n";
                send_all_socket(c, (const uint8_t*)redir, strlen(redir));
            } else {
                char hdr[512];
                int hlen = snprintf(hdr, sizeof(hdr),
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: text/yaml\r\n"
                    "Subscription-Userinfo: upload=1024; download=2048; total=1048576; expire=1893456000\r\n"
                    "Content-Length: %zu\r\n"
                    "Connection: keep-alive\r\n\r\n",
                    strlen(yaml_body));
                send_all_socket(c, (const uint8_t*)hdr, (size_t)hlen);
                send_all_socket(c, (const uint8_t*)yaml_body, strlen(yaml_body));
                /* Deliberately hold socket briefly to verify Content-Length early completion! */
                sleep_ms(300);
            }
        }
        shutdown(c, SD_BOTH);
        closesocket(c);
    }
#if PLATFORM_IS_WINDOWS
    return 0;
#else
    return NULL;
#endif
}

static void test_subscription_http_fetch(void) {
    printf("[TEST] test_subscription_http_fetch...\n");
    platform_init_network();

    MockOrigin mo = { INVALID_SOCKET, 0 };
    mo.listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(mo.listen_sock != INVALID_SOCKET);
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    CHECK(bind(mo.listen_sock, (struct sockaddr*)&sin, (int)sizeof(sin)) == 0);
    CHECK(listen(mo.listen_sock, 4) == 0);
    socklen_t slen = (socklen_t)sizeof(sin);
    CHECK(getsockname(mo.listen_sock, (struct sockaddr*)&sin, &slen) == 0);
    int sub_port = ntohs(sin.sin_port);

#if PLATFORM_IS_WINDOWS
    HANDLE h = (HANDLE)_beginthreadex(NULL, 0, mock_sub_server_thread, &mo, 0, NULL);
#else
    pthread_t th;
    pthread_create(&th, NULL, mock_sub_server_thread, &mo);
#endif

    char url[128];
    snprintf(url, sizeof(url), "http://127.0.0.1:%d/redir", sub_port);
    ClashSubDownload dl;
    char err[256] = {0};
    CHECK(clash_http_fetch_subscription(url, false, NULL, 0, &dl, err, sizeof(err)) == 0);
    CHECK(dl.body != NULL && dl.body_len > 0);
    CHECK((unsigned char)dl.body[0] != 0xEF); /* UTF-8 BOM stripped */
    CHECK(dl.upload == 1024 && dl.download == 2048 && dl.total == 1048576);

    ClashAppStore store;
    clash_store_init(&store, "./tmp-test-sub-store");
    CHECK(clash_store_commit_downloaded_subscription(&store, url, "MockSub", &dl, err, sizeof(err)) == 0);
    CHECK(store.profile_count >= 1);
    clash_sub_download_free(&dl);
    clash_store_free(&store);

    mo.stop = 1;
    shutdown(mo.listen_sock, SD_BOTH);
    closesocket(mo.listen_sock);
#if PLATFORM_IS_WINDOWS
    WaitForSingleObject(h, 2000);
    CloseHandle(h);
#else
    pthread_join(th, NULL);
#endif
    printf("[PASS] test_subscription_http_fetch\n");
}

#if PLATFORM_IS_WINDOWS
static LONG WINAPI crash_handler(EXCEPTION_POINTERS* ep) {
    fprintf(stderr, "CRASH code=0x%08lx addr=0x%p base=0x%p\n",
            (unsigned long)ep->ExceptionRecord->ExceptionCode,
            ep->ExceptionRecord->ExceptionAddress,
            (void*)GetModuleHandleA(NULL));
    fflush(stderr);
    return EXCEPTION_EXECUTE_HANDLER;
}
#endif

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
#if PLATFORM_IS_WINDOWS
    SetUnhandledExceptionFilter(crash_handler);
#endif
    test_yaml_and_hosts();
    test_engine_controller_and_proxy();
    test_mmdb_and_relay();
    test_tun_stack_and_customizations();
    test_subscription_http_fetch();
    printf("ALL PULSE-C CLASH TESTS PASSED!\n");
    return 0;
}

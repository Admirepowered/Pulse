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
    char err[256] = {0};
    CHECK(clash_engine_load_yaml(engine, yaml, NULL, err, sizeof(err)) == 0);
    CHECK(clash_engine_start(engine, err, sizeof(err)) == 0);
    sleep_ms(150);

    char resp[4096];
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

    /* 4. Real HTTP proxy forward through mixed-port 48997 -> mock origin */
    char proxy_req[512];
    snprintf(proxy_req, sizeof(proxy_req),
             "GET http://127.0.0.1:%d/ping HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n\r\n",
             origin_port, origin_port);
    CHECK(http_raw_request("127.0.0.1", 48997, proxy_req, resp, sizeof(resp)) > 0);
    CHECK(strstr(resp, "hello-pulse") != NULL);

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
    printf("ALL PULSE-C CLASH TESTS PASSED!\n");
    return 0;
}

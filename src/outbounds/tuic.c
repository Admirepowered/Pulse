/*
 * Pure-C TUIC v5 TCP outbound client over OpenSSL 3.2+ QUIC.
 * Protocol: TUIC v5 (VER=0x05), CMD_AUTHENTICATE=0x00 (unidirectional stream),
 * CMD_CONNECT=0x01 (bidirectional stream with TUIC Address encoding).
 */
#include "core/proxy.h"
#include "outbounds/stream.h"
#include "outbounds/protocol_helpers.h"
#include "clash/engine_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(PULSE_HAVE_HYSTERIA2)
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/quic.h>
#include <openssl/ssl.h>
#endif

static int report_tuic_fail(SOCKET client_socket, const ProxySession* session) {
    if (session->handshake_type == CLIENT_HANDSHAKE_SOCKS5) send_socks_reply(client_socket, 0x05);
    else if (session->handshake_type == CLIENT_HANDSHAKE_HTTP_CONNECT) send_http_connect_reply(client_socket, 502);
    else send_http_forward_error(client_socket, 502, "Bad Gateway");
    return -1;
}

#if defined(PULSE_HAVE_HYSTERIA2)

static int parse_uuid16(const char* uuid_str, uint8_t out[16]) {
    int n = 0;
    for (const char* p = uuid_str; *p && n < 32; ++p) {
        if (*p == '-') continue;
        int v = -1;
        if (*p >= '0' && *p <= '9') v = *p - '0';
        else if (*p >= 'a' && *p <= 'f') v = *p - 'a' + 10;
        else if (*p >= 'A' && *p <= 'F') v = *p - 'A' + 10;
        else return -1;
        if ((n & 1) == 0) out[n / 2] = (uint8_t)(v << 4);
        else out[n / 2] |= (uint8_t)v;
        n++;
    }
    return n == 32 ? 0 : -1;
}

static size_t encode_tuic_address(const Destination* dst, uint8_t* out, size_t cap) {
    if (!dst || cap < 20) return 0;
    size_t pos = 0;
    if (dst->type == DEST_ADDR_DOMAIN) {
        size_t hlen = strlen(dst->host);
        if (hlen == 0 || hlen > 255 || pos + 4 + hlen > cap) return 0;
        out[pos++] = 0x00; /* Domain */
        out[pos++] = (uint8_t)hlen;
        memcpy(out + pos, dst->host, hlen);
        pos += hlen;
    } else if (dst->type == DEST_ADDR_IPV4) {
        out[pos++] = 0x01; /* IPv4 */
        memcpy(out + pos, dst->raw_addr, 4);
        pos += 4;
    } else if (dst->type == DEST_ADDR_IPV6) {
        out[pos++] = 0x02; /* IPv6 */
        memcpy(out + pos, dst->raw_addr, 16);
        pos += 16;
    } else {
        return 0;
    }
    out[pos++] = (uint8_t)((dst->port >> 8) & 0xFF);
    out[pos++] = (uint8_t)(dst->port & 0xFF);
    return pos;
}

static SOCKET dial_udp_socket(const char* host, int port) {
    char resolved[256];
    const char* target = host;
    if (clash_runtime_resolve_host(host, resolved, sizeof(resolved)) && resolved[0]) {
        target = resolved;
    }
    struct addrinfo hints, *res = NULL;
    char port_s[16];
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;
    snprintf(port_s, sizeof(port_s), "%d", port);
    if (getaddrinfo(target, port_s, &hints, &res) != 0 || !res) return INVALID_SOCKET;

    SOCKET s = INVALID_SOCKET;
    for (struct addrinfo* cur = res; cur; cur = cur->ai_next) {
        s = socket(cur->ai_family, cur->ai_socktype, cur->ai_protocol);
        if (s == INVALID_SOCKET) continue;
        clash_runtime_bind_outbound_socket(s, cur->ai_family);
        if (connect(s, cur->ai_addr, (int)cur->ai_addrlen) == 0) break;
        closesocket(s);
        s = INVALID_SOCKET;
    }
    freeaddrinfo(res);
    return s;
}

static int ssl_write_all_quic(SSL* s, const uint8_t* data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        size_t written = 0;
        int rc = SSL_write_ex(s, data + sent, len - sent, &written);
        if (rc <= 0 || written == 0) {
            int err = SSL_get_error(s, rc);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                clash_sleep_ms(1);
                continue;
            }
            return -1;
        }
        sent += written;
    }
    return 0;
}

int proxy_tuic_client(SOCKET client_socket, const EndpointConfig* endpoint, const ProxySession* session) {
    uint8_t uuid_bytes[16];
    if (parse_uuid16(endpoint->tuic.uuid, uuid_bytes) != 0) {
        return report_tuic_fail(client_socket, session);
    }

    SOCKET udp_fd = dial_udp_socket(endpoint->server, endpoint->port);
    if (udp_fd == INVALID_SOCKET) {
        return report_tuic_fail(client_socket, session);
    }

    SSL_CTX* ctx = SSL_CTX_new(OSSL_QUIC_client_method());
    if (!ctx) {
        closesocket(udp_fd);
        return report_tuic_fail(client_socket, session);
    }
    if (endpoint->skip_cert_verify) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    } else {
        SSL_CTX_set_default_verify_paths(ctx);
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    }

    const char* alpn_str = endpoint->tuic.alpn[0] ? endpoint->tuic.alpn : "h3";
    uint8_t alpn_wire[70];
    size_t alen = strlen(alpn_str);
    if (alen > 64) alen = 64;
    alpn_wire[0] = (uint8_t)alen;
    memcpy(alpn_wire + 1, alpn_str, alen);
    SSL_CTX_set_alpn_protos(ctx, alpn_wire, (unsigned int)(alen + 1));

    SSL* conn = SSL_new(ctx);
    if (!conn) {
        SSL_CTX_free(ctx);
        closesocket(udp_fd);
        return report_tuic_fail(client_socket, session);
    }

    const char* sni = endpoint->tuic.sni[0] ? endpoint->tuic.sni : endpoint->server;
    SSL_set_tlsext_host_name(conn, sni);
    if (!endpoint->skip_cert_verify) SSL_set1_host(conn, sni);

    BIO* bio = BIO_new_dgram((int)udp_fd, BIO_NOCLOSE);
    SSL_set_bio(conn, bio, bio);
    SSL_set_blocking_mode(conn, 1);

    if (SSL_connect(conn) != 1) {
        SSL_free(conn);
        SSL_CTX_free(ctx);
        closesocket(udp_fd);
        return report_tuic_fail(client_socket, session);
    }

    /* Export 32-byte TUIC v5 authentication token using TLS key exporter */
    uint8_t token[32];
    memset(token, 0, sizeof(token));
    SSL_export_keying_material(conn, token, sizeof(token),
                               endpoint->tuic.uuid, strlen(endpoint->tuic.uuid),
                               (const unsigned char*)endpoint->tuic.password, strlen(endpoint->tuic.password), 1);

    /* Send CMD_AUTHENTICATE (0x00) on unidirectional QUIC stream */
    SSL* auth_stream = SSL_new_stream(conn, SSL_STREAM_FLAG_UNI);
    if (!auth_stream) {
        SSL_shutdown(conn); SSL_free(conn); SSL_CTX_free(ctx); closesocket(udp_fd);
        return report_tuic_fail(client_socket, session);
    }
    uint8_t auth_pkt[2 + 16 + 32];
    auth_pkt[0] = 0x05; /* TUIC v5 */
    auth_pkt[1] = 0x00; /* Authenticate */
    memcpy(auth_pkt + 2, uuid_bytes, 16);
    memcpy(auth_pkt + 18, token, 32);
    int auth_rc = ssl_write_all_quic(auth_stream, auth_pkt, sizeof(auth_pkt));
    SSL_stream_conclude(auth_stream, 0);
    SSL_free(auth_stream);
    if (auth_rc != 0) {
        SSL_shutdown(conn); SSL_free(conn); SSL_CTX_free(ctx); closesocket(udp_fd);
        return report_tuic_fail(client_socket, session);
    }

    /* Open bidirectional QUIC stream for CMD_CONNECT (0x01) */
    SSL* data_stream = SSL_new_stream(conn, 0);
    if (!data_stream) {
        SSL_shutdown(conn); SSL_free(conn); SSL_CTX_free(ctx); closesocket(udp_fd);
        return report_tuic_fail(client_socket, session);
    }

    uint8_t hdr[320];
    hdr[0] = 0x05;
    hdr[1] = 0x01; /* Connect */
    size_t addr_len = encode_tuic_address(&session->destination, hdr + 2, sizeof(hdr) - 2);
    if (addr_len == 0 || ssl_write_all_quic(data_stream, hdr, 2 + addr_len) != 0) {
        SSL_free(data_stream); SSL_shutdown(conn); SSL_free(conn); SSL_CTX_free(ctx); closesocket(udp_fd);
        return report_tuic_fail(client_socket, session);
    }
    if (session->initial_data_len > 0 &&
        ssl_write_all_quic(data_stream, session->initial_data, session->initial_data_len) != 0) {
        SSL_free(data_stream); SSL_shutdown(conn); SSL_free(conn); SSL_CTX_free(ctx); closesocket(udp_fd);
        return report_tuic_fail(client_socket, session);
    }

    if (session->handshake_type == CLIENT_HANDSHAKE_SOCKS5) {
        if (send_socks_reply(client_socket, 0x00) != 0) goto cleanup;
    } else if (session->handshake_type == CLIENT_HANDSHAKE_HTTP_CONNECT) {
        if (send_http_connect_reply(client_socket, 200) != 0) goto cleanup;
    }

    /* Non-blocking bidirectional relay between TCP client_socket and QUIC data_stream */
    SSL_set_blocking_mode(conn, 0);
    uint8_t buf[4096];
    for (;;) {
        SSL_handle_events(conn);

        /* QUIC -> Client */
        size_t rbytes = 0;
        int rrc = SSL_read_ex(data_stream, buf, sizeof(buf), &rbytes);
        if (rrc > 0 && rbytes > 0) {
            if (send_all_socket(client_socket, buf, rbytes) != 0) break;
            clash_runtime_add_traffic(0, rbytes);
            continue;
        } else if (rrc <= 0) {
            int err = SSL_get_error(data_stream, rrc);
            if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) break;
        }

        /* Poll TCP client_socket briefly */
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(client_socket, &rfds);
        struct timeval tv = {0, 5000}; /* 5 ms */
        int sel = select((int)(client_socket + 1), &rfds, NULL, NULL, &tv);
        if (sel > 0 && FD_ISSET(client_socket, &rfds)) {
            int n = recv(client_socket, (char*)buf, sizeof(buf), 0);
            if (n <= 0) break;
            if (ssl_write_all_quic(data_stream, buf, (size_t)n) != 0) break;
            clash_runtime_add_traffic((uint64_t)n, 0);
        } else if (sel == SOCKET_ERROR) {
            break;
        }
    }

cleanup:
    SSL_stream_conclude(data_stream, 0);
    SSL_free(data_stream);
    SSL_shutdown(conn);
    SSL_free(conn);
    SSL_CTX_free(ctx);
    closesocket(udp_fd);
    return 0;
}

#else

int proxy_tuic_client(SOCKET client_socket, const EndpointConfig* endpoint, const ProxySession* session) {
    (void)endpoint;
    return report_tuic_fail(client_socket, session);
}

#endif

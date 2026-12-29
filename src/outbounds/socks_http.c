#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include "core/proxy.h"
#include "outbounds/stream.h"
#include "outbounds/protocol_helpers.h"
#include "clash/clash.h"

static void send_upstream_fail_reply(SOCKET client_socket, const ProxySession* session) {
    if (session->handshake_type == CLIENT_HANDSHAKE_SOCKS5) {
        send_socks_reply(client_socket, 0x05);
    } else if (session->handshake_type == CLIENT_HANDSHAKE_HTTP_CONNECT) {
        send_http_connect_reply(client_socket, 502);
    } else {
        send_http_forward_error(client_socket, 502, "Bad Gateway");
    }
}

static int send_upstream_ok_reply(SOCKET client_socket, const ProxySession* session) {
    if (session->handshake_type == CLIENT_HANDSHAKE_SOCKS5) {
        return send_socks_reply(client_socket, 0x00);
    }
    if (session->handshake_type == CLIENT_HANDSHAKE_HTTP_CONNECT) {
        return send_http_connect_reply(client_socket, 200);
    }
    return 0;
}

int proxy_socks5_client(SOCKET client_socket, const EndpointConfig* endpoint, const ProxySession* session) {
    RemoteStream remote;
    if (remote_stream_connect(&remote, endpoint->server, endpoint->port) != 0) {
        send_upstream_fail_reply(client_socket, session);
        return -1;
    }

    if (endpoint->socks5.tls) {
        const char* sni = endpoint->socks5.servername[0] ? endpoint->socks5.servername : endpoint->server;
        if (remote_stream_enable_tls(&remote, sni, endpoint->skip_cert_verify) != 0) {
            remote_stream_close(&remote);
            send_upstream_fail_reply(client_socket, session);
            return -1;
        }
    }

    bool has_auth = endpoint->socks5.username[0] != '\0';
    uint8_t greeting[4];
    size_t greeting_len = 0;
    greeting[greeting_len++] = 0x05;
    if (has_auth) {
        greeting[greeting_len++] = 0x02;
        greeting[greeting_len++] = 0x00;
        greeting[greeting_len++] = 0x02;
    } else {
        greeting[greeting_len++] = 0x01;
        greeting[greeting_len++] = 0x00;
    }

    uint8_t method_resp[2];
    if (remote_stream_send(&remote, greeting, greeting_len) != 0 ||
        remote_stream_recv_exact(&remote, method_resp, 2) != 0 ||
        method_resp[0] != 0x05 || method_resp[1] == 0xFF) {
        remote_stream_close(&remote);
        send_upstream_fail_reply(client_socket, session);
        return -1;
    }

    if (method_resp[1] == 0x02) {
        uint8_t auth_req[300];
        size_t ulen = strlen(endpoint->socks5.username);
        size_t plen = strlen(endpoint->socks5.password);
        if (ulen > 255 || plen > 255) {
            remote_stream_close(&remote);
            send_upstream_fail_reply(client_socket, session);
            return -1;
        }
        size_t pos = 0;
        auth_req[pos++] = 0x01;
        auth_req[pos++] = (uint8_t)ulen;
        memcpy(auth_req + pos, endpoint->socks5.username, ulen);
        pos += ulen;
        auth_req[pos++] = (uint8_t)plen;
        memcpy(auth_req + pos, endpoint->socks5.password, plen);
        pos += plen;

        uint8_t auth_resp[2];
        if (remote_stream_send(&remote, auth_req, pos) != 0 ||
            remote_stream_recv_exact(&remote, auth_resp, 2) != 0 ||
            auth_resp[1] != 0x00) {
            remote_stream_close(&remote);
            send_upstream_fail_reply(client_socket, session);
            return -1;
        }
    }

    uint8_t req[320];
    size_t addr_len = 0;
    req[0] = 0x05;
    req[1] = 0x01; /* CONNECT */
    req[2] = 0x00;
    if (encode_destination_streamaddr(&session->destination, req + 3, sizeof(req) - 3, &addr_len) != 0) {
        remote_stream_close(&remote);
        send_upstream_fail_reply(client_socket, session);
        return -1;
    }
    if (remote_stream_send(&remote, req, 3 + addr_len) != 0) {
        remote_stream_close(&remote);
        send_upstream_fail_reply(client_socket, session);
        return -1;
    }

    uint8_t rep_hdr[4];
    if (remote_stream_recv_exact(&remote, rep_hdr, 4) != 0 || rep_hdr[1] != 0x00) {
        remote_stream_close(&remote);
        send_upstream_fail_reply(client_socket, session);
        return -1;
    }
    uint8_t skip[260];
    size_t skip_len = 0;
    if (rep_hdr[3] == 0x01) skip_len = 4 + 2;
    else if (rep_hdr[3] == 0x04) skip_len = 16 + 2;
    else if (rep_hdr[3] == 0x03) {
        uint8_t dlen = 0;
        if (remote_stream_recv_exact(&remote, &dlen, 1) != 0) {
            remote_stream_close(&remote);
            send_upstream_fail_reply(client_socket, session);
            return -1;
        }
        skip_len = (size_t)dlen + 2;
    }
    if (skip_len > 0 && remote_stream_recv_exact(&remote, skip, skip_len) != 0) {
        remote_stream_close(&remote);
        send_upstream_fail_reply(client_socket, session);
        return -1;
    }

    if (session->initial_data_len > 0) {
        if (remote_stream_send(&remote, session->initial_data, session->initial_data_len) != 0) {
            remote_stream_close(&remote);
            return -1;
        }
        clash_runtime_add_traffic((uint64_t)session->initial_data_len, 0);
    }

    if (send_upstream_ok_reply(client_socket, session) != 0) {
        remote_stream_close(&remote);
        return -1;
    }

    relay_remote_stream_client(client_socket, &remote, session);
    remote_stream_shutdown(&remote);
    remote_stream_close(&remote);
    return 0;
}

int proxy_http_client(SOCKET client_socket, const EndpointConfig* endpoint, const ProxySession* session) {
    RemoteStream remote;
    if (remote_stream_connect(&remote, endpoint->server, endpoint->port) != 0) {
        send_upstream_fail_reply(client_socket, session);
        return -1;
    }

    if (endpoint->http.tls) {
        const char* sni = endpoint->http.servername[0] ? endpoint->http.servername : endpoint->server;
        if (remote_stream_enable_tls(&remote, sni, endpoint->skip_cert_verify) != 0) {
            remote_stream_close(&remote);
            send_upstream_fail_reply(client_socket, session);
            return -1;
        }
    }

    char dst_text[300];
    format_destination(&session->destination, dst_text, sizeof(dst_text));

    char req[1024];
    int req_len = 0;
    if (endpoint->http.username[0] != '\0') {
        char creds[260];
        unsigned char b64[400];
        snprintf(creds, sizeof(creds), "%s:%s", endpoint->http.username, endpoint->http.password);
        int b64_len = EVP_EncodeBlock(b64, (const unsigned char*)creds, (int)strlen(creds));
        b64[b64_len] = '\0';
        req_len = snprintf(req, sizeof(req),
            "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\nProxy-Connection: Keep-Alive\r\n\r\n",
            dst_text, dst_text, (const char*)b64);
    } else {
        req_len = snprintf(req, sizeof(req),
            "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Connection: Keep-Alive\r\n\r\n",
            dst_text, dst_text);
    }

    if (req_len <= 0 || remote_stream_send(&remote, (const uint8_t*)req, (size_t)req_len) != 0) {
        remote_stream_close(&remote);
        send_upstream_fail_reply(client_socket, session);
        return -1;
    }

    char resp[2048];
    size_t resp_len = 0;
    int status_code = 0;
    while (resp_len + 1 < sizeof(resp)) {
        uint8_t ch = 0;
        if (remote_stream_recv_exact(&remote, &ch, 1) != 0) {
            remote_stream_close(&remote);
            send_upstream_fail_reply(client_socket, session);
            return -1;
        }
        resp[resp_len++] = (char)ch;
        resp[resp_len] = '\0';
        if (resp_len >= 4 && memcmp(resp + resp_len - 4, "\r\n\r\n", 4) == 0) {
            break;
        }
    }
    sscanf(resp, "HTTP/%*s %d", &status_code);
    if (status_code < 200 || status_code >= 300) {
        remote_stream_close(&remote);
        send_upstream_fail_reply(client_socket, session);
        return -1;
    }

    if (session->initial_data_len > 0) {
        if (remote_stream_send(&remote, session->initial_data, session->initial_data_len) != 0) {
            remote_stream_close(&remote);
            return -1;
        }
        clash_runtime_add_traffic((uint64_t)session->initial_data_len, 0);
    }

    if (send_upstream_ok_reply(client_socket, session) != 0) {
        remote_stream_close(&remote);
        return -1;
    }

    relay_remote_stream_client(client_socket, &remote, session);
    remote_stream_shutdown(&remote);
    remote_stream_close(&remote);
    return 0;
}

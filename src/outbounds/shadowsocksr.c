/*
 * Pure-C ShadowsocksR (SSR) TCP outbound client.
 * Supports stream ciphers (aes-128-cfb, aes-192-cfb, aes-256-cfb, aes-128-ctr,
 * aes-256-ctr, chacha20, chacha20-ietf, rc4-md5, none) with origin/plain/http_simple.
 */
#include "core/proxy.h"
#include "outbounds/stream.h"
#include "outbounds/protocol_helpers.h"
#include "clash/clash.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/md5.h>
#include <openssl/rand.h>

#if !PLATFORM_IS_WINDOWS
#include <strings.h>
#endif

static int ssr_strcasecmp(const char* a, const char* b) {
#if PLATFORM_IS_WINDOWS
    return _stricmp(a, b);
#else
    return strcasecmp(a, b);
#endif
}

typedef struct {
    const EVP_CIPHER* cipher;
    size_t key_len;
    size_t iv_len;
    bool is_rc4_md5;
    bool is_none;
} SsrCipherSpec;

static bool ssr_lookup_cipher(const char* method, SsrCipherSpec* out) {
    memset(out, 0, sizeof(*out));
    if (!method || !method[0] || ssr_strcasecmp(method, "none") == 0) {
        out->is_none = true;
        return true;
    }
    if (ssr_strcasecmp(method, "aes-128-cfb") == 0) {
        out->cipher = EVP_aes_128_cfb128(); out->key_len = 16; out->iv_len = 16; return true;
    }
    if (ssr_strcasecmp(method, "aes-192-cfb") == 0) {
        out->cipher = EVP_aes_192_cfb128(); out->key_len = 24; out->iv_len = 16; return true;
    }
    if (ssr_strcasecmp(method, "aes-256-cfb") == 0) {
        out->cipher = EVP_aes_256_cfb128(); out->key_len = 32; out->iv_len = 16; return true;
    }
    if (ssr_strcasecmp(method, "aes-128-ctr") == 0) {
        out->cipher = EVP_aes_128_ctr(); out->key_len = 16; out->iv_len = 16; return true;
    }
    if (ssr_strcasecmp(method, "aes-256-ctr") == 0) {
        out->cipher = EVP_aes_256_ctr(); out->key_len = 32; out->iv_len = 16; return true;
    }
    if (ssr_strcasecmp(method, "chacha20-ietf") == 0) {
        out->cipher = EVP_chacha20(); out->key_len = 32; out->iv_len = 12; return true;
    }
    if (ssr_strcasecmp(method, "chacha20") == 0) {
        out->cipher = EVP_chacha20(); out->key_len = 32; out->iv_len = 8; return true;
    }
    if (ssr_strcasecmp(method, "rc4-md5") == 0) {
        out->cipher = EVP_rc4(); out->key_len = 16; out->iv_len = 16; out->is_rc4_md5 = true; return true;
    }
    return false;
}

static void evp_bytes_to_key(const char* password, uint8_t* key, size_t key_len) {
    size_t pw_len = strlen(password);
    uint8_t digest[16];
    uint8_t* buf = (uint8_t*)malloc(pw_len + 16);
    if (!buf) return;
    size_t off = 0;
    bool first = true;
    while (off < key_len) {
        size_t in_len = 0;
        if (!first) {
            memcpy(buf, digest, 16);
            in_len = 16;
        }
        memcpy(buf + in_len, password, pw_len);
        in_len += pw_len;
        EVP_Digest(buf, in_len, digest, NULL, EVP_md5(), NULL);
        size_t take = (key_len - off) < 16 ? (key_len - off) : 16;
        memcpy(key + off, digest, take);
        off += take;
        first = false;
    }
    free(buf);
}

static int ssr_init_evp(EVP_CIPHER_CTX* ctx, const SsrCipherSpec* spec,
                        const uint8_t* key, const uint8_t* iv, int encrypt) {
    if (spec->is_none) return 0;
    if (spec->is_rc4_md5) {
        uint8_t ki[32], subkey[16];
        memcpy(ki, key, 16);
        memcpy(ki + 16, iv, 16);
        EVP_Digest(ki, 32, subkey, NULL, EVP_md5(), NULL);
        return EVP_CipherInit_ex(ctx, spec->cipher, NULL, subkey, NULL, encrypt) == 1 ? 0 : -1;
    }
    uint8_t full_iv[16];
    memset(full_iv, 0, sizeof(full_iv));
    if (spec->iv_len == 12) {
        /* OpenSSL EVP_chacha20 expects 16-byte IV: 4-byte LE counter + 12-byte nonce */
        memcpy(full_iv + 4, iv, 12);
    } else if (spec->iv_len == 8) {
        memcpy(full_iv + 8, iv, 8);
    } else {
        memcpy(full_iv, iv, spec->iv_len);
    }
    return EVP_CipherInit_ex(ctx, spec->cipher, NULL, key, full_iv, encrypt) == 1 ? 0 : -1;
}

static int report_ssr_fail(SOCKET client_socket, const ProxySession* session) {
    if (session->handshake_type == CLIENT_HANDSHAKE_SOCKS5) send_socks_reply(client_socket, 0x05);
    else if (session->handshake_type == CLIENT_HANDSHAKE_HTTP_CONNECT) send_http_connect_reply(client_socket, 502);
    else send_http_forward_error(client_socket, 502, "Bad Gateway");
    return -1;
}

static int encode_ssr_address(const Destination* dst, uint8_t* out, size_t cap, size_t* out_len) {
    size_t pos = 0;
    if (dst->type == DEST_ADDR_IPV4) {
        if (cap < 7) return -1;
        out[pos++] = 0x01;
        memcpy(out + pos, dst->raw_addr, 4);
        pos += 4;
    } else if (dst->type == DEST_ADDR_DOMAIN) {
        size_t hlen = strlen(dst->host);
        if (hlen == 0 || hlen > 255 || cap < 4 + hlen) return -1;
        out[pos++] = 0x03;
        out[pos++] = (uint8_t)hlen;
        memcpy(out + pos, dst->host, hlen);
        pos += hlen;
    } else if (dst->type == DEST_ADDR_IPV6) {
        if (cap < 19) return -1;
        out[pos++] = 0x04;
        memcpy(out + pos, dst->raw_addr, 16);
        pos += 16;
    } else {
        return -1;
    }
    out[pos++] = (uint8_t)((dst->port >> 8) & 0xFF);
    out[pos++] = (uint8_t)(dst->port & 0xFF);
    *out_len = pos;
    return 0;
}

int proxy_shadowsocksr_client(SOCKET client_socket, const EndpointConfig* endpoint, const ProxySession* session) {
    SsrCipherSpec spec;
    if (!ssr_lookup_cipher(endpoint->shadowsocksr.method, &spec)) {
        return report_ssr_fail(client_socket, session);
    }

    RemoteStream stream;
    if (remote_stream_connect(&stream, endpoint->server, endpoint->port) != 0) {
        return report_ssr_fail(client_socket, session);
    }

    uint8_t key[32];
    memset(key, 0, sizeof(key));
    if (spec.key_len > 0) {
        evp_bytes_to_key(endpoint->shadowsocksr.password, key, spec.key_len);
    }

    uint8_t send_iv[16];
    if (spec.iv_len > 0) RAND_bytes(send_iv, (int)spec.iv_len);

    EVP_CIPHER_CTX* enc = EVP_CIPHER_CTX_new();
    EVP_CIPHER_CTX* dec = EVP_CIPHER_CTX_new();
    if (!enc || !dec || ssr_init_evp(enc, &spec, key, send_iv, 1) != 0) {
        EVP_CIPHER_CTX_free(enc);
        EVP_CIPHER_CTX_free(dec);
        remote_stream_close(&stream);
        return report_ssr_fail(client_socket, session);
    }

    /* Build SOCKS5 target address header + optional initial HTTP payload */
    uint8_t addr_buf[300];
    size_t addr_len = 0;
    if (encode_ssr_address(&session->destination, addr_buf, sizeof(addr_buf), &addr_len) != 0) {
        EVP_CIPHER_CTX_free(enc);
        EVP_CIPHER_CTX_free(dec);
        remote_stream_close(&stream);
        return report_ssr_fail(client_socket, session);
    }

    size_t first_plain_len = addr_len + session->initial_data_len;
    uint8_t* first_plain = (uint8_t*)malloc(first_plain_len);
    uint8_t* first_wire = (uint8_t*)malloc(spec.iv_len + first_plain_len + 32);
    if (!first_plain || !first_wire) {
        free(first_plain); free(first_wire);
        EVP_CIPHER_CTX_free(enc); EVP_CIPHER_CTX_free(dec);
        remote_stream_close(&stream);
        return report_ssr_fail(client_socket, session);
    }
    memcpy(first_plain, addr_buf, addr_len);
    if (session->initial_data_len > 0) {
        memcpy(first_plain + addr_len, session->initial_data, session->initial_data_len);
    }

    size_t wire_len = 0;
    if (spec.iv_len > 0) {
        memcpy(first_wire, send_iv, spec.iv_len);
        wire_len = spec.iv_len;
    }
    if (spec.is_none) {
        memcpy(first_wire + wire_len, first_plain, first_plain_len);
        wire_len += first_plain_len;
    } else {
        int outl = 0;
        EVP_CipherUpdate(enc, first_wire + wire_len, &outl, first_plain, (int)first_plain_len);
        wire_len += (size_t)outl;
    }
    free(first_plain);

    /* Optional http_simple obfs wrapper on first packet */
    bool use_http_simple = endpoint->shadowsocksr.obfs[0] &&
                           ssr_strcasecmp(endpoint->shadowsocksr.obfs, "http_simple") == 0;
    int send_rc = 0;
    if (use_http_simple) {
        char hex_path[1024];
        size_t hp = 0;
        size_t head_n = wire_len < 64 ? wire_len : 64;
        for (size_t i = 0; i < head_n && hp + 3 < sizeof(hex_path); ++i) {
            hp += (size_t)snprintf(hex_path + hp, sizeof(hex_path) - hp, "%%%02x", first_wire[i]);
        }
        const char* host_hdr = endpoint->shadowsocksr.obfs_param[0] ? endpoint->shadowsocksr.obfs_param : endpoint->server;
        char hdr[1536];
        int hlen = snprintf(hdr, sizeof(hdr),
            "GET /%s HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: Mozilla/5.0\r\nConnection: keep-alive\r\n\r\n",
            hex_path, host_hdr, endpoint->port);
        send_rc = remote_stream_send(&stream, (const uint8_t*)hdr, (size_t)hlen);
        if (send_rc == 0 && wire_len > head_n) {
            send_rc = remote_stream_send(&stream, first_wire + head_n, wire_len - head_n);
        }
    } else {
        send_rc = remote_stream_send(&stream, first_wire, wire_len);
    }
    free(first_wire);

    if (send_rc != 0) {
        EVP_CIPHER_CTX_free(enc); EVP_CIPHER_CTX_free(dec);
        remote_stream_close(&stream);
        return report_ssr_fail(client_socket, session);
    }
    clash_runtime_add_traffic(wire_len, 0);

    if (session->handshake_type == CLIENT_HANDSHAKE_SOCKS5) {
        if (send_socks_reply(client_socket, 0x00) != 0) goto cleanup;
    } else if (session->handshake_type == CLIENT_HANDSHAKE_HTTP_CONNECT) {
        if (send_http_connect_reply(client_socket, 200) != 0) goto cleanup;
    }

    bool dec_ready = spec.is_none;
    bool http_resp_stripped = !use_http_simple;
    uint8_t iv_buf[16];
    size_t iv_have = 0;
    uint8_t in_buf[4096], out_buf[4160];

    for (;;) {
        fd_set rfds;
        SOCKET max_fd = client_socket > stream.socket_fd ? client_socket : stream.socket_fd;
        FD_ZERO(&rfds);
        FD_SET(client_socket, &rfds);
        FD_SET(stream.socket_fd, &rfds);
        if (select((int)(max_fd + 1), &rfds, NULL, NULL, NULL) == SOCKET_ERROR) break;

        if (FD_ISSET(client_socket, &rfds)) {
            int n = recv(client_socket, (char*)in_buf, sizeof(in_buf), 0);
            if (n <= 0) break;
            if (spec.is_none) {
                if (remote_stream_send(&stream, in_buf, (size_t)n) != 0) break;
                clash_runtime_add_traffic((uint64_t)n, 0);
            } else {
                int outl = 0;
                EVP_CipherUpdate(enc, out_buf, &outl, in_buf, n);
                if (outl > 0 && remote_stream_send(&stream, out_buf, (size_t)outl) != 0) break;
                clash_runtime_add_traffic((uint64_t)outl, 0);
            }
        }

        if (FD_ISSET(stream.socket_fd, &rfds)) {
            int n = remote_stream_recv(&stream, in_buf, sizeof(in_buf));
            if (n <= 0) break;
            const uint8_t* p = in_buf;
            size_t rem = (size_t)n;

            if (!http_resp_stripped) {
                /* Strip HTTP response header up to \r\n\r\n */
                for (size_t i = 0; i + 3 < rem; ++i) {
                    if (p[i] == '\r' && p[i + 1] == '\n' && p[i + 2] == '\r' && p[i + 3] == '\n') {
                        p += i + 4;
                        rem -= i + 4;
                        http_resp_stripped = true;
                        break;
                    }
                }
                if (!http_resp_stripped) continue;
            }

            if (!dec_ready) {
                size_t need = spec.iv_len - iv_have;
                size_t take = rem < need ? rem : need;
                memcpy(iv_buf + iv_have, p, take);
                iv_have += take;
                p += take;
                rem -= take;
                if (iv_have < spec.iv_len) continue;
                if (ssr_init_evp(dec, &spec, key, iv_buf, 0) != 0) break;
                dec_ready = true;
            }

            if (rem > 0) {
                if (spec.is_none) {
                    if (send_all_socket(client_socket, p, rem) != 0) break;
                    clash_runtime_add_traffic(0, rem);
                } else {
                    int outl = 0;
                    EVP_CipherUpdate(dec, out_buf, &outl, p, (int)rem);
                    if (outl > 0 && send_all_socket(client_socket, out_buf, (size_t)outl) != 0) break;
                    clash_runtime_add_traffic(0, (uint64_t)outl);
                }
            }
        }
    }

cleanup:
    EVP_CIPHER_CTX_free(enc);
    EVP_CIPHER_CTX_free(dec);
    remote_stream_shutdown(&stream);
    remote_stream_close(&stream);
    return 0;
}

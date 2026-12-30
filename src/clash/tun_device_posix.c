/*
 * POSIX (Linux /dev/net/tun & macOS utun) Pure-C TUN Virtual NIC Driver
 * + getifaddrs() network interface enumeration.
 */
#include "clash/engine_internal.h"

#if !PLATFORM_IS_WINDOWS

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#if defined(__linux__) && !defined(__ANDROID__)
#include <linux/if_tun.h>
#elif defined(__APPLE__)
#include <net/if_utun.h>
#include <sys/kern_control.h>
#include <sys/sys_domain.h>
#endif

#if defined(__ANDROID__)
extern int clash_android_request_vpn_fd(const char* ip, int prefix, int mtu, const char* dns_ip,
                                        char* err_buf, size_t err_size);
extern void clash_android_stop_vpn(void);
#endif

struct ClashTunRuntime {
    ClashEngine* engine;
    ClashTunConfig cfg;
    ClashTunStack* stack;
    int fd;
    char dev_name[64];
    bool auto_route;
    bool bound_outbound;
    volatile bool stop;
    bool running;
    pthread_t read_thread;
};

int clash_list_network_interfaces(ClashNetInterface* out, int max_count) {
    if (!out || max_count <= 0) return 0;
    struct ifaddrs* ifa = NULL;
    if (getifaddrs(&ifa) != 0 || !ifa) return 0;

    int count = 0;
    for (struct ifaddrs* cur = ifa; cur && count < max_count; cur = cur->ifa_next) {
        if (!cur->ifa_addr || cur->ifa_addr->sa_family != AF_INET) continue;
        if (!(cur->ifa_flags & IFF_UP) || (cur->ifa_flags & IFF_LOOPBACK)) continue;

        struct sockaddr_in* sin = (struct sockaddr_in*)cur->ifa_addr;
        ClashNetInterface* dst = &out[count++];
        memset(dst, 0, sizeof(*dst));
        snprintf(dst->name, sizeof(dst->name), "%s", cur->ifa_name);
        snprintf(dst->display_name, sizeof(dst->display_name), "%s", cur->ifa_name);
        inet_ntop(AF_INET, &sin->sin_addr, dst->ipv4, sizeof(dst->ipv4));
        dst->ipv4_be = sin->sin_addr.s_addr;
        dst->if_index = if_nametoindex(cur->ifa_name);
        dst->is_up = true;
    }
    freeifaddrs(ifa);
    return count;
}

bool clash_detect_default_interface(const char* exclude_name, ClashNetInterface* out) {
    if (!out) return false;
    memset(out, 0, sizeof(*out));

    ClashNetInterface list[CLASH_MAX_NET_INTERFACES];
    int n = clash_list_network_interfaces(list, CLASH_MAX_NET_INTERFACES);
    if (n <= 0) return false;

    /* Probe local IP for route toward 8.8.8.8 */
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    uint32_t local_ip = 0;
    if (s != INVALID_SOCKET) {
        struct sockaddr_in dst;
        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        dst.sin_port = htons(53);
        inet_pton(AF_INET, "8.8.8.8", &dst.sin_addr);
        if (connect(s, (struct sockaddr*)&dst, sizeof(dst)) == 0) {
            struct sockaddr_in loc;
            socklen_t llen = sizeof(loc);
            if (getsockname(s, (struct sockaddr*)&loc, &llen) == 0) {
                local_ip = loc.sin_addr.s_addr;
            }
        }
        closesocket(s);
    }

    if (local_ip != 0) {
        for (int i = 0; i < n; ++i) {
            if (list[i].ipv4_be == local_ip &&
                (!exclude_name || !exclude_name[0] || strcmp(list[i].name, exclude_name) != 0)) {
                *out = list[i];
                return true;
            }
        }
    }

    for (int i = 0; i < n; ++i) {
        if (exclude_name && exclude_name[0] && strcmp(list[i].name, exclude_name) == 0) continue;
        if (strncmp(list[i].name, "utun", 4) == 0 || strncmp(list[i].name, "tun", 3) == 0) continue;
        *out = list[i];
        return true;
    }
    return false;
}

static int posix_tun_write(const uint8_t* pkt, size_t len, void* user) {
    ClashTunRuntime* rt = (ClashTunRuntime*)user;
    if (!rt || rt->stop || rt->fd < 0 || !pkt || len == 0) return -1;
#if defined(__APPLE__)
    uint8_t* frame = (uint8_t*)malloc(len + 4);
    if (!frame) return -1;
    uint32_t af = htonl((pkt[0] >> 4) == 6 ? AF_INET6 : AF_INET);
    memcpy(frame, &af, 4);
    memcpy(frame + 4, pkt, len);
    ssize_t w = write(rt->fd, frame, len + 4);
    free(frame);
    return w > 0 ? 0 : -1;
#else
    return write(rt->fd, pkt, len) > 0 ? 0 : -1;
#endif
}

static void* posix_tun_read_thread(void* raw) {
    ClashTunRuntime* rt = (ClashTunRuntime*)raw;
    uint8_t buf[65536];
    while (!rt->stop) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(rt->fd, &rfds);
        struct timeval tv = {0, 150000};
        int sel = select(rt->fd + 1, &rfds, NULL, NULL, &tv);
        if (sel <= 0) continue;
        ssize_t n = read(rt->fd, buf, sizeof(buf));
        if (n <= 0) {
            if (rt->stop) break;
            continue;
        }
#if defined(__APPLE__)
        if (n > 4 && rt->stack) clash_tun_stack_input_packet(rt->stack, buf + 4, (size_t)(n - 4));
#else
        if (n >= 20 && rt->stack) clash_tun_stack_input_packet(rt->stack, buf, (size_t)n);
#endif
    }
    return NULL;
}

ClashTunRuntime* clash_tun_runtime_start(ClashEngine* engine, const ClashTunConfig* cfg,
                                         char* err_buf, size_t err_size) {
    if (!engine || !cfg) return NULL;
#if !defined(__ANDROID__)
    if (geteuid() != 0) {
        if (err_buf) snprintf(err_buf, err_size, "TUN mode requires root privileges (sudo)");
        return NULL;
    }
#endif

    char ip_s[32] = "198.18.0.1";
    int prefix = 30;
    if (cfg->inet4_address[0]) {
        snprintf(ip_s, sizeof(ip_s), "%s", cfg->inet4_address);
        char* slash = strchr(ip_s, '/');
        if (slash) { *slash = '\0'; prefix = atoi(slash + 1); }
    }
    uint32_t ip_be = 0;
    if (inet_pton(AF_INET, ip_s, &ip_be) != 1) {
        if (err_buf) snprintf(err_buf, err_size, "invalid tun inet4-address");
        return NULL;
    }

    ClashTunRuntime* rt = (ClashTunRuntime*)calloc(1, sizeof(ClashTunRuntime));
    if (!rt) return NULL;
    rt->engine = engine;
    rt->cfg = *cfg;
    rt->fd = -1;
    rt->auto_route = cfg->auto_route;

#if !defined(__ANDROID__)
    ClashNetInterface phys;
    if (cfg->auto_detect_interface && clash_detect_default_interface(cfg->device, &phys)) {
        clash_runtime_set_outbound_interface(phys.name, phys.ipv4_be, phys.if_index);
        rt->bound_outbound = true;
    }
#endif

#if defined(__ANDROID__)
    int vpn_mtu = (cfg->mtu > 576 && cfg->mtu <= 1500) ? cfg->mtu : 1500;
    rt->fd = clash_android_request_vpn_fd(ip_s, prefix, vpn_mtu, "198.18.0.2", err_buf, err_size);
    if (rt->fd < 0) {
        goto fail;
    }
    snprintf(rt->dev_name, sizeof(rt->dev_name), "android-vpn");
#elif defined(__linux__)
    rt->fd = open("/dev/net/tun", O_RDWR);
    if (rt->fd < 0) {
        if (err_buf) snprintf(err_buf, err_size, "open /dev/net/tun failed: %s", strerror(errno));
        goto fail;
    }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", cfg->device[0] ? cfg->device : "pulse0");
    if (ioctl(rt->fd, TUNSETIFF, &ifr) < 0) {
        if (err_buf) snprintf(err_buf, err_size, "TUNSETIFF failed: %s", strerror(errno));
        goto fail;
    }
    snprintf(rt->dev_name, sizeof(rt->dev_name), "%s", ifr.ifr_name);

    char cmd[256];
    snprintf(cmd, sizeof(cmd), "ip addr add %s/%d dev %s", ip_s, prefix, rt->dev_name);
    (void)system(cmd);
    snprintf(cmd, sizeof(cmd), "ip link set dev %s mtu %d up", rt->dev_name, cfg->mtu > 576 ? cfg->mtu : 9000);
    (void)system(cmd);
    if (cfg->auto_route) {
        snprintf(cmd, sizeof(cmd), "ip route replace 0.0.0.0/1 dev %s", rt->dev_name);
        (void)system(cmd);
        snprintf(cmd, sizeof(cmd), "ip route replace 128.0.0.0/1 dev %s", rt->dev_name);
        (void)system(cmd);
    }
#elif defined(__APPLE__)
    rt->fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (rt->fd < 0) {
        if (err_buf) snprintf(err_buf, err_size, "utun socket failed: %s", strerror(errno));
        goto fail;
    }
    struct ctl_info ci;
    memset(&ci, 0, sizeof(ci));
    snprintf(ci.ctl_name, sizeof(ci.ctl_name), "%s", UTUN_CONTROL_NAME);
    if (ioctl(rt->fd, CTLIOCGINFO, &ci) < 0) {
        if (err_buf) snprintf(err_buf, err_size, "utun CTLIOCGINFO failed");
        goto fail;
    }
    struct sockaddr_ctl sc;
    memset(&sc, 0, sizeof(sc));
    sc.sc_len = sizeof(sc);
    sc.sc_family = AF_SYSTEM;
    sc.ss_sysaddr = AF_SYS_CONTROL;
    sc.sc_id = ci.ctl_id;
    sc.sc_unit = 0; /* auto-assign utunN */
    if (connect(rt->fd, (struct sockaddr*)&sc, sizeof(sc)) < 0) {
        if (err_buf) snprintf(err_buf, err_size, "utun connect failed: %s", strerror(errno));
        goto fail;
    }
    socklen_t nlen = sizeof(rt->dev_name);
    getsockopt(rt->fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, rt->dev_name, &nlen);
    char peer_s[32];
    uint32_t peer_be = htonl(ntohl(ip_be) + 1u);
    inet_ntop(AF_INET, &peer_be, peer_s, sizeof(peer_s));
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "ifconfig %s inet %s %s mtu %d up", rt->dev_name, ip_s, peer_s, cfg->mtu > 576 ? cfg->mtu : 9000);
    (void)system(cmd);
    if (cfg->auto_route) {
        snprintf(cmd, sizeof(cmd), "route -n add -net 0.0.0.0/1 -interface %s", rt->dev_name);
        (void)system(cmd);
        snprintf(cmd, sizeof(cmd), "route -n add -net 128.0.0.0/1 -interface %s", rt->dev_name);
        (void)system(cmd);
    }
#else
    if (err_buf) snprintf(err_buf, err_size, "TUN unsupported on this platform");
    goto fail;
#endif

    rt->stack = clash_tun_stack_create(engine, posix_tun_write, rt, ip_be, cfg->mtu, cfg->dns_hijack);
    if (!rt->stack) goto fail;

    if (pthread_create(&rt->read_thread, NULL, posix_tun_read_thread, rt) != 0) goto fail;
    rt->running = true;
    clash_engine_log(engine, CLASH_LOG_INFO, "tun", "TUN started on %s (%s/%d)", rt->dev_name, ip_s, prefix);
    return rt;

fail:
    clash_tun_runtime_stop(rt);
    return NULL;
}

void clash_tun_runtime_stop(ClashTunRuntime* rt) {
    if (!rt) return;
    rt->stop = true;
    bool was_running = rt->running;
    rt->running = false;
    if (was_running) {
        pthread_join(rt->read_thread, NULL);
    }
    if (rt->auto_route && rt->dev_name[0]) {
        char cmd[256];
#if defined(__linux__) && !defined(__ANDROID__)
        snprintf(cmd, sizeof(cmd), "ip route del 0.0.0.0/1 dev %s 2>/dev/null", rt->dev_name);
        (void)system(cmd);
        snprintf(cmd, sizeof(cmd), "ip route del 128.0.0.0/1 dev %s 2>/dev/null", rt->dev_name);
        (void)system(cmd);
#elif defined(__APPLE__)
        snprintf(cmd, sizeof(cmd), "route -n delete -net 0.0.0.0/1 -interface %s >/dev/null 2>&1", rt->dev_name);
        (void)system(cmd);
        snprintf(cmd, sizeof(cmd), "route -n delete -net 128.0.0.0/1 -interface %s >/dev/null 2>&1", rt->dev_name);
        (void)system(cmd);
#else
        (void)cmd;
#endif
    }
    if (rt->stack) clash_tun_stack_destroy(rt->stack);
    if (rt->fd >= 0) close(rt->fd);
#if defined(__ANDROID__)
    clash_android_stop_vpn();
#endif
    if (rt->bound_outbound) clash_runtime_set_outbound_interface("", 0, 0);
    free(rt);
}

bool clash_tun_runtime_is_running(const ClashTunRuntime* rt) {
    return rt && rt->running;
}

#endif /* !PLATFORM_IS_WINDOWS */

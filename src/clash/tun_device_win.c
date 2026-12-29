/*
 * Windows Pure-C TUN Virtual NIC Driver:
 *   - Wintun (L3 wintun.dll dynamic loader, auto-extracted from bundled .gz)
 *   - TAP-Windows6 (OpenVPN tap0901 L3 IOCTL_CONFIG_TUN, auto-installer from bundled .gz)
 * Plus native Win32 interface enumeration (GetAdaptersAddresses) & split default routing.
 */
#include "clash/engine_internal.h"

#if PLATFORM_IS_WINDOWS

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <process.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#if defined(PULSE_HAVE_ZLIB)
#include <zlib.h>
#endif

#define WINTUN_RING_CAPACITY 0x400000u /* 4 MiB */
#define TAP_IOCTL_SET_MEDIA_STATUS ((0x22u << 16) | (6u << 2))
#define TAP_IOCTL_CONFIG_TUN       ((0x22u << 16) | (10u << 2))

/* Official Wintun C ABI function pointer types */
typedef void* WINTUN_ADAPTER_HANDLE;
typedef void* WINTUN_SESSION_HANDLE;
typedef WINTUN_ADAPTER_HANDLE (WINAPI *PFN_WintunCreateAdapter)(LPCWSTR Name, LPCWSTR TunnelType, const GUID* RequestedGUID);
typedef WINTUN_ADAPTER_HANDLE (WINAPI *PFN_WintunOpenAdapter)(LPCWSTR Name);
typedef VOID (WINAPI *PFN_WintunCloseAdapter)(WINTUN_ADAPTER_HANDLE Adapter);
typedef WINTUN_SESSION_HANDLE (WINAPI *PFN_WintunStartSession)(WINTUN_ADAPTER_HANDLE Adapter, DWORD Capacity);
typedef VOID (WINAPI *PFN_WintunEndSession)(WINTUN_SESSION_HANDLE Session);
typedef HANDLE (WINAPI *PFN_WintunGetReadWaitEvent)(WINTUN_SESSION_HANDLE Session);
typedef BYTE* (WINAPI *PFN_WintunReceivePacket)(WINTUN_SESSION_HANDLE Session, DWORD* PacketSize);
typedef VOID (WINAPI *PFN_WintunReleaseReceivePacket)(WINTUN_SESSION_HANDLE Session, const BYTE* Packet);
typedef BYTE* (WINAPI *PFN_WintunAllocateSendPacket)(WINTUN_SESSION_HANDLE Session, DWORD PacketSize);
typedef VOID (WINAPI *PFN_WintunSendPacket)(WINTUN_SESSION_HANDLE Session, const BYTE* Packet);

typedef struct {
    HMODULE dll;
    PFN_WintunCreateAdapter CreateAdapter;
    PFN_WintunOpenAdapter OpenAdapter;
    PFN_WintunCloseAdapter CloseAdapter;
    PFN_WintunStartSession StartSession;
    PFN_WintunEndSession EndSession;
    PFN_WintunGetReadWaitEvent GetReadWaitEvent;
    PFN_WintunReceivePacket ReceivePacket;
    PFN_WintunReleaseReceivePacket ReleaseReceivePacket;
    PFN_WintunAllocateSendPacket AllocateSendPacket;
    PFN_WintunSendPacket SendPacket;
} WintunApi;

typedef enum {
    WIN_TUN_DRIVER_WINTUN = 0,
    WIN_TUN_DRIVER_TAP = 1
} WinTunDriverKind;

struct ClashTunRuntime {
    ClashEngine* engine;
    ClashTunConfig cfg;
    WinTunDriverKind kind;
    ClashTunStack* stack;

    /* Wintun handles */
    WintunApi wt;
    WINTUN_ADAPTER_HANDLE wt_adapter;
    WINTUN_SESSION_HANDLE wt_session;
    HANDLE wt_read_wait;

    /* TAP-Windows6 handles */
    HANDLE tap_handle;
    HANDLE tap_read_ev;
    HANDLE tap_write_ev;
    ClashMutex write_lock;

    char iface_name[128];
    uint32_t if_index;
    bool auto_route;
    bool bound_outbound;

    volatile bool stop;
    bool running;
    HANDLE read_thread;
};

/* --- Helper utilities --- */

static bool file_exists_win(const char* path) {
    if (!path || !path[0]) return false;
    struct stat st;
    return stat(path, &st) == 0 && st.st_size > 0;
}

static void get_exe_dir(char* out, size_t out_sz) {
    char exe_path[MAX_PATH] = {0};
    DWORD n = GetModuleFileNameA(NULL, exe_path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        snprintf(out, out_sz, ".");
        return;
    }
    char* slash = strrchr(exe_path, '\\');
    if (slash) *slash = '\0';
    snprintf(out, out_sz, "%s", exe_path);
}

#if defined(PULSE_HAVE_ZLIB)
static bool extract_gzip_file(const char* gz_path, const char* dst_path) {
    gzFile gz = gzopen(gz_path, "rb");
    if (!gz) return false;
    FILE* out = fopen(dst_path, "wb");
    if (!out) { gzclose(gz); return false; }
    uint8_t buf[16384];
    int n;
    bool ok = true;
    while ((n = gzread(gz, buf, sizeof(buf))) > 0) {
        if (fwrite(buf, 1, (size_t)n, out) != (size_t)n) { ok = false; break; }
    }
    if (n < 0) ok = false;
    fclose(out);
    gzclose(gz);
    if (!ok) remove(dst_path);
    return ok;
}
#endif

static bool ensure_tun_asset(ClashEngine* engine, const char* raw_name, const char* gz_name,
                             char* out_path, size_t out_sz) {
    char exe_dir[CONFIG_PATH_LEN];
    get_exe_dir(exe_dir, sizeof(exe_dir));

    /* 1. Direct next to executable */
    snprintf(out_path, out_sz, "%s\\%s", exe_dir, raw_name);
    if (file_exists_win(out_path)) return true;

    /* 2. Already extracted in data dir */
    char data_dir[CONFIG_PATH_LEN] = {0};
    if (engine && engine->data_dir[0]) {
        snprintf(data_dir, sizeof(data_dir), "%s", engine->data_dir);
    } else {
        const char* appdata = getenv("APPDATA");
        snprintf(data_dir, sizeof(data_dir), "%s\\PulseC", appdata ? appdata : ".");
    }
    snprintf(out_path, out_sz, "%s\\%s", data_dir, raw_name);
    if (file_exists_win(out_path)) return true;

#if defined(PULSE_HAVE_ZLIB)
    /* 3. Extract from bundled .gz in exe dir, assets/tun/, or repo root */
    char cands[4][CONFIG_PATH_LEN];
    snprintf(cands[0], sizeof(cands[0]), "%s\\%s", exe_dir, gz_name);
    snprintf(cands[1], sizeof(cands[1]), "%s\\assets\\tun\\%s", exe_dir, gz_name);
    snprintf(cands[2], sizeof(cands[2]), "%s\\..\\assets\\tun\\%s", exe_dir, gz_name);
    snprintf(cands[3], sizeof(cands[3]), "assets\\tun\\%s", gz_name);

    for (int i = 0; i < 4; ++i) {
        if (file_exists_win(cands[i]) && extract_gzip_file(cands[i], out_path)) {
            return true;
        }
    }
#else
    (void)gz_name;
#endif
    return false;
}

static int run_hidden_command(const char* cmdline) {
    wchar_t wcmd[1024];
    if (MultiByteToWideChar(CP_UTF8, 0, cmdline, -1, wcmd, 1024) == 0) return -1;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    if (!CreateProcessW(NULL, wcmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        return -1;
    }
    WaitForSingleObject(pi.hProcess, 15000);
    DWORD exit_code = 1;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return exit_code == 0 ? 0 : -1;
}

static bool parse_ipv4_cidr(const char* cidr, uint32_t* ip_be, uint32_t* mask_be, int* prefix_bits) {
    char buf[64];
    snprintf(buf, sizeof(buf), "%s", (cidr && cidr[0]) ? cidr : "198.18.0.1/30");
    int bits = 30;
    char* slash = strchr(buf, '/');
    if (slash) {
        *slash = '\0';
        bits = atoi(slash + 1);
    }
    if (bits < 1 || bits > 32) bits = 30;
    uint32_t addr_be = 0;
    if (inet_pton(AF_INET, buf, &addr_be) != 1) return false;
    uint32_t mask_h = bits == 32 ? 0xFFFFFFFFu : (~0u << (32 - bits));
    *ip_be = addr_be;
    *mask_be = htonl(mask_h);
    *prefix_bits = bits;
    return true;
}

/* --- Network Interface Enumeration (GetAdaptersAddresses) --- */

int clash_list_network_interfaces(ClashNetInterface* out, int max_count) {
    if (!out || max_count <= 0) return 0;
    ULONG sz = 32768;
    IP_ADAPTER_ADDRESSES* addrs = (IP_ADAPTER_ADDRESSES*)malloc(sz);
    if (!addrs) return 0;
    ULONG rc = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                                    NULL, addrs, &sz);
    if (rc == ERROR_BUFFER_OVERFLOW) {
        free(addrs);
        addrs = (IP_ADAPTER_ADDRESSES*)malloc(sz);
        if (!addrs) return 0;
        rc = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                                  NULL, addrs, &sz);
    }
    if (rc != NO_ERROR) {
        free(addrs);
        return 0;
    }

    int count = 0;
    for (IP_ADAPTER_ADDRESSES* a = addrs; a && count < max_count; a = a->Next) {
        if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        if (a->OperStatus != IfOperStatusUp) continue;

        uint32_t ipv4_be = 0;
        char ipv4_s[32] = {0};
        for (IP_ADAPTER_UNICAST_ADDRESS* ua = a->FirstUnicastAddress; ua; ua = ua->Next) {
            if (ua->Address.lpSockaddr && ua->Address.lpSockaddr->sa_family == AF_INET) {
                struct sockaddr_in* sin = (struct sockaddr_in*)ua->Address.lpSockaddr;
                ipv4_be = sin->sin_addr.s_addr;
                inet_ntop(AF_INET, &sin->sin_addr, ipv4_s, (socklen_t)sizeof(ipv4_s));
                break;
            }
        }
        if (!ipv4_s[0]) continue;

        ClashNetInterface* dst = &out[count++];
        memset(dst, 0, sizeof(*dst));
        WideCharToMultiByte(CP_UTF8, 0, a->FriendlyName, -1, dst->name, (int)sizeof(dst->name), NULL, NULL);
        WideCharToMultiByte(CP_UTF8, 0, a->Description, -1, dst->display_name, (int)sizeof(dst->display_name), NULL, NULL);
        snprintf(dst->ipv4, sizeof(dst->ipv4), "%s", ipv4_s);
        dst->ipv4_be = ipv4_be;
        dst->if_index = (uint32_t)a->IfIndex;
        dst->is_up = true;
    }

    free(addrs);
    return count;
}

bool clash_detect_default_interface(const char* exclude_name, ClashNetInterface* out) {
    if (!out) return false;
    memset(out, 0, sizeof(*out));

    ClashNetInterface list[CLASH_MAX_NET_INTERFACES];
    int n = clash_list_network_interfaces(list, CLASH_MAX_NET_INTERFACES);
    if (n <= 0) return false;

    /* Ask Windows IP stack for the best interface index toward 8.8.8.8 */
    DWORD best_idx = 0;
    uint32_t dst_ip = 0;
    inet_pton(AF_INET, "8.8.8.8", &dst_ip);
    if (GetBestInterface(dst_ip, &best_idx) == NO_ERROR && best_idx > 0) {
        for (int i = 0; i < n; ++i) {
            if (list[i].if_index == best_idx &&
                (!exclude_name || !exclude_name[0] || _stricmp(list[i].name, exclude_name) != 0)) {
                *out = list[i];
                return true;
            }
        }
    }

    /* Fallback: first active non-TUN interface */
    for (int i = 0; i < n; ++i) {
        if (exclude_name && exclude_name[0] && _stricmp(list[i].name, exclude_name) == 0) continue;
        if (strstr(list[i].display_name, "Wintun") || strstr(list[i].display_name, "TAP-Windows")) continue;
        *out = list[i];
        return true;
    }
    return false;
}

static uint32_t find_if_index_by_name(const char* friendly_name) {
    ClashNetInterface list[CLASH_MAX_NET_INTERFACES];
    int n = clash_list_network_interfaces(list, CLASH_MAX_NET_INTERFACES);
    for (int i = 0; i < n; ++i) {
        if (_stricmp(list[i].name, friendly_name) == 0) return list[i].if_index;
    }
    /* Retry including adapters whose IP was just set */
    ULONG sz = 32768;
    IP_ADAPTER_ADDRESSES* addrs = (IP_ADAPTER_ADDRESSES*)malloc(sz);
    if (!addrs) return 0;
    if (GetAdaptersAddresses(AF_INET, 0, NULL, addrs, &sz) == ERROR_BUFFER_OVERFLOW) {
        free(addrs);
        addrs = (IP_ADAPTER_ADDRESSES*)malloc(sz);
        if (!addrs) return 0;
        if (GetAdaptersAddresses(AF_INET, 0, NULL, addrs, &sz) != NO_ERROR) { free(addrs); return 0; }
    }
    uint32_t idx = 0;
    for (IP_ADAPTER_ADDRESSES* a = addrs; a; a = a->Next) {
        char nm[128] = {0};
        WideCharToMultiByte(CP_UTF8, 0, a->FriendlyName, -1, nm, sizeof(nm), NULL, NULL);
        if (_stricmp(nm, friendly_name) == 0) {
            idx = (uint32_t)a->IfIndex;
            break;
        }
    }
    free(addrs);
    return idx;
}

/* --- Configure IP, MTU, DNS and split default routes --- */

static int configure_tun_network_win(const char* iface_name, uint32_t ip_be, uint32_t mask_be,
                                     int mtu, bool auto_route, uint32_t* out_if_index,
                                     char* err_buf, size_t err_size) {
    char ip_s[32], mask_s[32], dns_s[32];
    inet_ntop(AF_INET, &ip_be, ip_s, sizeof(ip_s));
    inet_ntop(AF_INET, &mask_be, mask_s, sizeof(mask_s));
    uint32_t dns_be = htonl(ntohl(ip_be) + 1u); /* e.g., 198.18.0.2 */
    inet_ntop(AF_INET, &dns_be, dns_s, sizeof(dns_s));

    char cmd[512];
    snprintf(cmd, sizeof(cmd), "netsh interface ip set address name=\"%s\" static %s %s",
             iface_name, ip_s, mask_s);
    if (run_hidden_command(cmd) != 0) {
        if (err_buf) snprintf(err_buf, err_size, "netsh set IP failed on %s (need Administrator)", iface_name);
        return -1;
    }

    snprintf(cmd, sizeof(cmd), "netsh interface ipv4 set subinterface \"%s\" mtu=%d store=active",
             iface_name, mtu > 576 ? mtu : 9000);
    run_hidden_command(cmd);

    snprintf(cmd, sizeof(cmd), "netsh interface ip set dns name=\"%s\" static %s validate=no",
             iface_name, dns_s);
    run_hidden_command(cmd);

    Sleep(200);
    uint32_t if_idx = find_if_index_by_name(iface_name);
    *out_if_index = if_idx;

    if (auto_route) {
        if (if_idx == 0) {
            if (err_buf) snprintf(err_buf, err_size, "failed to resolve TUN interface index for %s", iface_name);
            return -1;
        }
        snprintf(cmd, sizeof(cmd), "route add 0.0.0.0 mask 128.0.0.0 0.0.0.0 metric 5 if %u", if_idx);
        if (run_hidden_command(cmd) != 0) {
            if (err_buf) snprintf(err_buf, err_size, "failed to add split route 0.0.0.0/1");
            return -1;
        }
        snprintf(cmd, sizeof(cmd), "route add 128.0.0.0 mask 128.0.0.0 0.0.0.0 metric 5 if %u", if_idx);
        if (run_hidden_command(cmd) != 0) {
            snprintf(cmd, sizeof(cmd), "route delete 0.0.0.0 mask 128.0.0.0 if %u", if_idx);
            run_hidden_command(cmd);
            if (err_buf) snprintf(err_buf, err_size, "failed to add split route 128.0.0.0/1");
            return -1;
        }
    }
    return 0;
}

static void cleanup_tun_routes_win(uint32_t if_idx) {
    if (if_idx == 0) return;
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "route delete 0.0.0.0 mask 128.0.0.0 if %u", if_idx);
    run_hidden_command(cmd);
    snprintf(cmd, sizeof(cmd), "route delete 128.0.0.0 mask 128.0.0.0 if %u", if_idx);
    run_hidden_command(cmd);
}

/* --- TAP-Windows6 Registry Discovery & IOCTL helpers --- */

static bool find_tap_adapter_win(const char* preferred_name, char* guid_out, size_t guid_sz,
                                 char* name_out, size_t name_sz) {
    const char* class_path = "SYSTEM\\CurrentControlSet\\Control\\Class\\{4D36E972-E325-11CE-BFC1-08002BE10318}";
    const char* net_path = "SYSTEM\\CurrentControlSet\\Control\\Network\\{4D36E972-E325-11CE-BFC1-08002BE10318}";
    HKEY class_key = NULL;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, class_path, 0, KEY_READ, &class_key) != ERROR_SUCCESS) {
        return false;
    }

    char first_guid[128] = {0}, first_name[128] = {0};
    char sub[64];
    DWORD idx = 0;
    for (;;) {
        DWORD slen = sizeof(sub);
        if (RegEnumKeyExA(class_key, idx++, sub, &slen, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
        HKEY sk = NULL;
        if (RegOpenKeyExA(class_key, sub, 0, KEY_READ, &sk) != ERROR_SUCCESS) continue;
        char comp_id[128] = {0}, guid[128] = {0};
        DWORD sz1 = sizeof(comp_id), sz2 = sizeof(guid);
        bool is_tap = (RegQueryValueExA(sk, "ComponentId", NULL, NULL, (LPBYTE)comp_id, &sz1) == ERROR_SUCCESS) &&
                      (_stricmp(comp_id, "tap0901") == 0 || _stricmp(comp_id, "root\\tap0901") == 0);
        bool has_guid = is_tap && (RegQueryValueExA(sk, "NetCfgInstanceId", NULL, NULL, (LPBYTE)guid, &sz2) == ERROR_SUCCESS);
        RegCloseKey(sk);
        if (!has_guid || !guid[0]) continue;

        char conn_key_path[384];
        snprintf(conn_key_path, sizeof(conn_key_path), "%s\\%s\\Connection", net_path, guid);
        HKEY ck = NULL;
        char aname[128] = {0};
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, conn_key_path, 0, KEY_READ, &ck) == ERROR_SUCCESS) {
            DWORD sz3 = sizeof(aname);
            RegQueryValueExA(ck, "Name", NULL, NULL, (LPBYTE)aname, &sz3);
            RegCloseKey(ck);
        }
        if (!aname[0]) continue;

        if (preferred_name && preferred_name[0] && _stricmp(aname, preferred_name) == 0) {
            snprintf(guid_out, guid_sz, "%s", guid);
            snprintf(name_out, name_sz, "%s", aname);
            RegCloseKey(class_key);
            return true;
        }
        if (!first_guid[0]) {
            snprintf(first_guid, sizeof(first_guid), "%s", guid);
            snprintf(first_name, sizeof(first_name), "%s", aname);
        }
    }
    RegCloseKey(class_key);
    if (first_guid[0]) {
        snprintf(guid_out, guid_sz, "%s", first_guid);
        snprintf(name_out, name_sz, "%s", first_name);
        return true;
    }
    return false;
}

static bool tap_ioctl_sync(HANDLE h, DWORD code, const void* in_buf, DWORD in_len) {
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ev) return false;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = ev;
    uint8_t out_buf[16];
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, code, (LPVOID)in_buf, in_len, out_buf, sizeof(out_buf), &ret, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) {
        WaitForSingleObject(ev, 5000);
        ok = GetOverlappedResult(h, &ov, &ret, FALSE);
    }
    CloseHandle(ev);
    return ok != FALSE;
}

/* --- Packet write callback from ClashTunStack -> Wintun / TAP --- */

static int win_tun_write_packet(const uint8_t* pkt, size_t len, void* user) {
    ClashTunRuntime* rt = (ClashTunRuntime*)user;
    if (!rt || rt->stop || !pkt || len == 0) return -1;

    if (rt->kind == WIN_TUN_DRIVER_WINTUN) {
        if (!rt->wt_session) return -1;
        BYTE* dst = rt->wt.AllocateSendPacket(rt->wt_session, (DWORD)len);
        if (!dst) return -1;
        memcpy(dst, pkt, len);
        rt->wt.SendPacket(rt->wt_session, dst);
        return 0;
    }

    clash_mutex_lock(&rt->write_lock);
    ResetEvent(rt->tap_write_ev);
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = rt->tap_write_ev;
    DWORD written = 0;
    BOOL ok = WriteFile(rt->tap_handle, pkt, (DWORD)len, &written, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) {
        WaitForSingleObject(rt->tap_write_ev, 2000);
        ok = GetOverlappedResult(rt->tap_handle, &ov, &written, FALSE);
    }
    clash_mutex_unlock(&rt->write_lock);
    return ok ? 0 : -1;
}

/* --- Packet read thread --- */

static unsigned __stdcall win_tun_read_thread(void* raw) {
    ClashTunRuntime* rt = (ClashTunRuntime*)raw;
    if (rt->kind == WIN_TUN_DRIVER_WINTUN) {
        while (!rt->stop) {
            DWORD pkt_sz = 0;
            BYTE* pkt = rt->wt.ReceivePacket(rt->wt_session, &pkt_sz);
            if (pkt) {
                if (pkt_sz >= 20 && rt->stack) {
                    clash_tun_stack_input_packet(rt->stack, pkt, pkt_sz);
                }
                rt->wt.ReleaseReceivePacket(rt->wt_session, pkt);
            } else {
                if (GetLastError() == ERROR_NO_MORE_ITEMS) {
                    WaitForSingleObject(rt->wt_read_wait, 150);
                } else {
                    break;
                }
            }
        }
        return 0;
    }

    /* TAP-Windows6 overlapped ReadFile loop */
    uint8_t* buf = (uint8_t*)malloc(65536);
    if (!buf) return 0;
    while (!rt->stop) {
        ResetEvent(rt->tap_read_ev);
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = rt->tap_read_ev;
        DWORD nread = 0;
        BOOL ok = ReadFile(rt->tap_handle, buf, 65536, &nread, &ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING) {
            DWORD wr = WaitForSingleObject(rt->tap_read_ev, 200);
            if (wr == WAIT_TIMEOUT) {
                CancelIoEx(rt->tap_handle, &ov);
                continue;
            }
            ok = GetOverlappedResult(rt->tap_handle, &ov, &nread, FALSE);
        }
        if (!ok) {
            if (rt->stop) break;
            Sleep(50);
            continue;
        }
        if (nread >= 20 && rt->stack) {
            clash_tun_stack_input_packet(rt->stack, buf, nread);
        }
    }
    free(buf);
    return 0;
}

/* --- Public TUN Runtime Start / Stop --- */

ClashTunRuntime* clash_tun_runtime_start(ClashEngine* engine, const ClashTunConfig* cfg,
                                         char* err_buf, size_t err_size) {
    if (!engine || !cfg) return NULL;
    if (!clash_is_administrator()) {
        if (err_buf) snprintf(err_buf, err_size, "TUN 模式需要管理员权限，请点击「以管理员身份重启」");
        return NULL;
    }

    uint32_t ip_be = 0, mask_be = 0;
    int prefix_bits = 30;
    if (!parse_ipv4_cidr(cfg->inet4_address, &ip_be, &mask_be, &prefix_bits)) {
        if (err_buf) snprintf(err_buf, err_size, "无效的 TUN IPv4 CIDR: %s", cfg->inet4_address);
        return NULL;
    }

    ClashTunRuntime* rt = (ClashTunRuntime*)calloc(1, sizeof(ClashTunRuntime));
    if (!rt) return NULL;
    rt->engine = engine;
    rt->cfg = *cfg;
    rt->auto_route = cfg->auto_route;
    rt->tap_handle = INVALID_HANDLE_VALUE;
    clash_mutex_init(&rt->write_lock);

    bool use_tap = (_stricmp(cfg->driver, "tap") == 0 ||
                    _stricmp(cfg->driver, "tap-windows") == 0 ||
                    _stricmp(cfg->driver, "tap-windows6") == 0);
    rt->kind = use_tap ? WIN_TUN_DRIVER_TAP : WIN_TUN_DRIVER_WINTUN;

    /* Bind outbound sockets to physical NIC BEFORE adding TUN routes to prevent routing loops! */
    ClashNetInterface phys;
    bool got_phys = false;
    if (cfg->outbound_interface[0]) {
        ClashNetInterface list[CLASH_MAX_NET_INTERFACES];
        int n = clash_list_network_interfaces(list, CLASH_MAX_NET_INTERFACES);
        for (int i = 0; i < n; ++i) {
            if (_stricmp(list[i].name, cfg->outbound_interface) == 0) {
                phys = list[i];
                got_phys = true;
                break;
            }
        }
    }
    if (!got_phys && cfg->auto_detect_interface) {
        got_phys = clash_detect_default_interface(cfg->device, &phys);
    }
    if (got_phys) {
        clash_runtime_set_outbound_interface(phys.name, phys.ipv4_be, phys.if_index);
        rt->bound_outbound = true;
        clash_engine_log(engine, CLASH_LOG_INFO, "tun", "TUN outbound bound to physical NIC: %s (%s, if=%u)",
                         phys.name, phys.ipv4, phys.if_index);
    }

    if (rt->kind == WIN_TUN_DRIVER_WINTUN) {
        char dll_path[CONFIG_PATH_LEN] = {0};
        if (!ensure_tun_asset(engine, "wintun.dll", "wintun_amd64.dll.gz", dll_path, sizeof(dll_path))) {
            if (err_buf) snprintf(err_buf, err_size, "未找到 wintun.dll，请将其放在程序同目录或 assets/tun/");
            goto fail;
        }
        wchar_t wdll[CONFIG_PATH_LEN];
        MultiByteToWideChar(CP_UTF8, 0, dll_path, -1, wdll, CONFIG_PATH_LEN);
        rt->wt.dll = LoadLibraryW(wdll);
        if (!rt->wt.dll) {
            if (err_buf) snprintf(err_buf, err_size, "加载 wintun.dll 失败 (err=%lu)", (unsigned long)GetLastError());
            goto fail;
        }
        rt->wt.CreateAdapter        = (PFN_WintunCreateAdapter)GetProcAddress(rt->wt.dll, "WintunCreateAdapter");
        rt->wt.OpenAdapter          = (PFN_WintunOpenAdapter)GetProcAddress(rt->wt.dll, "WintunOpenAdapter");
        rt->wt.CloseAdapter         = (PFN_WintunCloseAdapter)GetProcAddress(rt->wt.dll, "WintunCloseAdapter");
        rt->wt.StartSession         = (PFN_WintunStartSession)GetProcAddress(rt->wt.dll, "WintunStartSession");
        rt->wt.EndSession           = (PFN_WintunEndSession)GetProcAddress(rt->wt.dll, "WintunEndSession");
        rt->wt.GetReadWaitEvent     = (PFN_WintunGetReadWaitEvent)GetProcAddress(rt->wt.dll, "WintunGetReadWaitEvent");
        rt->wt.ReceivePacket        = (PFN_WintunReceivePacket)GetProcAddress(rt->wt.dll, "WintunReceivePacket");
        rt->wt.ReleaseReceivePacket = (PFN_WintunReleaseReceivePacket)GetProcAddress(rt->wt.dll, "WintunReleaseReceivePacket");
        rt->wt.AllocateSendPacket   = (PFN_WintunAllocateSendPacket)GetProcAddress(rt->wt.dll, "WintunAllocateSendPacket");
        rt->wt.SendPacket           = (PFN_WintunSendPacket)GetProcAddress(rt->wt.dll, "WintunSendPacket");
        if (!rt->wt.CreateAdapter || !rt->wt.StartSession || !rt->wt.ReceivePacket || !rt->wt.SendPacket) {
            if (err_buf) snprintf(err_buf, err_size, "wintun.dll 导出符号不完整");
            goto fail;
        }

        const char* dev_name = cfg->device[0] ? cfg->device : "Pulse";
        snprintf(rt->iface_name, sizeof(rt->iface_name), "%s", dev_name);
        wchar_t wname[128];
        MultiByteToWideChar(CP_UTF8, 0, dev_name, -1, wname, 128);
        rt->wt_adapter = rt->wt.CreateAdapter(wname, L"Pulse", NULL);
        if (!rt->wt_adapter) {
            if (err_buf) snprintf(err_buf, err_size, "Wintun 创建虚拟网卡失败 (err=%lu)", (unsigned long)GetLastError());
            goto fail;
        }
        rt->wt_session = rt->wt.StartSession(rt->wt_adapter, WINTUN_RING_CAPACITY);
        if (!rt->wt_session) {
            if (err_buf) snprintf(err_buf, err_size, "Wintun 启动会话失败 (err=%lu)", (unsigned long)GetLastError());
            goto fail;
        }
        rt->wt_read_wait = rt->wt.GetReadWaitEvent(rt->wt_session);
    } else {
        /* TAP-Windows6 */
        char guid[128] = {0}, aname[128] = {0};
        if (!find_tap_adapter_win(cfg->device, guid, sizeof(guid), aname, sizeof(aname))) {
            char inst_path[CONFIG_PATH_LEN] = {0};
            if (ensure_tun_asset(engine, "tap_windows_installer.exe", "tap_windows_installer.exe.gz",
                                 inst_path, sizeof(inst_path))) {
                clash_engine_log(engine, CLASH_LOG_INFO, "tun", "Installing bundled TAP-Windows6 WHQL driver...");
                char cmd[CONFIG_PATH_LEN + 64];
                snprintf(cmd, sizeof(cmd), "\"%s\" /S /SELECT_UTILITIES=1", inst_path);
                run_hidden_command(cmd);
                for (int tries = 0; tries < 12; ++tries) {
                    Sleep(500);
                    if (find_tap_adapter_win(cfg->device, guid, sizeof(guid), aname, sizeof(aname))) break;
                }
            }
        }
        if (!guid[0]) {
            if (err_buf) snprintf(err_buf, err_size, "未找到 TAP-Windows6 (tap0901) 虚拟网卡驱动");
            goto fail;
        }
        snprintf(rt->iface_name, sizeof(rt->iface_name), "%s", aname);

        char dev_path[256];
        snprintf(dev_path, sizeof(dev_path), "\\\\.\\Global\\%s.tap", guid);
        rt->tap_handle = CreateFileA(dev_path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                                     FILE_ATTRIBUTE_SYSTEM | FILE_FLAG_OVERLAPPED, NULL);
        if (rt->tap_handle == INVALID_HANDLE_VALUE) {
            if (err_buf) snprintf(err_buf, err_size, "打开 TAP-Windows6 设备 %s 失败 (err=%lu)", aname, (unsigned long)GetLastError());
            goto fail;
        }
        rt->tap_read_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        rt->tap_write_ev = CreateEventW(NULL, TRUE, FALSE, NULL);

        uint32_t net_be = ip_be & mask_be;
        uint8_t tun_cfg_buf[12];
        memcpy(tun_cfg_buf + 0, &ip_be, 4);
        memcpy(tun_cfg_buf + 4, &net_be, 4);
        memcpy(tun_cfg_buf + 8, &mask_be, 4);
        if (!tap_ioctl_sync(rt->tap_handle, TAP_IOCTL_CONFIG_TUN, tun_cfg_buf, 12)) {
            if (err_buf) snprintf(err_buf, err_size, "TAP-Windows6 L3 TUN IOCTL 失败");
            goto fail;
        }
        uint32_t status_up = 1;
        if (!tap_ioctl_sync(rt->tap_handle, TAP_IOCTL_SET_MEDIA_STATUS, &status_up, 4)) {
            if (err_buf) snprintf(err_buf, err_size, "TAP-Windows6 启用链路失败");
            goto fail;
        }
    }

    if (configure_tun_network_win(rt->iface_name, ip_be, mask_be, cfg->mtu, cfg->auto_route,
                                  &rt->if_index, err_buf, err_size) != 0) {
        goto fail;
    }

    rt->stack = clash_tun_stack_create(engine, win_tun_write_packet, rt, ip_be, cfg->mtu, cfg->dns_hijack);
    if (!rt->stack) {
        if (err_buf) snprintf(err_buf, err_size, "初始化纯 C TUN TCP/IP 协议栈失败");
        goto fail;
    }

    rt->read_thread = (HANDLE)_beginthreadex(NULL, 0, win_tun_read_thread, rt, 0, NULL);
    if (!rt->read_thread) {
        if (err_buf) snprintf(err_buf, err_size, "启动 TUN 读包线程失败");
        goto fail;
    }
    rt->running = true;
    clash_engine_log(engine, CLASH_LOG_INFO, "tun", "TUN (%s) started on %s (%s, mtu=%d, auto-route=%s)",
                     use_tap ? "tap-windows6" : "wintun", rt->iface_name,
                     cfg->inet4_address, cfg->mtu, cfg->auto_route ? "on" : "off");
    return rt;

fail:
    clash_tun_runtime_stop(rt);
    return NULL;
}

void clash_tun_runtime_stop(ClashTunRuntime* rt) {
    if (!rt) return;
    rt->stop = true;
    rt->running = false;

    if (rt->auto_route && rt->if_index != 0) {
        cleanup_tun_routes_win(rt->if_index);
        rt->if_index = 0;
    }

    if (rt->kind == WIN_TUN_DRIVER_TAP && rt->tap_handle != INVALID_HANDLE_VALUE) {
        uint32_t status_down = 0;
        tap_ioctl_sync(rt->tap_handle, TAP_IOCTL_SET_MEDIA_STATUS, &status_down, 4);
        CancelIoEx(rt->tap_handle, NULL);
    }

    if (rt->read_thread) {
        WaitForSingleObject(rt->read_thread, 2500);
        CloseHandle(rt->read_thread);
        rt->read_thread = NULL;
    }

    if (rt->stack) {
        clash_tun_stack_destroy(rt->stack);
        rt->stack = NULL;
    }

    if (rt->wt_session) {
        rt->wt.EndSession(rt->wt_session);
        rt->wt_session = NULL;
    }
    if (rt->wt_adapter) {
        rt->wt.CloseAdapter(rt->wt_adapter);
        rt->wt_adapter = NULL;
    }
    if (rt->wt.dll) {
        FreeLibrary(rt->wt.dll);
        rt->wt.dll = NULL;
    }

    if (rt->tap_handle != INVALID_HANDLE_VALUE) {
        CloseHandle(rt->tap_handle);
        rt->tap_handle = INVALID_HANDLE_VALUE;
    }
    if (rt->tap_read_ev) { CloseHandle(rt->tap_read_ev); rt->tap_read_ev = NULL; }
    if (rt->tap_write_ev) { CloseHandle(rt->tap_write_ev); rt->tap_write_ev = NULL; }

    if (rt->bound_outbound) {
        clash_runtime_set_outbound_interface("", 0, 0);
        rt->bound_outbound = false;
    }

    clash_mutex_destroy(&rt->write_lock);
    free(rt);
}

bool clash_tun_runtime_is_running(const ClashTunRuntime* rt) {
    return rt && rt->running;
}

#endif /* PLATFORM_IS_WINDOWS */

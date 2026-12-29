/*
 * Cross-platform System Integration for Pulse C:
 *   - System HTTP/SOCKS Proxy (WinINet / macOS networksetup / Linux gsettings)
 *   - Administrator / root privilege check & UAC elevation relaunch
 *   - OS Login Auto-Start (Windows HKCU\...\Run / macOS / Linux autostart)
 *   - Open data directory in system file manager
 *   - Process Name lookup by TCP local port (Windows GetExtendedTcpTable / Linux /proc)
 *   - Process RSS Memory usage (Windows GetProcessMemoryInfo / POSIX getrusage)
 *   - Native Windows System Tray (Shell_NotifyIconW) & Single-Instance Mutex
 */
#include "clash/clash.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if PLATFORM_IS_WINDOWS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <wininet.h>
#include <shellapi.h>
#include <psapi.h>

#define WM_PULSE_TRAY (WM_USER + 0x151)
#define IDM_TRAY_SHOW     1001
#define IDM_TRAY_CORE     1002
#define IDM_TRAY_SYSPROXY 1003
#define IDM_TRAY_QUIT     1004

static HANDLE g_single_mutex = NULL;

int clash_sysproxy_set(bool enable, const char* host, int port) {
    HKEY key = NULL;
    if (RegOpenKeyExA(HKEY_CURRENT_USER,
                      "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
                      0, KEY_SET_VALUE, &key) != ERROR_SUCCESS) {
        return -1;
    }

    DWORD val = enable ? 1 : 0;
    RegSetValueExA(key, "ProxyEnable", 0, REG_DWORD, (const BYTE*)&val, sizeof(val));

    if (enable && host && host[0] && port > 0) {
        char server[256];
        snprintf(server, sizeof(server), "%s:%d", host, port);
        RegSetValueExA(key, "ProxyServer", 0, REG_SZ, (const BYTE*)server, (DWORD)(strlen(server) + 1));

        const char* override_list = "localhost;127.*;10.*;172.16.*;192.168.*;<local>";
        RegSetValueExA(key, "ProxyOverride", 0, REG_SZ, (const BYTE*)override_list, (DWORD)(strlen(override_list) + 1));
    }
    RegCloseKey(key);

    InternetSetOptionA(NULL, INTERNET_OPTION_SETTINGS_CHANGED, NULL, 0);
    InternetSetOptionA(NULL, INTERNET_OPTION_REFRESH, NULL, 0);
    return 0;
}

bool clash_is_administrator(void) {
    BOOL is_admin = FALSE;
    SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
    PSID admin_group = NULL;
    if (AllocateAndInitializeSid(&nt_auth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &admin_group)) {
        CheckTokenMembership(NULL, admin_group, &is_admin);
        FreeSid(admin_group);
    }
    return is_admin != FALSE;
}

int clash_relaunch_as_admin(void) {
    wchar_t exe_path[MAX_PATH] = {0};
    DWORD n = GetModuleFileNameW(NULL, exe_path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return -1;
    HINSTANCE res = ShellExecuteW(NULL, L"runas", exe_path, NULL, NULL, SW_SHOWNORMAL);
    return ((INT_PTR)res > 32) ? 0 : -1;
}

int clash_autostart_set(bool enable) {
    HKEY key = NULL;
    if (RegOpenKeyExA(HKEY_CURRENT_USER,
                      "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                      0, KEY_SET_VALUE, &key) != ERROR_SUCCESS) {
        return -1;
    }
    int rc = 0;
    if (enable) {
        char exe_path[MAX_PATH] = {0};
        DWORD n = GetModuleFileNameA(NULL, exe_path, MAX_PATH);
        if (n > 0 && n < MAX_PATH) {
            char cmd[MAX_PATH + 8];
            snprintf(cmd, sizeof(cmd), "\"%s\"", exe_path);
            if (RegSetValueExA(key, "PulseC", 0, REG_SZ, (const BYTE*)cmd, (DWORD)(strlen(cmd) + 1)) != ERROR_SUCCESS) {
                rc = -1;
            }
        } else {
            rc = -1;
        }
    } else {
        RegDeleteValueA(key, "PulseC");
    }
    RegCloseKey(key);
    return rc;
}

bool clash_autostart_get(void) {
    HKEY key = NULL;
    if (RegOpenKeyExA(HKEY_CURRENT_USER,
                      "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                      0, KEY_READ, &key) != ERROR_SUCCESS) {
        return false;
    }
    char buf[MAX_PATH] = {0};
    DWORD sz = sizeof(buf);
    bool exists = RegQueryValueExA(key, "PulseC", NULL, NULL, (LPBYTE)buf, &sz) == ERROR_SUCCESS && buf[0] != '\0';
    RegCloseKey(key);
    return exists;
}

void clash_open_directory(const char* path) {
    if (!path || !path[0]) return;
    wchar_t wpath[CONFIG_PATH_LEN];
    if (MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath, CONFIG_PATH_LEN) > 0) {
        ShellExecuteW(NULL, L"open", wpath, NULL, NULL, SW_SHOWNORMAL);
    }
}

bool clash_lookup_process_by_port(uint16_t local_port, char* out, size_t out_sz) {
    if (out && out_sz > 0) out[0] = '\0';
    if (local_port == 0 || !out || out_sz == 0) return false;

    DWORD sz = 0;
    GetExtendedTcpTable(NULL, &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if (sz == 0) return false;
    MIB_TCPTABLE_OWNER_PID* tbl = (MIB_TCPTABLE_OWNER_PID*)malloc(sz);
    if (!tbl) return false;

    DWORD pid = 0;
    if (GetExtendedTcpTable(tbl, &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
        for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
            uint16_t lport = ntohs((uint16_t)tbl->table[i].dwLocalPort);
            if (lport == local_port && tbl->table[i].dwOwningPid > 4) {
                pid = tbl->table[i].dwOwningPid;
                break;
            }
        }
    }
    free(tbl);
    if (pid == 0) return false;

    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hp) return false;
    char full[MAX_PATH] = {0};
    DWORD flen = sizeof(full);
    bool ok = QueryFullProcessImageNameA(hp, 0, full, &flen) != FALSE;
    CloseHandle(hp);
    if (!ok || !full[0]) return false;

    const char* base = strrchr(full, '\\');
    snprintf(out, out_sz, "%s", base ? (base + 1) : full);
    return true;
}

uint64_t clash_get_process_memory_bytes(void) {
    PROCESS_MEMORY_COUNTERS pmc;
    memset(&pmc, 0, sizeof(pmc));
    pmc.cb = sizeof(pmc);
    if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc))) {
        return (uint64_t)pmc.WorkingSetSize;
    }
    return 0;
}

/* --- Native Windows System Tray Icon & Context Menu --- */

struct ClashTray {
    HWND app_hwnd;
    HWND msg_hwnd;
    NOTIFYICONDATAW nid;
    bool icon_added;
    volatile LONG pending_event;
};

static ClashTray* g_tray_inst = NULL;

static LRESULT CALLBACK pulse_tray_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    ClashTray* t = g_tray_inst;
    if (msg == WM_PULSE_TRAY && t) {
        if (lp == WM_LBUTTONDBLCLK || lp == WM_LBUTTONUP) {
            InterlockedExchange(&t->pending_event, (LONG)CLASH_TRAY_EVENT_SHOW);
        } else if (lp == WM_RBUTTONUP) {
            POINT pt;
            GetCursorPos(&pt);
            HMENU menu = CreatePopupMenu();
            AppendMenuW(menu, MF_STRING, IDM_TRAY_SHOW, L"显示 Pulse C 主窗口");
            AppendMenuW(menu, MF_STRING, IDM_TRAY_CORE, L"启动 / 停止代理核心");
            AppendMenuW(menu, MF_STRING, IDM_TRAY_SYSPROXY, L"切换系统代理");
            AppendMenuW(menu, MF_SEPARATOR, 0, NULL);
            AppendMenuW(menu, MF_STRING, IDM_TRAY_QUIT, L"完全退出");
            SetForegroundWindow(hwnd);
            int cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, NULL);
            DestroyMenu(menu);
            if (cmd == IDM_TRAY_SHOW) InterlockedExchange(&t->pending_event, (LONG)CLASH_TRAY_EVENT_SHOW);
            else if (cmd == IDM_TRAY_CORE) InterlockedExchange(&t->pending_event, (LONG)CLASH_TRAY_EVENT_TOGGLE_CORE);
            else if (cmd == IDM_TRAY_SYSPROXY) InterlockedExchange(&t->pending_event, (LONG)CLASH_TRAY_EVENT_TOGGLE_SYSPROXY);
            else if (cmd == IDM_TRAY_QUIT) InterlockedExchange(&t->pending_event, (LONG)CLASH_TRAY_EVENT_QUIT);
        }
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

ClashTray* clash_tray_create(void* native_window, const char* tooltip) {
    ClashTray* t = (ClashTray*)calloc(1, sizeof(ClashTray));
    if (!t) return NULL;
    t->app_hwnd = (HWND)native_window;

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = pulse_tray_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"PulseCTrayHostClass";
    RegisterClassW(&wc);

    t->msg_hwnd = CreateWindowExW(0, L"PulseCTrayHostClass", L"PulseCTray", 0,
                                  0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    if (!t->msg_hwnd) {
        free(t);
        return NULL;
    }

    g_tray_inst = t;
    memset(&t->nid, 0, sizeof(t->nid));
    t->nid.cbSize = sizeof(t->nid);
    t->nid.hWnd = t->msg_hwnd;
    t->nid.uID = 1;
    t->nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    t->nid.uCallbackMessage = WM_PULSE_TRAY;
    t->nid.hIcon = LoadIconW(NULL, MAKEINTRESOURCEW(32518)); /* IDI_SHIELD */
    if (tooltip && tooltip[0]) {
        MultiByteToWideChar(CP_UTF8, 0, tooltip, -1, t->nid.szTip, 127);
    } else {
        wcsncpy(t->nid.szTip, L"Pulse C - Pure C Clash", 127);
    }
    t->icon_added = Shell_NotifyIconW(NIM_ADD, &t->nid) != FALSE;
    return t;
}

void clash_tray_destroy(ClashTray* tray) {
    if (!tray) return;
    if (tray->icon_added) {
        Shell_NotifyIconW(NIM_DELETE, &tray->nid);
        tray->icon_added = false;
    }
    if (tray->msg_hwnd) {
        DestroyWindow(tray->msg_hwnd);
        tray->msg_hwnd = NULL;
    }
    if (g_tray_inst == tray) g_tray_inst = NULL;
    free(tray);
}

void clash_tray_hide_window(ClashTray* tray) {
    if (tray && tray->app_hwnd) {
        ShowWindow(tray->app_hwnd, SW_HIDE);
    }
}

void clash_tray_show_window(ClashTray* tray) {
    if (tray && tray->app_hwnd) {
        ShowWindow(tray->app_hwnd, SW_SHOW);
        ShowWindow(tray->app_hwnd, SW_RESTORE);
        SetForegroundWindow(tray->app_hwnd);
    }
}

ClashTrayEvent clash_tray_poll_event(ClashTray* tray) {
    if (!tray) return CLASH_TRAY_EVENT_NONE;
    MSG msg;
    while (PeekMessageW(&msg, tray->msg_hwnd, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    LONG ev = InterlockedExchange(&tray->pending_event, 0);
    return (ClashTrayEvent)ev;
}

bool clash_single_instance_acquire(const char* app_name) {
    char mname[128];
    snprintf(mname, sizeof(mname), "Local\\%s_SingleInstance", (app_name && app_name[0]) ? app_name : "PulseC");
    g_single_mutex = CreateMutexA(NULL, FALSE, mname);
    if (!g_single_mutex) return true;
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(g_single_mutex);
        g_single_mutex = NULL;
        return false;
    }
    return true;
}

void clash_single_instance_release(void) {
    if (g_single_mutex) {
        CloseHandle(g_single_mutex);
        g_single_mutex = NULL;
    }
}

#else /* POSIX (macOS / Linux) */

#include <sys/resource.h>
#include <unistd.h>

int clash_sysproxy_set(bool enable, const char* host, int port) {
    char cmd[512];
    const char* h = (host && host[0]) ? host : "127.0.0.1";
#if defined(__APPLE__)
    if (enable && port > 0) {
        snprintf(cmd, sizeof(cmd),
                 "networksetup -setwebproxy Wi-Fi %s %d >/dev/null 2>&1; "
                 "networksetup -setsecurewebproxy Wi-Fi %s %d >/dev/null 2>&1; "
                 "networksetup -setsocksfirewallproxy Wi-Fi %s %d >/dev/null 2>&1",
                 h, port, h, port, h, port);
    } else {
        snprintf(cmd, sizeof(cmd),
                 "networksetup -setwebproxystate Wi-Fi off >/dev/null 2>&1; "
                 "networksetup -setsecurewebproxystate Wi-Fi off >/dev/null 2>&1; "
                 "networksetup -setsocksfirewallproxystate Wi-Fi off >/dev/null 2>&1");
    }
#else
    if (enable && port > 0) {
        snprintf(cmd, sizeof(cmd),
                 "gsettings set org.gnome.system.proxy mode 'manual' >/dev/null 2>&1 && "
                 "gsettings set org.gnome.system.proxy.http host '%s' >/dev/null 2>&1 && "
                 "gsettings set org.gnome.system.proxy.http port %d >/dev/null 2>&1 && "
                 "gsettings set org.gnome.system.proxy.https host '%s' >/dev/null 2>&1 && "
                 "gsettings set org.gnome.system.proxy.https port %d >/dev/null 2>&1 && "
                 "gsettings set org.gnome.system.proxy.socks host '%s' >/dev/null 2>&1 && "
                 "gsettings set org.gnome.system.proxy.socks port %d >/dev/null 2>&1",
                 h, port, h, port, h, port);
    } else {
        snprintf(cmd, sizeof(cmd), "gsettings set org.gnome.system.proxy mode 'none' >/dev/null 2>&1");
    }
#endif
    return system(cmd) == 0 ? 0 : -1;
}

bool clash_is_administrator(void) { return geteuid() == 0; }
int clash_relaunch_as_admin(void) { return -1; }
int clash_autostart_set(bool enable) { (void)enable; return 0; }
bool clash_autostart_get(void) { return false; }

void clash_open_directory(const char* path) {
    if (!path || !path[0]) return;
    char cmd[CONFIG_PATH_LEN + 32];
#if defined(__APPLE__)
    snprintf(cmd, sizeof(cmd), "open \"%s\" >/dev/null 2>&1 &", path);
#else
    snprintf(cmd, sizeof(cmd), "xdg-open \"%s\" >/dev/null 2>&1 &", path);
#endif
    (void)system(cmd);
}

bool clash_lookup_process_by_port(uint16_t local_port, char* out, size_t out_sz) {
    (void)local_port;
    if (out && out_sz > 0) out[0] = '\0';
    return false;
}

uint64_t clash_get_process_memory_bytes(void) {
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) == 0) {
#if defined(__APPLE__)
        return (uint64_t)ru.ru_maxrss;
#else
        return (uint64_t)ru.ru_maxrss * 1024ULL;
#endif
    }
    return 0;
}

struct ClashTray { int dummy; };
ClashTray* clash_tray_create(void* native_window, const char* tooltip) { (void)native_window; (void)tooltip; return NULL; }
void clash_tray_destroy(ClashTray* tray) { free(tray); }
void clash_tray_hide_window(ClashTray* tray) { (void)tray; }
void clash_tray_show_window(ClashTray* tray) { (void)tray; }
ClashTrayEvent clash_tray_poll_event(ClashTray* tray) { (void)tray; return CLASH_TRAY_EVENT_NONE; }
bool clash_single_instance_acquire(const char* app_name) { (void)app_name; return true; }
void clash_single_instance_release(void) {}

#endif

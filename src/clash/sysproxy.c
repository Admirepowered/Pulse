#include "clash/clash.h"
#include <stdio.h>
#include <stdlib.h>

#if PLATFORM_IS_WINDOWS
#include <windows.h>
#include <wininet.h>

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

    /* Notify WinINet / browsers immediately */
    InternetSetOptionA(NULL, INTERNET_OPTION_SETTINGS_CHANGED, NULL, 0);
    InternetSetOptionA(NULL, INTERNET_OPTION_REFRESH, NULL, 0);
    return 0;
}

#elif defined(__APPLE__)

int clash_sysproxy_set(bool enable, const char* host, int port) {
    char cmd[512];
    const char* h = (host && host[0]) ? host : "127.0.0.1";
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
    return system(cmd) == 0 ? 0 : -1;
}

#else

int clash_sysproxy_set(bool enable, const char* host, int port) {
    char cmd[512];
    const char* h = (host && host[0]) ? host : "127.0.0.1";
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
        snprintf(cmd, sizeof(cmd),
                 "gsettings set org.gnome.system.proxy mode 'none' >/dev/null 2>&1");
    }
    return system(cmd) == 0 ? 0 : -1;
}

#endif

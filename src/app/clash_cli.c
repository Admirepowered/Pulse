#include "clash/clash.h"
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if PLATFORM_IS_WINDOWS
#include <windows.h>
#else
#include <unistd.h>
#endif

static volatile int g_quit_requested = 0;

static void handle_signal(int sig) {
    (void)sig;
    g_quit_requested = 1;
}

static void print_usage(const char* argv0) {
    printf("Pulse-C Clash Core (%s)\n\n", CLASH_VERSION_STRING);
    printf("Usage:\n");
    printf("  %s -f <config.yaml> [options]\n\n", argv0);
    printf("Options:\n");
    printf("  -f <path>       Path to Clash YAML config file (required)\n");
    printf("  -m <path>       Path to Country.mmdb GeoIP database\n");
    printf("  -p <port>       Override mixed-port\n");
    printf("  -c <host:port>  Override external-controller (e.g. 127.0.0.1:9090)\n");
    printf("  -s <secret>     Override external-controller secret\n");
    printf("  --allow-lan     Bind inbound to 0.0.0.0 instead of 127.0.0.1\n");
    printf("  -h, --help      Show this help\n");
}

int main(int argc, char** argv) {
    const char* config_path = NULL;
    const char* mmdb_path = NULL;
    const char* ctrl_addr = NULL;
    const char* ctrl_secret = NULL;
    int override_port = 0;
    bool allow_lan_override = false;

    for (int i = 1; i < argc; ++i) {
        if ((strcmp(argv[i], "-f") == 0 || strcmp(argv[i], "--config") == 0) && i + 1 < argc) {
            config_path = argv[++i];
        } else if ((strcmp(argv[i], "-m") == 0 || strcmp(argv[i], "--mmdb") == 0) && i + 1 < argc) {
            mmdb_path = argv[++i];
        } else if ((strcmp(argv[i], "-p") == 0 || strcmp(argv[i], "--port") == 0) && i + 1 < argc) {
            override_port = atoi(argv[++i]);
        } else if ((strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--controller") == 0) && i + 1 < argc) {
            ctrl_addr = argv[++i];
        } else if ((strcmp(argv[i], "-s") == 0 || strcmp(argv[i], "--secret") == 0) && i + 1 < argc) {
            ctrl_secret = argv[++i];
        } else if (strcmp(argv[i], "--allow-lan") == 0) {
            allow_lan_override = true;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (!config_path && argv[i][0] != '-') {
            config_path = argv[i];
        }
    }

    if (!config_path) {
        print_usage(argv[0]);
        return 1;
    }

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    ClashEngine* engine = clash_engine_create();
    if (!engine) {
        fprintf(stderr, "Failed to allocate ClashEngine\n");
        return 1;
    }

    char err[512] = {0};
    if (clash_engine_load_file(engine, config_path, mmdb_path, err, sizeof(err)) != 0) {
        fprintf(stderr, "Failed to load config %s: %s\n", config_path, err);
        clash_engine_destroy(engine);
        return 1;
    }

    if (override_port > 0) clash_engine_set_mixed_port(engine, override_port);
    if (allow_lan_override) clash_engine_set_allow_lan(engine, true);
    if (ctrl_addr || ctrl_secret) {
        clash_engine_set_controller_enabled(engine, true);
        clash_engine_set_controller(engine, ctrl_addr, ctrl_secret);
    }

    if (clash_engine_start(engine, err, sizeof(err)) != 0) {
        fprintf(stderr, "Failed to start Clash engine: %s\n", err);
        clash_engine_destroy(engine);
        return 1;
    }

    ClashLogEntry init_logs[16];
    int n = clash_engine_get_logs(engine, init_logs, 16);
    for (int i = 0; i < n; ++i) {
        printf("[%s] %s\n", clash_log_level_name(init_logs[i].level), init_logs[i].message);
    }
    fflush(stdout);

    int last_seen = n;
    while (!g_quit_requested) {
#if PLATFORM_IS_WINDOWS
        Sleep(200);
#else
        usleep(200000);
#endif
        ClashLogEntry batch[64];
        int cur = clash_engine_get_logs(engine, batch, 64);
        if (cur > last_seen) {
            for (int i = last_seen; i < cur; ++i) {
                printf("[%s] %s\n", clash_log_level_name(batch[i].level), batch[i].message);
            }
            fflush(stdout);
            last_seen = cur;
        }
    }

    printf("Shutting down Pulse-C Clash...\n");
    clash_engine_stop(engine);
    clash_engine_destroy(engine);
    return 0;
}

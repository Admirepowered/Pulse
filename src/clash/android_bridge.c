/*
 * Android JNI Bridge for Pulse C + CUI:
 *   - Receives writable app internal data directory (PULSE_DATA_DIR)
 *   - Receives live status-bar & navigation-bar safe-area insets (dp)
 *   - Bridges Android VpnService (non-root TUN fd) directly into Pure-C ClashTunStack
 */
#if defined(__ANDROID__)

#include "clash/clash.h"
#include <android/log.h>
#include <jni.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define ANDROID_LOG_TAG "PulseC"
#define ALOGI(...) __android_log_print(ANDROID_LOG_INFO, ANDROID_LOG_TAG, __VA_ARGS__)
#define ALOGE(...) __android_log_print(ANDROID_LOG_ERROR, ANDROID_LOG_TAG, __VA_ARGS__)

static JavaVM* g_vm = NULL;
static jobject g_activity = NULL;
static pthread_mutex_t g_bridge_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_vpn_cond = PTHREAD_COND_INITIALIZER;

static int g_vpn_fd = -1;
static int g_vpn_ready = 0;
static volatile int g_inset_top = 34;
static volatile int g_inset_bottom = 20;

static JNIEnv* bridge_get_env(bool* attached_out) {
    *attached_out = false;
    if (!g_vm) return NULL;
    JNIEnv* env = NULL;
    jint st = (*g_vm)->GetEnv(g_vm, (void**)&env, JNI_VERSION_1_6);
    if (st == JNI_OK) return env;
    if (st == JNI_EDETACHED) {
        if ((*g_vm)->AttachCurrentThread(g_vm, &env, NULL) == JNI_OK) {
            *attached_out = true;
            return env;
        }
    }
    return NULL;
}

static void bridge_release_env(bool attached) {
    if (attached && g_vm) {
        (*g_vm)->DetachCurrentThread(g_vm);
    }
}

JNIEXPORT void JNICALL
Java_com_pulse_cui_PulseCuiActivity_nativeInitEnv(JNIEnv* env, jobject thiz,
                                                  jstring jdata_dir, jint inset_top, jint inset_bottom) {
    pthread_mutex_lock(&g_bridge_lock);
    if (!g_vm) {
        (*env)->GetJavaVM(env, &g_vm);
    }
    if (g_activity) {
        (*env)->DeleteGlobalRef(env, g_activity);
        g_activity = NULL;
    }
    g_activity = (*env)->NewGlobalRef(env, thiz);
    if (inset_top >= 0) g_inset_top = (int)inset_top;
    if (inset_bottom >= 0) g_inset_bottom = (int)inset_bottom;
    pthread_mutex_unlock(&g_bridge_lock);

    if (jdata_dir) {
        const char* dir = (*env)->GetStringUTFChars(env, jdata_dir, NULL);
        if (dir) {
            setenv("PULSE_DATA_DIR", dir, 1);
            ALOGI("PULSE_DATA_DIR=%s insets=(%d,%d)", dir, (int)inset_top, (int)inset_bottom);
            (*env)->ReleaseStringUTFChars(env, jdata_dir, dir);
        }
    }
}

JNIEXPORT void JNICALL
Java_com_pulse_cui_PulseCuiActivity_nativeUpdateInsets(JNIEnv* env, jobject thiz,
                                                       jint inset_top, jint inset_bottom) {
    (void)env; (void)thiz;
    if (inset_top >= 0) g_inset_top = (int)inset_top;
    if (inset_bottom >= 0) g_inset_bottom = (int)inset_bottom;
}

JNIEXPORT void JNICALL
Java_com_pulse_cui_PulseCuiVpnService_nativeOnVpnFd(JNIEnv* env, jclass cls, jint fd) {
    (void)env; (void)cls;
    pthread_mutex_lock(&g_bridge_lock);
    g_vpn_fd = (int)fd;
    g_vpn_ready = 1;
    pthread_cond_broadcast(&g_vpn_cond);
    pthread_mutex_unlock(&g_bridge_lock);
    ALOGI("VpnService delivered TUN fd=%d", (int)fd);
}

JNIEXPORT void JNICALL
Java_com_pulse_cui_PulseCuiActivity_nativeOnVpnDenied(JNIEnv* env, jobject thiz) {
    (void)env; (void)thiz;
    pthread_mutex_lock(&g_bridge_lock);
    g_vpn_fd = -1;
    g_vpn_ready = 1;
    pthread_cond_broadcast(&g_vpn_cond);
    pthread_mutex_unlock(&g_bridge_lock);
    ALOGE("Android VPN permission denied by user");
}

void clash_android_get_insets(int* top_pt, int* bottom_pt) {
    if (top_pt) *top_pt = g_inset_top;
    if (bottom_pt) *bottom_pt = g_inset_bottom;
}

int clash_android_request_vpn_fd(const char* ip, int prefix, int mtu, const char* dns_ip,
                                 char* err_buf, size_t err_size) {
    pthread_mutex_lock(&g_bridge_lock);
    jobject act = g_activity;
    g_vpn_fd = -1;
    g_vpn_ready = 0;
    pthread_mutex_unlock(&g_bridge_lock);

    if (!act || !g_vm) {
        if (err_buf) snprintf(err_buf, err_size, "Android Activity 未就绪");
        return -1;
    }

    bool attached = false;
    JNIEnv* env = bridge_get_env(&attached);
    if (!env) {
        if (err_buf) snprintf(err_buf, err_size, "无法附加 JNI 线程");
        return -1;
    }

    jclass cls = (*env)->GetObjectClass(env, act);
    jmethodID mid = cls ? (*env)->GetMethodID(env, cls, "requestVpnStart",
                                              "(Ljava/lang/String;IILjava/lang/String;)V") : NULL;
    if (!mid) {
        if (cls) (*env)->DeleteLocalRef(env, cls);
        bridge_release_env(attached);
        if (err_buf) snprintf(err_buf, err_size, "找不到 requestVpnStart JNI 方法");
        return -1;
    }

    jstring jip = (*env)->NewStringUTF(env, (ip && ip[0]) ? ip : "198.18.0.1");
    jstring jdns = (*env)->NewStringUTF(env, (dns_ip && dns_ip[0]) ? dns_ip : "198.18.0.2");
    (*env)->CallVoidMethod(env, act, mid, jip, (jint)(prefix > 0 ? prefix : 30),
                           (jint)(mtu > 576 ? mtu : 1500), jdns);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionDescribe(env);
        (*env)->ExceptionClear(env);
    }
    (*env)->DeleteLocalRef(env, jip);
    (*env)->DeleteLocalRef(env, jdns);
    (*env)->DeleteLocalRef(env, cls);
    bridge_release_env(attached);

    /* Wait up to 30 seconds for user VPN consent + VpnService.establish() */
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 30;

    pthread_mutex_lock(&g_bridge_lock);
    while (!g_vpn_ready) {
        if (pthread_cond_timedwait(&g_vpn_cond, &g_bridge_lock, &ts) != 0) {
            break;
        }
    }
    int fd = g_vpn_ready ? g_vpn_fd : -1;
    g_vpn_fd = -1;
    g_vpn_ready = 0;
    pthread_mutex_unlock(&g_bridge_lock);

    if (fd < 0 && err_buf) {
        snprintf(err_buf, err_size, "Android VPN 授权被取消或超时");
    }
    return fd;
}

void clash_android_stop_vpn(void) {
    pthread_mutex_lock(&g_bridge_lock);
    jobject act = g_activity;
    pthread_mutex_unlock(&g_bridge_lock);
    if (!act || !g_vm) return;

    bool attached = false;
    JNIEnv* env = bridge_get_env(&attached);
    if (!env) return;

    jclass cls = (*env)->GetObjectClass(env, act);
    jmethodID mid = cls ? (*env)->GetMethodID(env, cls, "requestVpnStop", "()V") : NULL;
    if (mid) {
        (*env)->CallVoidMethod(env, act, mid);
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
        }
    }
    if (cls) (*env)->DeleteLocalRef(env, cls);
    bridge_release_env(attached);
}

#endif /* __ANDROID__ */

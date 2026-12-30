package com.pulse.cui;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;

/**
 * Non-root Android VpnService that establishes a TUN interface and hands its detached fd
 * straight to the Pure-C ClashTunStack in libpulse_cui.so.
 */
public class PulseCuiVpnService extends VpnService {

    static {
        try {
            System.loadLibrary(BuildConfig.LIB_NAME);
        } catch (Throwable ignored) {}
    }

    public static final String ACTION_START = "com.pulse.cui.VPN_START";
    public static final String ACTION_STOP  = "com.pulse.cui.VPN_STOP";
    public static final String EXTRA_IP     = "ip";
    public static final String EXTRA_PREFIX = "prefix";
    public static final String EXTRA_MTU    = "mtu";
    public static final String EXTRA_DNS    = "dns";

    private static final String CHANNEL_ID = "pulse_cui_vpn";
    private static final int NOTIF_ID = 1001;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : ACTION_START;
        if (ACTION_STOP.equals(action)) {
            stopForeground(true);
            stopSelf();
            return START_NOT_STICKY;
        }

        startForegroundWithNotification();

        String ip = intent != null ? intent.getStringExtra(EXTRA_IP) : "198.18.0.1";
        int prefix = intent != null ? intent.getIntExtra(EXTRA_PREFIX, 30) : 30;
        int mtu = intent != null ? intent.getIntExtra(EXTRA_MTU, 1500) : 1500;
        String dns = intent != null ? intent.getStringExtra(EXTRA_DNS) : "198.18.0.2";
        if (ip == null || ip.isEmpty()) ip = "198.18.0.1";
        if (dns == null || dns.isEmpty()) dns = "198.18.0.2";

        try {
            Builder builder = new Builder()
                    .setSession("Pulse C")
                    .setMtu(mtu > 576 ? mtu : 1500)
                    .addAddress(ip, prefix > 0 ? prefix : 30)
                    .addRoute("0.0.0.0", 0)
                    .addDnsServer(dns)
                    .setBlocking(true);

            /* Exclude Pulse C itself so outbound proxy sockets bypass VPN (no routing loop!) */
            try {
                builder.addDisallowedApplication(getPackageName());
            } catch (Exception ignored) {}

            Intent openIntent = new Intent(this, PulseCuiActivity.class);
            int piFlags = PendingIntent.FLAG_UPDATE_CURRENT;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                piFlags |= PendingIntent.FLAG_IMMUTABLE;
            }
            builder.setConfigureIntent(PendingIntent.getActivity(this, 0, openIntent, piFlags));

            ParcelFileDescriptor pfd = builder.establish();
            if (pfd != null) {
                /* Ownership of raw fd transfers to Pure-C ClashTunRuntime */
                nativeOnVpnFd(pfd.detachFd());
            } else {
                nativeOnVpnFd(-1);
                stopForeground(true);
                stopSelf();
            }
        } catch (Exception e) {
            nativeOnVpnFd(-1);
            stopForeground(true);
            stopSelf();
        }
        return START_NOT_STICKY;
    }

    private void startForegroundWithNotification() {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && nm != null) {
            NotificationChannel ch = new NotificationChannel(
                    CHANNEL_ID, "Pulse C VPN", NotificationManager.IMPORTANCE_LOW);
            ch.setDescription("Pure-C Clash VPN 运行状态");
            nm.createNotificationChannel(ch);
        }

        Intent openIntent = new Intent(this, PulseCuiActivity.class);
        int piFlags = PendingIntent.FLAG_UPDATE_CURRENT;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            piFlags |= PendingIntent.FLAG_IMMUTABLE;
        }
        PendingIntent contentPi = PendingIntent.getActivity(this, 0, openIntent, piFlags);

        Notification.Builder nb = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);
        Notification notif = nb
                .setContentTitle("Pulse C 正在运行")
                .setContentText("纯 C Clash 核心 + TUN VPN 代理保护中")
                .setSmallIcon(R.mipmap.ic_launcher)
                .setContentIntent(contentPi)
                .setOngoing(true)
                .build();

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIF_ID, notif);
        }
    }

    @Override
    public void onRevoke() {
        super.onRevoke();
        stopForeground(true);
        stopSelf();
    }

    private static native void nativeOnVpnFd(int fd);
}

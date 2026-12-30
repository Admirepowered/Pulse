package com.pulse.cui;

import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.view.View;
import android.view.WindowInsets;

import org.cui.hello.CuiActivity;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;

/**
 * Pulse C Android Activity:
 *   - Subclasses CUI's CuiActivity so all native OpenGL ES + IME + touch JNI hooks work unchanged
 *   - Injects writable internal files dir (PULSE_DATA_DIR) & display cutout/status-bar insets before native main()
 *   - Bridges non-root Android VpnService consent & lifecycle directly into Pure-C ClashTunStack
 */
public class PulseCuiActivity extends CuiActivity {

    private static final int REQ_VPN_PERMISSION = 4201;

    private String pendingVpnIp = "198.18.0.1";
    private int pendingVpnPrefix = 30;
    private int pendingVpnMtu = 1500;
    private String pendingVpnDns = "198.18.0.2";

    @Override
    protected void onCreate(Bundle state) {
        File filesDir = getFilesDir();
        if (filesDir != null) {
            filesDir.mkdirs();
            copyBundledAssetIfMissing("Country.mmdb", new File(filesDir, "Country.mmdb"));
        }

        float density = getResources().getDisplayMetrics().density;
        if (density <= 0f) density = 1f;
        int statusBarPx = getStatusBarHeightPx();
        int topDp = Math.max(24, Math.round(statusBarPx / density));
        int bottomDp = 16;

        /* Must run BEFORE super.onCreate(state), which spawns native android_main -> main() */
        nativeInitEnv(filesDir != null ? filesDir.getAbsolutePath() : "/data/local/tmp", topDp, bottomDp);

        super.onCreate(state);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            final float d = density;
            View decor = getWindow().getDecorView();
            decor.setOnApplyWindowInsetsListener((v, insets) -> {
                android.graphics.Insets bars = insets.getInsets(
                        WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                int tDp = Math.round(bars.top / d);
                int bDp = Math.round(bars.bottom / d);
                nativeUpdateInsets(tDp, bDp);
                return v.onApplyWindowInsets(insets);
            });
            decor.requestApplyInsets();
        }
    }

    private int getStatusBarHeightPx() {
        int resId = getResources().getIdentifier("status_bar_height", "dimen", "android");
        return resId > 0 ? getResources().getDimensionPixelSize(resId) : 72;
    }

    private void copyBundledAssetIfMissing(String assetName, File dst) {
        if (dst.exists() && dst.length() > 0) return;
        try (InputStream in = getAssets().open(assetName);
             FileOutputStream out = new FileOutputStream(dst)) {
            byte[] buf = new byte[16384];
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
            }
        } catch (Exception ignored) {
            /* Optional bundled asset; user can also download Country.mmdb inside app */
        }
    }

    /** Called from native C thread (tun_device_posix.c via android_bridge.c) */
    public void requestVpnStart(String ip, int prefix, int mtu, String dns) {
        pendingVpnIp = (ip != null && !ip.isEmpty()) ? ip : "198.18.0.1";
        pendingVpnPrefix = prefix > 0 ? prefix : 30;
        pendingVpnMtu = mtu > 576 ? mtu : 1500;
        pendingVpnDns = (dns != null && !dns.isEmpty()) ? dns : "198.18.0.2";

        runOnUiThread(() -> {
            Intent prepare = VpnService.prepare(PulseCuiActivity.this);
            if (prepare != null) {
                try {
                    startActivityForResult(prepare, REQ_VPN_PERMISSION);
                } catch (Exception e) {
                    nativeOnVpnDenied();
                }
            } else {
                launchVpnService();
            }
        });
    }

    /** Called from native C thread */
    public void requestVpnStop() {
        runOnUiThread(() -> {
            Intent stopIntent = new Intent(PulseCuiActivity.this, PulseCuiVpnService.class);
            stopIntent.setAction(PulseCuiVpnService.ACTION_STOP);
            try {
                startService(stopIntent);
            } catch (Exception ignored) {}
        });
    }

    private void launchVpnService() {
        Intent intent = new Intent(this, PulseCuiVpnService.class);
        intent.setAction(PulseCuiVpnService.ACTION_START);
        intent.putExtra(PulseCuiVpnService.EXTRA_IP, pendingVpnIp);
        intent.putExtra(PulseCuiVpnService.EXTRA_PREFIX, pendingVpnPrefix);
        intent.putExtra(PulseCuiVpnService.EXTRA_MTU, pendingVpnMtu);
        intent.putExtra(PulseCuiVpnService.EXTRA_DNS, pendingVpnDns);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent);
        } else {
            startService(intent);
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VPN_PERMISSION) {
            if (resultCode == RESULT_OK) {
                launchVpnService();
            } else {
                nativeOnVpnDenied();
            }
        }
    }

    private native void nativeInitEnv(String dataDir, int insetTopDp, int insetBottomDp);
    private native void nativeUpdateInsets(int insetTopDp, int insetBottomDp);
    private native void nativeOnVpnDenied();
}

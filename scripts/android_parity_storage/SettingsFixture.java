package com.kardinal.vpncontrol;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.Locale;

/**
 * Separate, offline package installed only before or after the application.
 * No data path, file content or write mode can be supplied by an intent.
 */
public final class SettingsFixture extends Activity {
    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        TextView view = new TextView(this);
        try {
            File dir = new File(getFilesDir(), "datastore");
            File file = new File(dir, "vpn_control.preferences_pb");
            boolean seed = getPackageManager().getPackageInfo(getPackageName(), 0).getLongVersionCode() == 1;
            if (seed && state == null) {
                if (!dir.mkdir() || !file.createNewFile()) throw new IllegalStateException();
                try (InputStream in = getAssets().open("input.pb"); FileOutputStream out = new FileOutputStream(file)) {
                    byte[] block = new byte[1024];
                    int size;
                    while ((size = in.read(block)) != -1) out.write(block, 0, size);
                    out.getFD().sync();
                }
            }
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            try (InputStream in = new FileInputStream(file)) {
                byte[] block = new byte[8192];
                int size;
                while ((size = in.read(block)) != -1) digest.update(block, 0, size);
            }
            StringBuilder text = new StringBuilder(seed ? "Created " : "Preserved ");
            for (byte b : digest.digest()) text.append(String.format(Locale.ROOT, "%02x", b & 255));
            view.setText(text.toString());
        } catch (Exception e) {
            view.setText("Settings fixture failed");
        }
        setContentView(view);
    }
}

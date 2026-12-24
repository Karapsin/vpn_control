package org.vpncontrol.parity;

import android.app.Activity;
import android.os.Bundle;

/** A launcher makes the ordinary package eligible for Android app routing. */
public final class Launcher extends Activity {
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        finish();
    }
}

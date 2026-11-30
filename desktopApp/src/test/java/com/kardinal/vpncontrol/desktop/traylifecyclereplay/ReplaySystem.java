package com.kardinal.vpncontrol.desktop.traylifecyclereplay;

/** Preserve java.lang.System platform nullability while controlling only the OS-name observation. */
public final class ReplaySystem {
    private ReplaySystem() {}
    public static String getProperty(String key) {
        return "os.name".equals(key) ? "Windows replay peer" : java.lang.System.getProperty(key);
    }
    public static String setProperty(String key, String value) { return java.lang.System.setProperty(key, value); }
    public static String clearProperty(String key) { return java.lang.System.clearProperty(key); }
}

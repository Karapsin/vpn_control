package org.vpncontrol.parity;

import android.Manifest;
import android.app.ActivityManager;
import android.content.BroadcastReceiver;
import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.util.Base64;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.UUID;

/**
 * Ordinary app UID probe. No remote control API or general network client.
 * Each ordered broadcast returns one nonce-bound observation to the ADB shell.
 */
public final class Probe extends BroadcastReceiver {
    private static final String CONTROL = "content://com.kardinal.vpncontrol.control";
    private static final String TARGET = "198.51.100.42";
    private static final String HOST_ALIAS = "10.0.2.2";

    @Override public void onReceive(Context context, Intent intent) {
        final PendingResult reply = goAsync();
        new Thread(() -> {
            try {
                String nonce = intent.getStringExtra("nonce");
                if (nonce == null || !nonce.matches("[a-f0-9]{32}")) {
                    throw new IllegalArgumentException();
                }
                String action = intent.getStringExtra("check");
                JSONObject report = new JSONObject()
                    .put("uid", Process.myUid())
                    .put("maxMemoryBytes", Runtime.getRuntime().maxMemory())
                    .put("memoryClassMiB", context.getSystemService(ActivityManager.class).getMemoryClass())
                    .put("package", context.getPackageName())
                    .put("nonce", nonce)
                    .put("check", action)
                    .put("dump", context.checkSelfPermission(Manifest.permission.DUMP)
                        == PackageManager.PERMISSION_GRANTED);
                if ("denied".equals(action)) {
                    permissions(context, report);
                } else if (!"memory".equals(action)) {
                    connectivity(context, report, action, nonce, intent.getIntExtra("port", 0));
                }
                reply.setResultCode(210);
                reply.setResultData(Base64.encodeToString(
                    report.toString().getBytes(StandardCharsets.UTF_8),
                    Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING));
            } catch (Exception failure) {
                reply.setResultCode(211);
                reply.setResultData(failure.getClass().getSimpleName());
            } finally {
                reply.finish();
            }
        }, "parity-probe").start();
    }

    private interface Attempt {
        void run() throws Exception;
    }

    private static String verdict(Attempt attempt) {
        try {
            attempt.run();
            return "allowed";
        } catch (SecurityException expected) {
            return "denied";
        } catch (Exception unexpected) {
            // A missing package or invalid handle does not prove authorization.
            return unexpected.getClass().getSimpleName();
        }
    }

    private static void permissions(Context context, JSONObject report) throws Exception {
        ContentResolver resolver = context.getContentResolver();
        Uri provider = Uri.parse(CONTROL);
        String id = UUID.randomUUID().toString();
        JSONObject outcomes = new JSONObject();
        for (String method : new String[] {
                "create", "status", "interaction", "discard", "document-begin", "document-seal",
                "document-submit", "document-status", "document-result-status", "document-result",
                "document-read", "document-discard"}) {
            String arg = "create".equals(method) ? null : id;
            outcomes.put(method, verdict(() -> resolver.call(provider, method, arg, null)));
        }
        for (String path : new String[] {"requests", "results", "document-uploads"}) {
            Uri uri = Uri.parse(CONTROL + "/" + path + "/" + id
                + (path.equals("document-uploads") ? "/0" : ""));
            String mode = path.equals("results") ? "r" : "w";
            outcomes.put(path, verdict(() -> {
                try (ParcelFileDescriptor fd = resolver.openFileDescriptor(uri, mode)) {
                    if (fd == null) throw new IOException();
                }
            }));
        }
        report.put("outcomes", outcomes);
    }

    private static final class MissingActiveNetwork extends IOException {}
    private static final class MissingCapabilities extends IOException {}
    private static final class MissingLinkProperties extends IOException {}

    private static void connectivity(Context context, JSONObject report, String action, String nonce,
                                     int port) throws Exception {
        ConnectivityManager cm = context.getSystemService(ConnectivityManager.class);
        Network network = cm.getActiveNetwork();
        if (network == null) throw new MissingActiveNetwork();
        NetworkCapabilities caps = cm.getNetworkCapabilities(network);
        if (caps == null) throw new MissingCapabilities();
        LinkProperties link = cm.getLinkProperties(network);
        if (link == null || link.getInterfaceName() == null) throw new MissingLinkProperties();
        boolean vpn = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
        report.put("vpn", vpn).put("interface", link.getInterfaceName())
            .put("networkHandle", Long.toString(network.getNetworkHandle()));
        if ("network".equals(action)) return;
        if ("dns".equals(action)) {
            if (!vpn) throw new IllegalStateException();
            report.put("resolved", InetAddress.getByName(nonce + ".route.test").getHostAddress());
            return;
        }
        boolean denied = "blocked-proxy".equals(action) || "blocked-vpn".equals(action);
        boolean proxy = "proxy".equals(action) || "blocked-proxy".equals(action);
        boolean tunnel = "vpn".equals(action) || "blocked-vpn".equals(action);
        boolean direct = "direct".equals(action);
        if (!(proxy || direct || tunnel) || port < 1024 || port > 65535
                || (vpn != tunnel)) {
            throw new IllegalArgumentException();
        }
        String target = direct ? HOST_ALIAS : TARGET;
        long start = System.nanoTime();
        String stage = "connect";
        try (Socket socket = new Socket(Proxy.NO_PROXY)) {
            // The VPN proof uses only the ordinary default network and an unbound
            // socket. Only the separate proxy check opens the app's mixed port.
            socket.connect(new InetSocketAddress(proxy ? "127.0.0.1" : target,
                proxy ? 2080 : port), 2200);
            socket.setSoTimeout(3000);
            stage = "proxy";
            BufferedReader input = new BufferedReader(new InputStreamReader(
                socket.getInputStream(), StandardCharsets.US_ASCII));
            OutputStream output = socket.getOutputStream();
            if (proxy) {
                write(output, "CONNECT " + target + ":" + port + " HTTP/1.1\r\nHost: "
                    + target + ":" + port + "\r\n\r\n");
                requireSuccess(input);
            }
            stage = "request";
            String path = "/traffic/" + nonce;
            write(output, "GET " + path + " HTTP/1.1\r\nHost: " + target + ":" + port
                + "\r\nConnection: close\r\n\r\n");
            requireSuccess(input);
            if (denied) throw new IllegalStateException("Unexpected response through blocked route");
            String body = input.readLine();
            if (body == null || !body.matches("(direct|A|B|slow|relay|vless|shadowsocks|vmess|trojan|custom) " + nonce + " [a-f0-9]{32}")) {
                throw new IOException();
            }
            report.put("body", body).put("elapsedMicros", (System.nanoTime() - start) / 1000L);
        } catch (IOException failure) {
            if (!denied || "connect".equals(stage)) throw failure;
            report.put("blocked", true).put("stage", stage)
                .put("error", failure.getClass().getSimpleName())
                .put("elapsedMicros", (System.nanoTime() - start) / 1000L);
        }
    }

    private static void requireSuccess(BufferedReader input) throws IOException {
        String status = input.readLine();
        if (status == null || !status.matches("HTTP/1\\.[01] 200( .*)?")) throw new IOException();
        for (int i = 0; i < 32; i++) {
            String header = input.readLine();
            if (header == null) throw new IOException();
            if (header.isEmpty()) return;
        }
        throw new IOException();
    }

    private static void write(OutputStream output, String text) throws IOException {
        output.write(text.getBytes(StandardCharsets.US_ASCII));
        output.flush();
    }
}

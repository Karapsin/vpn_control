# Android Smoke Testing

This document owns Android device/emulator smoke testing. Desktop smoke testing lives in `agent_docs/desktop-smoke-testing.md`.

The [Android acceptance guide](android-acceptance.md) includes the separate
nondebuggable x86_64 procedure inventory and the assigned instrumentation
and visual runs. Use the dedicated emulators and controlled peers in that
guide for parity evidence. Keep production devices and the host VPN separate.

Use one known-good endpoint for each supported non-VLESS protocol:

- `Trojan`
- `Shadowsocks`
- `VMess`
- `SOCKS`

## Preconditions

- Install the current app build.
- Record the build date and APK path used for the run.
- Record whether the run is on a real device or emulator.
- Make sure the test endpoint is valid and currently reachable.
- Grant Android VPN permission before VPN-mode checks.
- If the test uses subscription import, verify the source actually returns the expected protocol links.

## Native Fixture Records And Cleanup

Keep the opening location export and each created location's full record for the duration of a native run. Clean up by the response identity and its source scope, never by a numeric selector carried across an add, benchmark, or delete: visible location order changes as benchmark results arrive. Preserve pre-existing fixtures; restore them from the opening record if a run changes them.

## Instrumentation Commands

Run all Android instrumentation tests on a connected device or emulator:

```bash
./gradlew :app:connectedDebugAndroidTest
```

Prerequisites:

- A device or emulator is visible in `adb devices`.
- The debug build can be installed on that device.
- VPN permission prompts may still require manual interaction for tests that exercise real VPN flows.

Run parser coverage:

```bash
./gradlew :app:connectedDebugAndroidTest \
  -Pandroid.testInstrumentationRunnerArguments.class=com.kardinal.vpncontrol.data.ProxyParserInstrumentedTest
```

Run Android config factory coverage:

```bash
./gradlew :app:connectedDebugAndroidTest \
  -Pandroid.testInstrumentationRunnerArguments.class=com.kardinal.vpncontrol.data.SingBoxConfigFactoryInstrumentedTest
```

Run local protocol smoke tests. These require local fixture servers reachable from the emulator as `10.0.2.2`:

```bash
./gradlew :app:connectedDebugAndroidTest \
  -Pandroid.testInstrumentationRunnerArguments.class=com.kardinal.vpncontrol.data.LocalProtocolSmokeInstrumentedTest
```

Trojan local smoke is skipped unless explicitly enabled:

```bash
./gradlew :app:connectedDebugAndroidTest \
  -Pandroid.testInstrumentationRunnerArguments.class=com.kardinal.vpncontrol.data.LocalProtocolSmokeInstrumentedTest \
  -Pandroid.testInstrumentationRunnerArguments.vpncontrol.trojan.smoke=1
```

Local fixture ports expected by `LocalProtocolSmokeInstrumentedTest`:

| Protocol | Emulator Host | Port |
| --- | --- | --- |
| SOCKS | `10.0.2.2` | `18081` |
| Shadowsocks | `10.0.2.2` | `18082` |
| VMess | `10.0.2.2` | `18083` |
| Trojan | `10.0.2.2` | `18084` |

## Manual Per-Protocol Flow

1. Import

   - Import the config from a direct link, clipboard, QR, or file.
   - Confirm the app accepts the payload without rewriting it into an invalid form.
   - Confirm the location appears in the `Locations` tab with the expected name and server.

2. Edit / round-trip

   - Open the imported location in the editor.
   - Verify the displayed config is readable and protocol-appropriate.
   - Save without changing the payload.
   - Export it and re-import it.
   - Confirm the round-trip preserves a working config.

3. Benchmark

   - Run `Check` on the location from the `Locations` tab.
   - Confirm the benchmark completes without parser or runtime-config errors.
   - Confirm the result is stored in the location detail line.

4. Manual selection

   - Select the location manually from `Locations`.
   - Confirm the selected location and selected profile/source labels update correctly.

5. Connect

   - Start the connection in VPN mode.
   - Confirm the app reaches started state and does not immediately roll back.

6. Real traffic

   - Open a real site through the connection.
   - Confirm ordinary browsing works.
   - Select Automatic DNS and confirm both YouTube and an ordinary non-Google site load.
   - Repeat with one known-good custom DoH endpoint and one known-good custom DoT endpoint.
   - Confirm malformed or plaintext DNS endpoints are rejected and remain editable.

7. Disconnect / reconnect

   - Stop the connection.
   - Start it again using the saved selection.
   - Confirm the selection persists and reconnect works.

## Subscription Variant

If the protocol is also exercised through a subscription:

1. Add a subscription containing at least one location of that protocol.
2. Refresh the subscription.
3. Confirm the location appears in the cached list.
4. Run `Find Best`.
5. Confirm the selected winner can actually connect.
6. If `All` is active, confirm the protocol participates in the merged search set.
7. Confirm the Profile tab shows the correct cached-location count for that subscription.

## Regression Checks

For every protocol above, watch for:

- parser accepts import but connect fails immediately
- benchmark works but connect fails
- manual connect works but `Find Best` excludes the protocol unexpectedly
- export/import changes the payload meaningfully
- background refresh drops cached locations for that protocol
- source labeling becomes wrong when `All` is active

## SSH Routing

Use a reachable SSH host and the loopback relay from `docs/ssh-routing.md`:

1. Import a dedicated private key, paste the verified host key, enable the route, and connect to a known-good VPN location.
2. Confirm the resulting public address belongs to the selected VPN, not the local network ISP, proving both relay legs are active.
3. Refresh a subscription while connected and confirm it succeeds through the active session.
4. Disconnect without disabling SSH Routing, refresh again, and confirm it succeeds through the SSH relay.
5. Stop the SSH relay and confirm refresh fails without a direct-network fallback.
6. Change one SSH setting while connected. Confirm the current connection stays up until `Restart now` is accepted and the pending indicator clears afterward.
7. Run Find Best with the route and VPN active; confirm candidate results remain comparable to a run without the active VPN.

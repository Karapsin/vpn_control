# Desktop Lifecycle Development

Authoritative lifecycle behavior is `DESKTOP-001` through `DESKTOP-010` in `contracts.md`. This document maps those contracts to owners and coverage.

| Contract | Primary Owner Areas | Main Coverage |
| --- | --- | --- |
| `DESKTOP-001` | `DesktopSingleInstanceLock`, activation server/events | `DesktopSingleInstanceLockTest`, `DesktopActivationEventsTest` |
| `DESKTOP-002` | `Main.kt` (`DesktopTrayWindow`: tray reports, close, `gui hide`), `DesktopTray.kt` (`startDesktopTray`, `AwtTrayRegistration`, `DesktopTrayAvailability`; Windows: `WindowsNotificationArea`, `NotificationAreaTrayRegistration`), tray availability state | `DesktopTrayWindowStateTest`, `DesktopTrayNotificationAreaTest`, `DesktopTrayBackendTest`, Windows-only `DesktopTrayNotificationAreaNativeTest`, `DesktopSmokeTestTest`, visual tray scenes, native row `windows-proxy-lifecycle.no-tray-close` |
| `DESKTOP-003` | `DesktopAutostartManager`, startup arguments, tray state | `DesktopAutostartManagerTest`, `DesktopTrayWindowStateTest`, reboot smoke |
| `DESKTOP-004` | workspace mapper/store, app service startup | `DesktopAppServiceTest`, workspace mapper tests, reboot smoke |
| `DESKTOP-005` | auto-refresh scheduler and subscription refresh service | `DesktopAutoRefreshSchedulerTest`, `DesktopAppServiceTest` |
| `DESKTOP-006` | direct-probe routing/runtime, Find Best service | `DesktopDirectProbeRoutingTest`, `DesktopFindBestServiceTest`, shared benchmark tests |
| `DESKTOP-007` | Ordinary-user GUI/controller; Windows VPN helper elevation, including another administrator's (over-the-shoulder) approval | `DesktopWindowsVpnBrokerTest`, `DesktopWindowsBrokerOwnerAccessTest`, runtime preparation/recovery tests, Windows VM ordinary-user GUI and VPN approval/denial smoke |
| `DESKTOP-008` | headless controller and CLI | `DesktopHeadlessControllerTest`, CLI tests |
| `DESKTOP-009` | `DesktopTui`, `DesktopRemoteControlSession`, `DesktopControllerOwner`, `LinuxTerminal` | `TuiControllerTest`, `LinuxTerminalTest`, Linux guest SSH and installer checks |
| `DESKTOP-010` | `TuiApp`, `TuiNavigation`, `TuiLayout`, `TuiInputDecoder` | `TuiParityTest`, `TuiInputSafetyTest`, `TuiLayoutTest`, installed PTY and xterm passes |

## Linux upgrades from a pre-controller installation

On a fresh GUI launch, `DesktopFrontendInstance` owns the frontend lock before
`DesktopLinuxLegacyActivation` checks a leftover decimal `activation.port`.
Only retire the old marker with an exclusive controller lock, a confirmed
exited PID and unchanged, owner-controlled metadata. Keep its bytes in an
adjacent backup. CLI reads, pinned launches and controller authentication
retain the normal endpoint rules. Exercise this with
`DesktopLinuxLegacyActivationTest` and a packaged cold start. Check the Arch
installer with the previous process's output pipe closed in
`scripts/test_arch_update_permissions.py`.

## Waiting for the desktop owner

The GUI uses `DesktopGuiOwnerConnection` for both owner discovery and
work sent through `DesktopRemoteControlSession`. The short snapshot
deadline also protects presentation reads and immediate replies.
A synchronous submission of an operation that supports asynchronous
execution, or an explicit operation wait, can take much longer.
Use its control transport budget and allow the typed response to arrive.
Keep heartbeats, detach and the startup path independently bounded.

A missing reply leaves the operation outcome uncertain. Do not resubmit
or start a second owner on timeout. Run `DesktopGuiOwnerConnectionTest`
and the installed C15 download and dismissal sequence for changes here.

## Linux tray confirmation

`LinuxTrayHost.kt` reads the native handle on GTK. GtkStatusIcon needs
both visible and embedded. For AppIndicator, `LinuxNotifier.kt` checks
the current watcher's list from the same session bus connection that
exports the icon. A connected proxy, an exported menu or a successful
method return alone cannot establish availability. Keep the window
accessible on missing, conflicting or lost registration. Run
`LinuxNotifierTest` and the installed O04–O07 tray cases when changing
these checks. O05 also exercises withdrawal of the native watcher.

## Patch Procedure

- For window/tray changes, exercise close, show, first tray availability, autostart, both Linux tray backends, and the corresponding visual scenes.
- For startup/shutdown or workspace changes, exercise reconnect intent and off-state persistence without touching a live runtime on the development host.
- For autostart changes, cover Linux XDG entries, the managed i3 block, legacy systemd cleanup, Windows startup command generation, and real reboot smoke when available.
- For validation/probe changes, keep the direct-route contract tests adjacent to the implementation.
- For refresh/runtime changes, add the fastest deterministic regression that proves the runtime cannot be stranded.
- Run `./gradlew :desktopApp:test`; use `desktop-smoke-testing.md` for target-window-manager, UAC, reboot, and install paths.

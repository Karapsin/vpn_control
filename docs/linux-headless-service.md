# Linux Headless Service

VPN Control can keep one persistent controller on a Linux machine without a graphical session. Use the installed launcher from the same package as the desktop app. The examples below use the default DEB and RPM path.

```bash
/opt/vpn-control/bin/vpn-control serve
```

`serve` acquires the normal single-instance lock, exposes the local CLI socket, restores the remembered connection only when reconnect was enabled, and stays alive while VPN is off. It is the correct process for systemd, runit, s6, or another supervisor. The internal `--headless-controller` argument is transient CLI plumbing and must not be used as a service entry point.

Open the [interactive terminal interface](linux-terminal.md) with `vpn-control tui` to manage this controller. Exiting the interface leaves the service and its connection running.

Control the running service from the same user account. The example selects the first visible location.

```bash
/opt/vpn-control/bin/vpn-control status
/opt/vpn-control/bin/vpn-control select 1
/opt/vpn-control/bin/vpn-control find-best
/opt/vpn-control/bin/vpn-control on
/opt/vpn-control/bin/vpn-control off
```

`status` is read-only and does not start a controller when none is running.

## User systemd example

Create `~/.config/systemd/user/vpn-control-headless.service`:

```ini
[Unit]
Description=VPN Control headless controller
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/opt/vpn-control/bin/vpn-control serve
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
```

Use a distinct unit name. VPN Control treats `vpn-control.service` as a legacy desktop autostart entry and may remove it during migration.

Enable the headless service with these commands.

```bash
systemctl --user daemon-reload
systemctl --user enable --now vpn-control-headless.service
/opt/vpn-control/bin/vpn-control status
```

Use the actual installed launcher path when it differs from `/opt/vpn-control/bin/vpn-control`. A system service may be appropriate on an unattended machine, but its service user must own the VPN Control state directory and have the Linux VPN prerequisites. VPN mode needs `/dev/net/tun` and the `CAP_NET_ADMIN` and `CAP_NET_RAW` capabilities on the active sing-box executable.

To use the graphical app, launch VPN Control from a graphical session with the same user account and workspace. The window attaches to the running controller. You can keep using the CLI while the window is open. A second `serve` invocation reports the existing controller and exits.

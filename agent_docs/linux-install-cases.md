# Linux installed package acceptance

These 15 procedures exercise eight installer clauses. The
[live inventory](linux-acceptance.md) records engineering discovery.
The frozen direct and real MCP passes remain due. Each requires 64
behavioral cases plus S01 (Linux desktop suite) and S02 (two Ubuntu
terminal checks using that route's S01 classpath). Count smoke inside
I01, I05 and I13. Visual review is separate.

## Requirements and evidence

Keys match [the registry](../agent_tools/native_acceptance_requirements.json) under `linux-installer-lifecycle`.

| Key | Clause |
| --- | --- |
| D | `deb-fresh-dependencies-headless` |
| U | `deb-current-source-recovery` |
| R | `rpm-success-failure-recovery` |
| A | `arch-replacement-rollback` |
| T | `terminal-authorization-cancellation` |
| Q | `async-readiness` |
| L | `transport-loss-recovery` |
| P | `private-umask-workspace` |

Only I01, I05 and I13 also exercise `linux-native-cli/package-installer`. Apply [contracts](contracts.md) PLATFORM-002, PLATFORM-007, CLI-005, CLI-007, CLI-008, DESKTOP-001 and DESKTOP-004 throughout. Apply DESKTOP-008 to headless checks and PLATFORM-006 to i3. Follow TEST-001 through TEST-007.

- Use newly admitted disposable x86_64 guests only. Bind every run to distribution, deployment, boot ID, account, source SHA, driver hashes, immutable artifact IDs, package hashes, versions and fixture trust receipt. Use the matching DEB, RPM or Arch pair built from the same source with distinct base and target versions. Record any fault variant and its sole intended delta separately. Keep production trust unchanged.
- Start updates from the verified installed base as the ordinary user with a private synthetic workspace, saved selection and nondefault settings. Default to explicit OFF. Record umask, ownership and modes of workspace, staged download, journals and protected job files. Verify other users cannot read private state or modify installer inputs. Keep raw command streams, exit codes, native prompts without credentials, timestamps, package transactions and protected receipts privately before summarizing.
- For CLI updates run the installed `vpn-control updates check`, confirm compatible family and version via `updates status`, download, verify size and digest at ready, then `updates install` with native authorization. For GUI updates perform the equivalent steps in the app and inspect progress via CLI. Record controller generation, operation and job IDs as they become available. A handoff or successful client exit alone proves no installation.
- Require a final protected receipt for every dispatched job and agreement with the original operation in the next owner via `operations status <id>`. For denial before dispatch prove no job or package change. Verify actual installed tree, version, resolved launcher, package ownership (Arch uses the bundle manifest), runtime hashes and `CAP_NET_ADMIN`. Check saved settings and selection across owner replacement. Confirm OFF stays disconnected, or use a normal persistent startup and prove one restored connection and fresh traffic when previously connected.
- For smoke, run installed help, version, JSON status and a saved settings round trip without a display. Open the GUI in the specified X11 session, verify the saved value, then exercise proxy-only and real TUN sequentially with measured client traffic, explicit OFF and no surviving runtime after each. Capture process identities and traffic counters.
- After each known outcome verify the absence of stray workers, package locks, staging trees and active owned runtimes. Restore owned fixture changes and credentials, preserve private evidence and retire the synthetic workspace only after proving no holder remains. On uncertain outcome retain original handles, custody and guest, observe the same job and never resubmit. Isolate unrelated cases.

Use the [case registry](../agent_tools/linux_acceptance_cases.py) and
[clause map](../agent_tools/linux_acceptance_inventory.py). Prove every
variant directly before using the same fixed case through `vm_workflow`
on equivalent frozen inputs with a fresh correlation and guest fixture.
The [matrix](../agent_tools/linux_acceptance_matrix.py) requires both
complete routes. Preflight, individual harness runs and prior build
receipts cannot substitute for either pass.

## Guest prerequisites

Use KVM guests with the ordinary `vpnfixture` account, noninteractive
sudo for setup, idle package managers and no existing product owner,
installer job or tunnel. Reserve ports 28081–28083 and 28443–28444 for
the traffic fixture. Require `/dev/net/tun` for smoke and I03. Verify
the installed runtime before enabling `CAP_NET_ADMIN` and `CAP_NET_RAW`.
Keep the native authorization prompt and any terminal credentials
inside the guest. Preserve a clean initial image for each fresh case.

- I01 uses the [Ubuntu installer](../scripts/integration/linux_acceptance_ubuntu_install.py)
  on Ubuntu 24.04 with apt indexes available. Compare the simulated
  `apt-get --no-install-recommends` transaction with the installed package
  diff **before** [provisioning the graphical seat](../scripts/integration/linux_acceptance_ubuntu_seat.sh).
  The seat adds `fontconfig` and `fonts-noto-cjk`. Check the recorded font
  paths for U+6771 and U+4EAC in `seat/installation`. Open D12's first Home
  screenshot and confirm that both characters in 東京 are legible.
- I02–I04 use the [DEB update driver](../scripts/integration/linux_acceptance_deb_update.py)
  with the verified base, JDK 17 tools, user bus, polkitd and pkttyagent.
  I02 retains a headless PTY. I03 and I04 use LightDM and Openbox on
  `:0` with private X authority, xdotool and ImageMagick. For I03 run the
  GNOME graphical agent without a competing authorization agent.
- I05–I12 use the [RPM driver](../scripts/integration/linux_acceptance_rpm.py)
  on Fedora 44 with SELinux enabled, dnf access, rpm-build, JDK 25,
  a locked wheel account, stock `nobody`, polkit and user D-Bus.
  Use private Xvfb/Openbox and mate-polkit for graphical checks. I05
  installs base on a fresh guest. I06–I12 start on the verified base.
  I08 needs kernel process events via `NETLINK_CONNECTOR`. I10 requires
  an independent external observer that can disconnect without losing
  the authorization PTY.
- I13–I15 use the [Arch driver](../scripts/integration/linux_acceptance_arch.py)
  with LightDM, i3, one i3bar XEmbed tray, polkit and e2fsprogs. I13
  starts clean. I14 and I15 require the verified base. For I15 the icon
  filesystem must support the immutable bit and move notifications.

## Procedure matrix

| ID | Fixture | Keys | Action and required observations |
| --- | --- | --- | --- |
| I01 | Ubuntu 24.04 fresh | D P | Start with clean dpkg audit and no app, xdg-utils or desktop-directories. Install target via apt, retain package diff, prove xdg-utils and desktop directory appear with clean audit and no unrelated changes. Start disconnected `serve` without DISPLAY or WAYLAND_DISPLAY, query it and quit. Finish with smoke. |
| I02 | Ubuntu 24.04 update | U T Q L P | Run the headless CLI update under umask 077. Disconnect only a verified waiting download client during progress. Rejoin the same operation, verify one download, authorize on the retained terminal and check the recovered result in the target owner. |
| I03 | Ubuntu 24.04 desktop | U Q P | Connect VPN and prove traffic. Check for updates in the GUI and verify the first displayed current version against the installed base. Download and install via GUI with graphical authorization. Capture controlled shutdown, restored intent and target VPN traffic. |
| I04 | Ubuntu 24.04 desktop | U Q P | Throttle the fixture download. Observe async progress from the other frontend, cancel via GUI, check cancellation and absence of a ready partial file or job. Once terminal, dismiss and check again. |
| I05 | Fedora 44 fresh | R T Q P | Install base with dnf, record RPM ownership and verification. Use CLI and terminal authorization under umask 077 for a successful update. Check target RPM verification, next-owner result and smoke. |
| I06 | Fedora 44 desktop | R T | Deny GUI installation at graphical authorization. Prove a truthful denial, no elevated package transaction and usable base owner with unchanged state. |
| I07 | Fedora 44 terminal | R T P | Cancel at the native terminal challenge before granting authorization. Record native decision and mapped result, verify no transaction, no lingering prompt and a usable base. |
| I08 | Fedora 44 update | R T Q | Admit a reviewed package-manager failure fixture after authorization. Verify the protected worker ran, retain nonzero manager result and FAILED receipt, check base integrity and matching next-owner failure. An asset rejected before dispatch cannot count. |
| I09 | Fedora 44 update | R Q L | Use a paced transfer. Prove the waiting CLI process and socket generation, disconnect just that waiter, retrieve the original download result and digest, then complete one terminal install and verify recovery. |
| I10 | Fedora 44 update | R Q L | After observing a durable job ID disconnect the external observation transport while leaving the guest terminal and worker intact. Reconnect by original ID, collect one final receipt and compare next-owner result and installed target. |
| I11 | Fedora 44 update | R Q P | Use a reviewed verbose transaction fixture exceeding actual pipe capacity. Measure bytes on both output channels and final markers. Require bounded completion without blocked writers, complete private evidence, redacted public result and target recovery. |
| I12 | Fedora 44 desktop | R Q P | Start connected in proxy-only mode, update via GUI with graphical approval, verify one target owner, preserved settings and measured proxy traffic after restart. |
| I13 | Arch clean i3 | A P | Use the supported `scripts/arch_install.sh` path against the admitted base build. Verify installed tree against base, desktop entry, icon and launcher. Run smoke in i3 and verify usable XEmbed tray. |
| I14 | Arch update | A T Q L P | Run the installed CLI bundle update with download waiter loss as in I02. Verify target tree, launcher and integration files, preserved user data and next-owner success. |
| I15 | Arch rollback | A T Q P | Record original icon attributes and installed inode. Use the reviewed immutable-icon fault and kernel move watch. Prove original tree left, replacement arrived and was removed, original inode returned. Restore attributes, check FAILED receipt, base tree digest, icon, CLI, GUI, settings and working traffic. |

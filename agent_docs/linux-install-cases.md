# Linux installed package acceptance

This inventory defines **15 procedures**. Each runs once in discovery, once directly on frozen inputs and once through real MCP on equivalent fresh fixtures. The three distribution smoke checks are assertions inside I01, I05 and I13. All rows are planned. No admission, pass or matrix credit is implied.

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

Every row also exercises `linux-native-cli/package-installer`. Apply [contracts](contracts.md) PLATFORM-002, PLATFORM-007, CLI-005, CLI-007, CLI-008, DESKTOP-001 and DESKTOP-004 throughout. Apply DESKTOP-008 to headless checks and PLATFORM-006 to i3. Follow TEST-001 through TEST-007.

- Use newly admitted disposable x86_64 guests only. Bind every run to distribution, deployment, boot ID, account, source SHA, driver hashes, immutable artifact IDs, package hashes, versions and fixture trust receipt. Use the matching DEB, RPM or Arch pair built from the same source with distinct base and target versions. Record any fault variant and its sole intended delta separately. Keep production trust unchanged.
- Start updates from the verified installed base as the ordinary user with a private synthetic workspace, saved selection and nondefault settings. Default to explicit OFF. Record umask, ownership and modes of workspace, staged download, journals and protected job files. Verify other users cannot read private state or modify installer inputs. Keep raw command streams, exit codes, native prompts without credentials, timestamps, package transactions and protected receipts privately before summarizing.
- For CLI updates run the installed `vpn-control updates check`, confirm compatible family and version via `updates status`, download, verify size and digest at ready, then `updates install` with native authorization. For GUI updates perform the equivalent steps in the app and inspect progress via CLI. Record controller generation, operation and job IDs as they become available. A handoff or successful client exit alone proves no installation.
- Require a final protected receipt for every dispatched job and agreement with the original operation in the next owner via `operations status <id>`. For denial before dispatch prove no job or package change. Verify actual installed tree, version, resolved launcher, package ownership (Arch uses the bundle manifest), runtime hashes and `CAP_NET_ADMIN`. Check saved settings and selection across owner replacement. Confirm OFF stays disconnected, or use a normal persistent startup and prove one restored connection and fresh traffic when previously connected.
- For smoke, run installed help, version, JSON status and a saved settings round trip without a display. Open the GUI in a graphical login, verify the saved value, then exercise proxy-only and real TUN sequentially with measured client traffic, explicit OFF and no surviving runtime after each. Capture process identities and traffic counters.
- After each known outcome verify the absence of stray workers, package locks, staging trees and active owned runtimes. Restore owned fixture changes and credentials, preserve private evidence and retire the synthetic workspace only after proving no holder remains. On uncertain outcome retain original handles, custody and guest, observe the same job and never resubmit. Isolate unrelated cases.

## Procedure matrix

| ID | Fixture | Keys | Direct action and required observations | MCP basis |
| --- | --- | --- | --- | --- |
| I01 | Ubuntu 24.04 fresh | D P | Start with clean dpkg audit and no app, xdg-utils or desktop-directories. Install target via apt, retain package diff, prove xdg-utils and desktop directory appear with clean audit and no unrelated changes. Start disconnected `serve` without DISPLAY or WAYLAND_DISPLAY, query it and quit. Finish with smoke. | Fresh + smoke |
| I02 | Ubuntu 24.04 update | U T Q L P | Run the headless CLI update under umask 077. Disconnect only a verified waiting download client during progress. Rejoin the same operation, verify one download, authorize on the retained terminal and check the recovered result in the target owner. | DEB |
| I03 | Ubuntu 24.04 desktop | U Q P | Connect VPN and prove traffic. Check, download and install via GUI with graphical authorization. Capture controlled shutdown, restored intent and target VPN traffic. | GUI |
| I04 | Ubuntu 24.04 desktop | U Q P | Throttle the fixture download. Observe async progress from the other frontend, cancel via GUI, check cancellation and absence of a ready partial file or job. Once terminal, dismiss and check again. | Download cancel |
| I05 | Fedora 44 fresh | R T Q P | Install base with dnf, record RPM ownership and verification. Use CLI and terminal authorization under umask 077 for a successful update. Check target RPM verification, next-owner result and smoke. | RPM + smoke |
| I06 | Fedora 44 desktop | R T | Deny GUI installation at graphical authorization. Prove a truthful denial, no elevated package transaction and usable base owner with unchanged state. | Denial |
| I07 | Fedora 44 terminal | R T P | Cancel at the native terminal challenge before granting authorization. Record native decision and mapped result, verify no transaction, no lingering prompt and a usable base. | Terminal cancel |
| I08 | Fedora 44 update | R T Q | Admit a reviewed package-manager failure fixture after authorization. Verify the protected worker ran, retain nonzero manager result and FAILED receipt, check base integrity and matching next-owner failure. An asset rejected before dispatch cannot count. | Protected failure |
| I09 | Fedora 44 update | R Q L | Use a paced transfer. Prove the waiting CLI process and socket generation, disconnect just that waiter, retrieve the original download result and digest, then complete one terminal install and verify recovery. | RPM wait loss |
| I10 | Fedora 44 update | R Q L | After observing a durable job ID disconnect the external observation transport while leaving the guest terminal and worker intact. Reconnect by original ID, collect one final receipt and compare next-owner result and installed target. | Transport loss |
| I11 | Fedora 44 update | R Q P | Use a reviewed verbose transaction fixture exceeding actual pipe capacity. Measure bytes on both output channels and final markers. Require bounded completion without blocked writers, complete private evidence, redacted public result and target recovery. | Output drain |
| I12 | Fedora 44 desktop | R Q P | Start connected in proxy-only mode, update via GUI with graphical approval, verify one target owner, preserved settings and measured proxy traffic after restart. | GUI |
| I13 | Arch clean i3 | A P | Use the supported `scripts/arch_install.sh` path against the admitted base build. Verify installed tree against base, desktop entry, icon and launcher. Run smoke in i3 and verify usable XEmbed tray. | Arch install + smoke |
| I14 | Arch update | A T Q L P | Run the installed CLI bundle update with download waiter loss as in I02. Verify target tree, launcher and integration files, preserved user data and next-owner success. | Arch |
| I15 | Arch rollback | A T Q P | Record original icon attributes and installed inode. Use the reviewed immutable-icon fault and kernel move watch. Prove original tree left, replacement arrived and was removed, original inode returned. Restore attributes, check FAILED receipt, base tree digest, icon, CLI, GUI, settings and working traffic. | Rollback |

## Route audit

Use [the public installer harness](../scripts/test_linux_public_install.py) for supported update steps, with same-source recovery, the matching family fixture and a retained authorized guest terminal. Its successful path starts disconnected without a display and expects protected success. A harness exception alone cannot satisfy a negative row.

The following are **partial** `vm_workflow` routes in source at `330931e0`. Verify live dispatch separately. One-shot claims, fixed ports and the Fedora alias require fresh deployment admission. No historical guest may be reclaimed.

- Fresh, DEB, Arch and Rollback use `linux-deb-arch-acceptance-preflight`, `-start` and `-status` with the [role bindings](../agent_tools/linux_deb_arch_acceptance.py). Profiles are `fresh-deb-dependencies` (ubuntu), `package-update` (ubuntu or arch) and `arch-rollback` (arch). The [guest driver](../agent_tools/linux_deb_arch_native_driver.py) checks the fresh apt transaction and version, includes waiter loss for successful updates and uses the [move trace](../agent_tools/linux_deb_arch_rollback.py) for rollback.
- RPM uses `rpm-public-install-start`, `-status` and `-collect` for `linux-rpm-public-install-recovery` through the [adapter](../agent_tools/native_rpm_public_install_adapter.py). Protected-job observation and workspace recovery are supporting evidence only.
- All other route labels identify missing coverage. Extend the matching family route with a closed case selection for each uncovered ID only after proving the entire procedure directly. Include smoke, permissions, recovery, evidence and cleanup in the corresponding real MCP verdict. Neither a driver unit test nor a successful preflight completes a row.

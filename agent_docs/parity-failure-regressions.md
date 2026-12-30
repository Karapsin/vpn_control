# Active parity failure-to-test index

Use [current WIP](work-in-progress.md), [execution brief](parity-solo-plan.md) and
[path-based test selection](test-matrix.md) before action. Historical passing counts
are source-bounded. The [complete archived ledger](archive/parity/2026-10-14/failure-regressions-through-3944739.md)
retains every causal description, RED/GREEN, command, count/skip, UUID, evidence
locator, cleanup uncertainty and unintegrated proposal. The
[migration manifest](archive/parity/2026-10-14/migration-manifest.md) maps every original heading/anchor/blob.

## Command-line subscription replies (2026-12-29)

The full desktop rerun with the benchmark fix exposed the same timing
assumption in `DesktopControlMutationsTest` for `--async subscriptions add`.
The original XML, source and patch are in
`.runtime/tui-240/finish21/desktop-failure-b/`.

The unconfined dispatcher made the original public JSON test fail with
`OK` where it required `ACCEPTED`. The revised test runs with both
the unconfined and default dispatchers. It checks that the client
requested asynchronous execution, verifies the request and controller
IDs, checks the code against finality and waits on the returned operation
ID. The wait must succeed for that controller and operation, and the
subscription must have the requested name. Synchronous commands still
require their exact expected codes and final results.

The isolated `red-mutation-a-xml` and `green-mutation-b-xml` in
`.runtime/tui-240/finish21/` use the same unconfined schedule.
`green-mutation-d-xml` covers both dispatchers in the regular
`:desktopApp:test` suite.

## Terminal benchmark replies (2026-12-29)

On `a03e558f`, the desktop test for retrying a timed-out location check
expected `ACCEPTED` and received `OK`. The controller starts the job and
then reads its ledger. A fast probe can finish before that read.
The initial XML and source archive are in
`.runtime/tui-240/finish20/desktop-failure-b/`.

In `TuiLiveDetailsTest`, running the test owner on the unconfined
dispatcher reproduced the failure with the original assertion.
The same test now exercises both an immediate result and a probe
suspended until the first reply. For keyboard, mouse and mixed input
it checks the expected timing, the request and operation identities,
the final success, exactly two probes and the restored location.
`TuiTestDriver.settleAsync` checks the response code against finality.
The persisted import comparison uses the same checks. Synchronous
assertions and production scheduling are unchanged.

The isolated run in `.runtime/tui-240/finish21/` retains the failing
`red-inline-xml` and passing `green-inline-a-xml`. Both run
`failedAutomaticCheckCanBeMeasuredAgainUnderEveryInputMethod` through
the desktop controller. The regression runs in `:desktopApp:test`.

## Windows integration time limit (2026-12-29)

At `3d02353b`, the full Windows job in
[VPN Integration](https://github.com/Karapsin/vpn_control/actions/runs/52560542510)
hit its 55-minute limit. Job 162635277315 finished desktop testing in
48m50s before timing out during packaging. Job 162672061442 expired
during desktop tests. Job 162707480717 passed those tests and built
both installers before the deadline interrupted the packaged CLI smoke
check. None of the three reached the installed VPN check.

The Windows integration job runs the full workload in sequence. The
separate Windows package checks can run in parallel. The regression
`test_windows_integration_can_finish_after_a_cold_start` in
`scripts/test_windows_desktop_ci_split.py` replays observed durations
through the Windows job's configured deadline. The 4,162 seconds include
one setup and compilation, portable and native testing, packaging, and
the previous release's installed traffic check. The recorded workload
exceeded 3,300 seconds on the original workflow and fits the new
5,400-second limit. All seven tests passed with the change.

The original workflow has SHA-256
`ea5492f9a317e8cb070cdd265d386fce5b7e4a877f16df8c776cad267d09e789`.
All three job logs, original files, and before and after test results
are retained under the private `release-visual27/progress` evidence
directory. Release hygiene runs this test. The hosted all-profile run
must still build the installers, exercise the installed application,
relaunch it and check TUN traffic.

## Arch clock synchronization before package setup (2026-12-29)

At `76bf7add` the fresh Arch T03 VM reached the login prompt after
cloud-init configuration. Its kernel time wait had started, with no
completion or final stage. The host recorded repeated NTP timeouts. The
pinned guest orders both keyring setup and the final stage after
`time-sync.target`. Package proxy settings take effect too late to help.
No application exercise started. The upstream cause of the timeouts
is unknown. Preserve the original serial prefix, image checks, preparer
and observations in `.runtime/tui-240/arch-clock24/`.

`ArchClockTest` in `scripts/test_prepare_linux_install_vm.py` runs the
rendered early command with a simulated guest clock and no network
time. Both direct and proxy seeds stayed blocked on the original
source. The corrected KVM seeds synchronized and passed. Missing or
ambiguous devices, failed clock operations, slow samples and failed
readback leave network synchronization in charge. Release hygiene
runs this test. Check actual KVM synchronization, cloud-init completion
and installation on a new guest as well.

## Linux terminal controls and package checks (2026-12-28)

Ubuntu T01 at `1990ad2a` could not fetch any of its four repository
indexes before installing the test prerequisites. The application had
not started. Guest-equivalent requests failed against all three
distributions. The configured host proxy reached the same repositories.
The cause of the upstream connection loss is unknown. The VM preparer
had no way to select that proxy for guest packages.

The original configuration failed the Ubuntu bootstrap assertion in
`scripts/test_prepare_linux_install_vm.py` and the opt-in configuration
passed. Release hygiene runs this test, including unchanged defaults,
invalid endpoints, input digest mismatch, DNF5 and Arch service order.
`scripts/test_linux_tui_update_recipe.py` exercises the shared pacman
environment under Bash, including a missing file, wrong permissions,
malformed contents and a symlink. Preserve the private evidence in
`.runtime/tui-240/finish15/ubuntu-access/` and `prereq24/`. Only native
boots verify the actual mirror path, package transactions and startup.

Ubuntu T01 at `7cc12d70` delivered both live archives. The mixed PTY
VPN startup recorded a SOCKS UDP association refused by fixture A before
it read an address. The sender is unknown. The verifier consumed that
record in place of the first HTTPS arrival. All 190 HTTPS probes had
matching arrivals. The original guest result remains unknown. Preserve
`.runtime/tui-240/unknown23/` and `reconcile23/` with the original fixture
stop, independent idle observation, shutdown and lease release.

The original verifier rejected the preserved archives and the new
`LiveEvidenceTest.test_vpn_rejected_udp_associations_are_separate_from_https_probes`.
Both passed after counting only that exact refusal between the VPN
restart and disconnect inputs, checked against the session timestamps.
The original bytes yielded 15 self, 127 proxy and 48 VPN probes, 24
fetches and one refusal. The routine Linux terminal suite rejects
mistimed, malformed or repeated records, mismatched session times
and missing, duplicated or misrouted HTTPS arrivals. See
`.runtime/tui-240/live23/` for the offline RED and GREEN checks.
Only a new installed run can satisfy the release requirement.

Ubuntu T01 at `16adad58` completed 21 commands, then the GUI exercise
exited 1. The keyboard driver logged Ctrl+P after the desktop window
appeared. The last terminal frame still showed Main. The proxy remained
connected, so mixed and mouse admission refused the existing runtime.
The AWT log also reported a missing tray. Its timing and the original
X focus owner are unknown. The guest evidence and receipts are preserved
in `.runtime/tui-240/unknown22/` and `.runtime/tui-240/reconcile22/`.
Independent cleanup confirmed the original proxy, pinned quit, fixture
exit, guest shutdown and lease release. The result remains unknown.

Two private xterms reproduced a late GUI focus request between focus
and input. The original driver misdirected all 12 forced gestures.
The fixed driver delivered each once to the intended terminal. It waits
for stable focus after the GUI appears, hides or returns, then raises and
focuses the terminal in the same XTEST invocation as each gesture.
`test_linux_tui_focus.py` also covers text input, missing or ambiguous
windows, repeated focus loss and failed GUI cleanup. The old sources
failed 11 assertions. All four tests now pass. Cleanup requires the
original confirmed guest proxy and owner. No input or uncertain quit
is retried. See `.runtime/tui-240/focus22/` for the two-window trials
and the 27 disconnected packaged xterm cases.

The packaged desktop also passed Hide, Show and terminal exit in three
private disconnected Xvfb sessions. The mouse pass used five clicks and
no keys. The first local Polybar probe used an invalid option before
launching the GUI. The isolated rerun used `--config=FILE`. The installed
guest must still pass with trayer and live traffic.

Release hygiene caught a separate race when the test published the
controller endpoint during child startup. A stress run observed
an empty command line with the expected UID, executable and start time.
The original assertion did not say which field differed. Delaying exec
reproduced the same failure on the preserved fixture. The test now waits
for the child's ready byte before publishing its descriptor. The delayed
replacement and 800 fresh starts passed with the original identity
checks. See `.runtime/tui-240/hygiene22/`.

Ubuntu T01 at `027c8933` returned unknown after 19 successful commands.
The host rejected a protected process reading inside a single scan.
The subscription step had an empty directory, no operation claim and no
guest request. Independent checks confirmed the two earlier archives,
the fixture exit, the idle guest, shutdown, QEMU exit and lease release.
No step was replayed. Keep the original result unknown. The preserved
sources and records are in `.runtime/tui-240/unknown21/`.

The worker reported line 77 of `linux_tui_processes.py` during a denied
executable read. It did not identify which field changed. The authority
tests reproduced that exact site on the archived code by switching a
service between runnable and sleeping. They now pass through the same
operation guard. Only a scheduling change allows another observation.
Each attempt has to match the original generation, permissions, service
identity, thread count and address space. A complete stable reading is
required before granting the command. Persistent instability, visibility
changes and ambiguous identities still fail.

Separate SSH status tests forced the worker to publish its result during
a poll. On the old source the poll could miss the receipt or print a
running state and exit with an error. It now rechecks publication after
the worker observation, validates any result and returns a consistent
status and exit code. This was an offline finding. Both regressions run
in the Linux terminal suite in `scripts/check_release_hygiene.sh`.

Arch T03 at `30f4ac9c` stopped after setup and package upload. A new
privileged `btop` coincided with a denied executable read. The log records
the failing checks without naming the process. The third command had no
claim or submission. Independent inspection confirmed an idle guest,
clean shutdown and release of the original reservation. Keep the outcome
unknown and never resubmit it. The evidence and beforeimage are under
`.runtime/tui-240/unknown39/`.

The authority regression reproduced the recorded denial at lines 176
and 63 of `linux_tui_processes.py` on the archived source. The worker now
allows up to 90 seconds for the operator to close the monitor. It checks
the guest and lease while waiting. A process descriptor must signal exit,
the PID must disappear and a complete new scan must pass before a command
can proceed. The worker sends no signals. A live monitor, PID reuse,
timeout, changed owner or another denied executable still blocks the run.
The routine terminal suite covers both the refusal and a single first
submission after exit. The full installed Arch case remains required.

Ubuntu T13 at `c6494353` recorded six update cancellations and the
mouse-only install. The original idle decision, authenticated shutdown
and QEMU exit succeeded. The host refused terminal proof before the
post-exit observation. It reported the common assertion helper, losing
the failing condition. Independent closure of the reservation left
the worker result unknown. Keep this campaign closed. The original
records and observer sources are under `.runtime/tui-240/unknown19/`.

The diagnostic test reported the helper on the frozen code and now
reports the calling check without exception text. Separate controlled
probes reproduced two possible causes with the archived observer. An
unrelated process lost its executable link just before its directory
disappeared. A protected service moved between running and sleeping
across two otherwise identical scans. Neither cause can be attributed
to T13 from its log. The original scans failed both probes. The fixed
policy discards the failed reading and requires a complete fresh scan
after proving disappearance or verifying both boot readings, service
identities, VM generations and measurements. Permission changes, PID
reuse, resource faults and expired observations still refuse admission.
`test_linux_tui_capacity_window.py` runs in release hygiene. Repeat the
entire direct and MCP matrix on independent packages and deployments.

Ubuntu T01 at `dde03d0c` recorded 17 Tabs and one Return after closing
Mirror. From that row, Tab 16 selects Refresh Active and Tab 17 selects
Refresh All. The mixed PTY saw two requests where it expected one.
The job can finish before the next presentation updates the location
count. A queued update to the focused caption reproduced the extra Tab
and both requests. The guest event log cannot establish paint order.

`LiveEvidenceTest` feeds the original scenario and terminal parser an
immediate count of two, a delayed update from zero and a misleading
count of twenty. Both stale cases failed at the original request-count
assertion. The driver now waits for the exact Mirror count and checks
the updated controls before continuing related settings and routing
actions. `ScenarioTest` also reproduced a label change acknowledging
Tab. Focus now follows the cell and visible scroll range. Both tests
passed, including a list that scrolls under a stationary focus cell.
The direct and MCP recipes retain the same one, one and two request
checks. A failure reports the expected and observed counts privately.

Run `python3 scripts/test_linux_tui.py` in release hygiene. The original
inputs and independent guest closure are in `.runtime/tui-240/unknown17/`.
See `mixed17-proposal/` and `finish11/` under the same evidence root for
the causal tests and 54 local PTY and xterm passes. The reviewed scenario
digest rejected the modified driver until both the receipt checker and
its reference fixture were updated. The 290 driver and 58 campaign and
SDK checks then passed. Only new installed runs can establish live
refresh, traffic and shell restoration on the release candidate.

Fast Checks at `edb2152d` created the held-probe fixture with a `0022`
umask. The implicit parent of the deployment directory was readable
by other users. The journal refused it before the test could reach the
held probe. The local `0077` umask had hidden this difference. The
fixture now creates a private parent and opens the child through
`Records.folder`. The journal's checks remain unchanged. `PrivateJournal`
in `scripts/test_linux_tui_platform.py` reproduces the CI umask in a child
process. It failed on the preserved fixture and passed on the fix, as
did the original test with both umasks. See `.runtime/tui-240/held16/`
for the original archive, `probe-red.log`, `probe-green.log` and the
316 passing Linux terminal tests.

The Ubuntu T01 worker at `edb2152d` returned an unknown result after
15 completed requests. The next directory was empty. No command was
replayed. Independent review established an idle guest, shutdown and
lease release. The original trigger remains unknown. The worker had
discarded its exception. Two tests in `agent_tools/tests/test_linux_tui_sweep.py`
reproduced the missing diagnostic on the saved source. All five focused
tests and eight adjacent tests passed with the fix. The worker writes a
bounded category and an allowlisted source location only to its original
private log. Exception text, arguments and locals stay out of the report.
A logging failure preserves the unknown result. The preserved source,
receipts, closure and diagnostic tests are in `.runtime/tui-240/unknown16/`.
This failed run earns no credit toward a new campaign.

Before Windows visual review, storage coverage attempted to inspect a
historical claim on an unavailable volume even with no live writer.
`EnrollmentTest` in `scripts/test_fixture_storage_host.py` reproduced the
I/O error with zero writers and with one directly covered writer.
Coverage now validates the ledger and live identities before inspecting
possible aliases for any unmatched disks. Errors on required paths still
block admission. All eight storage tests and the live empty-host check
passed. The original evidence and beforeimages are in
`.runtime/tui-240/win16/slot-failure/`. The disposable Windows guest
completed both consent reviews and released its capacity.

The first Arch updater rehearsal reached a login prompt while cloud-init
was still installing dependencies. The first SSH connection reset 55
seconds before initialization finished. The original boot was held
before any install or exercise. The independent shutdown review found
no guest work, confirmed the original exit and released its reservation.
Both disks, the failed probe, boot logs, source and closure remain in
the private rehearsal records under `.runtime/tui-240/arch-probe15/` and
the original deployment. The probe was never repeated.

`ArchBootTests` in `scripts/test_linux_tui_link.py` reproduced early
admission with the supervisor lock and a live child. Arch admission
now requires a complete matching NoCloud final stage and the last
successful SSH startup in the owned log. Replay rejected both early
logs and accepted both finished logs. The reader permits access time
changes on a read and rejects links. The original private reconciliation
helper had incorrectly treated an access time change as a write. Its
before/after checks are retained as `atime-red` and `atime-green`.
The runner test also reproduced a held probe reported as a missing
handoff. It now identifies the original held phase before looking for
the handoff. See `activation15/bind-red.log` and `bind-green.log`.

On the synchronized Arch guest, SSH was available before the final stage
and the NoCloud log line followed both systemd completion messages.
The previous observer refused this completed boot before the first probe.
ArchBootTests reproduces both ordering assumptions through the foreground
lock and checks incomplete, stopped and mismatched boots. The release
hygiene suite runs these cases. The private arch-prebind25 records retain
the original serial log, observer failure, beforeimages and RED/GREEN
results. The first probe still requires independent approval and a
successful cloud-init status check before handoff.

In the next Arch boot, the shell reported that it had finished the
cloud-init socket exchange between the NoCloud and systemd records.
The observer assumed those three records were adjacent and stopped
before the first probe. The private `arch-prebind26` archive preserves
the original log, refusal, source and RED/GREEN run. The original log
and 18 interleavings failed on `49eb10b9`. The release hygiene suite
runs `ArchBootTests` with the optional socket reply in each position,
both SSH startup paths and both systemd acknowledgements. A socket
reply alone proves neither cloud-init completion nor SSH readiness.

The second review at `e0391e1e` reproduced source replacement while a
destination was open, a disabled Save triggered from the filename field,
and accidental activation of a control scrolled out of view. Five tests
in `TuiSubscriptionExportTest`, `TuiFileIOTest` and `TuiPendingNavigationTest`
failed on the original code and passed after the fixes. A successful export
must still match the opening revision before writing JSON or PNG. This
guard also covers a change after Save. A rejected transfer releases its
authenticated manifest and creates no destination.

`TuiLongFieldTest` reproduced three missing pointer paths for inspecting
long values, including Arabic text on a narrow display. The field now
offers four paging controls. The supplemental PTY and xterm driver first
looked for Back even though the form offered Cancel. The preserved frames
reproduce the mismatch and verify the actual target. The test selects
Cancel by its translated label. Each backend then passed keyboard, mixed
and mouse inspection without edits. The pointer pass used 14 clicks,
two text entries and no navigation keys.

Windows job `161480502952` loaded six Unix account helpers and two
private archive suites without the required descriptor operations.
macOS job `161480504667` refused evidence created below a linked temporary
directory. `test_linux_tui_platform.py` reproduces both errors on the
original tests. Select the affected Windows cases before importing guest
helpers and resolve test-owned scratch roots before creating evidence.
Both probes and 83 affected tests passed locally. The strict readers stay
unchanged. Repeat the two native jobs on the corrected candidate.

The updater builder also confused the Ubuntu and Arch preparation ports
with forwarded SSH ports. The two cases refused port 29000 in the original
builder. `test_linux_tui_build.py` now exercises separate roles and ports
including Fedora. Run the full `test_linux_tui_*.py` discovery in release
hygiene and `:desktopApp:test` for the Kotlin regressions. Original failures
and beforeimages are in `.runtime/tui-240/` under `export13`, `parity-audit13`,
`long14`, `win-hyg14` and `runner-audit13`.

## Linux terminal shutdown and installer preflight (2026-12-28)

Fast Checks at `a75dfafd` found a signal shutdown timeout. Thread dumps
on JDK 17 showed the terminal reader retaining its monitor during repeated
polls while the shutdown hook waited to restore the terminal. The signal
test and `concurrentCloseRestoresTheTerminalAndEndsThePollingLoop` failed
on the preserved source. A separate reader lock and a session check after
the poll let the hook restore the terminal. All ten PTY tests then passed
repeatedly, including hangup, interrupt, termination and job control.

Two disposable updater guests stopped before installation. Ubuntu's
privileged shell reset the private mask to 022. Fedora resolved programs
through its merged system directories in a different order. Check the
mask inside the privileged program and select the canonical executable
directory before lookup. The mask and path tests reproduce both failures
and the original rejection conditions. Fresh boots passed the affected
steps. The capacity tests exercise transient memory pressure, paging and
a process disappearing mid-observation. A new complete read is allowed
only before the corresponding action. An interrupted action keeps its
original claim. See `.runtime/tui-240/` under `ci6-term9`, `direct-mask9`,
`direct-path9` and `direct-capacity9` for the private evidence.

## Linux subscription actions and controller messages (2026-12-28)

The automated Linux comparison at `5a50fd24` matched every pixel.
Review of `terminal-subscription` exposed a misleading label.
The single-row refresh action said Refresh Active even for an inactive
subscription. The desktop icon had the same accessible name. The source
action also referred to tapping and the lost-controller screen displayed
only a generic failure and protocol code.

Three tests in `TuiLiveDetailsTest` and the inactive-row button test in
`DesktopGuiParityTest` failed against the original implementation. All
four passed with the localized labels. The tests verify which source the
command addresses and that Reconnect is reachable. The generic status
failure remains separate from a lost connection to the controller.

The first driver run with the new labels passed 42 cases. The other
12 retained frames showed the new button while the driver still waited
for the old one. Both subcases of
`ScenarioTest.test_source_actions_use_the_open_subscription_button`
failed on the preserved driver, then passed with one selection helper.
The six subscription and six cancellation reruns restored all 30 shells.
The private evidence in `.runtime/tui-240/` includes the `preview-ci5`
decisions, `host11` frames and original inputs in `labels8`.

## Android GUI, CLI, runtime and installer (2026-12-24)

The [Android regression ledger](android-parity-regressions.md) maps product
and infrastructure failures to their reproductions, regression suites and
native repeats. The [Android procedures](android-acceptance.md) identify the
applicable product entry points, transport, evidence and recovery checks.

## Linux desktop, documents and tray (2026-12-22)

Ubuntu discovery started on `adbeaea4b291`. Private evidence below is relative to
`.runtime/linux-kvm-KCglaO2s/ubuntu-work/`. Keep the failures with the private handback.
The rehearsal package and local suite still require frozen direct and MCP runs.

| Failure or check | Regression and evidence |
| --- | --- |
| C02 and C10 displayed raw subscription and cancellation codes. C06 hid the configured validation host. | `DesktopControlFeedbackTest` failed all three assertions in `red1/` and passed in `green1/`. The GUI now localizes the codes and shows only the host. `suite/guest1/` retains rebuilt readbacks. |
| Home demanded VPN permission after successful preflight and omitted the selected server. | Two projection assertions failed in `red2/` and passed in `green2/`, including raw link exclusion. See `before-permission.diff` and the rebuilt SSH captures in `../arch-work/ssh-work/import3.evidence.tar`. |
| Discovery assumed insertion order and identical export timestamps. O02 counted lifetime starts as new starts. O03 expected empty stderr on adoption and accepted a stale descriptor. | `archive-replay-order.log` and `suite/causal-owner.log` replay the rejected observations and corrected comparisons. Routine coverage lives in `scripts/test_linux_acceptance_desktop.py` and `scripts/test_linux_acceptance_service.py`. |
| C04 and D05 timed out under concurrent OCR. C05 attached before display setup. D12 typed before the save picker opened. | `batch/original-*.tgz` preserves the failures. Paired `batch/red-*.log` and `batch/green-*.log` cover one OCR thread, separate CLI and GUI phases, and waiting for a focused dialog with the correct PID. Fresh native checks passed. |
| S02 accepted a missing or changed DEB pair. Desktop and S02 rejected MCP requests. | `agent_tools/tests/test_linux_acceptance_suite.py` reproduced six provenance failures and 29 route rejections. Under `contract-check/`, compare `red-independent.log` with `green.log` and `red-mcp.log` with `green-mcp.log`. Cross-route receipts remain invalid. |

The host suite recorded 1,582 tests, zero failures and 136 skips under
`suite/rehearsal1/full/`. All three alternate PATH tests passed in `missing/`.
Both native guest terminal prompts passed in `suite/guest1/S02-*/run/`.

**O05 remains unexplained.** The active Ayatana item had no observed watcher
registration in `batch/original-O05.tgz`. No stale panel was found. Two fresh
samples, one monitored and one unmonitored, each recorded seven callbacks
for one item and maintained traffic through watcher loss. Preserve the original
failure and recheck on the frozen build. `batch/summary.json` records 27 passing
engineering samples across 25 cases, including O04 and O06.

## Linux installation, runtime and evidence collection (2026-12-22)

These are discovery results. Both frozen routes remain due. Paths below the
package notes are relative to the private `.runtime/linux-kvm-KCglaO2s/`
directory. Keep the failed runs alongside their beforeimages, RED and GREEN
logs and independent rechecks. Never replay an unresolved operation.

### Package preparation

- The pinned Arch image returned HTTP 404. Under `.runtime/linux-arch-pin/`,
  `old.headers`, `official.SHA256`, `red`, `green` and `base-verified` cover the
  move to `v20261215.640028`. `test_prepare_linux_install_vm.py` checks the
  independent distribution pins.
- Under `.runtime/linux-stage-packages/`, `run1/launcher-preflight.log` records
  abnormal termination despite exit zero. The exact cause remains unknown.
  Private Temurin 17 passed the unchanged probe. Run 2's 1,419,317-byte source
  inventory exceeded the receipt limit. `red.log` and `green.log` cover the
  builder and RPM reader using 4 MiB for inventories and 1 MiB for receipts.
  Run 3's target extraction exited 141 when cpio left 9,216 bytes of padding.
  `run3/rpm-recovery/` preserves the failing pipeline observations, both
  regression outcomes and matching extraction of 161 paths per RPM.
  `test_package_linux_rpm.py` checks drainage and both pipeline failures.
- A nested patch application silently skipped modified files. Discard
  rehearsal1 as proof. Rehearsal2 compared source inputs and the installed
  JAR. `test_linux_acceptance_stage.py` rejects the skipped change even if
  two staged copies agree. See `fedora-work/packaging-notes.md`.

### Installed updates and activation

| Failure | Causal check and native evidence |
| --- | --- |
| Fedora 44 RPM 6 omitted SHA1HEADER. The RPM wait-client test also lacked a paced download. | `test_rpm_public_update.py` requires at least one header digest and validates every supplied digest. `test_linux_download_wait_loss.py` checks pacing of the verified RPM. See `fedora-work/header/`, `fedora-work/pacing/` and fresh I09. |
| I05 stalled at WAITING_FOR_EXIT with an exited, unreaped owner. | Job `22abf77a-498b-46f0-a4df-3aa051e15467` and PID 6281 appear in `fedora-work/zombie/observation.txt`. `zombie/{red,green}.log` covers the live versus zombie distinction in `test_linux_public_install_harness.py`. I05 retains the zombie until terminal evidence. |
| I03 hit TUNSETIFF EBUSY. A resolver child retained the inherited TUN descriptor after runtime exit. | `tun-exit/initial.tar`, `red`, `green`, `red-pending` and `green-pending` cover `DesktopLinuxTunShutdownTest`. A delayed helper keeps a shared descriptor locked until its last close. See `u/tun-resolved.tgz` and fresh I03. |
| Early I03 and I05 fixtures missed the delayed resolver and unreaped owner conditions. I05 also queried the active window before one existed. | `pair-before/{red-verified,green}` covers authorization timing and owner retention in `test_linux_acceptance_deb_update.py` and `test_linux_acceptance_rpm.py`. The latter waits for the exact frontend PID. See `paired-check/original/rpm-window.tgz` and `window.{red,green}`. |
| Arch I15 missed the replacement inode during fast rollback and the handoff reader missed the retained PTY acceptance. | `test_linux_deb_arch_rollback.py` binds creation and move cookies and requires one proven handoff. See `arch-work/red/`, `I15-original.tar`, `I15-repaired.tar` and `I14-final.tar`. The expected failed replacement restored the original inode. I14 subsequently succeeded. |
| O07's wrapper swallowed repeated launches. O13 lost SSH after reboot. | `test_arch_install_hygiene.sh` exercises the generated wrapper with the obsolete lock held. `arch-work/O07-{original,fixed}.tar` covers authenticated activation and 99 successful probes under UTF-8. `O13-{pre,verified}.tar` covers console recovery of guest sshd. Provisioning now enables sshd before reboot. |

In `paired-check/`, `rpm2.log` (I05), `lost1.log` (I10) and the individual
`reproof-*.log` files for C15, I02–I04, I06–I09 and I11–I12 identify the
verified, retired engineering runs and their per-correlation `completed.json`.

### Runtime, tray and SSH

- O09 and O11 changed live traffic during scheduled refresh.
  `refresh/original.tar`, three failing `DesktopScheduledRefreshContinuityTest`
  cases in `refresh/red2/xml` and five passing classes in `refresh/green/xml`
  cover retaining A while B is pending and revalidating the same winner.
  `u/schedule-fixed.tgz` records unchanged runtimes and 414/414 and 411/411
  successful probes respectively.
- During O17 one authenticated Find Best exposed
  22 inconsistent snapshots while retiring one proxy and publishing another.
  See `paired-check/scheduled/{original.tgz,observed.tgz,find-best.ndjson}`.
  `DesktopPendingConnectionCliTest` holds that transition open and checks
  readable statistics, selection and active location. Compare
  `ubuntu-work/o17-red-final` with 21 passing tests in `ubuntu-work/o17-green`.
  The repaired Fedora run recorded 1,910 consistent presentation replies,
  including 12 between the two live runtimes. See
  `paired-check/a58ead40-c5b1-45c6-90dc-7620269ee175/live.ndjson`.
- An image alone allowed invisible close without a host. Losing the native
  watcher could strand a hidden window. `tray/{original.tar,red,green}`
  covers both `NativeLinuxTrayBackendTest` failures. The original callback
  trace is missing. Under
  `ubuntu-work/observer-causal/`, `replay-red` and `replay-green` cover the
  retained absence and a successful seven-call burst. `test_linux_acceptance_tray.py`
  distinguishes no callback, rejected sender, PID lookup or write failure,
  and successful append. The diagnostic trace cannot authorize activation.
  The new O05 run recorded all seven callbacks and maintained traffic
  through activation and watcher loss. See
  `paired-check/c66dbd7f-83a7-42e5-84fa-73cd26310340/run/`.
- C19/C20 left the malformed-key dialog open and checked veth removal too
  early. `test_linux_acceptance_ssh.py` covers dismissal and kernel retirement.
  See `arch-work/ssh-work/{causal,veth}.{red,green}`, `import3.evidence.tar`
  and `route1.evidence.tar`. O12–O16 observer repairs cover persistent
  workspace, launcher fork, stale endpoint, controller epoch and selection
  in `test_linux_acceptance_owner.py` and `arch-work/owner-work/*.{red,green}`.

### Harness and matrix

| Failure | Regression and evidence |
| --- | --- |
| A capability-bearing process had root-owned cmdline metadata. Active traffic could not fetch the controlled subscription. A manual seed duplicated scheduled entries. | `test_linux_acceptance_common.py` checks real UID and the dedicated subscription path. See `traffic-regressions/{uid.red,sub.red,green}`. `test_linux_acceptance_runtime.py` covers seeding in `runtime-proof/{duplicate-before.tgz,seed.red,seed.green,settlement1}`. Fresh results are in `ten-passed.tgz` and `2/passed.tgz`. |
| Fedora Btrfs returned a stale directory cursor. I10's observer missed a complete handoff without a trailing newline. | `test_linux_acceptance_transfer.py` checks a fresh enumeration after child creation. `test_linux_acceptance_transport.py` binds the complete record to a live handoff. See `host-transfer/{before,dir-at-open.log,red,green,observer.red,observer.green}`. |
| The runner accepted mismatched disk and reboot identities. SSH and tray handlers rejected MCP. | `test_linux_acceptance_runner.py` checks the original volume and every observed boot in `runner-regression-5hlxAOOC/`. `wire-routes/{ssh,tray}.{red2,green}` covers both route admissions. |
| A direct-only driver could freeze. Unrelated JSON could support a Linux matrix pass. | `test_linux_acceptance_freeze.py` probes both request shapes before registration. `test_linux_acceptance_matrix.py` rejects all four unrelated proofs and checks all 66 cases on both routes. `fedora-work/matrix/` preserves the beforeimages and paired results. The shared document record covers only 16 Linux clauses. |
| The direct CLI refused the private build path and the held source loader used temporary package names as validator paths. | `test_linux_acceptance_freeze.py` exercises the real CLI parser and compares all 66 definitions through the held loader. See `adapter/validators.red` and `adapter/validators.green`. The job uses its own directory grammar. Guest payload paths still reject private directories. |
| Recomputed checksums could hide changed staging, helper, installed JAR or collected bytes. | `runner-recheck/{red-final,green-final,replay-red,replay-green-final}` covers seven failures on the preserved runner. The new verifier reproduced O12, O05, I03 and O17 from their original journals. It rejected a substituted I03 installed digest. |
| A supplied origin could label a local call as MCP. An interrupted claim could appear eligible. A source probe timeout could strand a job. | See `adapter/risks.red` and `adapter/risks.green`. `test_linux_acceptance_sweep.py` now requires a live request and verifies claim publication. `test_linux_acceptance_mcp.py` checks the published dispatch and duplicate requests. `test_linux_acceptance_freeze.py` repeats only a timed-out source read. |

The newer GUI refused the complete previous presentation when attaching to
an already running controller. `DesktopRemoteControlSessionTest` reproduces
the failed attachment and rejects mixed and malformed responses. See
`ubuntu-work/prior-attachment-before.tgz`, the paired
`prior-attachment-{red,green}-final/` reports and 21 passing focused tests.
Under `compat/`, the same launcher failed to display the original frontend
in `same-red-7b49476a-8e92-4bd1-92e5-7b04ed58b5cb` and displayed the
repaired one in `same-green-b74395ec-5ca5-4187-ba16-1411ce89bbaf`.
Both disconnected owners confirmed quit. The earlier diagnostic with
separate Java and package launchers produced a final `CONFLICT` on quit.
Process identity checks intentionally require a matching executable.
That operation was never replayed.

### Linux setup and reboot ordering

The Ubuntu update adapter declared JDK 21. The successful DEB update and
terminal seat use JDK 17. The adapter and guide now match that provisioned
toolset. Earlier Arch evidence had a delayed SSH login. Once sshd starts at
boot, login can succeed before i3bar exists or owns the tray. On Ubuntu the
seat check could precede the passive login watcher. Wait for these readiness
signals before checking the session. Keep the original single-boot, user,
display, process generation and traffic assertions.

See `integration/guest-review/` for the preserved source and the four
failing assertions followed by 28 passing checks across
`scripts/test_linux_acceptance_{environment,arch,owner}.py`. The initial
release hygiene check also identified unclassified Gradle references.
`integration/release-hygiene-failure/` preserves the original receipt.
`test_workflow_jdk_order.py` distinguishes the host suite that starts
Gradle from guest helpers that only consume prepared input.

### Additional Linux controls and refresh continuity

Use the private `integration/expanded/` directory below the Linux campaign
for these beforeimages and paired runs.

- Automatic Find Best could replace A with a pending selection, apply an
  unrelated pending mode or restart on a display name change. Five cases
  in `DesktopScheduledRefreshContinuityTest` started a second runtime on
  the old source. See `scheduler/{before,red-final,green-final,summary.txt}`.
  All 64 tests across seven classes passed on the repair. The controller
  compares the committed inputs from before the refresh with the live
  configuration. An equivalent generated outbound can acquire its updated
  catalog identity only after a successful commit. Explicit Find Best
  keeps its selection and connection behavior.
- `scheduled-native/{before,red.log,green-final.log}` records 14 failed
  subtests and 18 passing tests covering the original and additional
  O08/O09 intervals. The runtime driver checks separate benchmark and
  client traffic and binds each operation to its controller and source.
- C11 and C16 lacked a second entry point and C14 could miss an early
  switch. The green Stop Proxy card also obscured its title during OCR.
  `runtime/{before,red-final.log,red-contrast.log,green-contrast.log}`
  includes the original frame and replay references in `runtime/handoff.md`.
  Keep the title crop and exact button match. The isolated C11 and C16
  exercises retained separate Home and CLI actions.
- C03 merged individually refreshed rows in fetch order. C04 looked at
  a clipped selection and compared IDs from different controller epochs.
  C06 and C19 need stale draft checks. C09 and C10 need matching
  diagnostic and progress observations. See `gui/handoff.md` and
  `gui/{red2.log,red3.log,red-before2.log,red-before3.py.log,red4.log,red-progress2.log}`.
  The 32 desktop and SSH checks passed in `gui/green6.log`. The
  `archive1.log` checks use the original Ubuntu observations.
- The SSH automatic-program fixture tried to copy `scripts/integration.py`
  for imports from the `scripts.integration` namespace. Three public-route
  tests failed in `ssh-audit/red` and passed in `ssh-audit/green`. The
  fixture now copies each referenced module. See `merged/ssh-green.log`
  and `merged/hygiene-green.log` for all 40 SSH and eight JDK checks.

### Linux native picker and preview frames

Opening the SSH import directory with a color globe in a file name crashed
the native dialog on Arch. The GTK event loop failed in FreeType's
`FT_Get_Color_Glyph_Layer`. The same chooser worked in GTK alone and in
plain AWT. Loading the packaged Skiko library first reproduced the crash.
The exact interaction inside the libraries remains undetermined. See
`integration/expanded/gui-audit/audit.md` for the crash logs and controls.

On Linux the graphical frontend now probes GTK support before Compose.
The probe leaves the selected Swing look and feel unchanged. GTK is
optional. CLI and headless owners do not initialize a display.
`DesktopComposeApplicationExitTest` checks first composition in a fresh
child. See `integration/expanded/gtk-fix/` for the original source and
`red/test/` and `fixed/test/`. Replacing only the startup classes in the
isolated packaged JVM reproduced the failure on the old code. On the fix,
the picker displayed the same directory including the globe. Four Compose
screenshots matched pixel for pixel. This test used an isolated Arch
display. Keep the actual Ubuntu package and visual checks separate.

The O17 runtime fix made the connected and selected-location previews
combine simulated running state with real stopped statistics. Both
`DesktopVisualPreviewFrameTest` cases failed the strict decoder in
`gtk-fix/green/test/`. The preview now computes statistics from the same
simulated state. The 34 tests in `gtk-fix/fixed/test/` passed without
changing the production decoder or starting a preview runtime.

### Direct checks with the packaged Linux launcher

The evidence below lives in `integration/expanded/` under the original
Linux campaign. These are development checks in isolated namespaces on
Arch. The process ran as UID 1000 without capabilities, with a private
display and only a loopback interface. No system seat or TUN was present.

- The two full timers reproduced both failures on discovery4. O08 sent
  nine client requests through B. O09 failed the second scheduled operation.
  With discovery5 all 3,289 client requests stayed on A. O08 benchmarked
  B. O09 benchmarked the renamed A. Both left the requested changes
  pending with the same process and configuration. See `timer-summary.json`
  and the original journals under `timer-before/` and `timer-after/`.
- The unchanged discovery5 launcher crashed in
  `launcher/local-picker-48087f01-e653-4fc7-a34f-bcea63b70c28/proof/run/hs_err_pid135.log`.
  The discovery6 launcher loaded its bundled JVM, drew the globe, reported
  a failed import and kept the key absent. See
  `launcher/local-picker-ed1c5893-7898-4c70-a7a1-af6e924c696d/proof/run/006-emoji-folder.png`.
  `gtk-fix/discovery6-launcher-visual-note.md` records the image review.
- A visible SSH key picker can still lack focus. Two focus sequences in
  `scripts/test_linux_acceptance_ssh.py` reached keyboard input on the
  original driver. The driver now waits for a focused dialog owned by
  the frontend, checks the exact named window and verifies focus again
  before typing. See `picker-focus/{red.log,green.log}` for the two
  failures and all nine passing tests. The live guest still owns key
  authentication, host verification, relay failures and real VPN traffic.
- `prepush-original/` retains the failed JDK classification, SSH fixture
  and two preview assertions. The combined tree in `merged/try1/` passed
  the desktop suite with 1,592 tests including 136 skips. The missing
  runtime checks ran separately. Keep the PTY cases for the guest.

### Linux routing documents and fast edits

The D12 session displayed an editable empty document before loading all
50,000 direct domains. Enter cleared a new domain entered during the read
without saving it. A normal entry on a loaded empty list succeeded.
The discovery7 launcher reproduced both outcomes without injected delay.
After removing the last domain, the GUI showed `INVALID_ARGUMENT`. Both
immediate and cold reads kept the original row. A blank value failed
positional validation. The frontend now sends the existing empty array
representation for that edit.

In the private campaign, `integration/expanded/routing-live/` holds the
original launcher results and `before/` sources. Its `README.md` identifies
the exact runs, including the negative control. See also
`local-single-2d8233b6-ebbf-405b-b605-7f90c0ee1929/proof/run/003-after-remove.png`.
Only the isolated test state was involved.

The real Compose tests exposed a further overwrite. A callback retained
from the first view could apply obsolete rows at the next view's revision.
A pair of additions from the same rendered list could drop the first edit.
The editor now waits for a complete owner response, rejects callbacks from
another opening and combines quick edits from one opening. Reopening waits
for a pending write. Save and import cannot race. A failed or unresolved
save leaves the editor unavailable until a deliberate reopen.

`DesktopRoutingOpeningTest` runs within `:desktopApp:test`. The original
desktop code failed ten tests. The preview control passed throughout.
`integration/expanded/routing-fix/{red7,green3}/test/` and `routing-fix/evidence.md`
record those results and the 19 passing focused tests. The first green
attempt hung waiting for the last domain to disappear. The bounded check
now reports a rejected write directly. Driver regressions in
`scripts/test_linux_acceptance_desktop.py` reject the false zero during
loading and check the exact cold documents after removing the first and
last domains. See `routing-live/{red-gui-final.log,green-gui-final.log,red-single2.log,green-single.log}`.
The strengthened D12 driver rejected the incorrect zero count on the
unchanged discovery7 launcher.

The discovery8 package waited for a complete result and persisted the
49,999-domain and empty documents. The next frontend failed to open.
The first snapshot decoder applied the 1 MiB frame limit a second time
to a complete, authenticated document. The initial read now uses the
same document decoder as later reads. Transport framing, identity checks
and the rules for starting a missing owner stay in force.

- See `routing-live/local-D12-c04b88c0-fb18-46fd-ad82-0733b415d642`,
  operation 84. The 183-byte control opened normally. The isolated
  1,500,153-byte import in `local-attachlarge-6fa2838b-214c-4b5e-b029-bddf4a7c33f3`
  failed with `INVALID_ARGUMENT` in `ControlSnapshotCodec.decode`.
  Keep the private JVM trace and the sources under `attach-failure/`.
- `DesktopGuiOwnerConnectionTest` retains a 50,000-domain result on a real
  owner. See `routing-fix/large-attach/evidence.md`, `large-red2/` and
  `large-green2/`. The same test failed on the frame decoder and passed
  with 12 other checks on the document decoder.
- A frontend pinned to a missing owner also reproduced an incorrect success
  exit and an error on stdout. `DesktopCliProcessTest` verifies the real
  process exit, streams and absence of a replacement endpoint. See
  `merged/exit-red1/`, `merged/exit-green1/` and the two
  `routing-live/local-attachmissing-*` runs. The corrected launcher exits
  with code 2, writes only to stderr and leaves the owner absent.
- Discovery9 opened both document sizes. The original D12 sequence
  completed in `local-D12-633f9712-d8e2-41d0-a7c4-bce1815dd38b`.
  The added check for a visible change during a CLI import then failed on
  that same launcher in `local-D12stale-02385c3b-a385-4f5e-bc4a-5899dc5a82a2`.
  Its receipt identifies the exact driver overlay. Both stale frame
  sequences reached a picker too early on the previous driver. They now
  fail at the stale view. See `routing-live/interchange/red-frames.log`
  and `green-frames.log` for all 28 offline driver checks.

### Closing and exporting routing rules

The discovery8 runs in `integration/expanded/routing-live/initial-27.json`
have separate CLI results, window images and shutdown records.
The display used a private user session and a private loopback network.

| Original | Failure and control |
| --- | --- |
| `dismiss`, `safedismiss` | Closing 156 ms after removing the only chip lost the deletion. The screen already showed zero. Closing after 1.72 seconds saved it. |
| `fastsave` | Export at 268 ms included the old domain. The owner had an empty document at the final and cold reads. |
| `external` | A CLI replacement persisted both new domains. The open view still showed the old domain across seven observations. |
| `brackets` | The editor showed a literal `[]` while the owner interpreted that argument as an empty array. |

The accepted edit now marks the view dirty immediately. Window close
without a tray and tray Quit wait for pending edits and imports. The
25-second bound allows for two consecutive controller requests. A timeout,
failure or unconfirmed write blocks that exit and never resubmits it.
Externally authorized installer and controller exits stay independent.
The GUI submits chip values as an array of strings, disables transfers
during writes and binds imports to the document the user saw. A newer
presentation refreshes a clean editor in place without clearing the active
input. A refresh response cannot replace an intervening edit.

See `routing-fix/d8/before/`, `seam/` and `routing-fix/d8/handoff.md`. The Compose
tests use an isolated clipboard input and an exit callback. The unchanged
behavior with those test adapters failed 17 of 29 tests in `red4/`.
The same 29 and eight neighboring tests passed in `green3/`. The earlier
timeout test used the animation clock. It now advances the exit caller's
clock. These tests run in `DesktopRoutingOpeningTest` with the desktop suite.

The one-domain summary showed a plural next to one. The editor uses the
localized section label with the count for that case. See
`routing-live/single-count/frames.sha256` and `merged/count-red1/` for the
original display and failed Compose assertion. All 12 initial editor tests
and 56 shared UI tests passed in `merged/count-green1/` and
`merged/count-shared/`. The catalog check retained the existing warnings
about untranslated strings.

The new package passed all 18 launcher checks in
`routing-live/latest-18.json`. The deletion persisted after a 158 ms close.
Export was unavailable at 268 ms. The file exported after the write
contained zero domains. The CLI replacement displayed both new domains,
and the literal chip survived a cold reopen. The 50,000-domain test
observed the replacement and restoration before opening the next picker.
See `routing-live/combine/readbacks.json`, the per-session `proof/run/`
files and the 102 original frame hashes in `routing-live/visual10/`.
The desktop suite in `merged/try3/` includes all the new regressions.
The private launcher used no system tray. The installed guest is still
required for actual tray, connection and reboot behavior.

### Tray exit, mixed versions and repeated Linux launches

The following private paths start at
`.runtime/linux-kvm-KCglaO2s/integration/expanded/`. They cover real Linux
launchers on an isolated X server with private storage and loopback only.
The tray sessions used a private bus, a StatusNotifier watcher and the
application's own menu. They do not replace the installed traffic runs.

In `tray-exit/verified.json`, Exit 156 ms after deleting the final domain
lost the edit in discovery9. Waiting 1,716 ms retained it. The discovery10
readback was empty after a 158 ms exit. See the routing exit regression
above. The first fixture lacked the Python D-Bus binding. The corrected
fixture uses a private copy verified against the Arch package database.

The two matched configurations in `upgrade-pair/verified.json` both
attached. The current GUI also displayed the earlier controller's state.
The legacy GUI rejected a current response and retained its previous
exit-zero stdout diagnostic. Neither direction replaced the controller.
The measurements used one executable and both verified classpaths.
Preserve the first observer errors and corrected geometry check alongside
the four terminal results.

The previous duplicate-launch path ignored both an unsuccessful show
and a typed owner conflict. In `activation/verified.json`, the lock with
no endpoint returned zero. The wrong owner also returned zero without
raising a minimized window. Both matched launches raised it. The three
`DesktopCliProcessTest` regressions failed in `activation/red1/test/`.
`DesktopGuiVisibilityControlTest` also exposed a raw OK treated as
confirmation and a bare ACCEPTED reaching invalid result construction.
The first ACCEPTED fixture built a prohibited terminal result. The final
fixture sends the actual unstructured reply. See `activation/red3/test/`
for all five failures and `activation/green1/test/` for 85 passing checks.
An owner-specific launch now uses the one captured endpoint. It validates
the frontend and request identities and accepts only a completed window
action. The launcher reports a refused activation on stderr.

Discovery11 passed the two negative and two positive launch cases.
It also showed the tray-only window on a deliberate later launch. An
immediate second launch before the owner endpoint existed still left
the window hidden. Discovery10 returned zero there. Discovery11 returned
UNAVAILABLE. The originals in `activation11/verified.json` include both
control cases, watcher identities, window observations and exit results.

The ordinary show had captured a null owner before the frontend was bound.
The response wait was shorter than the window deadline and the initial
tray hide could supersede a requested show. The unpinned path can now
wait for the first binding. Explicit or previously captured owners remain
fixed. The frontend socket allows the window to acknowledge the action
and an explicit show clears the pending startup hide. See
`readiness/red1/test/` for the three failures and
`readiness/green1/test/` for 102 passing desktop tests including the
negative owner controls. The routine regressions are in
`DesktopGuiVisibilityControlTest`, `DesktopFrontendInstanceTest` and
`DesktopTrayWindowStateTest`.

The source-based Windows test fixtures read the old attachment stream,
exit and direct detach call. The shared launcher now writes a refusal to
stderr with exit 2 and waits for routing edits before a no-tray detach.
The isolated reproduction failed 70 of 100 tests in
`activation-reader/red.log`. The two corrected test modules preserve the
legacy launcher observation and distinguish a current refusal without
replaying it. All 101 proxy lifecycle, scheduled refresh and no-tray
tests passed in `readiness/agent-green.log`. No Windows session ran.

The first affected managed check recorded 16 scheduled refresh failures.
See the original receipt and streams under
`managed-recheck/prepush3-before/277d6f91-069c-48f9-a309-680d76610ef7/`.

Discovery12 passed all seven launch checks in `activation12/verified.json`.
The second launcher started before the owner published its endpoint. It
returned zero in 1.17 seconds with the window visible. Tray startup alone
stayed hidden. A later launch showed the window. Both matching launches
raised the minimized window. A mismatched owner left it minimized with
CONFLICT on stderr and exit 1. A lock without a live endpoint produced
UNAVAILABLE on stderr and exit 2. The private suite at `readiness/try5/`
passed 1,497 tests with 136 classified skips. All three separate tests
with no runtime on PATH passed.

### Linux checks on other build hosts

Commit `4b0d385e6d1c` passed the Linux checks. The macOS package run
`51166619669` and the Windows hygiene job `158025519169` exposed test
assumptions about the host. Keep the original logs and `repair/before/`
under the private Linux campaign in
`integration/delivery/4b0d385e6d1c2f27881ca3edd8a4685eaf49b3ec/`.
The local reproductions below use Linux with selected host properties.
Only hosted CI verifies the other operating systems.

- Two `DesktopScheduledRefreshContinuityTest` cases requested a pending
  VPN mode on a simulated runtime that inherited the macOS capability
  table. The real settings validator rejected it with `UNSUPPORTED`.
  The fixture declares Linux capabilities. Both failures reproduced
  before the fix and all ten cases passed afterwards under both host
  settings. See `repair/portable/junit-mac-*.log` and `native-green/`.
- The Linux probe tests assumed procfs, netlink, a canonical temporary
  directory, POSIX permissions, user IDs, socket flags and guest path
  separators. The affected scripts still run in release hygiene. Keep
  actual Linux process, descriptor and permission checks on Linux.
  Use explicit guest paths and simulated OS facts for portable tests.
  The macOS reproduction had ten failures and errors. The Windows
  reproduction also covered imports of `pwd`, timing evidence, the
  service unit, chooser arguments, terminal XML and crash ownership.
  See `repair/posix/`, `repair/guests/` and `repair/portable/final-*.log`.
  Removing procfs and netlink on Linux still breaks ten checks.
- The staging link test could fail on the test user's UID before reaching
  the link count. It now supplies only the root UID, accepts a regular
  private file and rejects real links. Omitting the link-count guard
  passed the earlier test and fails the corrected test. See `repair/links/`.
- The Arch launcher test imported `fcntl` on Windows. Limit the live
  lock exercise to hosts with POSIX process support. The static checks
  still reject obsolete launcher activation logic on Windows. Keep
  `repair/arch-check/` with the real Linux lock run and negative controls.

### Installed Ubuntu screenshot checks (2026-12-23)

On `2ba906929ec8`, two checks stopped with a missing terminal receipt
after the screenshot reader rejected correct text. Keep both original
failures. The receipt validator still rejects them. Each received an
independent investigation before further checks on the affected view.
Evidence is private under `.runtime/linux-kvm-KCglaO2s/integration/`.

- D12 `023b8c45` reached a CLI replacement with the editor open. The
  exported rules matched the import. All seven full-page readings of the
  first domain began with `from-cli-O0000` instead of `from-cli-00000`.
  The isolated 300% crop passed on Arch but reproduced the error with
  Ubuntu's Tesseract. At 200% the first chip matched exactly in both saved
  views. The reader checks the chip and the forbidden empty count on the
  same frame. See `d12-ocr-24512/`, `d12-noble-24512/` and
  `after-checkpoint15/repair/`. The restoration control used an earlier
  attached view. Neither swapped expectation passed.
- C04 `f307cf99` read `JFulu` instead of `Zulu`. The first row title
  extended below the crop. Moving the top from y=406 to y=416 included
  the complete title while excluding the address. It read all seven
  original images and eight settled launcher images. All four stale
  views failed the title check. The import and restore still require
  the correct first row. See `after-checkpoint15b/observed.jsonl` and
  `after-checkpoint15b/replay.jsonl`.

The new cases in `scripts/test_linux_acceptance_desktop.py` run in
release hygiene. Four D12 assertions failed on the original reader.
The scale check also failed on the 300% repair. Both C04 title checks
failed with the original and D12-only readers. All 31 tests passed with
both corrections. See `after-checkpoint15/repair/red*.log` and
`after-checkpoint15b/{red,red200,green}.log`.

Fresh installed checks `92f425fe` (C04) and `2011484e` (D12) verified the
import and restoration on Ubuntu. The second check also read the entire
50,000-domain list after each replacement.

### Installed Ubuntu SSH port entry

C20 `0c9dea1b` stopped after a single Save and 15 unchanged revision
reads. The first frame showed `28723`. The preserved window showed
`2872328722` and `INVALID_ARGUMENT`. The combined Select All and typing
gesture appended the replacement. The reason selection failed is unknown.
Two authenticated observations found the original port, revision 9 and
the same nine completed operations. The failed attempt has no terminal
receipt and must never be resumed. See `c20-observe-24515/` and
`c20-close-24515/` under the same private integration directory.

C19 and C20 now remove the previous digits explicitly and check the
entire rendered field and opening revision before continuing. C20 also
captures the frame after its one Save. In `c20-gui-audit/repair/`,
Ubuntu OCR read all ten digits. The original substring check accepted
both candidate ports. The corrected check rejected both and accepted
each matching five-digit control.

Release hygiene runs `scripts/test_linux_acceptance_ssh.py`. Nine
assertions failed on the original SSH driver with either screenshot
reader. All 13 tests passed on the repair. See
`delivery/ubuntu-recheck/coord17/regression/`. Fresh C20 `dd64cc12`
verified the saved value after restart, proxy and VPN routes, relay
failure and recovery. C19 `424c90b3` verified key import and the expected
revision conflict. The original screenshots, journals, failed observers
and source copies remain separate from both passing runs.

### MCP follow deadline during the Linux CI gate (2026-12-23)

On `0af43eb44ad2`, Fast Checks run `51276442778` completed all eight
shards. Shard 7 failed one of 1,983 tests. Job `158393410515` found a
terminal file after the retained client's deadline expired in
`program-reconcile`. The log does not show whether the client accepted
the file. The coverage job correctly rejected the failed shard. A
separate macOS job never acquired a hosted runner.

The original follow failure below had no terminal file. The SDK can also
close stdin during shutdown, letting the relay finish after the client
has lost the reply. The slow peer now honors EOF during its three-second
delay. With this peer and the unchanged two-second deadline, the
unmodified test failed at line 258. The retained client recorded two
forwarded calls, one return and a closed relay.

`test_ssh_program_mcp_client` now checks the returned call and relay
closure separately. The historical client must still time out in the
second call, have no second result and report an unknown outcome. Any
terminal file is checked against the retained streams. The current
client must return both calls and close the relay. The single execution,
operation identity, actor cleanup and no-replay checks remain in force.
The paired test passed with both the EOF-aware peer and the original
peer. All 54 client and coverage tests passed. The affected selector
and Fast Checks run the program client module.

See `.runtime/linux-kvm-KCglaO2s/integration/delivery/` under the full
commit for `failed-job-158393410515/`, `failed-job-158405634940/` and
`ci-reliability/`. The latter retains the original tree, shard reports,
`cause-red.log`, `paired-green.log`, `unchanged-peer.log` and both sets of
real relay evidence. No production client, relay or deadlines changed.

### First frozen Linux run (2026-12-23)

Source `47ae6c8dbe1dd5c7a8709749dda385f119f5c646` used build
`5402b5d0-b3f9-4b40-a761-50cd6cb41f44`. Keep the original claims under
`.rag_index/linux-acceptance-sweeps/` and the matching diagnosis and
custody records in `.runtime/linux-kvm-iGzaA4Fb/`. The coordinator's
`.runtime/linux-kvm-KCglaO2s/integration/delivery/` directory has a
subdirectory for the full commit. Paths below refer to its `late/`
directory. The source copies in `unfixed/` match Git and the build.

**I13 installed proxy.** The traffic helper looked only under the
workspace. The Arch package ran `/opt/vpn-control/bin/sing-box` and used
the candidate configuration under that workspace. The probe stopped
before curl. `ArchTrafficTest` failed for I13, the I15 rollback workspace
and the Unicode O07 stream using the original parser. VPN kept its own
tunnel path. The Arch callers now select a dedicated check for the
installed executable, request and runtime digest, exact owner and child
process generations, private configuration and mixed loopback listener.
Other package checks still require the extracted executable.
Compare `arch-regressions/verified.red` and `verified.green` for the same
four cases. All 19 tests passed in
`python3 -IB scripts/test_linux_acceptance_arch.py -v`.

**O08 scheduled detach.** The shortcut command exited successfully while
the frontend stayed open. The trace cannot establish whether the window
received the request. Four earlier passes also had a stale frame before
close. The pending selection now has a separate owner status check.
The driver sends one WM_DELETE_WINDOW to the verified managed client
and still requires frontend exit, descriptor removal and owner continuity.
An uncertain send has no fallback. `ScheduledDetachTests` reproduced
`Unknown op-0044` on the original method and passed on the repair.
See `gui-regressions/paired-{red,green}.log`, `green-suite.log` and
`x11-smoke/` for both isolated X11 deliveries and rejection controls.
Release hygiene runs `python3 scripts/test_linux_acceptance_runtime.py`
and the Arch module on every ordinary pass.

**C05 and C12 source admission.** Both workers refused before guest
transport. The original error merged mismatches and Git failures across
HEAD, the worktree and the remote ref. All 56 later observations agreed.
The exact original cause remains unknown. Source checks now report the
probe and failure category without relaying command output or exception
details. Only freeze verification may repeat a read interrupted by
a timeout with no output or a recognized HTTPS transport error without
stdout. It restarts at HEAD and stops after three attempts. Partial reads,
wrong source, authentication and certificate failures, other errors and
all actions remain outside that retry path. Only current SSH tool digests
changed. Historical pins are unchanged.

The five tests selected in `source-regressions/red.selected` all failed
against the original two modules. Identical tests passed in `green.out`.
Run `python3 -m unittest -v agent_tools.tests.test_linux_acceptance_freeze`
or the affected agent suite. The seven modules in `focused.selected`
passed 85 tests, including the actual repository and transport checks.

**Shutdown observation.** Arch and Fedora closed SSH during guest
poweroff. The private operator originally rejected both retained
transports. Under `.runtime/linux-kvm-KCglaO2s/`, compare
`private-retire-v3/regression.py red` and `green` with the isolated
Python interpreter. The corrected guard distinguishes a disconnect from
a confirmation. It requires separate console, launcher, process, disk
and reservation proof. The V4 operator and its reader have offline
checks in `private-retire-v4/test_v4.py` and `test_report.py`.
Arch media remain held. Fedora shutdown and cleanup were independently
verified. No shutdown or guest operation was resubmitted.

Use a new discovery build for the affected scenarios, then another
eligible package set for both full routes. The [ledger](work-in-progress.md#first-frozen-linux-run-on-2026-12-23)
records the closed direct totals and exclusions.

### Second frozen Linux run (2026-12-23)

The [ledger](work-in-progress.md#second-frozen-linux-run-on-2026-12-23)
records every outcome for `f7b9b5d933470386cce6f49a91a7fee32205d4d0`.
Original claims live under `.rag_index/linux-acceptance-sweeps/` in
`ed4ab143-b6af-4d3f-9501-1719ecce327b/direct/`. The private delivery
directory for the commit holds `late21/originals/` and
`late21/source-regressions/f7b9.tar`. Its sibling `paired-final/`
contains the runner, matching test file hashes, both logs per selector
and results for nine tests. All nine failed on the archived implementation
and passed on the repair.

**O04 window close.** Request `00c01d70-588c-477d-bd02-43f6e30d1360`
returned zero for the Alt+F4 command. The AWT tray icon and the same
managed client were still visible after the timeout. The evidence
cannot show whether the window received the shortcut. The tray,
service and scheduled refresh drivers now send one WM_DELETE_WINDOW
to the verified managed client. They check the seat, protocol, PID
and process start time, keep the independent hide or detach assertions
and record the last observed tray state on timeout. An uncertain
delivery never sends a second event. In `ScheduledDetachTests`, the
ignored keyboard reproduced both the O04 timeout and an unsettled O03
frontend exit. Recheck O03–O06 and O08–O11 on Ubuntu.

**I14 replacement recovery.** Request `d7f3ce7b-2066-4c5d-b0d2-236bfa0ecbda`
had protected job `34c7b1f8-1b90-4f04-b2ee-101c523e1f47` in SUCCEEDED.
The first status query returned local UNAVAILABLE with
OWNER_METADATA_UNAVAILABLE. The endpoint appeared during that query.
Later read-only inspection found the recovered operation, but the
original acceptance remains unknown. The exact connection time is
unproven. Preserve the 63 original files under
`.runtime/linux-kvm-gspM6EpN/arch-i14-custody/live-inspect/original/`.

The Arch test waits up to 30 seconds for the replacement endpoint and
the original operation's status. Only the exact local missing-owner
response permits another read. Never repeat the install or download.
Keep the successful exit, job, controller and original request checks.
Pin the saved-state readback and quit to the recovered controller on
I14. I15 deliberately starts a new owner after rollback. The four
`test_arch_*` methods in `LinuxPublicInstallNegativeTests` cover delayed
publication, persistent absence, transient readiness and mismatched
or ambiguous replies. The agent test loader and release hygiene both
run these tests. The latter runs them even when a script-only change
selects no agent modules.

**Arch evidence and controller identity.** A failed recovery assertion
previously bypassed copying the public command files. A different owner
could also answer the subsequent status request. The two
`ArchDiscoveryTest` regressions reproduced missing command evidence
and acceptance of the wrong owner. The driver now copies only named
outputs from the original private directory, verifies file identity and
retains the original failure. Keep private authentication, wait-client
streams and workspace files outside the export. Recheck I13, I15,
I14, O07 and O13 on a new Arch deployment.

**Refresh diagnostics.** The O08–O11 readback matched 4,826 runtime
probes, including 4,806 inside the six timer windows. Two extra EOF
events were consistent with a TCP preflight. The 16 other relay
rejections had no recorded stage or command. Their cause remains
unproven. Eight subcases reproduced that diagnostic gap. Exceptions
now include a fixed stage and command category without payloads or
peer data. Traffic matching and failure criteria are unchanged.
See `late21/refresh-review/`. Release hygiene runs the runtime,
Arch and common Linux acceptance test modules.

**Private disposal.** During the separate engineering rechecks a
loopback port still in TIME_WAIT consumed a one-use preparation marker.
No deletion had started. The original disposition required independent
review. See `arch-disposition/observations.md` in the commit directory.
The coordinator now tests an exclusive bind before consuming an intent
and retains the in-lock bind. The archived control failed on a busy port.
Listener, TIME_WAIT and free-port controls passed after the correction.

### Linux AppIndicator registration (2026-12-23)

Ubuntu O05 on `26397fa79a65828864cd1ff9df3f7e70b63dc33e` ended without
a result receipt. Leave `db1712bf-efe4-4b6e-8242-b5ecfaf3d0ae` unknown.
The [engineering ledger](work-in-progress.md#ubuntu-native-indicator-on-2026-12-23)
identifies the guests. The original watcher logged readiness and no
callback entry or rejection. More than three minutes later a read-only
query still found the same watcher, a registered host and zero items.
The original visible frontend exported an active Ayatana item, icon
and menu on its own D-Bus connection. The cause of the missing callback
remains unknown. The driver stopped before any hide or activation.

**Availability and restoration.** The old observer treated a connected
watcher proxy as proof that it could restore a window. It also read the
AppIndicator string property `status` into a four-byte integer. See the
[upstream property types](https://github.com/AyatanaIndicators/libayatana-appindicator/blob/0.5.93/src/app-indicator.c#L1011-L1045).
A private Dorkbox session with an active item missing from the list
reported available ten times. The repaired observer checks the typed
status, icon name, menu path, registered host and item membership. Two
consistent misses permit a single announcement from the existing
connection to that watcher. An acknowledgement alone cannot authorize
hiding. An unanswered announcement cannot trigger another attempt
for the same watcher, sender and item.

**Causal checks.** In the commit's private delivery directory,
`late22/coordinator/controls.json` indexes the unfixed source, both
JUnit runs and the isolated native observations. `LinuxNotifierTest`
in the routine `:desktopApp:test` suite covers absent membership,
confirmed native and path-only entries, ambiguous senders, passive
and incomplete items, identity changes and a missing reply. The same
six methods failed with the original property reader and passed on
the fix for both proxy states. The test adapter gives the old reader
an integer-sized output to avoid repeating the unsafe native write.
A private X display and session bus with the real tray peer verified
normal registration, recovery, path-only lists, no host and no reply.
The fixture suppressed initial membership to reproduce the effect.
Only an installed O05 can establish activation, watcher withdrawal,
accessible UI and continuous client traffic on the target desktop.

**Private clone check.** A supplemental guest preflight assumed that
a new overlay changes the filesystem UUID inherited from Ubuntu.
It stopped before any procedure. The retained pair failed the original
check and passed after comparing overlay device and inode with each
deployment and its prepared media. `late22/guest2/regression.py`
and the negative controls keep distinct boot, keys, role, QEMU and
reservation checks. The production admission path was unchanged.

### Linux update completion and reboot observation (2026-12-23)

For source `02d6213220e2148e7bef82d1790aea6b70c94941` the private
`late24/coordinator/controls.json` in its delivery directory links the
original evidence, paired sources, logs and exit codes. All seven
driver checks below use identical test inputs on both sides. The
native requirements remain open until new installed runs.

**C15 product.** The second, paced download took about 24 seconds.
The owner completed it successfully. The GUI wrapped every request
in a 10.5-second timeout, so it reported `OUTCOME_UNKNOWN` over the ready
dialog. This also appears in earlier screenshots. The new
`DesktopGuiOwnerConnectionTest.longGuiDownloadKeepsItsTerminalReplyAndLeaseWithoutRedispatch`
failed on the original connection and passed after the GUI honored the
submission budget. It drives the frontend through the remote session
with a real test owner for attachment, snapshots and heartbeats, and
delays the correlated download reply using virtual time. A separate
control keeps discovery bounded and a lost reply uncertain.
Both run in `:desktopApp:test`.

**C15 driver.** Frames 0207 and 0213 show that Close dismissed the
warning while the ready dialog remained open. The later CLI dismissal
masked that failure. Three `DebUpdate` tests failed before and passed
after requiring visible early progress, an unobstructed ready dialog,
Home, one new successful cancellation on the same owner, idle state
and no installer job before the separate CLI dismissal.

**I06 driver.** After the owner reported all bytes downloaded, frame
0105 still showed progress and Cancel. The intended install click
cancelled the update. No authorization prompt followed. The operation
record confirms cancellation and no installation. The missing terminal
outcome stays unknown. The stale-frame check in `RpmReceipts` caught
the original click. It passes with consecutive matching foreground
frames and an install point outside Cancel. Recheck the shared driver
in I03, I04, I06 and I12. The two driver test modules run in the agent
suite. Image checks use the English 1280 by 800 test desktop at scale one.

**O15 observer.** The original reboot census saw a one-frame sing-box
process, two empty samples and a distinct stable process. It lacked
the first command line. The cause is unresolved and the original
failure stands. Post-login traffic was unverified. Startup can run
`version` and `check` before `run`. The observer now distinguishes
ordered, positively identified preflight children of the surviving
owner and frontend. It binds a check to the same configuration path.
Unclassified, repeated or overlapping processes still count against
the login. Three `OwnerChecks` tests exercise preflight recognition and
rejection in `scripts/test_linux_acceptance_owner.py` under release
hygiene. The old observer failed the paired suite and the revised one
passed. Use an actual reboot and routed traffic to verify recovery.

### Linux update dialog before the first reply (2026-12-23)

I03 on `86f2916fac97e8bec1a269e39a375c329a94ac3d` showed a blank
current version in frame 0123. The dialog opens immediately while
the first update check is in flight. The initial owner snapshot
carried an empty version. The settings menu supplied a fallback,
but the dialog used the empty value from the frontend projection.
The installation and VPN recovery succeeded.

`DesktopFrontendClientTest.pendingUpdateDialogUsesInstalledVersionUntilOwnerReportsOne`
projects the initial service snapshot and a subsequent version from
the owner. It failed with an empty string on the original frontend
and passed with the installed display version as the fallback. The
test runs in `:desktopApp:test`. The original frames, beforeimages,
matching test source, XML and logs are indexed by the private
`late26/coordinator/controls.json` under that delivery. Check the
first visible version against the installed base during fresh I03 runs.

### Fourth frozen Linux run (2026-12-24)

The direct run on `0bbfd104feb5125c51726f91294272eb50a6a11f` used
build `94c6131e-077c-436e-a878-67877f0a5e9e`. Keep each original
case under `.rag_index/linux-acceptance-sweeps/<build>/direct/`.
The private controls below are relative to
`.runtime/linux-kvm-KCglaO2s/integration/delivery/<source>/`.
The four test modules run in the routine agent suite.

- O17 `772f3754-21b2-4a22-b8f9-0ab6de6fc630` is unknown. The window
  manager shortcut returned zero. After 20 seconds the same frontend
  still owned the active window. The evidence does not explain why the
  shortcut had no effect. The RPM driver's
  `ScheduledClose.test_ignored_keyboard_still_closes_one_managed_frontend`
  reproduced the timeout and passed with one targeted close request.
  Six more tests cover a changed receiver or focus, a crash, a surviving
  descriptor, a timeout and an uncertain send. See
  `late29/coordinator/controls.json`. Verify a real scheduled refresh and
  proxy traffic with the original owner after the frontend exits.
- D12 `b2a708ee-1831-4f9f-9ce5-7c8b525fbb03` passed the document checks,
  but `run/001-home.png` showed boxes for 東京. The minimal Ubuntu seat
  lacked CJK fonts. `BoundRequests.test_ubuntu_seat_covers_both_d12_location_glyphs`
  failed on the original recipe, passed with the font package and checks
  for both characters, and rejects either missing glyph. See
  `late29/coordinator/font-controls.json`. Repeat I01 and D12 together.
- C19 `13ce39d7-3db3-4e69-9747-f00350d4a975` is unknown. The Git
  `origin/dev` probe exited 128 before the guest runner started. A later
  read returned the expected commit. The original redacted diagnostic
  cannot establish the cause. Two `FrozenLinuxTests` regressions failed
  on the original reader and passed on the repair. They check fixed
  diagnostic categories and simulate empty HTTPS interruptions.
  Only recognized transport interruptions can restart the complete
  read from HEAD, up to three attempts in freeze verification. Refuse
  partial output, unexpected refs, authentication errors and ambiguous
  diagnostics. Keep all submissions single use. See
  `lateC19/coordinator/controls.json`. Recheck C19 on a new deployment.
- C15 `be2a6351-6729-4284-b381-cb5091f5a3c9` tested the fixture with a
  separate Java process. Its CLI records contain no `updates transport-probe`
  call. `DebUpdate.test_c15_probes_installed_owner_once_before_check`
  failed on that driver and passed with the installed probe. Negative
  controls reject reused IDs, missing or wrong fixture events, mismatched
  peer or asset and changes to revision, status, operation history or jobs.
  See `late29/probe/controls.json`. Verify the single request on the
  new Ubuntu engineering, direct and MCP runs.

### Ubuntu C15 served manifest (2026-12-24)

On `b62c6bc1364010d36e5b7af65781c17959364d68`, engineering build
`6d7ebf58-0075-4a94-8c65-dbe699c12c82` stopped C15 before the
installed probe. The guest reported `Transport fixture changed`.
Collection was incomplete. Keep `faa6a93a-cc2a-42d3-96d3-10a7ccff3d5e`
unknown and never replay it. The original evidence, source archive and
controls are indexed by `late34/before.sha256` and
`late34/coordinator/controls.json` under the private delivery for this SHA.

The staged receipt lists all three Linux package formats. The fixture
serves only the selected DEB. Its 557-byte manifest matched the guest
trust record, but the driver compared it with the full receipt.
The routine `DebUpdate.test_c15_probes_installed_owner_once_before_check`
now uses the real package selection and reproduced the mismatch.
`test_c15_rejects_expanded_or_changed_transport_manifest_before_probe`
also caught the old driver's acceptance of the full list. Both passed
with the driver deriving the exact served bytes from the pinned receipt.
The tests reject a changed URL, digest or response length and check the
original receipt stays intact. Require a fresh, correlated installed CLI
probe and server event in engineering, direct and MCP C15.

### Ubuntu C19 picker focus (2026-12-24)

On `5100f5782255219bedf6d32660e0c774ccb86012`, direct build
`11bcc8ab-13fd-4274-a0eb-11e6eeef66f1` stopped before entering the
first SSH key path. The first focus query returned exit 1, empty stdout
and the two-line xdotool diagnostic for a missing `_NET_ACTIVE_WINDOW`.
The driver aborted its 60-sample wait. Two later passive samples showed
the active chooser owned by the original frontend. Keep operation
`441149eb-6e5d-47c8-abfc-2fc173477dff` unknown. The original archive
and driver are indexed by `late35/C19/before.sha256` in the private
delivery directory for this commit.

The picker wait now treats only that exact response as a missing sample
while the frontend lives. It checks the owner, dialog type and stable
window again before sending input. The final SSH focus check stays
strict. No click or import is repeated. Three `DesktopContract` tests
in `scripts/test_linux_acceptance_desktop.py` failed on the preserved
driver and passed on the fix. They cover loss of focus at either read,
timeout, frontend exit, foreign windows and unrelated display errors.
Release hygiene runs the suite. See `late35/C19/coordinator/controls.json`
for the RED and GREEN logs. Real picker behavior still requires C04, C09,
C19 and D12 on fresh engineering, direct and MCP guests.

The same direct build held S02 after both installed checks passed. The
final remote source query returned an unclassified HTTPS error. All 64
subsequent independent reads matched the expected commit. They cannot
establish what happened during the original request. Keep
`386f8ce5-0b7d-4aca-a541-75b66a566386` unknown. Preserve the existing
refusal and non-replay checks in `test_linux_acceptance_freeze.py` and
`test_linux_acceptance_sweep.py`. See `late35/diagnostics/S02.md`.

### Ubuntu C04 subscription location deletion (2026-12-24)

On `14b47596f11a87462f2577a34e82bbe46d25d708`, engineering operation
`40c08122-ec0a-4114-b222-a15c0e153c80` preserved the subscription rows
and revision. Frame `015-gui-read-only.png` showed a generic failure
with the raw `READ_ONLY_SOURCE` code. The driver explicitly looked for
that code, so the check passed. The desktop had discarded the action
that triggered the refusal. The dialog now uses the existing translated
guidance for a refused location deletion. The CLI keeps its wire code.

`DesktopControlFeedbackTest.deletingSubscriptionLocationShowsLocalizedReadOnlyGuidance`
clicks Delete in a Russian desktop session. It failed on the original
dialog and passed on the repair, including the unchanged rows and
revision. The full `:desktopApp:test` suite includes it. See
`late37/C04/before.sha256` and `late37/C04/coordinator/controls.json`
in the private delivery directory for the source, frame and paired runs.
Require fresh installed C04 observations in engineering, direct and MCP.
Check the English explanation and the instruction to switch to Saved
Locations, the CLI refusal and unchanged data after each action.

### Linux C04 location errors (2026-12-24)

Two isolated desktops on `07dc14d269907dfe916ac062b5a75643356a0fe1`
showed four misleading refusals. Save on a subscription row and Import
while viewing a subscription showed a generic read-only code. Export
with no locations showed a lookup error. Adding an existing location
reported a malformed configuration. The stored list stayed intact.
In the private delivery directory, `late39/C04/source-before.tar` and
`late39/C04/coordinator/original.sha256` preserve the source and frames.

The desktop uses the operation and code to select existing translations.
The shared duplicate check also returns the matching index. Only a
one-based row number goes into the new feedback. The CLI retains
`INVALID_ARGUMENT` for a duplicate. Malformed input keeps its own error.

Under `coordinator/pair`, five cases in `DesktopControlFeedbackTest`
failed on the original behavior. Four covered the visible messages and
one covered the duplicate reason through the owner and an attached
client. Eight controls passed, including malformed input. All 13 passed
with the fix. `LocationMutationLogicTest` checks the index for both
forms of the same location.

Whole-screen OCR missed the empty export dialog and mixed list text
into the two-line edit message. The two failed reads remain under
`coordinator/preflight`. Both subtests in
`test_location_errors_read_the_dialog_without_the_underlying_list`
failed with the old selectors. Reading the message regions and keeping
wrapped lines together passed all 35 driver tests. Ubuntu OCR rejected
all four original frames and accepted all eight repaired samples.

Repeat C04 on installed packages in engineering, direct and MCP runs.
Check both Import dialogs, each translated message, CLI codes, the
unchanged revision and rows, absence of an empty export file and the
restored saved list.

## Connected Windows update handoff diagnostics (2026-12-19)

Arch discovery `24f0c287` on `3aac60ff` stopped before the replacement
controller check. Child 26 returned a nonterminal OUTCOME_UNKNOWN with
a job ID and handoffReady=false after the prompt closed. The driver
recognized this response only in the disconnected success case. It
reported a generic failure for both connected variants.

The original job remains UNKNOWN. Preserve `reconnect-evidence-24f0c287`
with its host and case copies, source archive and checksums. The isolated
`CancelledGrantUpdateTests` failed for reconnect and explicit off before
the diagnostic change. Both now identify the unconfirmed handoff and
retain the original owner and upstream. Mismatched responses still take
the generic path. Offline checks with the archived download and install
replies reproduced both classifications. Neither classification proves
an installation outcome. Fresh installed-package checks remain open.

An independent, closed two-sample observation on the same guest found
a valid commit and protected sequence 2 FAILED with RUNTIME_FAILED.
The protected failure file was created 4.4591 ms after the commit's
last write. No worker result or matching MSI event was observed.
This is evidence of failure before WAITING_FOR_EXIT. There is no live
Win32 error number. Preserve `2075-handoff-snapshot` and the original
unknown client outcome.

The owner renames the commit while its DELETE handle is still open.
The coordinator can see the new name and fail to open it with sharing
error 32. In `scripts/test_windows_install_admission_diagnostic.py`,
`WindowsWorkerReadyPublicationTest` reproduced that failure at the first
open using the original coordinator. The authorized poll now pauses
once and strictly reopens the same path. A persistent conflict, loss
of the file, denied access or failed inspection still fails closed.
All 11 diagnostic tests passed after the change. The native admission
fixture also holds a real DELETE handle until the pause. Its Windows
execution and a fresh connected update remain required.

## Windows update handoff while disconnected (2026-12-18)

On Arch, discovery operation `bb6d8ae3` on `f31d51c2` returned exit 2,
`OUTCOME_UNKNOWN` and `handoffReady=false` for the original job. The
ordinary owner parked. Preserve the source, host and case archives under
`admission-updater-prep/success-off-unknown` and the separately closed
`success-off-snapshot` observation. Never replay the job.

The worker published its matching ready record about seven seconds after
startup. Eight 30-second pending events preceded the client reply. Both
later samples found the request and worker-ready record, no commit, no
protected status or worker result, and no running install helper. The
sampled launcher, helper, application JAR and configurations matched the
base package. These observations do not establish the cause of helper exit,
a complete installed-tree verdict or a terminal product outcome.

A separate read race occurs after commit. In
`DesktopWindowsInstallJobBackendTest`, the real receipt writer replaces
AUTHORIZED with WAITING_FOR_EXIT between opening the old status and its
first inspection. The fake native backend models the resulting zero link
count. On the original code, two tests failed with a rejected receipt and
a missing second open. The reader now closes that handle unread and opens
the same status once more under the pinned job directory. Every check
still applies to the replacement. An unlinked, hard-linked or untrusted
replacement fails without another commit. All 15 backend tests passed
in the isolated checkout. The original native observation did not show
a commit, so it cannot establish this later race.

An earlier race can prevent creation of the protected job. The worker
publishes `worker-ready.json` by renaming a file while it holds DELETE
access. Windows can expose the new name before the handle closes. A
read that excludes delete sharing can then fail with Win32 error 32.
The original helper aborted at the first such open. The fix lets the
existing bootstrap loop recheck the same leaf under its original
deadline, cancellation and child-exit checks. It leaves strict reads,
content and ACL checks, commit and result reads unchanged.

The routine `WindowsWorkerReadyPublicationTest` in
`scripts/test_windows_install_admission_diagnostic.py` injects the
sharing error at the native boundary and exercises the coordinator
wait and ready parser. It failed on the archived source and passed with
the fix, including negative controls. The Windows coordinator admission
fixture also holds a real DELETE handle while the reader opens the
published record. Live evidence contains no native error number.
The sharing race fits the observation but its occurrence is unproven.

The ordinary test driver previously parked on a generic failure with
the original client reply retained. The new
`CancelledGrantUpdateTests` regression exercises `run_update` with
a nonterminal, owner-correlated unknown response to a synchronous
disconnected install. The original and candidate also ran offline
with the archived download and install replies. The original gave
the generic reason. The fix identifies the missing handoff confirmation
and retains the same refusal, resources and no-replay boundary.
Malformed or unrelated responses still take the generic path.
Keep the evidence under `receipt-probe`, `ready-probe` and
`handoff-probe`. A fresh native operation on rebuilt packages
is required.

## Windows participating copy and an existing installer gate (2026-12-18)

Arch operation `44b98975-bcfe-41fd-b409-6277546bfc14` parked at event 203.
The protected diagnostic recorded version 1, stage `EXCLUSIVE_ADMISSION` and
kind `OTHER`. The driver required `INVENTORY` and parked before closing its
copy. Preserve the original unknown outcome and the sealed host, case and
source archives in `worker-updater-prep/copy-lock-refusal`.

`DesktopWindowsInstallAdmission.enter` takes a shared lock on an existing
gate. That can block the coordinator before inventory. The diagnostic
establishes the stage but does not identify the lock holder by itself.
The driver also requires the bound live copy, failed runtime receipt, original
installation and successful recovery. The routine
`UpdateVariantWorldTests.test_the_copy_lock_terminal_needs_its_diagnostic_and_the_copy_still_running`
parked at the same assertion on archived `15329166fc32` and passed on the fix.
It exercises both refusal stages through cleanup and rejects missing, malformed,
readiness and API failure diagnostics. A new Arch run on `f31d51c2` observed the same early refusal at
event 212. It verified next-owner recovery, 209 base files and cleanup.

## Windows desktop discovery on Arch (2026-12-18)

Under private `listener-successor/desktop-discovery`, keep the host and
controller archives for `5145418b` and the source, XML and logs under
`7ce8763e…` for `e1f2dbcf`. The first upload lost listener identity after
159,907,840 acknowledged bytes. No guest task launched. Repeated listener
sampling did not reproduce the loss. The existing listener and push
failure controls and desktop host tests passed (29 tests). Preserve the
failure alongside the earlier MSI transport case.

The second run failed in `DesktopWindowsDeniedInputCleanupTest` while
checking journal permissions. JNA 5.13.0 resolved an account name before
converting a borrowed SID. The stack proves invalid SID conversion.
It cannot establish when the buffer became invalid. Keep the token
information structure reachable through conversion and omit name
resolution in installation, helper, export and control-transfer paths.

`WindowsTokenSidTest` runs the JNA utility with simulated Win32 calls.
Invalidating the inline SID during name lookup reproduced error 1337
through the unmodified `JnaWindowsVpnHelperNative.currentSid` on
`a2e5ae6d`. The same test passed with direct conversion, rejected
malformed IDs and denied token reads, and checked handle closure on
all three paths. See `sid-admission/native-red.log`, `native-green.log`
and the corresponding XML archives. This models the failure without
depending on garbage collection timing. Native confirmation remains open.

## Windows consent review before the dialog appears (2026-12-18)

Arch denial `3368131d-29f2-4c06-8b7b-3286679506f9` retained a lit,
dimmed desktop and busy cursor. The second census reported a two-second
consent process. The first screenshot preceded that census. The dialog's
actual appearance time remains unknown. Keep the private originals in
`listener-successor/early-frame` and `early-terminal`. The missing input
acknowledgement prevents a timeout from counting as a denial.

The original review retained the first nonblack frame immediately.
The direct and MCP review paths now allow a new consent process five
seconds to draw on an already lit display before retaining a fresh frame
for manual inspection. This wait fits inside the existing admission
budget and applies only to reviews without navigation. The second census
still checks the process identity and age. No additional input is sent.

The routine `test_windows_uac_review_draw.py` runs the original
`b055cfc3` review function and the fix against a simulated redraw.
The positive check failed on the original and passed on the fix, also
with the private frame substituted for the initial synthetic desktop.
The suite checks black redraws, changed or expired consent, an exhausted
budget and an older prompt. Real drawing time, focus, account identity,
denial acknowledgement and closure still require fresh native evidence.

## Windows updater listener capacity (2026-12-17)

Arch copy-lock operation `9f730cb1-1051-4875-9712-54fa3b837c43` reached
event 267, next-owner recovery, after the protected `FAILED` result
with code `RUNTIME_FAILED`. The original owner then parked in
`update_receipts.py` at lines 565, 534 and 511. Keep the original
`lock-successor/receipt-analysis` archives, checksums and test logs.
The native failure identifies the shape check. The row count and buffer
length were not recorded, so the exact Windows values remain unknown.

The previous reader passed the entire returned capacity to a parser
that requires exactly the declared rows. With one declared row and
spare capacity, `test_windows_listener_capacity.py` failed on the
archived `ba9e7dab` source and passed on the bounded reader. The routine
test runs the original functions as well. It rejects incomplete rows,
invalid sizes, excessive counts, missing owners and duplicate listeners.
Both direct and MCP execution use the same pinned guest reader.
The portable peer cannot establish actual listener ownership, platform
layout or cleanup. Require a fresh direct case and preserve the original
unknown outcome without resubmitting it.

## Windows collector pin traversal (2026-12-17)

On `9b6a8ecf` the original authorization census for
`d5d625ec-251b-48df-b2af-e50020f4f6e9` saw both installer helpers.
The collector acknowledged the request but never published a terminal.
The historical SYSTEM notice returned `ProcessAbsent` with closing guards
intact. The missing process and cause remain unknown. Under
`consent-successor` retain `lock-analysis/{before,case,host}.tar`,
`diagnostic-owner/one-read` and the `authorization-analysis` logs.

Earlier workers took about 106 seconds to start. Authorization started
about 75 seconds into a 180-second helper window. The actual authorization
worker birth time is unknown. Each PowerShell context check rescanned
every pin for every file. The routine test
`test_windows_collector_pin_traversal.py` failed on the archived
`757b2ea4` traversal with 2,304 path reads for 48 files against a limit
of 144. Counting exact paths once per pass reduced this to 48. It still
rejects case changes, directory substitutions, missing and duplicate
pins, tree changes and native validation failure. The local synthetic
test isolates traversal cost. A fresh native copy-lock run is required.

## Windows consent before cancellation (2026-12-17)

On `47aa4c9c` the cancellation event preceded the review refusal
`instance_uac_consent_absent`. No input was sent. Public cancellation
and a final uninstalled status led to a request for the installer actors.
The armed watcher saw neither helper in 12,688 polls over 900 seconds.
The reason for the absent prompt remains unknown. Keep the original
`post-cancel-ad25/cancel-review-failure` archives and the parked guest.

The old harness treated acceptance of an asynchronous request as
sufficient to cancel. It could cancel before observing a prompt.
`test_cancel_waits_for_one_fresh_stable_consent_prompt` fails against
the preserved `ce63d30f` case with zero consent observations at cancel.
The corrected case waits for two stable observations of a new consent
process and loss of ordinary input desktop access in the active session.
The same test passes. The controls reject missing, stale, ambiguous or
changing consent and session drift. Native approval still requires the
independent secure desktop review and the original operator checks.
Require a fresh complete run with both actors, protected cancellation,
unchanged installed tree and verified cleanup.

## Testing the fixed updater on the older side of a pair (2026-12-17)

The cancellation defect runs in the installed updater. An older canonical
package would keep running the unfixed code. On `ad25d71a`, the original
Windows scenario driver rejected a valid same-source test baseline with
`windows_scenario_package_kind`. The positive case in
`test_windows_paired_base` failed against that preserved driver. It now
passes with both a three-member pair and the five-member fault fixture.
The other tests reject mixed sources, altered locations, incorrect
versions, other scenarios and mismatched receipts. The original canonical
reset still works. The native rerun needs a newly verified pair, installation
readback and the complete installer cancellation audit.

## Windows cancellation during installer authorization (2026-12-17)

On `c6e0cfa0`, discovery `8b6cd6a4` accepted cancellation while the
installer prompt was open. The public wait for the same operation returned
nonterminal TIMEOUT after 420 seconds. The original actor watch observed
both processes live and then absent after about 180 seconds. The archive
lacks the final protected receipt. Keep the parked owner and UNKNOWN
outcome. The observations cannot establish the final installer phase.

Private evidence in `accept-c6e0cfa0/requalify/cancellation-failure`
includes the original host and operator archives and source at `60aff236`.
The following regressions run in the routine desktop test suite.

- `DesktopControlInstallSessionTest` suspends authorization, accepts
  cancellation and then releases the worker. The original handoff stopped
  the runtime, committed and requested exit. In the inverse ordering it
  still accepted cancellation during shutdown. The fixed session reserves
  the initial handoff under the same lock as cancellation. Cancellation
  that wins closes the verified worker without shutdown. A later request
  receives CONFLICT. A separate test reproduced a FAILED worker receipt
  confirming cancellation. Only a CANCELLED receipt now confirms it.
  All three failed on the original and passed after the fix.
- `DesktopWindowsInstallSettlementTest` reproduced three failures when
  terminal settlement required proof of a successful MSI install. All
  four tests now pass. The original owner verifies the exact protected
  FAILED or CANCELLED receipt and closes matching handles. Staged files
  stay in place. Replacement-owner cleanup still requires its own proof.

The fixed package still requires a fresh native cancellation run with
both actor exits, protected cancellation and unchanged baseline verified.

## Arch MSI transfer and listener observation (2026-12-17)

The 2.3.10 first install on `c6e0cfa0`, operation `5edd6321`, ended at
publish with `guest_file_push_lost` and `instance_socket_identity`. The
guest acknowledged 120,750,080 bytes. Chunk 3685 had no recorded reply.
The file handle closed and no installer task started. Do not resend the
chunk. The receipt cannot identify which of QMP, TPM or QGA failed the
guard, whether a listener was missing or duplicated, or whether the guest
received the write. The original and beforeimages are in the private
`mount-accounting/accept-c6e0cfa0/target-failure` directory.

The routine Linux `test_windows_vm_instance.ListeningSocketTests` exercises
real Unix sockets and procfs. A socket that starts listening just after the
first census reproduced the refusal on the preserved observer for all three
paths. The shared direct and MCP observer now opens a second census only
for an empty match and checks the original pathname identity. Permanent
absence, replacement, duplicate listeners, excessive census size and foreign
ownership still fail. The test covers a transient absence. Its occurrence
in the native transfer remains unconfirmed. A new independent first install
must verify the complete transfer and installed tree.

## Arch pressure refusal and hosted timing (2026-12-17)

On `7aa7077d`, RAM pressure blocked admission after storage reservation.
The original failure and journal explicitly record no submission. Stock
settlement refused the unbound writer with `fixture_storage_writer_unresolved`.
Preserve that generic refusal. The coordinator-only
`windows_vm_pressure_retirement` binds the archived review and packet to
this one deployment and checks both original ledgers under lock. An intent
without closure is unknown. Never retry it. The temporary-home suite
`test_windows_vm_pressure_retirement` passed 14 cases including changed
authority, caller-selected reviews, ambiguous publication and lost replies.
The original and review regressions are under `fresh-2310/pressure-draft`.

On `480e9566`, Fast Checks run `49905430999` failed both
`HostedDurationTests` and dependent coverage. Local reproduction estimated
16.01 minutes in all eight groups. The table lacked 192 current modules.
Summing finished events in all eight public artifacts restored both tests
without changing selection, fallback weights or the 16-minute bound.
The beforeimage, RED, public events and GREEN are under
`fresh-e481/storage-04980142/shard-fix` in the private recovery workspace.

## Unresolved canonical enrollment and native limits

### Windows protected-storage collector shutdown (2026-12-16)

Direct run `04980142-6b99-4fd9-8e06-184996546261` on `e48131e3` ended
UNKNOWN with host exit 3 and `guest_program_deadline:collector-terminal-actors`.
The ordinary worker reached event 93, including both storage settlement events
and owner termination. The installer process census was empty. The original
host and controller archives and unfixed source are retained on Arch under
`fresh-e481/storage-04980142`. Preserve the original guest and its claims.

The worker could exit after reading SYSTEM's publication while SYSTEM still
required both original ordinary processes to be live for its closing checks.
The exact failing check inside this guest remains unconfirmed.
`test_windows_protected_storage_hold.py` delayed those checks on the original
driver and reproduced six `system-original-ordinary-task-not-live-standard`
errors. All four tests passed with the final hold, including controls for a
changed request, identity and result. The original protected-storage case
still requires a fresh eligible Windows guest and complete collection.

### Windows CLI transfer between owners (2026-12-16)

On the Arch Windows guest, the 2.3.9 discovery run
`c77766a5-e45b-4b33-80b1-bcfb5003f076` stopped at
`independent-transfer-visible-order` after importing a location. The
list responses in child streams 0393 and 0398 agreed on name and index.
Each desktop owner salts location IDs independently. Comparing those IDs
across workspaces caused a false failure. The original task closed both
owners and collected the failed receipt. Keep that result as a failure.

The routine `test_windows_cli_case_rules.py` regression uses the two recorded
rows and the preserved `transfer.before.source` from `5f577957`. The original
comparison fails on those rows. Both human and JSON imports pass with ID
validation per owner and comparison of the remaining fields in order.
Controls reject invalid IDs, missing or reordered rows, changed names,
changed indices and different configuration. The private evidence is under
`mount-accounting/cfg-c77766a5-e45b-4b33-80b1-bcfb5003f076/` in the December
16 recovery directory. Final acceptance still requires the complete native
scenario including the subsequent diagnostics and large transfers.

### Detached Windows fixture volumes (2026-12-16)

After a host reboot, three pending Windows claims on two detached filesystems
charged 210 GiB plus firmware to the local home volume. The nearest existing
ancestor belonged to the parent filesystem. The original capacity check refused
a local clone. The beforeimage from `13f7d9df` in
`agent_tools/tests/fixtures/storage_detached/` reproduces that refusal.
The same test in `scripts/test_native_fixture_storage.py` passes on the fix
and runs in release hygiene. It covers a changed device number, a replacement
volume, a missing UUID, remounting elsewhere and refused writer transitions.
A private mount namespace also passed a real bind, detach and remount cycle.
The historical volumes stayed offline.

New claims record a mount root and UUID on identifiable Linux block devices.
A detached claim keeps its full budget on the original filesystem. A volume
without a verifiable identity cannot claim the discount. Older tools reject
the added plan field. Use compatible tools for subsequent ledger operations.
Keep unbound legacy claims conservative. Only backfill a binding under the
ledger lock after matching the original deployment ID, complete claim, disk
paths and contemporaneous mount and filesystem receipts. Preserve the
beforeimage and writer state, including unsubmitted attempts. No accounting
change closes a guest operation or authorizes a restart. Private evidence
is under `resume-20261216-0952/mount-accounting/`.

### Linux tmpfs and detached volumes (2026-12-27)

A Linux bootstrap on tmpfs with 27 GiB free required 18 GiB plus 2 GiB of
headroom. The preflight charged three detached Windows block volumes to
tmpfs because tmpfs has no block UUID. The original source at `64568b21`
reproduced the capacity refusal on the same path and unchanged ledger.
The fixed preflight admitted the Linux request and still refused Windows.
The held attempt ended before any VM or reservation. Keep its identity
closed and use a new deployment for the complete guest exercise.

For Linux only, an open directory's mount ID, device number and kernel
filesystem type can prove that tmpfs differs from a UUID-bound block
volume. Every disk on the detached volume must be absent. Unknown or
ambiguous mounts and disk access errors keep the full charge. Same-volume
claims, headroom and the refusal to start inside a detached mount remain.
This does not settle any claim. The three storage regressions in
`scripts/test_native_fixture_storage.py` run in release hygiene. Two failed
on the preserved source and all three passed on the fix, including negative
cases. The original denial, read-only recheck and test logs are under
`.runtime/tui-240/storage6/` and `.runtime/tui-240/boot04c/`.

### Private Windows fixture preparation and storage

Run the three routine Fast Checks modules with
`python3 -m unittest agent_tools.tests.test_native_artifact_inventory agent_tools.tests.test_windows_private_start_storage agent_tools.tests.test_native_pool_service`.
Original evidence paths below are relative to the private `native-resume-20261214/`
directory. The tests use retained producer code and owned temporary files.

- **Read timestamps.** The artifact mirror compared access timestamps after
  hashing its source. The earlier MSI extraction also compared the full stat
  result. The retained mirror rejected its original 433 files and 52 directories
  after reads. Excluding only access time passed the same read-only check.
  `test_native_artifact_inventory` retains the content hash and all nine
  generation fields, including inode, modification and change times. See
  `artifact-prep/candidate-b000c477399c/atime-regression/`. No copy was repeated.
- **Disk reservation.** The first launcher submitted a VM before reserving
  storage. Its original start remains unique. `test_windows_private_start_storage`
  found no durable claim at the original launcher's first call. The corrected
  operator reserves before that call and binds the writer only after positive
  boot and process checks. Real temporary ledgers and owned child descriptors
  cover conflicts, capacity, uncertain outcomes and repeat attempts. See
  `fixture2-storage-preclaim-regression/`. This test cannot explain the separate
  post-boot resource refusal or establish a successful second VM boot.
- **Session lifetime.** During session shutdown the tunnel disappeared and
  the kernel reported storage I/O errors. The exact tunnel exit cause remains
  unconfirmed. The old owner accepted the caller's control group. The replacement
  requires its exact system service. `test_native_pool_service` runs both owner
  guards, checks tunnel membership at launch and during monitoring, and refuses
  a missing or moved owner, client or tunnel independently. See `pool-fault-1211/`
  and `pi-nbd-pool-f83baa49/current-readiness-prep/`. The separate pool passed
  actual service and remote ownership checks. No old pool recovery is implied.

### Secure recovery rejects the original clone context before dispatch

Native resolution from `5bf94c2f` raised `secure_recovery_mode` locally because
the authenticated original context included an image identity. The original
caller and resolution identity are retained; no resolution or credential
operation reached the host. Recovery now preserves and validates the original
optional image or restricted-network context, never allowing both together.
The two exact generator oracles fail on the preserved source and pass by
executing the fixed complete generated callers up to a controlled native-entry
boundary. Invalid image, network and extra fields still refuse. These controls
run in `test_windows_secure_recovery`; native continuation remains mandatory.

### Secure operation refuses during the host resource preflight

The original `71bdb32b` secure operation returned a complete UNKNOWN reply in
phase `resources` with `ValueError` and no effect check token. Its complete
producer places that phase before the principal change, guest qualification,
secure intent and password read. Existing secure recovery accepted only the
later known setup-admission refusal, so it could not resolve this case.

`test_windows_secure_recovery` now runs the same two positive coordinator and
remote-resolution oracles against the preserved original recovery (one error,
one failure) and the fix. Fixed negative controls retain other-phase/class/check
refusals and every secure/qualification effect record and changed-actor refusal.
The current routine suite includes both counterfactuals. Original records and
local RED/GREEN are in private `secure-resource-recovery-71bdb32b/`; the native
continuation remains required, and the original resource observer cause remains
unconfirmed.

### Historical remote producer assertion after shared wait extraction

Fast Checks for `ce472d5942ad` failed only the historical source assertion in
`test_windows_vm_deploy_release`; the aggregate coverage failure followed the
failed shard. The original assertion also fails locally on those exact bytes.
The test now verifies the complete reviewed remote producer, removes only its
single new wait-helper embedding, and requires the original producer hash.
The 18-test release module passes, including negative controls for other byte
changes and helper substitution. The original enrollment hashes are unchanged.
Raw CI evidence and local RED/GREEN remain in the private
`nbd-ci-ce472d5942ad/` and `nbd-release-pin-regression/` directories. Routine
agent checks run the module; exact-SHA CI remains required for delivery.

### Native Windows inline PowerShell output (2026-12-14)

Original full desktop run `5ba29c42-c5f5-4145-96e0-1ff6c5737dff` retained nine
missing-marker failures in four test classes, with PowerShell exit zero and
empty output. The unmodified scripts and six resource beforeimages are retained
beside the original XML in the private `native-desktop-failures-baed/` evidence
directory. No product failure is inferred from scripts that did not reach their
required markers.

Diagnostic `ea0f9a5a-cd14-4dd3-8c8b-57b814401fd0` reproduced the empty output
outside Gradle with both LF and CRLF, while its short command passed. Diagnostic
`eaeab5d8-68c4-4f4c-91f0-6bd66aadbd3d` then ran the unchanged receipt script:
inline and encoded forms remained RED, while both file forms produced
`FIXED_RECEIPT_WAIT_OK`. The plain multiline control passed and the single-line
GZIP control remained RED. Exact images, ordinary token, JDK, script bytes,
EOF, child closure and task deletion were checked; the internal Windows cause
remains unresolved. Both diagnostic operations are terminal and collected.

`WindowsPowerShellTestScript` stages the original script in an owned UTF-8 file
and transports only its path. The original five call sites keep their existing
wait, output and marker assertions. Five routine portable tests cover byte and
argument fidelity, long scripts, single use, terminal cleanup and preservation
for live or unknown children. They pass in the standalone Kotlin/JUnit check.
The required native GREEN is the full fixed desktop suite followed by its MCP
twin; those checks remain open. See the current WIP for the remaining plan.

### Active-TUN case fixture TLS ownership (2026-12-14)

The first uncommitted loopback-fixture prototype for the new active-TUN Find
Best row closed the HTTP streams but retained the wrapped server TLS socket.
The exact beforeimage (`f904e8bfd8b830aa4b84c3e530e8d7c847541a06d3b103776825736a96ba7a61`)
and provenance are under
`agent_tools/tests/fixtures/windows_active_tun_network/`. It was authored during
this recovery on a ca3357-based private clone; it is not a recovered historical
producer or Windows native observation.

`test_windows_active_tun_network.TlsCausalTests` runs one identical positive
oracle against the preserved source and current fixture using real owned
loopback/TLS sockets. Keeping the actual wrapped socket reachable exposes one
expected RED assertion on the prototype; explicit close passes. The oracle
closes only those owned sockets after observation. Normal fixture controls also
cover loopback-only binds, distinct caught/direct tokens, refused foreign
destinations, exact listener closure and anonymous TLS-input descriptor cleanup.
Native DIRECT/MCP proof of the added product row remains required independently.

### Arch recovery of full pre-push 0159 (2026-12-13)

The surviving original `015905f3-4b14-447c-941a-870465d4f51a` completed all
27 commands with 22 passes and failures at ordinals 1, 6, 7, 9 and 11. All
27 receipt hashes and 54 stream size/hash pairs were authenticated against its
retained result. Both terminal owners closed with exit 1. The captured ledger
and the retained worktree ledger are byte-identical at SHA-256
`f342e145b18f350fa596c1607477abf632b943d2e69eac376421f059b65e4d5c`.
See the [current recovery checkpoint](work-in-progress.md#current-arch-recovery-checkpoint-2026-12-13)
for the surviving evidence root and exact failed-first selection.

| Failure family | Applied repair and current evidence |
| --- | --- |
| Isolated MCP namespace omits the epoch-action assignment | Compile the actual assignment in Android and native-engineering fixture namespaces. Original failures reproduced; corrected modules pass. |
| Action auditor and pure-gate analysis reject the epoch helper | Inventory the finite immutable action set and extend actual pure-gate coverage without relaxing refusal predicates. Auditor, lease policy and pure-gate modules pass; managed release hygiene remains pending. |
| Lifecycle and wake fixtures omit current context | Supply the receipt-reader context and binding host-boot/pending fields. Original failures reproduced; corrected lifecycle/PIDFD and wake modules pass locally. |
| Deployment-release provenance expects old source | Authenticate and reverse only the two reviewed function deltas before comparing historical hashes. Separate dependency entry merged; corrected test passes. |
| Public epoch-start refused before dispatch | Exact singleton setup-policy exemption. Actual public-route RED retains the original refusal and zero downstream calls; nine new GREEN cases and the combined 25-case suite pass. Historical/forged actions and malformed/source-refused requests remain blocked. |
| Raw forensic postlude assumes `target` | Preserved before/fixed collector source demonstrates actual RED/GREEN using `targetBoot`. Reconciliation remains separate from the failed validation result. |
| Fresh display result contains a bytes-valued abstract Unix peer path | Original `7ce8dfe6` failed at final JSON serialization. `test_recovered_namespace_display_receipt` preserves the full worker and traceback, proves actual RED/GREEN with UTF-8 normalization, and retains text/invalid-UTF-8 controls. Separate current-library display `d51ca0cd` passed authentication, owned peer, no-GLX and complete cleanup. This is runner qualification only. |

Beforeimages and fresh results are retained under
`.runtime/recovery-20261213/patches/` and `.runtime/recovery-20261213/epoch/`.
The seven-module original baseline had 27 failures and 17 errors in 77 tests;
the repaired ten-module run passed 191 tests without errors, failures or skips.
`test_windows_epoch_setup_policy` and its authenticated policy fixture are
included in affected selection. These focused passes do not replace managed
failed-first, full pre-push, original native scenarios or Windows acceptance.
Earlier failed-run summaries below remain historical evidence.

### Forensic private-index fixture under CI umask (checkpoint bcc3a2f8)

Agent Tools Shard 5 failed the unchanged held-capsule inventory routine because
its fixture created `.rag_index` with ambient umask: CI produced 0755, whereas
the real source reader correctly demands 0700. The corrected setup creates the
index explicitly as private. `test_managed_forensic_private_index` runs the same
original method in fresh subprocesses: exact checkpoint beforeimage RED under
022, current GREEN under 022 and 077. Its beforeimage is authenticated in the
routine test and declared in affected-test selection. Nine focused cases pass;
production privacy and UID checks remain unchanged. Full original CI log and
causal proof are retained in `.runtime/recovery-20261213/ci/`.

The original ordinary-duration tmux case now also has a DIRECT and real stdio
MCP pair at checkpoint bcc3a2f8. Both finish 20 heartbeats with closed local and
remote actors and absent kernel sockets; retained inert socket names are not
live resources. See `tmux-native/paired-proof.json` under the same recovery root.
Windows application acceptance, final managed validation and exact-SHA delivery
remain required.

### Receiver completion inherits a diagnostic clock (checkpoint 96ba5a88)

Fast Checks run `49149775916`, shard job `151193804283`, failed
`PhaseParserIngress.test_complete_actual_phase_emitter_receiver_parser_green`:
the fixture returned `(-9, 'ValueError')` instead of `(0, None)`. The other seven
shards passed; the coverage gate correctly refused the failed shard. All four
package workflows passed. Original failed-step logs and the exact test source
are preserved under `.runtime/recovery-20261213/ci/96ba5a88cad9d87b93b73940840a731812445646/`.

`ReceiverCompletionClock` replays the unchanged phase-completion and flushed
progress assertions on the authenticated checkpoint beforeimage. A real
0.3-second child startup pause gives two actual RED failures. The corrected
fixture gives two GREEN results: completion uses the original receiver clock,
and explicit timeout cases start their 0.2-second budget only after a private
progress marker. Buffered and root-buffered cases also prove their payload ran
before asserting output loss. The original three-second outer watchdog remains;
no production timeout, source authentication or native guard changes.

The receiver and successor modules pass 63 tests, including this routine causal
control. Both legacy successor comparisons explicitly preserve their old short
clock. The new beforeimage and provenance are declared in affected selection
and kept byte-exact in Git. The correction still requires its own exact-SHA CI;
it does not close native or Windows acceptance obligations.

### Creator local-fact fixture and ambient process-census drift

Selected pass `5c89d7e0-1b8d-4777-8893-ff104ea184c4` completed 3,013 tests with
one failure, no errors and 143 skips; all worker, session and fixture cleanup
closed. The second local-journal subcase expected `other_machine_journal_present`
but received `proof_mismatch`. A standalone first local-evidence subcase and a
positive closure also exposed the same ambient process-census interference.
This is a conservative production refusal, not an authorization defect.

`LocalFactsCensusIsolation` retains the exact original test source and introduces
one owned same-account non-dumpable child after proof creation. Both unchanged
original oracles fail on the beforeimage; the corrected fixture reaches the
precise local-evidence refusal and the positive closure. The negative case
retains zero authorization, reserve or release calls and its original claim;
the positive case retains its original single-claim closure assertions. The
owned child is reaped. Algorithm cases use the existing actor double by default;
all six dedicated real-`/proc` constructions explicitly keep the original real
census. The root census class is unchanged. No production guard or budget changed.
Original reports and causal evidence are under the recovery CI directory's
`prevm-authorization/` subtree.

### Private namespace mounts empty Android SDK placeholders

The recovered private runner selected empty `69d2` staging leaves for platform
35, build-tools 35 and licenses. The original Gradle refusal streams and exact
old selection are retained in `fixtures/recovered_namespace_sdk_mounts/`.
Three unchanged positive oracles fail on that selection and pass with the
existing `/opt/android-sdk` base leaves; NDK and CMake remain separately mapped.
The nine-case routine also requires existing package metadata and files, rejects
invalid license contents, and preserves the intermediate leading-blank-line
refusal before accepting the existing vendor file without rewriting it.

This repairs only the private runner and enrolls its executable regression.
It grants no SDK installation, license acceptance or package success. The newest
completed failure ledger, including its actual Gradle failures, seeds the next
failed-first run. Original Gradle rerun, complete managed validation and exact-SHA
CI remain required. Private evidence is under
`.runtime/recovery-20261213/sdk-mount-failure/`.

### Isolated snapshot inherits an external Git object store

After the corrected SDK mounts passed the genuine failed-first Gradle commands,
full pre-push operation `46cd12f5-2a19-423a-8156-662a1a237343` refused before
commands at `merge-base origin/dev HEAD`. The source clone borrowed its parent
repository's objects; ordinary snapshot clone flags preserved that alternate,
whose target was unavailable in the isolated namespace. The refusal and exact
old private clone statement are preserved. No zero-command result is a pass.

`test_recovered_snapshot_object_custody` uses actual temporary Git repositories.
The original clone fails its unchanged merge-base oracle when only its owned
upstream object store is hidden. `--dissociate` passes the same oracle, retains
no alternate, passes full object checking, and leaves the original borrowing
repository unchanged. Separate prelaunch guards require the exact HEAD, base
ref and ancestry and refuse any external alternate. The five-case routine and
byte-exact fixture are enrolled in normal selection. This is a private runner
repair; final managed checks must run against the new frozen source. Evidence
is under `.runtime/recovery-20261213/snapshot-alternates-failure/`.

### Exact Gradle log fixtures and source whitespace

A local source-whitespace pass rejected trailing spaces in the two preserved
SDK failure streams. Their bytes match checkpoint `00b673cb`; neither log was
trimmed. The checker now recognizes only their exact path/hash pairs through
its existing historical-byte table. The ordinary source checker remains strict.
`test_source_whitespace` executes an actual RED on the preserved old checker,
GREEN on the correction, and refusals for each changed archive and an unlisted
copy. Original checker bytes, failure output and proof are retained under
`.runtime/recovery-20261213/sdk-mount-whitespace-failure/`. This local failure
record does not imply a completed CI result.

### Owned Unix fixture listeners survive their temporary roots

Fast Checks at `dcc27d33` failed
`PrivilegedCarrierTests.test_actual_kernel_e2big_password_carrier_file_fallback`
with exit 97 and a missing fixture sudo shim. The whole original sequence gives
19 failures in 20 cases: the closed first listener remains in accept and later
handles another fixture's socket via a reused descriptor. Per-stage socket
addresses and fixture identities prove this is listener ownership, not a cached
command inference. Current bounded accept and close/join give 20 passes.

`test_ssh_privileged_listener_lifetime` authenticates the exact dcc beforeimage,
observes a real accept, proves old close leaves the thread alive, then rescues
only that owned listener so RED itself leaks nothing. The same closure oracle
passes on the correction; fixed idle serving and successive original kernel
E2BIG cases also pass. Its observed beforeimage failure is Linux-scoped.

`test_readiness_adb_fixture_lifetime` separately proves the equivalent ADB
listener leak and current closure, including repeats and owned RED rescue.
This is an independently reproduced fixture defect; it is not asserted to
explain the old root SSH UNKNOWN cohort. Both original protocol suites and
production code remain intact. Native acceptance remains a separate gate.

### Automatic transport retains inner fallback descriptors

The completed original 96ba root check had SSH UNKNOWN failures. Its preserved
747-test SSH prefix reproduced all three terminal probes and captured errno 24
at the unchanged soft limit of 1024. The original gateway ready routine retained
ten inner fallback plans and 80 live descriptors after its children completed.
The two producers are the automatic receiver and execution builders; disposing
only the outer gateway argv does not close these inner plans.

`ssh_automatic_program.automatic_submission` now disposes every carrier it
allocates on terminal success or refusal, including an oversized saved plan
refused before submission. Cleanup attempts every local owner and preserves a
primary submission exception. It adds no child signal, retry, resource-limit
change, garbage collection or source-guard exception.

`test_ssh_automatic_inner_plan_lifetime` authenticates the exact be8995 beforeimage,
which is byte-identical to 96ba, and replays its actual owner function with the
current authenticated binders and helpers. The same original gateway routine
and zero-live-descriptor assertion fail on the beforeimage and pass currently.
Routine controls cover both allocation refusals, stage failure, collection
lifetime and cleanup-error precedence. Raw original and fixed evidence remain
under `.runtime/recovery-20261213/validation-monitor/ssh-root-diagnostic/` and
`.runtime/recovery-20261213/privileged-carrier-clone/.runtime/recovery-20261213/`.
The original complete SSH prefix must also pass on the committed correction;
focused causal results alone do not close the cohort failure or native gates.

### S5 full R4 managed failures and query lifetime repair (2026-12-04)

Original full pre-push `b4b6b084` completed all 27 commands and closed failed:
17 passed and ten failed, with all eight worker/session/fixture closures. Its
exact source fingerprint is `8fee02c6d1e9`, and its genuine new failure ledger
is `d4a0ec0e131a`. Raw capsules, reports, streams and unfixed beforeimages are
retained in `full78r4-original-failure-custody`. No managed success receipt is
inferred from this failed run or from the focused results below.

| Failure or prerequisite | Causal proof, applied repair and remaining gate |
| --- | --- |
| Firmware observer fixtures lacked actual trusted firmware leaves | The fixture now creates two real owned `0400` leaves. Both old trust assertions failed; the corrected six-case observer suite passed with its existing Linux-only skip. Direct and generated candidates were exercised. Production firmware policy is unchanged; the original managed module must rerun. |
| An isolated diagnostic fixture omitted a transitive import | Nine actual import errors became nine passes after adding `ssh_dispatch_admission` to the fixture and explicit selector dependencies. `full78r4-diagnostic-fixture-closure-sol62` retains both cohorts. The original Linux module must rerun. |
| A malformed HTTP request legitimately received a framed bodyless 400 | The fixture accepts either silence or that precise framing and retains four refusal controls plus a real versioned request. The actual 139-byte original reply fails the old assertion and passes the corrected oracle; focused Python 3.12/3.14 checks passed. Production HTTP handling is unchanged; the native module remains due. |
| A historical readiness control was composed with the current incompatible adapter | The exact authenticated historical adapter is now a committed fixture with provenance. Both stock historical-RED/current-GREEN routines passed after the actual missing-helper error reproduced locally. No readiness deadline or production guard changed. The genuine failed tier must rerun. |
| Android collector fixture mixed root-owned directory and parent metadata | A consistent UID 1000 projection at both metadata boundaries reproduces the original failure and passes the corrected fixture. Production collector checks remain unchanged; the original managed scenario remains due. |
| Android proxy fixture assumed the host supplies `shasum` | An owned Python SHA helper replaces that test-only dependency. Controlled missing-command evidence and two RED/four GREEN results are retained. The original Arch error did not retain its inner stderr, so that original cause remains unproved until native rerun. |
| The namespace omitted RPM's writable `/var/tmp` and the actual machine identity; Java used an ASCII native locale | The private renderer now supplies a distinct root-owned sticky 64 MiB `/var/tmp`, read-only actual machine identity and `C.UTF-8`; the stock drop validates those mounts. Four old decisions failed and five corrected routine checks passed. Actual namespace/JDK operation `780f0402` closed successfully. Unchanged original RPM6 test `8c17465f` passed; its RPM database warning is nonfatal. Full final managed execution is still due. |
| Completed tmux queries retained evidence descriptors and unused inline-plan snapshots | Actual diagnostic `8c17465f` captured errno 24 in the original ordinary-duration case. Static review found both ownership defects. Two causal routines failed on the exact unfixed producer and passed on v2, with all four inert children reaped and all ten registered snapshots closed. Four old snapshots were disposed separately after RED and are not counted as product cleanup. `FOCUSED-RED-GREEN.private.json` (`7eb35a781316`) and `root-canonical-v2-integration` retain proof and exact beforeimages. The applied repair closes only completed owned resources, preserves historical evidence tamper checks and retains live prepare ownership. The original uninstrumented Linux case and routine managed enrollment must pass. |
| Xvfb was absent before the actual Compose scene scenario | Read-only queries proved the exact package, public vendor keyring and all 13 installed dependencies, including actual `libglvnd`/`bash` providers. No product assertion, host installation or display run occurred. Authenticated private acquisition, owned display qualification and the original Compose scenario remain due. |

The tmux focused regressions use bounded ordinary inert children and ownership
checks. No descriptor-exhaustion, resource-limit or stress experiment is part
of their proof. The original Arch run did not print the same inner exception;
the later diagnostic and causal fixture do not retroactively fill that gap.
`full78r4-qualified-rpm-tmux-sol62` retains the complete later native streams.

All seven repairs are now integrated. Their final source/version
admission, exact genuine failed-first run, complete managed pre-push, all five
exact-SHA development workflows and every original Windows native, real MCP,
58-scene and 16-clause acceptance gate remain required.

### S5 full pre-push safety gate and runner prerequisites (2026-12-04)

The corrected failed-first `57326f7b` passed all 13 original SSH durable
cases, with zero failures, errors or skips and complete worker closure.
The subsequent full pre-push `2b73707c` ran four of 27 planned commands
before its explicit SSH-close safety gate stopped the dependent checks.
Release hygiene also failed. Original raw command capsules, exact unfixed
sources and the genuine new failed ledger `64d13c5db87b` are retained in
`full77r3-original-failure-custody`; no final pre-push receipt was produced.

| Failure type | Causal coverage and remaining gate |
| --- | --- |
| The current SSH-close owner retained the previous transport digest | The existing `CloseTests.test_actual_current_source_pin_closes_only_original_outer_master` fails on exact owner `1f5689ed5de9` and passes after its sole transport pin is updated to `f4b222f3632f`. The owned inert child and temporary roots close in both phases; no SSH or live-session signal is used. `PIN-REPAIR-CAUSAL.private.json` (`b57256bfd45a`) retains the actual RED/GREEN. Historical source fixtures are unchanged. The isolated managed gate and hosted Fast Checks already enroll the module; the original failed gate must rerun. |
| A storage-admission test placed its claim and destination on different filesystems | Real per-device accounting correctly excluded the other-device claim. The test now binds its runtime and empty home to the owned temporary claim filesystem. Available space is sufficient for bare admission but insufficient with the retained 16 GiB claim in both start and bootstrap phases. Actual split-device RED, same-device control and both fixed controls are retained in `full77r3-visual-storage-repair-sol62/evidence/CAUSAL-RED-GREEN.private.json`. The existing routine test is in release hygiene and Fast Checks; production storage policy is unchanged. Original Linux release hygiene must rerun. |
| Node.js and npm were missing before the artifact-upload selector could install its locked fixture | The exact original stderr says the prerequisite is missing; it establishes no JavaScript selector defect. Read-only `a4f3ab95` found neither public binary pair and no installed `nodejs` or `npm` packages. Its complete native fingerprint and failed ledger matched the original. An isolated authenticated toolchain is required; the existing mandatory prerequisite and fixture execution remain intact. |

The two code repairs do not resolve the genuine failed ledger by themselves.
Run exactly its recorded failures first, then the full final pre-push and all
original Windows acceptance and exact-SHA delivery gates.

### S5 Linux managed errors and inline-plan repair (2026-12-04)

The stock SDK operation `69d2ab7c` installed the pinned packages and
published the checked SDK in the owned Linux toolchain directory. It
closed with complete outer streams and source closure.
`STOCK-SDK-INSTALL-PUBLICATION-CLOSURE.private.json` (`f5b84f163483`) pins
that result. The paired actual namespace check `0fb0f92c` reproduced
`MasterUnknown` with the UID 1000, mode `0755` socket root. The corrected
root is UID 0 and sticky `1777`. The worker ran as UID 1000 with no
capabilities and passed the same preflight. Both sides closed.
`ACTUAL-PAIRED-MOUNT-PREFLIGHT-CLOSED.private.json` (`7fd09b531ae7`) pins
the comparison. Routine SDK and namespace harness coverage is in preparation.

Managed failed-first `4bdfd078` ran 13 SSH durable cases. Two passed and
11 errored. Two traces explicitly reached the native socket-root refusal.
The inner reasons for the other nine generic readiness errors are
unproved. The run closed failed with ledger hash `4870467f6951`.
`ACTUAL-MANAGED-REPORT-COLLECTED.private.json` (`fc39e10fb98c`) and
`ACTUAL-CASE-ERROR-CLASSIFICATION.private.json` (`e2c549735d60`) pin the
result and error split. Final managed verification remains due.

The retained original descriptor diagnostic observed errno 24 (SHA-256
prefix `38c1e0a0c275`). The descriptor-exhaustion experiment remains
stopped. The applied changes in `readiness_transport.py`,
`ssh_program_execution.py` and `ssh_transport.py` release unused typed
inline plans after a positively closed owned child or a proved prelaunch
refusal. A pending child or foreign carrier retains its original owner.

The bounded five-case original produced three assertion failures and no
errors. The first repair was rejected after it closed a foreign owner,
producing one error. The revised repair passed all five. The enrolled
`test_inline_plan_lifetime` then passed all seven in 1.130 s, including
disposal before closing the current source-bound session and three
expected failures on the authentic old paths. The fixture used local
ownership and descriptor checks, with no network, resource-limit change
or exhaustion workload. `CANONICAL-INTEGRATION.private.json` (`bdde14e38b43`)
and the routine fixture provenance (`fce499aaf9d2`) pin the evidence.

Review then found a raw sink close error could skip disposal, and the probe
added a poll even for ordinary argv. A nested finally and the existing
successful-wait proof correct those edges. Nine cases passed in 1.029 s;
the unchanged causal oracle now observes four old failures across seven
inner cases. Two additional real-binder cases passed in 1.110 s. They use
actual automatic registration and an instrumented carrier: stable cleanup
releases both registered snapshots; isolated source drift refuses before
disposal, then canonical SourceSession closure releases both. No guard is
bypassed. These focused runs are separate, not a final complete module or
managed receipt. `REVIEWED-INTEGRATION.private.json` (`24643292bb3e`)
pins the reviewed source and results.

The SDK harness controls are now enrolled in the existing
`scripts/test_prepare_android_native_tools.py` release-hygiene suite.
Four new cases cover flat archive layout with traversal/link controls,
the observed vendor version, strict package discovery and classpath
custody. Preserved decisions produced four actual REDs. The integrated
suite passed all nine cases in 0.263 s. The maintained SDK installer still
delegates to stock SDK Manager; no bespoke provisioning framework was
added. The Arch Java API compile failure remains proved by native receipt
`c01efbdb0b82`, with stock installation and discovery as its actual recovery.
The portable suite covers the discovery and classpath decisions; it does
not emulate vendor Java classes or claim to reproduce that compiler API.

`test_linux_validation_namespace_contract` enrolls the exact launch
assembly, unchanged stock socket policy at observed stat boundaries and
actual complete SourceSession admission. Its inner RED run fails all
three original positive oracles. Four integrated cases passed in 0.321 s.
The setgroups failure was EPERM, not a demonstrated EINVAL. Namespace
creation, mapped kernel ownership and capability dropping remain proved
by the actual paired native receipts, not by the inert argv recorder.
Byte-pinned fixtures, explicit selector dependencies and the existing SDK
release-hygiene/CI invocation keep both suites routine. Their native
receipts remain separate from final managed validation.

The first Final77 original native launch `411246bf` closed with exit 1,
complete streams and verified local wait/source closure before any source
delta or managed check. Its first sandbox preflight could not stat the NDK
mount. Bubblewrap 0.13.1 zero-initializes FD-bind SetupOp permissions and
reduces missing parent permissions to `0700`; those virtual-root ancestors
block the dropped UID 1000 worker. The source-derived renderer correction
precreates only public SDK and cache ancestors as `0755`, preserving bound
leaf ownership and permissions. The same real argv assembly and local
private-directory mode oracle fails on the retained renderer and passes
on the correction. All five namespace cases passed privately, including
four authentic old decision failures. `FAILURE-CUSTODY.private.json`
(`57b399cae7e8`) and `ROUTINE-ACTUAL-RED-GREEN.private.json`
(`8128fb1d46e8`) retain the original and causal proof. The POSIX contract
tests the controlled parent-mode decision; actual dropped-user traversal
and the original preflight remain required in the corrected native launch.
A first local driver missed normal module registration for red_gate; that
KeyError and its correction are preserved without changing the candidate.
No test or failed ledger result is inferred from the preflight failure.

The corrected original `9e4fea11` passed native namespace and SDK preflight,
then closed with `final_delta_beforeimage_changed` before its publication
loop or tests. A bounded read-only original `049bf78a` verified all 27
beforeimages, complete base fingerprint `61a08a9b8ab1` and unchanged genuine
failed ledger `4870467f6951`. Exactly three modes differed: fast-checks.yml,
readiness_transport.py and ssh_transport.py were physical `0600`, while the
Git-mode-derived delta expected `0644`. All file hashes, UIDs, link counts
and the other 24 presence/mode decisions matched. The native guard remains
unchanged; the delta binds physically verified modes without normalizing files.

The source-delta fixture explicitly identifies its old producer decision as
reconstructed from the retained inline command and emitted delta, not an
archived original script. A real scratch Git commit records `100644` for a
`0600` public file; that decision fails the exact retained worker predicate
(projected only to the test process UID). Verified descriptor metadata
passes the same predicate without changing source bytes or permissions.
Wrong-hash controls retain refusal. The focused RED ran in 0.180 s and all
six routine cases passed in 1.328 s, including five old-decision failures.
`SOURCE-DELTA-PHYSICAL-MODE-ROUTINE-PROOF.private.json` (`e1f50b57b3c5`)
and `ROOT-ACTUAL-BEFOREIMAGE-CLOSURE.private.json` (`cd4fa92cf958`)
retain causal and native evidence. The corrected source-update native flow,
failed tier and full managed validation still require original results.

The inline-plan repair and tests supersede Final56R2. A fresh final
source manifest and version metadata are due before managed validation.
Exact-SHA development CI, published-source native qualification, all 58
Windows visual verdicts, 16 Windows document cases and native MCP
acceptance remain open.

### S5 managed repair rerun and Linux qualification (2026-12-03)

The managed failed-first rerun closed in 1,300.028 s with five of six
checks passing on the unchanged 45-path source. The SSH durable current
reader of the preserved creator again reached the final 5 s readiness
deadline. Its cause remains unknown. All four workers were reaped, their
sessions were absent, their fixture roots were removed and observations
completed without a descendant leak.
`repair-failed-first-original/FAILED-FIRST-CLOSED.private.json`
(`0222c4a62666`) retains the receipt and worker evidence.

Seven owned Darwin native, QoS and Foundation contexts failed timer
qualification. Nominal 20 ms waits reached maxima of approximately
219–400 ms across the contexts. A separate owned Mach latency setter
refused with return code 4 and left its policy pair unchanged. Both
observations closed. These results qualify neither Darwin timing nor the
cause of the SSH failure. The two calibration closure hashes begin
`c9e7241b3e4a` and `10dfc48b6afb`.

The fresh Arch identity and private bubblewrap namespace proved normal
timing in the host and private parent and fresh-child contexts. A nominal
20 ms wait measured approximately 20.06 ms, and 50 waits of 100 ms took
about 5.004 s. The original public namespace operation
`d099a8fc` also authenticated GitHub API access and obtained positive API
push permission. Git transport write authority still needs its own proof.

The original public start refused before creating an operation or spawning
a worker. Planning dropped its READY-qualified route and reached the
historical selected-provider fallback, which raised `SelectionUnknown`.
The no-effect comparison admitted the same request with the qualified
route held throughout planning. The selector, channel, transport and
direct source files matched in bytes and generation. The underlying
provider refusal remains unexplained.
`CAUSAL-ADMISSION-CUSTODY.private.json` (`b7bd9c7ac868`) preserves the
public refusal, exact unfixed source and no-effect comparison.

The first repair kept qualified routing active at the public parent,
detached worker and remote observer boundaries. The MCP and owner hashes
for that native check begin `7d62ed97c391` and `3af84ddf59db`. The original
previously unsubmitted request completed with exit zero, complete raw streams and
EOF, source closing and the worker absent.
`NATIVE-GREEN-CLOSED.private.json` (`68b7c6358b8b`) pins that scenario.
Four focused checks exercised the exact before and current boundaries and
passed in 148.903 s on test source hash `0f27b51e9eec`.
`FOCUSED-CAUSAL-REGRESSION-CLOSED.private.json` (`7da5f1e6654e`) pins that
causal evidence. The routine enrollment, beforeimages and attributes are
applied.

The applied supplement adds three guard checks. An exact-argv raw list
and a different live carrier for the same operation both failed before
capture. A held-file swap during the final readiness probe let the old
observer dispatch one local fixture child. The current observer refused
before dispatch. Real kernel `E2BIG` exercised the saved fallback with the
original carrier and callback. A late source swap stopped it before
transfer. All three passed in 62.441 s on test source hash `fb4d53a2350d`.
`SUPPLEMENTAL-CAUSAL-GUARDS-CLOSED.private.json` (`21ec08772e90`) pins
those runs. The seven-case revision retained the first four methods byte
for byte.

The separate post-EOF issue reproduced on owner source `3af84ddf59db` in
9.218 s with a local inert peer and the stock saved carrier. One receiver
execution returned exit zero and both streams reached EOF. A connection
generation change after EOF raised `_RemoteObservationFailed` before
capture receipt creation. The fixed owner `9e0d00f3eb39` returned the same
body and a capture receipt in 8.404 s, with one execution and identical
streams. `ORIGINAL-CAUSAL-RESULT.private.json` (`f7b21236c816`) and
`FIXED-CAUSAL-RESULT.private.json` (`f6eec2be4588`) retain the probes.

The applied owner repair accepts returned readiness only for the exact
closed, successful saved operation with both EOFs, no capture errors or
overflow, and verified source and held-file custody. It records the route
note with replay forbidden and runs the existing owner JSON validation.
The two new routine cases passed in 44.507 s. They exercise the exact
unfixed function, the repaired owner, and refusal for missing owner EOF,
a held file replaced with identical bytes, and invalid returned connection
evidence. Each of the five real saved receivers executed once. The added
beforeimage and four dependency declarations enroll the cases.
`CAUSAL-AND-ROUTINE-CLOSURE.private.json` (`aed8ed613bed`) and
`ROOT-RETURNED-REGRESSION-APPLIED.private.json` (`61e0a71309e4`) retain the
results and integration.

The current test source `5edcedde60be` declares nine cases. Its evidence
comes from the separate four-, three- and two-case runs. The full current
module and full pre-push still need their own results. The 51-path source
completed version, docs and workflow admission at version 2.3.5 with two
Unreleased notes. The exact stock source fingerprint is `196a09105704`.
`FINAL51-VALIDATION-ADMISSION.private.json` (`f9edd382691f`) pins this
admission.

Linux bootstrap `cef44de5` prepared the exact earlier 46-path source and
its modes with Git HEAD `06a4c14060b1`, verified `origin/dev`
`7e54eb45a4e8`, the genuine failed-check ledger and a hash-locked Python
environment. Its stock source fingerprint is `8dbebbf31278`.
The bootstrap closed with exit zero, complete stream EOF, source closing
and the worker absent. This was preparation only, with zero tests,
commits or pushes. `BOOTSTRAP-CLOSED.private.json` (`39c7ad71800f`) pins
the earlier source cohort and closure.

The proposed Linux managed failed-first program `c1f63765` for the
earlier 46-path source remains unissued and held.
`ARCHLINUX-LINUX-MANAGED-FAILED-FIRST-UNISSUED.private.json`
(`c99212d09c00`) pins that proposal.

The subsequent attempt `41b68b5a` targeted the 51-path source update and
managed failed-first. Its outer bootstrap receipt read at line 79 refused
with `owned_record_identity_changed`, before creating a new cache
leaf, starting bubblewrap, applying the source delta or running tests.
The original collected program exited 1 with both streams at EOF and
complete capture. Stderr was 683 bytes with SHA-256 prefix `7da56d20c800`.
`final51-linux-failed-collect.stdout.private` (`8a4d7de977b1`) pins the
terminal and stream metadata.

The separate read-only metadata request `7d4d0532` remains unknown.
Remote admission, terminal state, source closure and the existing
receipt's metadata were unproved by that request.
`METADATA-OBSERVATION-UNKNOWN.private.json`
(`528304579e9c`) pins that outcome.

The later retained observer `41026247` closed with exit 0, both stream
EOFs, source closure and the original local worker reaped at exit 0.
It confirmed the bootstrap receipt's original `0644` mode, UID 1000,
single link, held file identity and exact `cdac154f3059` digest. The
original failed ledger and 46-path owner bytes also matched; no mode or
source change occurred. `ACTUAL-READ-ONLY-METADATA-CLOSED.private.json`
(`1ed8a456f400`) pins that proof. The earlier `7d4d0532` result remains
unknown; its unchanged journal and absent local owner prove the stock
worker did not reach submission, while its silent exit cause is unknown.

The exact original writer reproduced mode `0644` under actual umask
`022`. The stock strict `Snapshot` reader refused the local receipt.
The corrected writer created it at `0600` and the same reader accepted
the exact JSON for the test's real UID. Duplicate and symlink destinations
returned `EEXIST` and their original contents were preserved. One focused
causal test passed in 0.530 s.
`PRIVATE-RECEIPT-WRITER-CAUSAL-CLOSED.private.json` (`94369058f1ec`) pins
the test, now enrolled in `test_private_inventory_lock` with authenticated
producer fixtures and explicit affected-test dependencies.
The private writer patch makes the mode explicit at ten private creation
sites. The strict reader and checkout source-file modes stay in force.
`WRITER-ONLY-PRIVATE-MODE-CORRECTION.private.json` (`bad3f6562cfe`) pins
the patch. This local proof leaves the original Linux consumer run open.

Update the owned clone to the final reviewed source before running the
remaining managed SSH durable module and full pre-push. All five
development workflows for the exact successor SHA and fresh source and
package qualification remain due. The open Windows acceptance work
includes the original native scenarios, all 58 visual verdicts and
the native MCP twins.

### S5 code-first Windows MCP and visual evidence (2026-12-03)

Code review identified the gaps below. The implementation adds routine
regressions and preserves the unfixed source and fixture inputs. The managed
run's new-test evidence and remaining fixture checks are recorded below.
Native DIRECT discovery and MCP proof still need their own results.

| Code-review gap | Implementation and routine coverage | Private evidence |
| --- | --- | --- |
| Sibling-grant lacked MCP artifact admission and the complete matrix mapping. | The route admits the fixed bundle manifest, scenario input and target package. The `exact-child-stop` requirement maps both proxy sibling-off and scoped TUN sibling-grant. The Windows native scenario and matrix tests cover the artifact and reviewed-profile controls, both row halves, missing twins and open real acceptance on journal-only evidence. | `scoped-vpn-exact-child-code-first/CODE-DELIVERY.private.json` `aff1ce64019b2` |
| UAC capture collection could accept source-unbound evidence. The comparator could reuse an older report when it exited before producing output. | New raise and cancel intents bind exact published source and the original operation. Collection verifies the four same-native receipts, equal nonflat crops, original positive close and the native file hashes. Existing original operations retain their settle and close path and remain diagnostic. Fresh collection and stamping require the exact clean published checkout and selected deployment. Historical reads retain the original packet and resource digests. Canonical framebuffer origin prevents shifted crops. Each comparison uses a fresh directory. The UAC, Windows capture and matrix tests and `scripts/test_visual_platform.py` exercise those cases. | `uac-visual-provenance-beforeimages-06a4c/EXACT-UNFIXED-SOURCE.private.json` `c16dbdaee36d` |
| Visual review could ingest an older passing report against a fresh capture and complete from stored summaries. | Ingest joins the report's actual image digest to verified capture bytes. Completion rechecks reports, capture files, nested frames and regions, and owned UAC evidence through the public read-only verifier. `scripts/test_visual_review.py` covers stale and changed evidence and preserves valid failure reporting, verifies the report aggregate and binds passing verdicts to the reviewed screenshot and contact hashes. | `visual-review-evidence-binding-sol62/READY-FOR-REVIEW-v2.private.json` `11ae4c7b0112` |
| MCP attestation could accept a record after its nested evidence changed. | The attestation adapter uses the same read-only session verifier on all four platform evidence records. `test_mcp_server` covers nested frame and region mutation with the outer digest intact, and refusal when a required capture record is missing. | `code-first-mcp-visual/ATTESTATION-REGRESSIONS.private.json` `985df9c39b6c` |

### S5 product-final managed results (2026-12-03)

The original full run closed with 20 passed and six failed checks out of
26. The 43-path source at version 2.3.5 stayed unchanged, with source
fingerprint `683e17a8cd99`. The six failed checks represent five distinct
types because the baseline fixture errors recurred in two checks. All
eight managed workers were reaped, their sessions ended and their fixture
roots were removed. `WHOLE-PRODUCT-FINAL-CLOSED.private.json`
(`1e3aae5bb1c8`) retains the whole failed result and cleanup evidence.

Eight agent groups covered 474 unique modules and 6,593 tests with two
failures, two errors and 185 skips. `FULL-AGENT-PART-COMPLETE.private.json`
(`4e349006c1b5`) pins the group results. Of 33 new declarations, 23 have
successful test events, nine ran in successful unfiltered standalone
modules and one errored. None were skipped.
`NEW-REGRESSION-EXECUTION-PROGRESS-v3.private.json` (`34f2373daba7`)
pins those execution results.

| Observed failure | What the original run established | Private custody |
| --- | --- | --- |
| Baseline review fixture | Six errors recurred in release hygiene and the standalone baseline check. Both use synthetic Windows captures that lack the required region evidence. | `ORIGINAL-RELEASE-HYGIENE-FAILURE.private.json` `e3043d86ca0e` |
| UAC driver fixture | One new method errored because the broad subprocess mock returned no stdout to the local Git head reader. | `ORIGINAL-UAC-DRIVER-FIXTURE-FAILURE.private.json` `6fc830e382bb` |
| SSH recovery | The third case used the current reader against the preserved original. Its 5 s readiness revalidation reached `readiness_deadline` before the observation child started. The cause remains unknown. | `ORIGINAL-SSH-RECOVERY-FAILURE.private.json` `1617ba2ff370` and `SSH-RECOVERY-INTERPRETATION-CORRECTION.private.json` `a62a1a283b05` |
| Bootstrap cleanup fixture | The 150 ms helper capture returned zero stdout bytes. The reaping and stream-closure checks passed. The separate endpoint block was unreachable after the byte assertion failed. The original zero-byte cause remains unknown. | `ORIGINAL-BOOTSTRAP-CLEANUP-FAILURE.private.json` `77a66af4e1eb` |
| ADB overflow beforeimage | The preserved nested test hit `TimeoutExpired` at 20 s. No admission was observed in the retained evidence. The exact nested phase, original owner closure and cause remain unknown. | `ORIGINAL-ADB-PIPE-OVERFLOW-FAILURE.private.json` `aeabe190f47e` |

The SSH diagnostic passed in 85.195 s on the unchanged source and 5 s
readiness budget. The cause of the original failure remains unproved.
The diagnostic supports leaving the code and budget as they were.
`DIAGNOSTIC-CLOSED.private.json` (`ca5c17122085`) and
`PASSED-SSH-DIAGNOSTIC-ANALYSIS.private.json` (`c6e381ed7ed7`) pin the result.

The ADB diagnostic exited zero and observed the authentic nested old
overflow RED. It completed cleanup of its fresh fixture on unchanged
budgets. The original timeout cause and original fixture closure remain
unknown. Its `DIAGNOSTIC-CLOSED.private.json` (`7c31e7d26e22`) and
`TIMING-ORACLE-CLOSURE.private.json` (`2831c2791bc7`) retain that distinction.

The three reviewed fixture repairs are applied. They supply the missing
synthetic region evidence, scope the UAC subprocess mock to the fixture
child and observe helper stdout flush before capture under the same 150 ms
timeout. That repair batch brought the change set to 45 paths and changed
fixture behavior only. `FIXTURE-REPAIRS-APPLIED.private.json` (`33b725b8025d`)
pins the integration.

All six focused baseline cases passed.
`focused-fixture-green/baseline-result.private.json` (`fd90cbd67126`)
pins the run. Two focused agent modules recorded 42 passing tests with
zero skips. The standalone runner remained incomplete: the `runpy`
launch omitted the script directory, and the session observer import failed.
The worker was reaped, its session ended and the fixture root was removed.
An import-only control reproduced `ModuleNotFoundError` and verified the
import with the script directory present. The launch diagnosis is recorded
in `observer-launch-diagnosis/LAUNCH-CAUSE.private.json` (`e6ad4aedecb1`).

The first managed failed-first rerun of the four failed agent modules,
release hygiene and standalone baseline check completed as recorded above.
The remaining SSH check and successor delivery and acceptance gates remain open.

### S5 hosted checkpoint failures (2026-12-03)

Fast Checks `47098488551` failed on exact S5 `06a4c14060b1`. Android,
Linux, Windows and macOS packaging passed. Linux passed on attempt 2
after a dependency fetch returned HTTP 429. The development gate failed
and left `dev` at S4. The original gate record
`S5-CI-GATE-ATTEMPT1.raw.private.json` (`807bcbbc66f2`) and the 16-test,
six-module inventory `S5-FAST-ACTUAL-FAILED-TESTS.private.json`
(`69ca8d48ce3a`) are retained under the private S5 integration directory.

| Failed checks | Cause and causal coverage | Private proof |
| --- | --- | --- |
| `test_affected_agent_tests` (2), `test_mcp_run_checks_all_failures` (4), `test_mcp_prepush_ssh_close_gate` (6) | The three AST fixtures discarded deferred annotations from the source and raised `NameError: Sequence` on hosted Python 3.12. The fixtures now carry the original future imports and compile without inheriting the surrounding test module's flags. Exact Python 3.12.15 replay produced 24 errors across 12 tests including subtests. All 13 focused checks passed after correction, including the new annotation oracle. The semantic oracle also ran on Python 3.14.3. | `sequence-annotation-fixtures-sol62/CANDIDATE-CUSTODY.private.json` `9ed941acebb6` |
| `test_dispatch_source_closure` (2) | The S5 MCP planner references the protected-role and tray-oracle scripts, but the checked-in catalog still used the original closure. Both existing equality checks reproduced RED. Stock generation adds both paths to one shared closure used by 415 actions. Twelve other actions retain their closures, and every proof, host and entry point is unchanged. The nine-test module passed and the stock checker found no mismatches or proof problems across 427 actions. | `s5-dispatch-closure-ci-diagnosis-sol62/S5-DISPATCH-CLOSURE-CI-RED-GREEN.private.json` `c78f9ee0732a` |
| `test_operator_broker_one_use` (1) | The crash fixture created only the final purpose directory with explicit mode `0700`. The broker correctly refused the intermediate directory metadata under umasks `002` and `022`. Creating each directory privately preserves the original consumed-purpose guard and empty directory check. Exact old checks failed at `002` and `022`, and passed at `077`. All 26 corrected tests passed under each umask, including strict ancestor refusals. | `broker-purpose-permissions-local/CAUSAL-RED-GREEN.private.json` `656d58483a67` |
| `test_ssh_program_durable` (1) | The dead-master fixture read `current.json` during atomic replacement. The snapshot guard correctly detected the changed generation. The fixture waits for a fresh ready record, then takes the existing writer lock and validates the ready process and generation under the same deadline. A real replace reproduced the guard refusal on reversion (1.552 s). The fixed routine passed (1.653 s), and the original full case passed in the isolated Darwin run (39.019 s). | `ssh-master-current-pointer-durable-diagnosis-sol62/DURABLE-MASTER-POINTER-RED-GREEN.private.json` `f50dabe1ecc5` |

The private proofs pin the original trace and unfixed source. The stock
managed failed tier accepts only local ledger entries, and that ledger is
clear. After integration, use the stock `agent_tools/agent_test_runner.py`
in `--serial-stdout` mode. Pass the six whole modules in the table as
`agent_tools.tests` module names with `--module` and supply the corrected
tree's snapshot fingerprint with `--source-fingerprint`. Preserve the
output and exit code and verify the fingerprint stayed unchanged. Record
this as the hosted failed-first rerun, then run a fresh complete managed
pre-push and gate the exact successor SHA.

The corrected dispatch catalog changes an executed input under TEST-007.
Prior final-sweep receipts stay bound to their previous source. These
corrections leave product build inputs unchanged. Refresh the successor's
native source measurement and qualify final-sweep eligibility on the new
published candidate. Current native acceptance remains open.

### S5 hosted failed-first durable fixture follow-up (2026-12-03)

The first direct stock rerun of the six hosted-failed modules ended with
148 passes and three failures in 450.621 s on unchanged source
`2fa5b4508d84`. Both 15 s capture collectors reported
`original_owner_not_yet_observed`. The advancing-job counter was absent at
the 10 s check before disconnect. The new pointer-publication regression
passed. The original trace and source are pinned by
`CI-FAILED6-ORIGINAL-CUSTODY.private.json` (`29eca4c6d92a`).
A concurrent workflow-status scan overlapped the three failures. The
fixture worker traces were unavailable after cleanup, and the blocked
stage and cause remain unknown.

All three cases passed on the same source and deadlines in the quiet
64.905 s diagnostic. All 11 recorded actors and the runner were absent
afterward, and the fixture roots were removed.
`COMBINED-INITIAL-FRONTIERS.private.json` (`2805127ac55d`) pins that
diagnostic.

The second full serial rerun used the same command, ordered selection and
source. All 151 tests passed in 389.237 s with zero skips.
`CI-FAILED6-QUIET2-COMPARISON.private.json` (`68f454c07cf2`) pins the
comparison. The two results provide direct hosted failed-first evidence.
A fresh managed pre-push, exact-SHA CI and native qualification remain due.

### S5 managed pre-push fixture failures (2026-12-03)

The original managed pass retained release-hygiene run
`3a65298c-5b63-405c-9434-48dd102b5785` and agent runs
`4a8efca9-730b-4378-9d92-b104ea9f70ba` and
`e871103a-ab22-4bf8-a67d-f492dbd40013`. The proof manifests below pin the
raw outputs and exact source beforeimages.

| Failed check | Cause and causal coverage | Private proof |
| --- | --- | --- |
| `test_vpn_integration_fixture` SOCKS half-close | At QoS 33, 513 nominal 0.5 ms sleeps used 11.965 s before the upstream could echo. The client timed out at 10 s with zero bytes, followed by broken pipes. The exact real-loopback test went RED on the preserved source and GREEN after an event held actual queued tail bytes through half-close. Both neighboring controls passed. The test keeps the 10 s read timeout, byte equality for all 2,097,155 bytes, and EOF. | `prepush-3a65298c-fixture-relay-sol62/CAUSE-AND-RED-GREEN.private.json` `d8f1e53b17b3` |
| `test_lease_caller_deadline` flock contention | The journal received the 65 ms caller cap and correctly refused while its lock holder stayed live. A 62.88 ms sleep took 249.05 ms, breaking the test's wall-clock assertion. A controlled late wake with real flock and pipe coordination verifies the exact cap and no body entry. Historical callers used 180 s and entered after release, producing RED. The current module passed 10 tests. | `lease-caller-flock-diagnosis-sol62/LEASE-CALLER-FLOCK-DIAGNOSIS.private.json` `98263692cf91` |
| `test_readiness_guest_windows_router` original target fence | The target guard refused correctly. The sleeping sentinel exceeded its 8 s cleanup bound. The replacement loses the acknowledgement from one real submission, verifies local unknown before testing the mismatched target, then collects the same owner under the original bound. The historical caller reconnects and fails the oracle. The current module passed six tests, with one submission and execution in the repaired case. | `windows-router-target-fence-diagnosis-sol62/WINDOWS-ROUTER-TARGET-FENCE-DIAGNOSIS.private.json` `0f9cb49c61d6` |
| `test_ssh_absolute_deadline` stage budget | The 1.5 s test cap expired during readiness before stage entry, so the asserted timeout journal could not exist. A bounded 15 s fixture cap allows real preflight. The owned Unix peer then gates stage-clock advancement and tests exact remainder propagation. The historical 30 s stage launches the target once. The current stage writes unknown, with no replay or execution intent. The exact preserved test reproduced RED. The fixed case and the adjacent deadline control passed. | `prepush-4a8efca9-ssh-stage-deadline-sol62/CAUSE-AND-RED-GREEN.private.json` `8b89f1c3d1d7` |
| `test_ssh_dispatch_retry` post-stage retry | The extra 3 s test cap expired in real revalidation after a completed transfer. The corrected fixture takes the remainder of the same admitted deadline across both attempts. The historical caller stages then refuses before target intent. The current module passed eight tests and retained two distinct stage receipts, one target execution and its returned result. | `ssh-poststage-retry-diagnosis-sol62/SSH-POSTSTAGE-RETRY-DIAGNOSIS.private.json` `ee9438dcec94` |
| `test_ssh_program_mcp_client` follow deadline | The historical stdio SDK's EPERM fallback warning tripped the empty-stderr assertion before the relay-closure oracle. The test accepts only the exact warning bound to its authenticated relay PID and proves both owned actors absent. An observer records expiry of the historical client’s real timeout scope. Historical RED records two calls, one return and no terminal receipt. The live replay observed TimeoutError. An ExceptionGroup with no expired scope is rejected by a separate control. Current GREEN records two attempted, returned and forwarded calls, empty stderr and complete relay closure. Wrong-PID, unrelated-stderr and live-actor controls refuse. | `mcp-follow-deadline-diagnosis-sol62/MCP-FOLLOW-DEADLINE-DIAGNOSIS.private.json` `d8133b85d20c`, follow-up `MCP-FOLLOW-DEADLINE-TIMEOUT-REVIEW.private.json` `7bdb47455f07` |
| `test_managed_agent_check` saved batches | Relative 35 ms sleeps accumulated late wakes and the first 16-item fixture missed the 1.2 s command budget. Absolute slots anchored at `GO` preserve the budget and all 48 ordered acknowledgements. The exact before replay and historical unsplit case reproduced RED. Three focused checks passed in 2.276 s, including a routine old/fixed producer test with controlled late wakes. | `managed-saved-batch-diagnosis-sol62/CANDIDATE-CUSTODY.private.json` `67bb40cedfc7` |
| `test_readiness_adb_jobs` socket outage | The exact 40-step fixture missed its 15 s terminal collector budget (31.017 s total). The restored route still saw the original owner progressing at counter 24. The fix gates the generated counter through the owned Toybox peer and keeps the collector budget. It observes counter 1 before the actual socket rename, progress to 2 during the outage, and the same live owner at 2 after restoration. It then releases step 3 and collects the original terminal. | `adb-counter-outage-diagnosis-sol62/ADB-COUNTER-OUTAGE-DIAGNOSIS.private.json` `c03c31bff5ca` |
| `test_readiness_adb_jobs` connection generation | The exact before caller treated running as counter-ready and raised `FileNotFoundError` reading the unpublished counter (10.410 s). The fixed test verifies running before publication, then uses the same counter checkpoints around the real generation change. Both repaired cases passed in 50.106 s. Each retained the same PID and birth identity through terminal, exact `[1, 2, 3]` output, one submission, and one execution with replay forbidden. The other 14 module cases passed in the original second command. | `adb-counter-outage-diagnosis-sol62/ADB-COUNTER-OUTAGE-DIAGNOSIS.private.json` `c03c31bff5ca` |
| `test_ssh_program_durable` dead-master recovery | The exact 70-step fixture still had the original owner running when the 15 s collector expired (54.959 s total). A test-specific three-step counter uses owned Unix checkpoints and keeps the recovery and collector bounds. Historical RED requires the source-closed unknown result, the raw master-unavailable `SshConfigError`, and an independently collected original terminal. Current GREEN finds a distinct authenticated master while the same original UUID, PID and birth remain live at step 2. The reviewed replay retains the dead socket, observes the original terminal output `[1, 2, 3]`, and records wire `[submit, observe]` with one execution and replay forbidden. Paired checks passed in 41.314 s and 35.419 s. | `ssh-dead-master-recovery-diagnosis-sol62/SSH-DEAD-MASTER-RECOVERY-DIAGNOSIS.private.json` `1d72b7753185`, wire review `SSH-DEAD-MASTER-WIRE-REVIEW.private.json` `7081b9377006` |

The first reviewed dead-master replay missed its existing 10 s setup
checkpoint during concurrent graph checks. The cause remains unproved. A
focused replay passed with the same source and limits. The routine gate is
still due.

The SOCKS receipt and stderr hashes begin `6ddcb078be2e` and `dd2662c9a638`.
Its packet and the stage-deadline packet live under
`.runtime/local-diagnostics/`. The other packets live under
`.runtime/windows-parity-20261107/codex/proceed-local-validation/`.
The SOCKS check already runs in release hygiene and VPN Integration. The
remaining cases run through managed affected checks and Fast Checks.

The first managed agent command reached its 50-minute bound. It retained
1,421 finished test events and left 114 of 217 modules unstarted. Capsule
`334ca655-5927-435a-958b-49f94198c28f` and
`managed-eight-shards-sol62/actual-original-first-cap/FIRST-CAP-CUSTODY.private.json`
(SHA-256 prefix `875338fa73ef`) pin the cancellation and closure.

The second command, runner `e871103a-ab22-4bf8-a67d-f492dbd40013`, also
cancelled at its bound after 3,000.038 s. It retained 1,015 finished test
events and left 130 of 216 modules unstarted. Capsule
`f5c1f2fd-9162-416f-9005-937248194e69` and
`managed-eight-shards-sol62/actual-original-second-cap/SECOND-CAP-CUSTODY.private.json`
(SHA-256 prefix `4ec0af4588aa2`) record exit 130, worker reaping, session
absence, and removal of the owned fixture root without a descendant leak.

The local successor partitions affected modules into up to eight nonempty groups with
the tracked duration table. The gate, per-command cap, and original failure
evidence remain in force. `ManagedShardBudgetRegression` executes the preserved
planner on the exact 433-module selection. The old plan exceeds the 960 s estimated margin.
All eight weighted groups fit, and each selected module appears once. Unknown-result
reruns retain only the original surviving row members. This is a planning
proof. The complete successor run is still due.
`managed-eight-shards-sol62/CANDIDATE-CUSTODY.private.json` begins `4c14c97598e9`.

### S5 failed-first startup resource (2026-12-03)

| Failed check | Cause and causal coverage | Private proof |
| --- | --- | --- |
| `test_ssh_automatic_program` historical public VM fixture | Managed failed-first runner `a8facb65-ce0f-4db6-84f9-9626b2639708` recorded `FileNotFoundError`. The exact replay reproduced the error when the copied MCP imported without its sibling `agent_ci_module_seconds.json`. The fixture overlay copies the exact current table beside the MCP in the owned historical copy. The authenticated historical source and real startup and admission guards still execute. The intended historical RED is `native_source_closure_unavailable` with zero peer events. The real current route and historical control passed the focused pair in 34.647 s. The final narrow historical replay also passed. | `automatic-program-causal-error-diagnosis-sol62/AUTOMATIC-PROGRAM-MCP-STARTUP-RESOURCE-DIAGNOSIS.private.json` `22775261fa89` |

The original 27-module runner finished 295 tests with one error and four
skips. Its terminal stderr (`286085461775`) confirms the missing table.
The runner stayed failed with replay forbidden. Worker observation completed,
the worker was reaped, and the session and fixture root were gone without
a descendant leak. `ORIGINAL-WORKER-TERMINAL-CUSTODY.private.json`
(`aec4655a5c53`) and `ORIGINAL-WORKER-TERMINAL-CLOSURE.private.json`
(`8b90e07720c7`) pin this runner's terminal evidence. At capture time, the
rest of the original failed-first tier was still in progress. Repeat the
tier after the fixture correction, then run a fresh full pre-push.

### S5 failed-first bootstrap deadline and source closure (2026-12-03)

| Failed check | Cause and causal coverage | Private proof |
| --- | --- | --- |
| `test_windows_bootstrap_durable` forged carrier and retained streams | An extra 5 s test deadline expired during real source preflight, and reusing one 25 s witness let it age between comparison branches. The fixed cases inherit the admitted deadline and use separate immutable originals. The exact local pair passed in 69.326 s with strict private imports. The archived path made one carrier call and minted history. The current path made zero calls and minted no history. The stream case verified exit 9, exact streams and reaping. | `bootstrap-forged-carrier-diagnosis-sol62/BOOTSTRAP-INHERITED-DEADLINE-AND-CLOSURE-FINAL.private.json` `85ed1405bf13` |
| `test_windows_bootstrap_durable` isolated preflight source closure | Cache eviction exposed a missing lazy producer in the copied source closure. The routine test opens a fresh SourceSession, copies the pinned readiness and guest-input dependencies and required scripts, and verifies holder closure before the isolated child starts. Actual preflight RED at 15.469 s and GREEN at 19.896 s both closed their children. | `ISOLATED-PRODUCER-CLOSURE-RED-GREEN.private.json` `865297e776bc` |

The original managed bootstrap command remains failed with 426 tests, two
failures and 18 skips. The worker closed. Earlier private trials stopped on
setup dependencies or source-origin guards and remain failed. The final
focused proofs are local.

The full failed-first tier closed with exit 1 after 9,794.372 s with its
source unchanged. Fourteen of 16 commands passed. Three cases failed or
errored across `test_ssh_automatic_program` and
`test_windows_bootstrap_durable`. Rerun both whole failed modules through
the managed failed tier, then run a fresh full pre-push.

### S5 Popen timeout event ordering (2026-12-03)

| Failed check | Cause and causal coverage | Private proof |
| --- | --- | --- |
| `test_ssh_automatic_program` Popen timeout | The 0.15 s timeout and duplicate-call refusal worked. The test counted one staging event before the original execution peer appended event two. The PID trace ties the late event to that child. The routine holds the peer before append and reproduces `1 != 2` on the archived 24-line method. The corrected fixture acknowledges the actual child PID before the real timeout and checks both events, duplicate refusal, EOF and reaping while preserving the 0.15 s communicate timeout and 5 s startup and cleanup limits. The result stays unknown with replay forbidden. The routine and original case passed in 5.157 s. Reverting just the old method reproduced RED in 3.561 s. | `automatic-popen-timeout-diagnosis-sol62/AUTOMATIC-POPEN-TIMEOUT-RED-GREEN.private.json` `b00ba3eb61af`, routine proof `AUTOMATIC-POPEN-ROUTINE-CAUSAL.private.json` `05301749a208` |

The second failed-first tier exited 1 after 227.936 s with source unchanged.
The bootstrap module completed 14 tests with three skips and no failures.
The automatic-program module ran 39 tests with this one failure. Rerun the
whole automatic-program module through the managed failed tier, then run a
fresh full pre-push.

### S4 Windows caller, source staging and fixture boundaries (2026-12-02)

These failures retain their original raw output and unfixed code. Native failures
and passes remain attached to their own operation and source; no later fixture
or diagnostic relabels an old result.

| Failure type | Routine causal coverage | Native scope and remaining limit |
| --- | --- | --- |
| Lifecycle caller used the deploy credential locator; reservation proof aged across wallpaper and lock. | `test_windows_s4_enrollment_callers` executes exact original/corrected statements with the real credential constructor and reservation proof. Both positive oracles run RED/GREEN, with no secret read, dispatch or repin on refusal. | Corrected full idle, lock and reference capture passed on `41fda4d9`. |
| Setup mode disagreed at two parser gates; child omitted QoS normalization; reader lost an archived original context. | `test_windows_s4_update_callers` runs exact parser/launcher/reader spans with the stock planner, QoS decision, archive mover and decoder. | The corrected Python/context/read-only inventory operations passed on `580311c7`. |
| Exporter assumed QEMU and TPM command names; native launch used numeric memfd names. | `test_windows_s4_uac_callers` executes both authentic exporter guards and the current stock process/identity checks over owned proc data; PID, birth, principal, image and argv denials remain. | Original bounds files were recovered and retained. This is separate from capture success. |
| PowerShell 5.1 nested array envelope was refused by the local causal reader. | The same caller suite checks the strict `{Count,value}` projection against retained native rows and malformed envelopes without changing compiler assertions. | Native `7fa4299f` exited 0; the local exit-1 reader and its closure remain. Offline projection and the exact routine oracle verified original RED and fixed GREEN without a native replay. |
| SYSTEM temp policy ignored TEMP/TMP and stopped the ACL proof before entry. | `WindowsS4UacSystemTempTests` executes authentic PowerShell setting, guard and finally spans against the observed OS boundary. It checks ACL denial, strict resolution, prior values and failed restoration. CI requires an engine, and Windows Package requires all fourteen compiled/PowerShell controls without skips. | `ee5021f6` failed before entry. Read-only `1411f0d6` proved managed `C:\Windows\SystemTemp` resolution. Corrected `d131a07b` bound process-only SystemTemp after ACL verification, ran all three unchanged strict cases and restored all three variables. |
| Ordinary desktop suite attempted an Administrators-owned ACL fixture under an ordinary token. | `scripts/test_windows_protected_install_role_authority.py` compiles the byte-pinned S4 caller and the current Kotlin caller, then runs their real process, PowerShell and JUnit behavior over finite identity/role boundaries. Exact owner-error RED, seven GREEN tests and fail-closed marker/timeout controls run after Gradle in pre-push and Fast Checks. | The full S4 suite failed before product diagnostic publication. The separate unchanged SYSTEM ACL proof passed. The current ordinary full-suite disposition is pending. |
| Protected update case reached product probes before refusing SearchHost; its caller had only woken the display. | The real dedicated driver checks protected foreground before product children. `test_windows_ordinary_task` requires the complete zero-child typed closure, rejects malformed proof and preserves the actual S4 failure. `test_windows_protected_settle_sequence` executes stock settlement before the real case-start boundary and refuses unknown or foreign holders. | Original `110710fe` stays `failed`. New case `bce7d762` is discovery only until its own native result and cleanup are collected. |
| Source-stage writer used a descriptor-limited wait. | `test_source_file_stage_writer` drives the exact preserved writer and fixed writer with a real high-numbered pipe and generated receiver, then checks partial writes, backpressure, deadline, peer closure and cleanup. The fix retains sanitized writer receipts. | The mechanism is proven locally. Native `d009ea06` and `f6b89b5c` returned the same receiver signature, with writer FD/error unmeasured. Fresh native source staging and seven-category idle remain required. |
| Default desktop tray census disagreed with direct native tray lookup twice. | `scripts/test_windows_tray_notification_oracle.py` compiles the actual original and corrected Kotlin consumer over five source-bound native records. S4 reproduces three default-desktop mismatches and passes two private-desktop records; the fix passes all five and rejects invalid desktop/class reads. | Native `3dbf01b3` proves both broad enumerators omit the stable real shell window. The explicit `FindWindowEx` query on the current desktop root remains subject to the complete native suite rerun; product tray code is unchanged. |

### Windows UAC suspended compiler image (2026-12-02)

The exact S4 visual capture `0a07df7c` refused at its first bounds edge
and was later settled closed. The original edge terminal identifies
`helper_unknown`. Native diagnostic `076be320` isolated the failing
`compiler_identity` check to the missing CIM image of the suspended
compiler. The child PID, parent PID, session, birth format and SYSTEM
ownership checks passed. Raw output `da77243da7d6` and closure
`8f0b116de089` retain the refusal and cleanup. The compiler job was empty
and all three handles were closed. The separate
no-resume probe `0d9d731c` read the exact 57-character image from the
same suspended process handle with job membership proven. Its raw
output begins `bfb4b26c550e` and its clean closure begins `907dc4ff4649`.

The current fix compares the image reported by
`QueryFullProcessImageNameW` on the retained creation handle to the pinned
compiler image. The pre-resume PowerShell test drives the native missing
CIM image through the real bootstrap and its byte-pinned S4 beforeimage.
It also covers failed and malformed image queries, a different image, and
parent, session and owner mismatches. The Windows Desktop Package suite
requires the paired tests to run without skips. Actual PowerShell 5.1
operation `7fa4299f` produced the expected `compiler_identity` RED on
exact S4 before job binding or resume. GREEN admitted both missing-image
representations and refused nine negative controls before resume. Raw
output `72dcf63db450` retains all 22 rows. The independent routine oracle
`bee1b1c47f4f` checked those rows after strictly unwrapping the
PowerShell array envelope. The original native capture scenario still
requires a rerun on fixed source.

### Windows checkout rules and SSH fixture replies (2026-12-02)

Windows Package run `46866771491` failed the new wake-journal checkout test
before its Git conversion assertion. A genuine Git CRLF checkout of the
preserved `971f4b02` source reproduced the same rule count of zero. Only the
test normalizes the control text. It exercises LF and CRLF inputs and still
requires exact raw fixture digests and a real no-rule checkout conversion.

Fast Checks run `46866771517` lost the first file staging reply in the real
kernel argument-budget test. Its retained timing was 0.348 seconds and its
reported failure was the socket client trying to decode an empty frame. The
same unchanged test passed on the local Mac. Controlled genuine socket runs
show the pre-fix fixture passing coordinator-only pressure to the simulated
guest and closing the reply socket before it reports a child launch failure.
The fixture now gives the simulated guest its own environment and returns
typed child launch failures before closing the socket. The two focused
same-client regressions are in `test_ssh_privileged_program`. The original
hosted child failure remains unknown. The unchanged kernel fallback and
one-execution checks remain part of the affected Fast Checks shard.

### GUI lease restoration terminal publication (2026-12-02)

The completed managed run retained one error in the GUI lease test for
lost cleanup acknowledgements. The first isolated run of the same
unchanged test passed. The original traceback records the public unresolved
result, and the underlying failed observation was unrecorded. A controlled
local socket test makes the actual derived owner complete the setting change,
publish its correlated terminal, and exit after the first status read checked
for the receipt. The same `GuiLease.cancel` path on the preserved pre-fix
repair returns `gui_lease_restoration_unresolved`. The fixed path re-observes
the same derived owner once and verifies the complete terminal and streams.
Withholding the terminal receipt keeps the case unresolved. The tests require one
reconciliation, unchanged original failure bytes, and exact owned cleanup.
They run in `test_readiness_gui_lease` and the affected suite. Original and
controlled evidence is in the private checkpoint-10 GUI lease packet.

### Retained wake proof and captured caller recovery (2026-11-30)

Original wake `2357fd94` used a fresh per-operation journal, lost target history,
and collided with an earlier native intent. `test_ordinary_wake_journal_scope`
always runs the same two positive oracles against that policy and retained target
history: two actual failures become two passes. The owned Unix peer commits a
real exclusive intent and closes the socket without an acknowledgement. Literal
fixture pins, captured SDK bytes from the test's own checkout, and real Git raw
JSON checkout checks cover the later provenance and ambient-source defects.

One DIRECT cancellation `6a9f4e17` won the original automatic loader's exclusive
execution slot and durably prevented the staged wake from executing. Complete
raw evidence and cleanup are retained in the original native-fence packet.
`test_windows_original_fence_kernel`, `test_windows_original_fence_capture` and
`test_windows_original_fence_observer` cover the kernel race, the two genuine old
SDK observation failures, actual parser-shape failure, credential-bearing refusal,
temporary-directory probing and four mutable-callback false positives. Each
preserved consumer is RED and its fix GREEN in routine discovery. Synthetic
parser records remain controlled test data; the separately validated native
receipt remains pinned to S1. Registration and normal journal settlement are
still required after publication, with no replay or implicit fence mutation.

The combined focused pass also exposed a reproducible observer-fixture setup
deadline. A real 0.75-second observation exhausted its old 0.6-second budget
before the required staging receipt existed. Setup now cancels only after the
actual SDK dispatch and staging receipt, then independently authenticates the
same consumed pending dispatch. The controlled old setup fails the receipt
oracle; the unchanged observer oracles pass with the fix. Production timeouts
and effect admission are unchanged. Original failures, the longer-budget
diagnostic and corrected focused pass are retained separately.

`test_operator_broker_one_use` runs nine identical refusal/close-success oracles
on authenticated original fragments and the fixed caller. Permanent purpose,
duplicate refusal and successful-close descriptor reuse are covered, with failed
close remaining UNKNOWN and never retried. `test_windows_native_caller_ownership`
retains seven updater failure groups: original-only observations, context stop,
duplicate/crash refusal, source namespace, publication and raw-before-postguard
ownership, including the genuine guarded Plan return boundary. Both modules run
their RED halves through ordinary discovery or the recorded changed-input gate.
Their source projections, provenance, checkout bytes and cleanup have independent
review; native broker and second-administrator updater cases remain open.

The pre-existing routing capture tag identified Current Rules instead of the
Direct Domains editor. `DesktopRoutingGeometrySemanticsTest` fails on the actual
old rendered bounds and passes after moving the tag; the summary-retention test
also passes. This proves the capture target, not a native Windows recapture.

### UAC Run baseline and NF5 bootstrap orchestration (2026-11-30)

Original UAC visual operation `6a0f4915` retained a Start-open baseline, then
existing Esc/Esc closed Start before Run; unrelated changed pixels correctly
failed the unchanged 90% Run-localization guard. Both original PPMs and whole
b6122 source are retained. Existing journaled Esc/Esc now follows the first
nonblack proof and precedes the settled baseline. The same actual old consumer
fails the new Start-open oracle; the fixed 51-test module passes 50 with one
PowerShell platform skip. Thresholds, key counts and no-replay remain unchanged.
A fresh full native UAC case on the published fix is still required; never replay
that original operation.

NF5's private enrollment bootstrap separately failed to serialize a genuine
Observation's frozensets and treated remembered `_Held` descriptor numbers as
proof that closed original handles remained open. The authentic whole719cf and
fixedc582 scripts are retained as inert nonmain fixtures. Routine consumers use
genuine Observation and local `_Held` handles: actual old3/8 RED becomes fixed8/8
GREEN. Normal discovery now also runs those same eight oracles on authenticated
before bytes, requiring exactly the designated three failures and zero errors;
there is no CLI-only RED enrollment. With absent nofollow APIs, actual serialized
bytes are retained at the authenticated writer's pre-open boundary: one serializer
RED remains required, while five POSIX FD controls honestly skip. This is no
Windows nofollow-writer or FD success. Unknown-object and unknown-close refusal,
live-original checks and known-close numeric reuse remain. This is orchestration
regression coverage, not
new native enrollment, cleanup authority or whole-fixture qualification.


### Current regression inputs and historical control cohorts (2026-11-30)

The first complete integrated pre-push retained all failures before edits. Six
collector current-source bindings and two lifecycle production pins still named
the former runtime; their source-admission guards correctly refused it. TUN
fixture requests also needed the accepted audit module role. Only current
binding data and that fixture input changed: historical beforeimages, causal
oracles, closed schemas and production guards remain. The five affected Windows
modules pass 74 tests without skips. Full managed failed-first remains required.

The current automatic binder now holds the private helper before capsule
creation. An old missing-helper control mixed with that current binder therefore
refused before demonstrating its historical vulnerability. An isolated,
authenticated cc2873b5 test cohort retains the complete old control, and the
current generation-refusal assertions remain unchanged. The preserved mixed
consumer errors; the repaired private consumer and its complete ten-test module
pass with observed child, FD and namespace closure. This is a test-cohort repair,
not a production guard regression or native qualification update. Authentic
checkout bytes, no-fallback controls, integration and managed checks are separate
gates.

Two Mac ACL fixture commands reached their existing waits during the same
desktop run. Original XML, commands and unfixed tests are retained. All 17 tests
in the two unchanged classes passed in a subsequent single-use Gradle run with
owned-child closure. The original host delay remains unexplained; the focused
rerun does not replace the required full managed Gradle rerun.

### Guarded saved plans outlived their source request (2026-11-30)

The original NG5 reader's fixed program was not submitted: its instrumented
carrier conflicted with the durable metadata callable guard. The reviewed
two-namespace composition retains both strict guards. Its actual stock cleanup
controls then exposed two further local failures: source drift at the bound
carrier constructor or saved-plan getter could prevent the plan from returning,
leaving 24 private snapshot FDs after SourceSession closure in each case.
Original complete sources, scripts, failures and consumed purposes are retained.

SourceSession now registers only its exact automatic binder's canonical config
and key snapshots before either guarded return boundary. Registrar code, globals,
closure and snapshot constructor/disposal are source-authenticated. Teardown uses
held canonical snapshot-close code, with no arbitrary runtime/process .close
discovery. The actual two same-consumer REDs become zero-leak GREEN; fourteen
ownership controls, eight namespace controls and the discovered 17-case public
routine pass privately, including its bounded always-run RED gate.
`test_source_saved_plan_lifecycle` is enrolled with its finite 26-source fixture.
Physical new-source reader qualification and original host reads remain separate;
remote UNKNOWN, current idle and retirement cannot be inferred.

### Reboot configuration, persisted intent and one-attempt cleanup (2026-11-30)

Actual old pure task ownership accepted a limited any-user logon trigger. The
same three counterexamples fail on the complete preserved helper; twelve fixed
controls require the ordinary SID while preserving the legacy highest fixture.
The corrected World uses the actual public index/name/id-or-null producer shape.
Whole old pre/post consumers miss selection, configured-mode and persisted-OFF
refusals. New schema4 explicit-off checkpoints join one controller/revision,
compare selected names across owners, and nest schema2 evidence of both false
persisted flags before cleanup.

Held primary/recovery reads model the actual newest-readable Kotlin loader.
Conditional fields, nested stats and effective resume-or-running flags exposed
separate source-derived false-fallback/false-OFF controls. Ambiguity now holds;
it cannot choose an older false record. Thirteen unchanged actual Kotlin loader
tests pass, with all original 2/3/3/5 RED groups preserved in routine reader tests.

Review also found an early probe CloseHandle failure retried in finally. The
actual old 52a9 consumer fails four one-attempt oracles. Per-open generation
records now burn the attempt before the syscall, retain unknown outcomes without
retry, close other unattempted handles, and permit fresh numeric reuse only after
known success. Actual inlined nine close and 46 reader tests pass; the combined
private batch executes 254 passes and ten PowerShell skips. Per-user, whole-off,
reader and close regressions run in ordinary agent checks. These controlled IO
peers are not Windows API or native reboot acceptance; original native pairs and
new genuine source qualification remain required.

### Proven storage admission rejection and a parser-invalid probe (2026-11-30)

CLI-007 now distinguishes a fully proven process-admission security rejection
from generic unavailability. Historical NE3 5c54358f remains UNKNOWN with retained
resources; the old parking-to-known-failure repair is historical evidence only.
The new branch requires the exact local no-owner envelope, four distinct request
UUIDs and identical harmless probes before/during/after the unchanged counterfeit,
empty helper census, unchanged installed/controller state, no updates.install and
identity-checked removal plus full closure. Owner UNAVAILABLE, unknown delivery,
unexplained probes, drift and incomplete cleanup still do not pass. Hostile
storage can block new processes; no availability remediation is claimed.

Actual Kotlin tests caught the former revision-status probe parsing invalid
before normal admission. The valid desktop interactive-status probe reaches
normal admission, then returns local UNSUPPORTED before owner/input/start access.
Three actual Kotlin controls pass, and thirteen authenticated old S_B source
blobs confirm that ordering for the baseline package. The complete old consumer
fails the same desired security oracle; the correction passes. Final private
Python checks execute 231 passes with five explicit OS skips. The new routine and
driver structured-proof checks are integrated; a fresh complete native row on
the new pair is still mandatory. No old UNKNOWN is promoted.

### Qualified component data becomes actual runtime regression input (2026-11-30)

Exact `43650f6d` Windows job141712344628 passed both Core-parent controls and all
four TUN qualification controls, including real old/fixed progress and genuine
error rejection. Its complete log is preserved with SHA88b1ad70 and the joined
component receipt14cb76ce. The production transition consciously retires the
temporary BEFORE-only guards. Routine GREEN reads actual runtime bindings; a
full production reversion must fail even with saved proposed data unchanged.
Historical qualifiers remain authenticated data, never a fallback.

TUN stage accounting retains the original census conjuncts and requires fresh
independent native scope/stage identity and closed audit receipts. Query budget
and context checks precede every native read; known unwind remains unconditional.
Original f497 cannot gain its missing independent binding retrospectively. The
normal native full-idle, resources-grant and stage-squat scenarios still require
new current-source qualification and complete passes.

### Ordinary Windows qualifier emitted first-use progress on stderr (2026-11-30)

The exact `8b5b56dc` Windows job failed two native qualification methods (eleven
assertions) before their API/PowerShell oracles: Windows PowerShell 5.1 exited
zero but emitted first-use progress CLIXML. The complete original job, helper
and thirteen beforeimages are retained under the source-transition integration
directory. The correction sets ProgressPreference only inside that child before
the unchanged EncodedCommand payload; the raw-stderr/exit rejection is unchanged.

`test_windows_tun_terminal_audit_hosted_qualification` now executes the authentic
old helper against real native Write-Progress for RED and the same payload through
the corrected helper for GREEN. Genuine Console.Error, Write-Error and throw must
still refuse. The original helper is retained; its tracked derivative removes
only one final empty line, with identical AST and an explicit hash. Local Windows
skips prove no native success. The next exact-SHA ordinary Windows job must run
these controls and the original API/PowerShell methods without skips before
qualification. Production observer/template remain unchanged until that proof.

### Retained status fixture created a permissive intermediate directory (2026-11-30)

Fast Checks shard 6 at `8b5b56dc` found one error and one failure in
`test_windows_status_caller_credential`: recursive mkdir applied 0700 only to its
leaf, leaving the journal group at 0755 under umask 022. The unchanged production
ownership guard correctly refused before the credential/staging frontier.
Complete original CI output and the entire unfixed module are preserved.

The fixture explicitly creates its owned group at 0700. A real child process
runs the authentic complete old module under umask 022 and reproduces those two
failures; the corrected actual consumer passes. All six tests pass under both
022 and 077, including unchanged production refusal of an actual 0777 directory
without permission repair. The routine module and two precise loader scopes
enroll this regression. Hosted Linux rerun remains required. Separate Maven
Central HTTP 429 errors explain the Gradle dependency failures/timeouts in the
same CI run; no product cause or relaxed timeout is inferred.

### Reboot selection oracle lacked a public location-ID join (2026-11-30)

Source-grounded list rows exposed only index/name while status selection used
owner-local IDs. The old Python World invented row IDs and concealed the missing
join. The additive desktop producer now returns its existing owner-local ID (or
null) alongside each unchanged index/name. The real unchanged Kotlin producer
fails two missing-ID assertions; the corrected producer passes five focused
inspection/identity tests with no skips. Privacy, read-only revision semantics,
selectors and the closed snapshot codec are unchanged.

`DesktopControlLocationInspectionJoinTest` runs in ordinary desktop tests. Native
reboot consumers must still require one matching row within the same controller
and revision and compare names across owner replacement. Combined persisted-off
and per-user-task oracle corrections remain private; these product unit checks
do not establish any native reboot pass.

### Historical provider regression compared the entire evolving catalog (2026-11-30)

The combined affected run found the original lease-provider delta test comparing
its historical whole catalog with the current catalog after manually removing
later actions. The new historical snapshot action was a legitimate additional
entry, so that equality failed despite unchanged provider policies. Removing
only that action from a private copy confirmed the sole cause. Original test,
policy, raw failure and before fixture remain preserved.

The regression now compares every field of its owned historical lease group and
its exact provider set, while a separate current-catalog parse/exposure audit
checks the complete live catalog. Four owned-group policy drifts still fail;
an invented action still fails exposure audit. The actual old single case proves
RED, and the fixed nine-test module passes. No production policy or frozen login
source changed.

### UAC CI check preceded its setup prerequisites (2026-11-30)

The integrated release-hygiene run caught the new compiled UAC check before the
package job's JDK, Gradle, native SDK and WiX setup. Its failure would have hidden
seven later prerequisites. The unchanged TEST-006 checker and its current-workflow
routine both fail on that actual YAML. Original YAML, checker/test source and raw
hygiene output are preserved under
`.runtime/windows-parity-20261107/codex/proceed/ci-discovery-step-order-beforeimages/`.
The check now follows all setup and precedes the existing continuation-aware
package build/upload steps. The same checker and six-test routine pass on the fix;
no native C#/PowerShell result is inferred from workflow ordering.

### New Windows helper and evidence bytes under Git checkout (2026-11-30)

Preventive real Git checkout qualification found 15 byte mismatches with the
preserved `79ed` attributes and Windows autocrlf. The new C#/PowerShell resources
and causal metadata were missing exact-byte rules. Their reviewed byte hashes
are authority inputs, so checkout conversion could invalidate source custody.
The narrow attribute entries preserve only these new resources and fixture
families. No fixture bytes are normalized or replaced.

`test_windows_parity_checkout_bytes` runs real Git add/checkout-index under both
Windows and Unix settings, with an unprotected text control. The actual old
attributes fail the same hash oracle; the fixed two-test routine includes that
RED and passes. Before attributes, provenance and raw logs are preserved. This
is checkout/component evidence, not native C#/PowerShell or UAC acceptance.

### Exact Windows recipe bytes in a coordinator verifier (2026-11-30)

The first extra NE6 artifact verifier compared the native producer's SHA with
local LF bytes and refused before registration/freeze. The authenticated native
snapshot and recipe agree on the Windows materialization, byte for byte. The
fixed binder verifies the complete snapshot fingerprint, source, exact producer
entry and recipe identity before reconstructing and compiling those exact native
bytes. Changed receipt, manifest, source or producer bytes still refuse. It
permits no general whitespace normalization or source-equivalence claim.

The actual earlier conditional and complete 5,682-entry snapshot are preserved
in `agent_tools/tests/fixtures/windows_fixture_recipe_binding/`. Its positive oracle proves
actual RED on that conditional, then the fixed six controls pass. The ordinary
suite also runs the RED through `red_gate`; the integrated seven-test run passes.
The actual corrected private verifier froze the four exact discovery artifacts
as `artifact-set-a1800882`. This is artifact-verifier evidence, not a NE6 install
or update pass.

### Private operator initialization, prompt ordering and lease-proof ordering (2026-11-30)

ND4 and NF5 private callers omitted registration initialization; one ND4 caller
also omitted its timer import. The retained actual whole callers and mechanical
AST fragments prove those NameErrors before native effects. The fixed fragments
reach genuine original-operation/backend guards with only the final external
transport denied. ND4's prompt sequence could reach the first timed review
before its profile requirement; the fixed caller gates that actual `review`
entry, alongside the existing execute refusal. A separate direct registry caller
uses one explicit read-only registered location rather than trying to add a
seventeenth copy. `test_operator_caller_preflight` runs ten actual-fragment
controls. Full operator sources and native identifiers remain private.

The original NF5 lease-prefix could acquire after only an earlier readiness
observation. Its qualified replacement first reaches direct wake admission and
gates acquire on a current pre-arm display witness. Exact before/fixed AST
controls use the real backend, lease executor and source/identity guards, denying
only external transport. The same old-source oracles fail twice, and the default
three-test routine proves that RED plus fixed GREEN. This guards proof ordering;
it neither reconstructs the missing original arming state nor models physical
Windows display inhibition. `test_windows_keepawake_caller_ordering` complements
the actual unchanged-keeper 346-second native discriminator.

### MCP bundle ambiguity and bound-resolver housekeeping (2026-11-30)

The ND4 discovery bundle has 16 registered immutable local copies, all of which
verify completely against the published checkout. The original MCP resolver
correctly refused an omitted location as ambiguous, but could not express the
explicit registered location already supported by standalone verification.
All original locations and registry bytes remain intact.

A new Windows plan may bind only its canonical registered
`bundleManifestLocationId`, retaining the original artifact, full-bundle,
repository-source and owned-file checks. Omission preserves legacy behavior.
The original plan, local binding and normalized receipt preserve the ID before
first effect. Correlation-only observers do not resolve a new bundle or rewrite
the binding. Actual preserved resolver RED and fixed verification of all 16
locations are retained under
`.runtime/windows-parity-20261107/codex/mcp-bundle-location-implementation/`.

Independent review found that the first bound MCP resolver still called the
registry housekeeping verifier. Its dry-run facade had masked creation of a
lock and deletion of temporary records. The preserved first candidate fails
the actual server resolver/real-registry marker counterfactual. The fix uses
the actual read-only verifier only for the new bound branch; legacy omission
is unchanged. The same counterfactual passes, and a real registered MCP stdio
component test preserves the real catalog through start/status/collect with a
controlled transport. These are component proofs. Routine
`test_windows_bundle_location` covers legacy shape, immutable pin, local
before-send refusal, observers after bundle loss and read-only admission. Fresh
published-source DIRECT and native MCP runs remain required.

### ND4 resource case parked after cache publication (2026-11-30)

Original `f4971a13` received a closed UAC input acknowledgement and retained
traffic, resource, pipe-race and exact-OFF events. Its last observed event is
`scoped-tun-cache-published`, followed by `owner-parked.json`. The park reason
and complete cleanup remain unproved. Preserve the original caller, source,
package and raw status under
`.runtime/windows-parity-20261107/codex/windows-vpn-nd4-proceed/f497-native-failure-custody/`.
Only original status or a reviewed bounded original-evidence observer may run;
no replay, holder adoption or case acceptance follows from OFF alone. A causal
regression and original native rerun depend on the actual reason.

### NF5 keep-awake display observation (2026-11-30)

Lease `89504dc7` remained active when a fresh sample reported sleeping. The
original was cancelled once and reached terminal/restored state with complete
streams. Exact source beforeimages and raw timing are retained under
`.runtime/windows-parity-20261107/codex/windows-reboot-nf5-proceed/active-79ed0026/`.
The native owner uses `ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED`
on the same thread. The last ready observation preceded owner creation by
about 52 seconds, and no display-at-arming sample exists. The cause is unknown;
changing APIs or periodic cadence has no evidence yet. A fresh guarded wake,
pre-arm-display and acquire discriminator subsequently held display readiness
through 346.323 seconds with the same exact owner and a fresh-client readback.
One cancel reached terminal/restored state with complete streams. The original
arming state stays unknown; no keeper implementation change is justified. The
caller-ordering regression covers the corrected qualification construction.
Remaining enrollment and product reboot acceptance are still open.

### Bootstrap DENY collection lost original custody (2026-11-30)

ND4 review `d3f5dd3d` had no input acknowledgement after its prompt expired.
The original guest owner exited with complete child EOF and empty closing
resource census, but the semantic join correctly refused DENY acceptance.
The collector attempted that join before retaining the hash-verified ZIP and
receipt, losing local custody at the refusal. The original beforeimage and
actual original evidence are retained under
`.runtime/windows-parity-20261107/codex/nd4-review-reconcile/`.

The fix retains only the validated original receipt and hash-verified ZIP
before the unchanged semantic join. A strictly proved refusal before input
may write a diagnostic, which grants no cleanup or acceptance authority. The
preserved collector proves actual RED and the fixed collector GREEN; all 67
focused tests passed. Missing, uncertain or possibly typed input still keeps
the executor UNKNOWN. Original status never submits another operation. The
native negative rerun and acknowledged DENY case remain required.

### Status caller supplied a Path instead of an absolute string (2026-11-30)

The private status caller refused `credential_path` before credential reads,
staging or native effects. Its recorded composition passed a `Path` to the
existing strict `SecretFile` boundary. The corrected caller passes an absolute
string; all three actual fixture status queries then succeeded. Routine
`test_windows_status_caller_credential` executes mechanically extracted actual
before/fixed caller fragments through the real public status, original-operation
and credential boundaries. The preserved before fails and the fixed path reaches
an explicitly denied staging frontier. The portable unsupported-coordinator
control refuses before path/file access. No native or secret transport is mocked
into acceptance, and full operator sources remain private.

### Hosted Windows tray and file-dialog capture refusals (2026-11-29)

Hosted exact-source run `46306651205` on `aaf5af79` failed its capture step.
Artifact `15329260287` retained 118 files, including 53 scene PNGs and four
refusal frames. The disconnected tray scene could not identify its overflow
chevron; the connected tray scene did not find the expected Java executable's
UID-2 registry entry; both file dialogs reported target missing although their
retained frames show the dialogs. These are observed refusals. The JDK native file-dialog owner and the legacy tray locator prerequisites
explain the selection failures; the UID-2 registry omission itself remains unknown.

Original logs, artifact hashes, refusal frames and unfixed beforeimages are
preserved under `build/visual-discovery/aaf5af79d036/`. The run has no capture
provenance stamp and cannot satisfy visual acceptance. The file-dialog fix binds the exact constructed Java dialog peer rather than
requiring its native owner to be the Compose window. The tray fix joins the
exact owned native icon rectangle with visible MSAA button/tooltip/bounds and
Explorer generation, with bounded re-observation and one owned helper. Actual
preserved-source RED/GREEN is retained for both; routine desktop tests cover
identity, refusal, frame brackets and unresolved helper ownership. Integrated
compilation and all 57 focused desktop tests passed. The full hosted native
rerun remains open. Secure UAC has its own owned-VM evidence gate.

### Legacy original status snapshot and exact older table diagnostic (2026-11-29)

The older `ee4a2885` original's version-2 intent uses the version-1 authority,
which fingerprints both the identity key and public trust. The authenticated
snapshot reproduces its complete original authority, while the existing helper
refused `status_trust_schema` before transport. The complete `aaf5af79` observer,
exact `6a67` remote programme and provenance are preserved in
`agent_tools/tests/fixtures/legacy_original_trust_snapshot_before/`.

The fix accepts only the two explicit intent/authority schema pairs and selects
only the configured outer `known_hosts` row. The key pin and all other route
facts remain authenticated by the complete original digest. The preserved
helper proves actual RED, and the fixed original-only path proves GREEN with
real private files and held descriptors. Changed keys, routes, markers, snapshots,
unknown originals and uncertain replies still refuse before effects.

Preventive qualification executes the exact original `6a67` programme on an
owned large table and retains its real overflow refusal. Only its reviewed
source hash joins the existing `26ff` diagnostic hash. The bounded derivative
still rejects prepare and nonempty requests, preserves real parent and control
generation refusals, and can only publish an exact original end. The first
complete unchanged original capture is retained before a diagnostic. This is
offline causal evidence; no native `6a67` failure or end has yet been observed.
Eight causal cases and the final 118-test compatibility batch passed without
skips. Routine discovery and explicit fixture dependency scopes cover them.
Raw RED/GREEN logs and handoff remain under
`.runtime/windows-parity-20261107/codex/fixture-access-20261129/ee4-legacy-support/`.
The original native rerun remains required after publication.

### Original gateway reboot diagnostic and fresh-channel table preflight (2026-11-29)

The authenticated original-channel observation on `ccf5d784` retained two
complete captures. The first returned the original table-limit refusal. The
bounded diagnostic returned an exact end with `prior: null` and a different
gateway boot from the retained READY receipt. A same-boot-only check discarded
that reply before the existing `gateway_reboot_end` classifier. Both published
observers and the actual native reply are preserved. The causal regression
proves their actual RED and the fixed direct terminal/witness publication and
readiness typed reboot proof. Complete EOF, exit, stderr, uncertainty, original
receipt, correlation and boot checks remain required. The supported native
original `10c9` rerun on published `aaf5af79` retained both complete captures and
positively ended that exact original with its correlated terminal and witness.

The current producer had the same 64 KiB socket-table limit and launched its
master before reading that table. The actual emitted prepare action failed
after its launch boundary on a large valid table. The fixed producer reads at
most 1 MiB only for `/proc/net/unix` and runs its existing absence census before
stage creation, secret files or launch. Invalid, oversized and occupied tables
now refuse before those effects in the causal fixture. The 256-read, two-second,
complete EOF, generation and parser bounds remain. Other files keep 64 KiB.
The exact original `26ff` source and whole current-producer beforeimage are
preserved separately. Historical reader tests use those retained sources.

The final focused batch passed 110 tests without skips. Existing gateway-reboot
family tests now compare each family against its own selected source bytes.
The new causal tests are enrolled in ordinary agent discovery and the declared
fixture scopes. Raw evidence, actual RED/GREEN logs and the handoff are under
`.runtime/windows-parity-20261107/codex/fixture-access-20261129/gateway-reboot-diagnostic-refusal/`.
Fresh native preparation remains gated by every original prior intent.

### Restored sibling source left a stale reboot role pin and variant expectations (2026-11-29)

The complete managed pre-push pass found two local regression causes. Reboot
planning refused `frozen-postboot-role-runtime` because the saved sibling patch
changed `windows_runtime_branch_cases.py` while `POSTBOOT_ROLE_HASHES["runtime"]`
still named its previous bytes. The same preserved `RebootFamilyTests` produced
29 assertion failures and one derivative error in 14 tests, then all 14 passed
with only the reviewed runtime pin updated to `c7b13b50`. Broader existing
host-job, dispatch and role-custody checks passed 256 tests with seven
PowerShell-unavailable skips. The original role guards remain in those checks.

The existing variant-set test also omitted `sibling-grant` from its three
literal expectations. Its preserved test failed on the restored intended
variant sets. Updating those expected all/grant/sampled memberships passed all
37 tests in the variants, sibling composition and route modules. Existing
routine coverage catches both causes. Full beforeimages, original managed logs,
patches and actual RED/GREEN receipts are preserved under
`.runtime/windows-parity-20261107/codex/reboot-regression-fix/`. Windows reboot
and sibling native acceptance remain required.

### Original SSH status after an authenticated host-trust append (2026-11-29)

The selected original channel's status refused `nested_original_authority_changed`
after the gateway trust file gained a 101-byte append. The retained pre-change
snapshot reconstructs the original complete authority hash with the existing
source-pin and device normalization. The complete unfixed observer and provenance
are preserved in `agent_tools/tests/fixtures/original_trust_snapshot_before/`.

`test_original_trust_snapshot` proves the preserved observer's refusal on the
same appended-trust fixture, then proves exact end observation with the fixed
status-only snapshot input. The input authenticates against the original
recorded authority, holds the original trust bytes, and requires exact prefix
continuity plus the live route and key guards. It rejects changed trust, unsafe
paths, foreign identities and uncertain captures. A local OpenSSH parser control
checks the effective trust options without connecting. Routine agent discovery
includes the regression. The published `aaf5af79` native rerun ended the exact
`10c9` original; the independent older original still needs its own supported
observation. Each native operation retains its original identity.

### New UAC identity crops touched antialiased control corners (2026-11-20)

NG5 approval `9aa29f7b` refused `instance_uac_frame_unrecognized` before any
key. Its eighth identity crop, `[437,697,844,733]`, touched the No button's
antialiased corner: pixel `(842,728)` changed from `e5ebf1` to `e4ebf0`
between reviewed frame `de17b9cc` and the genuine decision frame. The original
private frames and profile remain under recovery `.runtime/windows-uac-*`.
The complete unfixed `06c0be3e` UAC module and sanitized dialog regions are
preserved in `tests/fixtures/windows_uac_crop_edge/`; provenance records both
original and sanitized hashes. Only generated account and machine names are
blanked; button pixels, empty-field caret and geometry are unchanged.

`test_windows_uac_crop_edge` constructs the old profile from preserved source,
shows its exact matching fail on the second frame, and requires the new reviewer
to reject the unstable crop before retaining any profile. The same rejection
assertion fails against the unfixed reviewer. Inset identity crops match both
frames exactly. The rule checks only identity crops and `account` on newly
reviewed profiles, after the original safety checks: a non-straight channel step
of at least 8 in the boundary band (one pixel outside and the outer two pixels
inside the rectangle) refuses with `windows_uac_profile_crop_edge`.

Existing profiles keep their original load and exact-match behavior. Dedicated
focus-border crops and route-transition crops retain the second administrator's
focus and state-change proof. All four UAC packet modes remain byte-identical
to the unfixed source; sign-in alias pins are unchanged. The regression is in
ordinary affected and hosted agent-test discovery. This is a review-tool fix,
not a native acceptance result: the original prompting scenario still needs a
new owned run after integration, preserving the original refusal.

### Combined test execution: inner causal cleanup was skipped (2026-10-20)

The original nine-module, one-interpreter run completed 263 tests with two failures
and 23 errors. An expected before-source assertion escaped an inner
`TestCase.debug()` call before its registered cleanups ran. Later tests inherited
a fake Python executable, PID function, sleep function and ProgramData value;
their real subprocess launches then failed. The original run and 166 source/data
beforeimages remain in `combined-test-interpreter-contamination-v1/`.

The correction gives each of the three inner cases an owned `TestResult` and
calls `TestCase.run()`. It rethrows original exceptions with their tracebacks,
groups multiple body/cleanup failures and refuses skipped or unexpected outcomes.
Original causal assertions and before/current expectations remain unchanged.
`OracleInterpreterCleanupTests.test_whole_original_barrier_pair_restores_interpreter_and_real_child_launch`
executes the complete preserved `a7d3e8f0` source and the same barrier-pair oracle:
the original pair passes but leaves all four real globals changed and cannot
launch its actual Python child; the fixed whole source restores all four and
the original child exits zero with complete streams. This is a local test defect,
not a Windows product failure or native acceptance.

The seven-path proposal `ac3a8e33` is adopted with finite dependency rows in the
ordinary affected/prepush suites. Root reran the original nine modules together:
264 successes, no skips, receipt
`5bae4b37ca398c2aa8e4b02ea669aa5222dbd1e7b15c9cc78e42864d698667db`.
The 59 historical source fixtures and production planner/owner/task bytes remain
unchanged. Final broad prepush and exact-SHA CI remain required.

### Metadata observer disposition: stale report-only guest PID (2026-10-20)

The original exact-observer disposition guarded and retired the correct owned
host process, but its top-level report still named the older guest PID 152 instead
of the observed failed metadata PID 7820. The complete `03ad7964` before caller
and original positive qualifier are preserved. The registered
`render_metadata_disposition_caller` derives only that report field, producing the
authentic complete `1132d687` correction. The same whole positive oracle reaches
the original report assertion and fails, then passes on the correction under
inert original process/pidfd/signal/RPC peers. No test sends a real signal.

Proposal `b4ba5ece` is adopted in the existing owned-actor recipe case; its
ten-method inventory is unchanged. A controlled peer's single extra EOF newline
was removed with its complete AST unchanged; authentic original bytes remain
separate preserved evidence. All ten recipe cases and four capability checks pass
on the composed canonical source without skips. Source/proof mappings are in
`windows-product-runner/metadata-disposition-routine-preparation-v2/`. This
report-only regression does not change the original UNKNOWN metadata outcome or
authorize replay; the separate once-only host disposition retains its actual
positive exit/absence and EOF evidence.

### MSI metadata: method results entered the row stream (2026-10-20)

The complete metadata reader failed on Windows at the first `_Tables` consumer
with `Cannot index into a null array`. Guest PID 7820 exited 1 and its original
status was consumed. No metadata evidence file or installer action had started.
The host observer timed out, so its original operation remains UNKNOWN and
abandoned. Its exact owned process was subsequently retired once; the separate
disposition finished with full EOF, positive process absence and unchanged source
closings. This does not qualify the original metadata operation.

The preserved complete body is
`4eab4f008f2d23a87196f9893e8b35df96646201d852c6638448ba7523732de8`.
The registered `render_msi_metadata_body` getter adds only `[void]` to `Execute`
and `Close`, preventing their success values from entering the returned rows.
Real PowerShell with declared view/record peers reproduces 24 positive-oracle
failures and four true-void successes on the original, then 28 successes on the
fix, with exact record/view releases. The actual Windows COM return kind remains
unknown. The complete recipe suite now has eight POSIX and two PowerShell cases;
the four capability probes require that exact inventory. Source, raw native
failure, beforeimages, causal matrix and nine-path routine adoption are under
`windows-product-runner/posttransfer-msi-metadata-rows-cause-preparation-v1/`.
The corrected complete reader subsequently passed on Windows PowerShell 5.1 in
original tool session `8394`: natural exit zero, complete 102,640-byte stdout,
empty stderr, both EOFs and all 51 held input generations/hashes unchanged.
The 74,621-byte metadata file was read through its original guest file handle,
physically verified and closed. Qualified receipt
`c3bcb48a850e8bb7eb4c95bb6b3a6e154fbbccca8fa0754c8063db530d9daa4f`
and completion `cdb84e1045ee126abbed4c985f75e480e84b29b92d67b2a1f0f4e1ea161a5efa`
are under `windows-product-runner/posttransfer-msi-metadata-fixed-current-preparation-v1/`.
This qualifies the read-only metadata flow, not installation or product acceptance.

### Initial SYSTEM intake: protected OS hard links and caller typo (2026-10-19)

The first complete intake stopped at `file-type-reparse-link` while examining the
fixed System32 executables. Preserve original guest exit 1 separately from its
UNKNOWN host observation. After exact observer retirement, a new read-only native
query observed two links on both PowerShell and Windows Installer, with regular
non-reparse types, TrustedInstaller ownership and protected ACLs. The proposed
role-specific fix retains the universal single-link guard for transferred files;
only the two exact protected OS paths may admit their observed link count. The
fixed Windows full intake passed in original tool session `80482`, exit zero,
with full raw EOF and all 49 held source generations and hashes unchanged.
Qualified receipt `12c58a279189481e25139f87ae6d1d8d8ec46110695dd0cf521bf27d6d3b146d`
retains the full native pin/ACL/token/kernel/bootstrap closing observations.
The canonical Python planner, Python owner and PowerShell owner now share this
narrow role rule. Their registered ordinary-task suite passed all 28 tests without
skips, including 38 actual C#/PowerShell decision controls against declared API
peers and authentic whole-before Python guard failures. These peer results do not
qualify the native Python owner, task launch or installation. Original
observations, beforeimages and portable controls are under
`.runtime/windows-parity-20261019/windows-product-runner/windows-protected-os-pin-policy-preparation-v1/`.

The separate earlier caller failed before guest-exec because `__name__not` was
parsed as an attribute. The registered whole-caller getter authenticates the
153,074-byte original and derives only the missing space. The same whole-entry
oracle produces the original AttributeError with zero guest-exec calls, then
success with the complete registered decoder exercised. A lost-ACK control still
retains the original request and descriptors without another frame or replay.
`test_windows_native_packet_recipe` now contains eight POSIX cases plus its
separate PowerShell diagnostic. Canonical execution with the verified PowerShell
runtime passed all nine cases and all four capability checks without skips.
Exact 13-path adoption and causal evidence are in
`windows-product-runner/system-intake-caller-lexical-recipe-preparation-v1/`.
These are tooling controls; installed Windows acceptance remains open.

### Windows resume: public subscription-mode entrypoint (2026-10-19)

The desktop public argv adapter rejected schema-valid `source set subscription`
because it used nullable legacy-command translation as typed validation. The
owner already supports mode-only subscription selection. `DesktopControlMutations.accepts`
now validates the shared grammar independently of legacy translation; owner
validation, persistence and epoch/revision guards are unchanged.

`DesktopCliSourceModeParityTest` exercises the actual argv parser and authenticated
owner transport in human/JSON modes: empty/remembered selections, explicit IDs,
durable no-ops, invalid arguments, stale owner/revision and missing pinned owner.
The preserved implementation produced three failures in five tests; the fix
passed all five and the 31-test adjacent slice. Beforeimages, raw logs, JUnit and
the exact mapping are in `.runtime/windows-parity-20261019/cli-entrypoint/`.
Ordinary `:desktopApp:test`, managed prepush and platform CI discover the class.
`scripts/test_packaged_cli.py` now performs matching real-launcher selections and
readbacks; installed Windows baseline RED/fixed GREEN remain native gates.

The first full desktop run had 1,284 tests, 111 skips and one existing Linux
update-watcher test failure at its ten-second wait. An unchanged independent
focused execution passed in 5.906 seconds. Original blocked phase/PID were not
retained by that fixture and remain unknown; logs and source beforeimages are
preserved under the same packet. A separate owned phase discriminator proved that
external fake-sleep actors can consume that observer; its same original child
finished naturally after release. The test now prefixes the actual watcher with
`sleep() { :; }` and makes the otherwise reachable fake executable exit 97.
The authentic before-source test with that declared tripwire input fails at
expected exit 1 versus actual 97; the fixed five-method suite passes without skips.
The production helper, 300 attempts, ten-second observer and absence assertions
remain unchanged. The joined receipt is
`cli-entrypoint/unrelated-desktop-failure/tripwire-causal-v1/summary.json`
(SHA-256 `419c24313614816e97ca0c05d99fb9b03fa301aa6aa274625e0d92d6e3344b10`).
That controlled cause does not establish the unretained historical phase. Fresh
complete prepush remains required; do not relabel the original run green.

### Fresh Windows fixture: sync-database advisory (2026-10-19)

The Arch preflight rejected the policy-correct single swtpm UID difference when
pacman also emitted a missing sync-database advisory. All six installed-package
queries emitted that advisory; five returned zero alterations, while swtpm's
physical tss/root/0750 metadata matched its pinned tmpfiles policy. The exact
original native result and helper beforeimage are retained under
`.runtime/windows-parity-20261019/windows-fixture/direct-package-integrity-v2/`
and `package-integrity/`.

`swtpm_runtime_owner_accepted` accepts at most one exact, bounded advisory prefix
before the mandatory UID warning. Return code, alteration count, policy, physical
type/owner/mode and all source/held-byte guards remain unchanged. Unknown warnings,
checksum differences, duplicate/reordered/malformed lines and changed metadata
still refuse. No host package/configuration or CA-directory change is required.

`test_windows_vm_deploy` now covers the actual retained helper and complete emitted
preflight. Same-positive preserved-source RED has four designated assertions
across two tests, zero errors/skips; fixed-source GREEN passes both and the full
18-test module. Authentic beforeimage/provenance are in the routine fixture
directory. Actual causal proof is `package-integrity/actual-causal-v2/summary.json`
(SHA-256 `13c61efb5596b7f8eb56650921abdb0aaee338bcc9c0130c6fcd64254b0ea476`).
Affected selection finds 513 transitive consumer modules for these four paths;
no dependency-declaration change was needed for that parser delta. The original
direct preflight and current MCP preflight both passed the exact repaired helper.
Fresh complete prepush and final exact-SHA delivery remain required.

### Fresh Windows command and task tooling (2026-10-19)

The missing RPC argument and absent `INITIALIZE` global are whole-caller failures
before guest command submission. Authentic complete callers reproduce their
`TypeError` and `NameError`; the actual `windows_qga_transfer` caller factory
passes in a fresh Python `-c` namespace with no `__file__`, the registered current
artifact producer and the same bounded peer. The routine QGA suite also covers
original-reply retention after parsing/journal failures, write-zero refusal,
source/guard checks, raw-file generation through publication and no-unwind parking.
These controlled peer results are not native Windows acceptance.

Native setup preserved three distinct launch/task failures: an omitted XML
RunLevel despite genuine Limited native facts; a 35,599-unit encoded command
that could not start, with the task independently never run; and a saved source
whose SYSTEM-created file defaulted to Administrators ownership. Original raw
streams, XML, caller sources and native token observations remain under
`windows-fixture/`; the V5 context and causal-map receipts retain the repaired
ordinary-user task result without rewriting earlier failures.

`test_windows_artifact_transfer` now executes the authentic oversized producer
through its launch boundary, proving old oversize submission versus current
prelaunch refusal and a bounded saved-source plan. Its native PowerShell helpers
exercise exact before/current progress headers, atomic directory creation and
explicit source-owner assignment. Those three actual PowerShell cases remain
skipped on this coordinator and must run in the qualified Windows VM. The
original progress query emitted CLIXML despite exit zero; the old directory
method `::New` resolved as a constructor. Their original failure and corrected
native observations are preserved separately from the pending canonical reruns.

`windows_ordinary_task` and its actual retained owners now provide the canonical
task policy. Omitted RunLevel requires exact independent SID, Limited/Interactive
and typed COM facts; ambiguous values refuse. Final review also found that an
extra ComHandler could accompany the expected Exec. The preserved 5d planner
accepts that same forged action set in the actual validator RED; the fixed policy
requires exactly one Actions container and its sole Exec. The focused module has
13 tests: 12 pass and one real-PowerShell case is skipped. Its native packet keeps
the original omitted-field RED and adds a 14-control current GREEN procedure;
execution remains pending. Original 13-control native evidence stays unchanged.

The final transfer/QGA routine slice has 35 tests: 32 pass and three native
PowerShell cases are skipped here. Native-test runner review also reproduced
post-launch attachment interruption and constructor uncertainty on preserved
before-source. The fixed runner reserves its original object before construction
and retains the original exception/streams through closure, without inferring
no-start from fields that Windows may not yet have assigned. Physical native
identity/path/retained-assets checks also have actual before/current regressions.
The final focused receipt is
`qga-transfer-preparation/routine-regression-qualification/final-focused-summary.json`
(SHA-256 `f4ff7582c6a500bf5ea60e90ab55b139ac9a9f5733d1f317736d8a62708e4309`).

The current source/fixture manifests and exact before/current routine boundaries
are in `qga-transfer-preparation/routine-regression-qualification/owned-handoff.json`
and `windows-product-runner/preparation-v1/canonical-owner-handoff.json` beneath
the active evidence root. Native causal proofs, complete original direct and
matching MCP scenarios, final selection and managed checks remain required.

The new canonical PowerShell owner and original XML also need exact-byte Git
attributes. Existing authenticated old attributes reproduce conversion of the
owner on a real Windows-style Git checkout. Two exact `-text` entries preserve
both inputs; the expanded checkout module passes all 15 tests, including its
causal before/current pair. Latest beforeimages and result are retained under
`checkout-byte-preflight/`. No native Windows outcome is inferred from Git tests.

### Current managed checks: readiness and aggregate deadline (2026-10-19)

The original serial worker completed 6,963 tests across 513 modules in 3,537.226
seconds: two failures, one error and 200 skips. Its managed coordinator had already
been killed by the 3,000-second outer wait. Both original processes are now absent;
the worker result is preserved separately from the failed managed call. Full raw
artifacts, plans and 52 source beforeimages are in
`.runtime/windows-parity-20261019/prepush-failure-investigation/natural-worker-terminal-v1/`.
No passing prepush receipt is inferred from that terminal worker.

The two routing-diagnostic assertions observed an empty expected stderr prefix
and a live parent where an exited parent with an inherited pipe was expected.
The original child startup stage was not retained. The fixture used an unqualified
50 ms measurement; controlled delayed-entry executions reproduce the precise two
assertions on authentic before-source and pass with explicit readiness. Production
deadlines and classifications are unchanged. The 14-test routine module passes,
including held-pipe refusal, raw partial capture, cleanup failures and positive EOF.
Authentic fragments/provenance are under `fixtures/android_routing_readiness/`;
the exact retained receipt is `readiness-actual-focused-v1/summary.json`. Independent
review found no remaining actionable ownership or exception-custody issue.

The aggregate managed limit could not fit the measured suite. Optional managed
batches preserve all modules in their original consecutive order, with 16 per
command and the separate SSH gate once. (The 2026-11-07 merge keeps `dev`'s gate
plus two halves in `_commands_for`, so the batches parameter of
`managed_agent_check` is covered by `ManagedBatchTests` but no pre-push path
passes it.) The largest original measured batch is
1,563.478 seconds, below the unchanged 3,000-second command budget. A scoped owner
requests the existing runner's SIGTERM cleanup, keeps its original handle and
lease through worker/session closure, and captures both raw streams to actual EOF.
Crossing the work deadline remains a failure even if exit zero races with cleanup.
Authentic old `_run` and unbounded selector each give a designated causal assertion
RED; eight new controls and the 126-test adjacent slice are GREEN. Evidence and
beforeimages are under `managed-budget-causal-v1/` and `managed-budget-before-v1/`.
Final source-loader enrollment, complete prepush and exact-SHA CI remain open.

The generated Android batch-shell fixture also exceeded its 30-second limit in
the original first normal case. Its raw child channels were not retained by that
exception. A separate owned observation passed the normal case in 25.99 seconds,
then timed out during the file-drift case with nine complete frames. The original
cause remains unknown; finite phase/utility diagnostics are in progress. No
production step deadline changes. Controlled ten-command entry delays stay inside
each native 20-second watchdog but reproduce the old aggregate 30-second fixture
timeout. The finite fixture observer is now 252 seconds: ten 20-second steps plus
52 seconds of measured housekeeping. This is an observation allowance, not a
completion guarantee. Separate same-size/mode/inode file mutations proved both
old shell `test out && test err` guards could continue after a false left side.
Explicit `test ... || exit 1` at both sites now refuses with exit 1, retains the
spool and emits no CLEANED/EOF acceptance.

The current complete 59-method module finished naturally with zero assertion
failures, one error and one expected platform skip; original pipes and cohort
closed and all 50 input generations matched. Both generation-guard methods pass.
Its error is a new before-fixture assembly defect: `textwrap.dedent` cannot remove
method indentation when authentic multiline actor text contains column-zero
lines, so parsing raises `IndentationError` before a historical child starts.
The original error and current beforeimages are preserved. An unchanged-byte
class wrapper passes the actual old-loader RED/current GREEN and the same failed
real before-30/current-252 scenario: two tests pass in 99.551 seconds, with EOF,
positive cohort closure and all 50 input generations unchanged. The routine
module now has 60 methods. Exact owned paths, hashes and receipts are in
`evidence-audit/installer-completion-v1.json`
(SHA-256 `5f4a5739dd52b6afe765c1b824f1724a6dd15d8322b8c42caa0facdb282c4b1b`).
No full-module GREEN is claimed from the original failed run or this focused pair.

### Generated-program transport and source ownership (2026-10-19)

The reusable SSH program owner retains each immutable operation and its original
child through both raw EOFs and source closing. Ordinary coverage now includes
small and saved-file programs, exact arguments/cwd/streams/exit, pending and
duplicate observations, conflicting requests, concurrent publication, source and
credential drift, attachment/write failures and SSH exit 255 without replay.

Authentic beforeimages expose separate defects: source inspection without module
registration, the saved SDK client's missing import path, reordered request keys,
changed loader/import code executing before validation, and a copied worker losing
the selected channel's original source namespace. Current routines execute the
real complete producers or workers against the preserved variants. The source
loader checks the complete expected manifest before module execution; the worker
holds the original source namespace through program closure. Swapped bytes and
same-byte inode replacement refuse, while after-start drift drains the original
child and remains unknown.

A real kernel `E2BIG` witness fails before any inline child starts. Its preserved
owner reports unknown; the fixed owner records definite no-start proof, binds one
saved-file plan to the same program/arguments and executes it once. Other errors,
saved-plan failures and uncertain outcomes cannot acquire that proof. A separate
actual fast-child witness exits before auxiliary process inspection; the fix uses
the retained original handle's known exit without inventing birth metadata and
still requires both EOFs. Windows discovery controls also check these POSIX suites
with `pwd` unavailable before their platform skips.

Routine ownership is in `test_saved_program_introspection`,
`test_ssh_program_mcp_client`, `test_source_expected_manifest`,
`test_ssh_program_selected_source`, `test_ssh_saved_program_force` and
`test_ssh_program_execution`; their authenticated fixtures live beside them.
The final combined source-bound slice passes all 53 tests. Direct configured-host
small and oversized programs and matching actual MCP requests all pass, including
pending/same-child reconciliation, conflict refusal, exact Unicode output/argv/
cwd/exit 7, both EOFs and source closing. All 38 SDK calls each forward one request
and close their original server streams. Receipt
`program-tool-native/native-direct-mcp-qualification.json` has SHA-256
`d286099b9a9899e27bde4236b04a7367b3ebf13ff6173737b50c9225ac2f29b1`.
The original 23 code inputs are unchanged through closing. Final content/version,
dependency enrollment, managed prepush and CI remain open. These tool witnesses
do not qualify Windows package, installer or product acceptance.

The final 748-server/676-policy refresh opened a new five-hour channel and passed
its small program. Oversized operation `bc6ed15f-36ba-492a-88ac-13eaca58fa10`
ended UNKNOWN with `SshConfigError`. The actual worker preserved only the class,
losing the original message, traceback, phase and inner refusal. Its captured
child field is null; that alone is not no-start evidence. The original keeper is
independently absent and no matching automatic-stage intent was found. The exact
read-only argv rebuild and nine native channel statuses now pass, which does not
identify the original cause or permit replay.

All 26 source beforeimages/generations, immutable request, original worker/owner
and SDK frames are retained under `program-tool-native/final-748-676/`.
The joined boundary receipt has SHA-256
`27f37cecb4b0366f7872e9343ac1094788482c045163a4cbfb879cfbf32624ac`.
A narrow diagnostic regression/fix now covers the real worker and selected
admission boundary: private bounded exception/typed-refusal/raw evidence from the
same observation, retaining primary failure and custody. The authentic 780 worker
loses this evidence in the same controlled pre-automatic exception RED; current
source preserves it GREEN. The final two-module slice passes 33 tests, including
12 new controls for primary-error identity, same-observation/default-ABI capture,
UNKNOWN retention, success disposal, write/callback/overflow handling and context
isolation. Earlier bootstrap/import/intent-read failures stay outside this scope.
The focused summary is
`program-tool-native/worker-diagnostics-preparation/final-focused-summary.json`
(SHA-256 `ef63a1728be2b2d63849d2cb4351f84c74f5d67edd9a3941a31a1e4654c72acf`).
Original UNKNOWN remains unchanged. The exact owned 315 channel was retired with native
absence and matching current-MCP ENDED evidence before source edits. At that
checkpoint, new native proof and the seven unsubmitted Windows requests remained
blocked on qualification of the diagnostic source and fresh policy/channel.

The final coordinator guard's source change required retiring the exact owned
verification channel. Its first read-only probe stringified a missing optional
config as `None`, while the original provider uses an empty argument to select
the owned default config. The original native refusal and complete helper
beforeimage are preserved under `fixtures/retirement_default_config/`.
`test_ssh_owned_channel_retirement` exercises the actual complete before/current
probe against real owned no-follow config files: causal RED/current GREEN and
16 focused passing tests. The corrected native probe, sole owned exit request,
independent process/control/listener absence, authentic ENDED publication and
current-MCP terminal observation pass. Joined receipt
`program-tool-native/retirement/retirement-qualification.json` has SHA-256
`4f10f09e419f1e0f97424459b55f40fe8e66e76a0945a0828c384a30c9a6232b`.
No historical connection is restored and unknown outcomes permit no repeated exit.

### Current recovery failure boundaries (2026-10-19)

The following finite ledger supplements the historical failures above. New
observations do not replace original UNKNOWN outcomes or constitute package/product
acceptance. Evidence paths below are relative to `.runtime/windows-parity-20261019/`.

| Failure or boundary | Known cause and current evidence | Coverage and remaining gate |
| --- | --- | --- |
| Historical companion99/102 mismatch | The original failed N report compared a stale99-case expectation with its sealed102-entry Linux plan. Later retained O qualification preserves those obligations and adds the original receipt test plus new regression: Linux104 (93 Fast,4 direct cleanup,7 enrollment); Windows102 retained identities plus Function source-body routine=103. | Exact retained O validation and independent resource closure qualify this tooling reconciliation without collector replay. Original N stays failed; this supplies no current product-native acceptance. |
| Original oversized `bc6ed15f` UNKNOWN | The worker lost the original diagnostic details; its underlying admission cause remains unresolved. The later four-program channel546 proof is a different set of operations. | Diagnostic routine RED/GREEN is recorded above; never replay or relabel the original operation. |
| Channel546 trust drift | `known_hosts` changed from retained `c907aa5b` to `20bb94d7`, with a changed generation and equal length. Actor, cause and key equivalence are unknown. Original READY authority became stale. | Stage A and exact546 retirement are complete under the root receipts below. Trust equivalence is not claimed. Stage B adoption/freeze must precede NEW prepare/select and current-source qualification. |
| Original `ba9620b4` full probe and lost outer custody | Local owner57875/SSH58163 are absent; original completion handle, terminal receipt, dual EOF and source closing are unavailable. The later one-shot query establishes only original PID4120 create `created-terminal-observed`. | Preserve the full probe as `unknown-unverified` and custody as lost. The successful recovery carrier cannot supply the original missing closing evidence. No replay. |
| QGA receive polling | The preserved old complete source treats an individual receive poll timeout as terminal; bf05 preserves the same socket/command until the existing absolute deadline. This routine mechanism does not identify the original native elapsed phase. | Nineteen pre-adoption routine cases pass, with actual before-source RED/current GREEN and one native status component. Stage B is applied and its 203-case canonical slice passes; all seven complete native reruns remain open. |

The count reconciliation is already recorded in the current WIP. Its retained O
receipt is
`.runtime/mcp-ci-d24c19047ec15689948404ede40f50c5ec284e77-readonly-O-2026-10-17/final.json`
(SHA-256 `9f116cd5808ce3e3ddf7fd61e4c20cb71e9f878394dc9516a9a12e49082a3278`),
with independent resource closure at
`.runtime/mcp-next-O-collector-owner-preparation-v1/closer-template-v1/actual-O-resource-closing-v1/closing.json`
(SHA-256 `784a57775afca707ed39827c07695fc2ae90cfc481f521c4014a762edb24088b`).
The old failed/unknown records remain unchanged; no new broad audit is needed
solely for the historical count mismatch.

The later generic-program joined receipt is
`program-tool-native/final-748-638/native-direct-mcp-qualification.private.json`
(SHA-256 `55b5b9302d8e5bc6f6e1f0f3c1e712fc26e1c5e9b5155b38bea4e91153edf612`):
four programs, 65 fresh SDK RPC servers, 26 unchanged source pins, exact streams/
exit 7, both EOFs, source closing, original keeper absence and duplicate/conflict
checks. It is distinct from `d286099b` and is historical proof under546's original
trust authority, not authority to use that now-stale channel.

The drift receipt is
`windows-fixture/known-hosts-drift-before-diagnosis/drift-preservation.private.json`
(SHA-256 `5111993c9951a817612ce13064eba933d01f99d675f5fdf39514debddde9b7cd`).
The lost-custody adjudication is
`windows-fixture/original-ba962-local-closure-after-abandonment-v1/root-custody-adjudication.private.json`
(SHA-256 `0d245d55a80e987098268d7769275ccb830c0488f001d2a7ed9978993d475778`);
it predates the successful status query. Use the later
`artifacts/original-pid4120-status-direct-preparation-v1/packet-final/operator-joined-status-observation.private.json`
(SHA-256 `9d4b748bd9977220031dbb487e48e0d8dea59d640dc972e41ced50625ea58846`)
for the create result, without changing its `fullOriginalProbeQualified=false` or
`originalOuterCustodyRecovered=false` limits. Its 1,853,826-byte automatic stdin
transfer and the separate 470,783-byte cleanup transfer succeeded; neither is a
full original probe or matching public MCP acceptance.

The following capture rows are separate failure types. Beforeimage basenames are
under `capture-custody-private-preparation-v1/candidate/agent_tools/tests/fixtures/capture_custody/`.
`C` means that private preparation's `causal-failure-map.private.json` (SHA-256
`fa125530fd4131fa490ecb47b90007d1f9ac6b5237df65f22feee8979356d2f1`),
which retains the full owner/control set for each row. The 121-test GREEN is bound
by `handoff-final.private.json` (SHA-256
`3fe1c4ce0c1899e1dddc73215d8b01920272d6997d06d27677da96f7eb0469a3`).
These are actual pre-adoption local whole-source/emitted-code RED/GREEN controls
with finite children, pipes and PTYs. Their exact reviewed Stage B source/policy
is now applied; its 203-case canonical slice passes after the one MCP dependency
skip was executed successfully in the project environment. The private121
receipt retains its earlier scope and is not a native Windows failure or acceptance.
No command/output cap or absolute deadline is widened.

| Distinct capture failure | Authentic complete before and causal test | Proof and limit |
| --- | --- | --- |
| Post-Popen constructor/attachment loses child/source custody | `android_qualified_cli_observation.py.before.source` (`6a2cdec7`); `CaptureCustodyRegressionTests.test_whole_android_constructor_failure_keeps_original_until_eof_and_source_close` | C maps the six affected owner paths; GREEN retains the original child through terminal/dual EOF before source close. |
| Read/select/partial attachment error escapes or invents EOF | `ssh_source_file_gateway.source.before.source` (`17ea428f`); `GatewayCustodyFailureTests.test_gateway_read_error_is_unknown_and_not_a_fabricated_eof` and `test_gateway_partial_selector_registration_keeps_both_original_streams` | C and `gateway-owned/causal-summary.private.json`; actual zero-read/terminal PTY EIO proves EOF, not an arbitrary read exception. |
| Reader closes stdin before active writer finishes | `ssh_source_file_stage_direct.py.before.source` (`d793ead7`); `SourceStageCustodyRegressionTests.test_active_original_writer_keeps_stdin_through_natural_drain` | C; RED truncates 1 MiB or leaves writer active; GREEN drains/joins that same writer and child. |
| Late completion promotes latched timeout to success | `android_qualified_cli_observation.py.before.source` (`6a2cdec7`); `CaptureCustodyRegressionTests.test_android_complete_after_timeout_cannot_become_observed` | C maps the corresponding direct/status/gateway controls; late terminal/EOF cannot clear the first timeout. |
| Early UNKNOWN frame omits late original output | `ssh_source_file_gateway.source.before.source` (`17ea428f`); `GatewayCustodyFailureTests.test_gateway_late_output_after_exception_is_in_one_final_unknown_frame` | C plus gateway summaries; one final UNKNOWN frame retains late same-child bytes. |
| First private selector rewrite breaks valid high FDs | `android_qualified_cli_observation.select.before.source` (`a41b56ac`); `CaptureCustodyRegressionTests.test_authentic_first_candidate_high_fd_failure_is_red_before_scalable_fix` | `review-outer-direct/high-fd-actual-reproduction.private.json` and `gateway-owned/high-fd-causal-summary.private.json`; FDs1100/1101 fail only the private candidate; authentic scalable `6a2cdec7` succeeds. |
| Private metadata breaks an established subclass API | Same `a41b56ac` before with unchanged whole program consumer `0b0d21e6`; `CaptureCustodyRegressionTests.test_unchanged_generated_program_subclass_keeps_base_snapshot_api` | `review-outer-direct/subclass-actual-reproduction.private.json`; before raises `AttributeError: captureErrors`, authentic base and fixed candidate accept the same consumer. |
| Private prelaunch key setup leaks reserved selector | `ssh_source_file_gateway.reserved-selector.before.source` (`69cc4be8`) with stage producer `8cb40ada`; `GatewayCustodyFailureTests.test_gateway_reserved_no_child_setup_error_closes_only_owned_selector` | C; injected `UnicodeError` occurs before Popen, zero children; only the owned selector closes. |
| Private UNKNOWN framing duplicates initial/final raw output over cap | `windows_vm_deploy.duplicate-output.before.source` (`f38835e5`); `WindowsDeploymentGatewayCustodyTests.test_windows_gateway_preserved_duplicate_output_before_exceeds_outer_bound` | `windows-gateway-owned/large-output-causal-summary.private.json`; actual 25,172,594 bytes exceeds unchanged 16,777,216-byte cap. GREEN on the same stimulus (`test_windows_gateway_large_file_output_unknown_stays_within_outer_bound`) emits one metadata-only UNKNOWN frame of about 620 bytes: closed `reason` and `capture` from the failure, and `finalCapture` counts and EOF after the drain. No stream copy enters the reply. |
| Pre-existing observed-success combined framing exceeds cap | `windows_vm_deploy.py.before.source` (`00c22a5c`) and `windows_vm_deploy.observed-output.before.source` (`f4a5c340`); `WindowsDeploymentGatewayCustodyTests.test_windows_gateway_preserved_observed_output_befores_exceed_unchanged_outer_bound` | `windows-gateway-owned/observed-output-red-summary.private.json` and `observed-output-green-summary.private.json` (the latter records the pre-merge `a9aed701` reply shape); before emits 19,224,514 bytes. Fixed exact UTF-8 admission (`test_windows_gateway_observed_large_reply_is_bounded_unknown_with_original_complete_streams`) emits one metadata-only UNKNOWN with `reason` `program_reply_bound`, about 610 bytes. Streams no longer enter this reply, so only an oversized result reaches the bound: about 5 MiB of stdout JSON re-encoding to about 20 MiB, without `input_payload`, because `_gateway_payload_result` bounds credential-bearing results. The same stimulus on the befores emits 27,962,636 bytes (`test_windows_gateway_preserved_befores_emit_the_same_list_reply_over_outer_bound`). The harness coalesces PTY reads for these two stimuli because a macOS PTY yields 1 KiB per read and custody rescans all retained tty per read; bytes and frames are unchanged. Local read-review finding, not an observed native failure. |
| Reply precedes drain and denies a credential sent during it | `windows_gateway_unknown_reason/windows_vm_deploy.py.before.source` (`a3c91379`); `WindowsDeploymentGatewayCustodyTests.test_windows_gateway_prompt_after_timed_out_observation_is_a_final_credential_fact` | Before reply says `credentialSent` false while the same custody then sends it. GREEN: `capture` holds the pre-drain facts, `finalCapture.credentialSent` is true, and peer exit 0 proves delivery through the PTY. Local review finding, not an observed native failure. |

Retirement rows below are now canonical in `test_ssh_owned_channel_retirement`;
method names belong to `Fixed546RetirementTests`. Beforeimages are in
`agent_tools/tests/fixtures/owned_channel_retirement/`. Exact associations are
bound by `channel546-retirement-private-candidate-v1/handoff-actual-final.private.json`
(SHA-256 `934d64a43448f300118aab35f4c7ab08737de48d41ea73ddfc1c474c8a088b0f`).
The current canonical 37-method GREEN is in
`stage-a-canonical-adoption-v1/root-canonical-adoption.private.json` (SHA-256
`19a6067480b6baf486631de3364eed1e427587c0b07c1be96158bc1a787371d1`).
Local routine evidence and the separately joined native retirement remain separate.

| Distinct retirement/preparation failure | Complete before and causal method | Proof and limit |
| --- | --- | --- |
| Old helper refuses the explicitly admitted third fixed channel | `546-helper.before.source` (`2cfde229`); `test_authentic_before_profile_red_and_fixed_exact_profile_green_with_declared_inert_release` | Whole before refuses `retirement_identity`; fixed profile binds exact original intent/READY, eleven programs and real status/lost-custody admission. Foreign identities still refuse. |
| Borrowed historical inner timeout branch attempts kill and loses late EOF/bytes | Whole `ssh_connection_recovery.py` (`9c1d6389`), exact `_bounded_socket_query` (`0a636177`); `test_integrated_automatic_gateway_and_inner_carrier_causal_controls` | `carrier-preparation/qualification-e6009ff37d5a44619f9e94136302fa27/summary.json`: actual before branch is trapped without a signal; fixed546 inner retains the same natural child, late bytes and dual EOF while timeout stays UNKNOWN. Historical shared function is not claimed fixed. |
| Private empty-stderr publication rejects its own binary evidence | `546-empty-stderr.before.source` (`e608b2f2`); `test_private_empty_stderr_before_is_actual_red_and_current_publication_green` | `546-private-preparation-provenance.json` and original `tests-v3.stderr.bin`; before raises `unsafe private file`, current real create-only publication succeeds. |
| Reviewed private raw stream accepts mode0644 | `546-capture-custody.before.source` (`c73ac3b8`); `test_actual_reviewed_before_accepts_public_raw_mode_red_and_current_refuses` | `546-capture-custody-provenance.json`; current requires mode0600 for empty and nonempty raw streams. |
| Reviewed private publication adopts post-probe replacement as fresh evidence | Same `c73ac3b8`; `test_probe_writer_generation_and_bytes_remain_held_until_publication` | Same provenance; authentic before accepts same-byte/metadata replacement, current holds original writer bytes/full generation and refuses before terminal publication. |
| Private reader and writer readiness reject valid high FDs | `546-high-fd.before.source` (`1433bc16`); `test_whole_high_fd_reader_writer_red_and_scalable_outer_inner_green` | `546-high-fd-provenance.json` and `high-fd-causal-v1/actual-before-witness.private.json`; real3306 held descriptors/max3308 give reader+writer `ValueError` RED; scalable outer/complete emitted inner GREEN. Before-only rescue drains the same harmless child after the failure latch; no signal/replay. |
| Inert route fixture binds volatile shared ancestors | Whole test before `546-route-fixture.before.source` (`60e8ff7d`); `test_actual_whole_native_fixture_shared_parent_churn_red_and_current_green` | `546-route-fixture-provenance.json`: controlled owned sibling churn reproduces `ValueError: route`; only external-ancestor fixture volatile fields freeze, actual leaf mutation still refuses. Original v12 changed field remains unknown; no production guard is relaxed. After the 2026-11-07 merge the RED arm runs the preserved `original-ee4-remote.before.source` guards (`6a67cbde`), because the current emitted guard deliberately ignores ancestor churn, and a middle arm (current fixture, preserved guards) shows the fixture's ancestor seam is the fix. |
| Retirement source view lacks a module the merged direct catalog loads | Preserved 267 helper; `Fixed267RetirementTests.test_authentic_before_source_view_lacks_readiness_red_and_current_loads` and `test_merged_sources_fail_closed_after_exact_v2_admission_and_authentic_before_refuses_earlier` | Merge review, 2026-11-07. RED: the preserved view gives `FileNotFoundError` on `source-view/readiness.py`, and its helper refuses v2 records with `retirement_authority` or `retirement_source_members`. GREEN: the current view loads, v2 pins are admitted, and real retirements still refuse on merged source with `retirement_executable_source_changed` or `retirement_mcp_source`. |

Private qualification/artifact failures remain separate from owner defects and
native results. Capture's `inert-preparation-fixture-corrections.private.json`
(SHA-256 `3a0e3aab6d823493c1c2ead4354ef839a221df51c8889657afa2e18e1760d544`)
retains three corrections: the broken-before attachment cleanup could not observe
EOF (only its owned local supervisor received SIGINT); read/select/timeout seams
hit Popen/writer setup rather than their intended phase; and status-fixture teardown
closed already-closed handles. Corrected same-child cleanup/seams ran normally;
these do not establish the original Windows cause. Retirement preparation has
these separate non-native records under `channel546-retirement-private-candidate-v1/`:

| Private harness/artifact failure | Preserved before/evidence and correction | Limit |
| --- | --- | --- |
| Overbroad builder full-stat equality guard | `before/prepare_actual_admission-before-atime-guard.py` (`abd83ea0`) asserted `p.stat()==s`; the actual tool transcript retains `AssertionError`. The correction compares the required nine generation fields. | The changed field was not logged; excluding atime does not prove atime caused the original failure. No standalone stderr receipt exists. |
| Private inline preservation path points into `candidate/before/` | Actual tool transcript retains `FileNotFoundError` before any test-source edit; corrected preservation is `before/actual-admission-test-before-counterfactual-owner-binding.py`. | No standalone script/stderr was saved; do not invent one. The shell continued with unchanged source into v15. |
| Current inert facts do not match preserved older-owner schema | Test before `cce38ab9`; `tests-v14.stderr.bin` and `tests-v15.stderr.bin` each record 37 methods, one failure/two errors at `retirement_546_evidence_unavailable`, before intended empty-stream/generation oracles. Fixed `ba8be2c2` binds release data to each actual owner; `tests-v16.stderr.bin` has 37 PASS. | This fixture binding correction preserves the intended old-source REDs; v15 repeats v14, not a second product failure. |
| Generated unified patch is nonapplyable | `candidate-v6.patch` (`20de3425`) fails at fragment1841. Stage A used exact guarded-copy command `50fd8d66`, qualified by `apply-method-qualification-v1/qualification.private.json` (`85da6d87`). | Invalid patch remains failure evidence; no production patch-serializer fix is claimed. |

The builder also correctly refused a mode0644 old root proof (tool transcript
only). Its direct data-only use was omitted; original `0d245d55` stayed unchanged
and remains authentically pinned in the newer private mode0600 root record. This
was no guard relaxation or native failure.

Actual retirement is separately joined by
`stage-a-native-retirement-546-v1/root-retirement-adjudication.private.json`
(SHA-256 `a405c991fac3d7f6f872d1ec12d1c2820454968a7da91569cf29b6c7562c9fad`):
known-zero retained outer/exit-client, both dual EOFs, independent absence and
original546 ENDED publication/readback. Original full ba962 UNKNOWN and missing
original EOF/source-closing remain unchanged. Stage B exact thirty-source adoption
and policy `b2041052` are applied under joined packet `050ef135`; all 203 distinct
methods in the seven-module focused slice pass, with no unresolved skip. Root's
post-check source/policy closure is
`stage-b-canonical-adoption-v1/root-canonical-adoption.private.json`
(SHA-256 `df8f3de570f416e399af17b1b41a778e7c0a3b9471f33412ed689c51a5fb4470`).
At that post-check checkpoint, documentation/version freeze and NEW prepare/select
were pending; later channel267 observations are recorded below. No current
passing prepush or continuation push exists;
all 64 Windows/shared memberships and 58 visual scenes remain open, with no app installed.

### Channel267 prelaunch and private diagnostic failures

Evidence paths here are relative to
`.runtime/windows-parity-20261019/program-tool-native/stage-b-b204-native-v1/`.
The original failed operation is preserved separately from diagnostic-tool defects:

| Failure | Actual before/proof and current limit | TEST-001 disposition |
| --- | --- | --- |
| Oversized c79 prelaunch `SelectionUnknown` | `oversized-original-failure-before-diagnosis/preservation-manifest.private.json` (`c583cc70`) and additional preservation `e2bc2fd2` retain the exact traceback and absent job/intent/owner/child/terminal. Source generations are unchanged; original route cause is UNRESOLVED. | No cause/fix or causal regression is claimed. Preserve without replay; later distinct four-program tool proofs qualify current behavior and do not establish the original cause. |
| Actual diagnostic1 cannot serialize captured raw stderr bytes | Complete entry before `56b9ac4f`; `oversized-original-failure-before-diagnosis/same-boundary-diagnostic-v1/retention-failure.private.json` (`8ba6cb11`) records exec95137 exit1 and unretained diagnostic result/raw bytes. | Local complete-entry `before-rawbytes-red` reproduces `TypeError`; v4 retains typed result/trace before raw publication. Routine wiring adopted and source-current canonical46 passes in final88; this routine gate is CLOSED; this does not repair or explain c79. |
| Private v2 rejects empty binary capture via JSON Snapshot | Entry `39b839d7`; `diagnostic-retention-qualification-v1/v2-empty-readback-red/receipt.private.json` (`102fb206`) records `unsafe private file`, with typed result/trace retained. | Local preparation RED; v4 empty/nonempty refusal and build-success controls pass using the actual canonical binary reader. Routine wiring adopted and source-current canonical46 passes in final88; this routine gate is CLOSED; no native v2 failure is claimed. |
| Private v3 adopts same-byte replacement before readback | Entry `6f749ecd`; `diagnostic-retention-qualification-v1/v3-samebyte-adoption-red/receipt.private.json` (`99791f0a`) confirms acceptance of the replacement, not successful refusal. | Local preparation RED; v4 `7853c190` refuses `diagnostic_capture_generation_changed` and preserves typed result/trace. Routine wiring adopted and source-current canonical46 passes in final88; this routine gate is CLOSED; no native v3 failure is claimed. |

The last three rows use `diagnostic-retention-qualification-v1/handoff.private.json`
(SHA-256 `4ba329a1ace321624a528eb1a008dfcf64531aeb736d6e453725efbe998eb2c1`):
nine actual complete-entry inert controls, zero network/program starts, no canonical
edits. Two earlier import-layout failures occurred before entry execution and remain
private harness failures. Existing canonical 37-method retirement coverage already
exercises empty binary evidence and original writer-generation custody; these new
private entry results do not establish causal routine coverage of the diagnostic
wrappers or the original c79 cause. The focused owner has now implemented a private
37+9=46-method candidate with exact entry RED/GREEN; its handoff is
`channel546-diagnostic-retention-routine-v1/handoff-final.private.json` (SHA-256
`61bfb1d43c4fcca93a878568536df751a5c146e78df53241456bb2eecddafb63`).
That exact wiring is adopted and source-current canonical46 passes in the final
88-method check. The three wrapper routine-enrollment gates are CLOSED; original
native outcomes and the separate Windows acceptance gates are unchanged.
Canonical37 alone was never a RED witness on wrapper56b9. Do not invent a regression
for an assumed original cause.

Actual diagnostic2 separately completed one read-only build: `PlannedArgv`, four
complete same-call admissions, exact raw/source closing, no program/argv execution
and no canonical fix. `oversized-original-failure-before-diagnosis/same-boundary-diagnostic-v4/result.private.json` has SHA-256
`4952a0ce543518e2bbd377a508bd0791b2b0694ce9763c282724f18097846b6b`;
its sibling `same-call-native-capture-index.private.json` has SHA-256
`658314f005baf7c9cadae6bd7cb577e0366ea5c63d97d6208a5bf6e06c43e314`.
All twelve traced events were caught `FileExistsError` in existing-directory/lock
handling. This explains neither original c79 nor LOST diagnostic1.

The distinct four-program DIRECT/fresh-SDK MCP proof qualified the preceding
b204/0b0d source window:
`program-tool-native/stage-b-b204-remaining-proof-v1/native-direct-mcp-qualification.private.json`
(SHA-256 `f88104b12b0fdfe995ef362d312915d7c6044205f04028430c87b25a761858ba`),
root adjudication SHA-256
`fba549716ff1d11e5accd09f22a24af79bf7c59be26da58840b6df7249ab8671`.
It retains the original DIRECT small without rerun, adds distinct large/MCP scopes,
and closes exact streams/exit7/owner/source/keeper proofs for four programs, not 41
program starts. No Windows guest action occurred.

Additional local preparation boundaries remain separate:

| Finding | Existing evidence | Remaining gate |
| --- | --- | --- |
| Repeated private135 manifest-path defect before API/native entry | Preserved full before DIRECT `35d4eba5`/MCP `36edacaa` fail before API. Recipe S's preserved helper450365 derives those operators; current helper0a51 retains the same getter ASTs; `test_direct_manifest_path_causal_whole_entry` and `test_mcp_manifest_path_causal_whole_entry` pass their complete before/current oracles. | Final S recorded31 targets/32 readers; adopted source-current five-method coverage passes after the fixture-isolation correction below. Original N/seven identities remain frozen; no rebinding or launch authority. |
| Missing external-loader post-exec MCP named-source check | Complete old loader312b now has actual source-replacement RED; fixed d03 refuses after exec. S method `test_mcp_named_source_replacement_requires_loader_closing_guard` retains that actual before/current proof. | Locally confirmed, superseding the earlier pending read-review question. Adopted source-current routine coverage passes in final88; this local gate is CLOSED. No native failure is inferred. |
| Pending-prefix regular file replaced by FIFO blocks original open | Complete before5ad9 uses blocking O_RDONLY; actual FIFO RED is released and joined. Current b109 uses O_NONBLOCK plus existing regular-file/identity refusal. S method `test_pending_prefix_fifo_replacement_is_nonblocking_and_refused`. | Actual local RED/GREEN; adopted source-current routine coverage passes. Native observer acceptance remains OPEN. |
| Valid terminal/per-stream EOF receipt sent to pending-only reader | Preserved before5611/5a19 versus current7434; actual RED/GREEN for normal terminal, stdout-EOF and dual-EOF variants. S method `test_uac_receipt_routing_preserves_original_terminal_wait` retains original terminal/owner/source closing. | One routing failure family, three variants. Adopted source-current routine coverage and the separate fixture-isolation correction below pass. Negative newline diagnosis and provisional wording are not additional unsafe-acceptance failures. |
| b7 original operator cannot accept a source-closing publication gap | Original operator observation98/exec73992 exit1 stays UNKNOWN. Root89b4 joins original component terminal0/dualEOF/owner-close/qualified inner/source closing via one pure LOCAL status, zero starts/remote queries. Whole before0b0d fails expected-PENDING/actual-UNKNOWN; current e286 passes `ProgramSourceClosingPublicationTests.test_actual_whole_publisher_gap_before_red_current_pending_then_terminal` with same original harmless publisher/natural closure. | Final private program37 (25+12) PASS15.857s; adopted source-current program37 passes in final88. Routine gate CLOSED; fixed-source native remains OPEN. Native timestamp order alone is not the causal witness. Recovery is component-only; remaining six held. |
| First private publication fix accepts a foreign operation as requested publisher | Complete private before9f1 gives false PENDING on self-consistent foreign records; final e286 gives UNKNOWN without actor lookup. `ProgramSourceClosingPublicationTests.test_self_consistent_foreign_records_cannot_prove_requested_owner` retains actual whole-before/current counterfactual. | Private regression only, never canonical/native. Same final37-method coverage is adopted and source-current PASS. Routine gate CLOSED; fixed-source native remains OPEN. |

The final program-worker candidate is separately pinned by
`program-source-closing-gap-private-v1/handoff-final.private.json` (SHA-256
`577992cb58251d263b41fb36293c963f68e69e56040152b4766e206c14f8d807`),
freeze `a493ceda`, program e286 and 37-method qualification `4a668d9e`. It reports
PENDING only while the exact requested-operation original publisher is positively
live; dead/unproved/mismatched remains UNKNOWN. Any arrived closing receipt still
requires unchanged strict terminal/source/capture/EOF validation. Its initial
private package-root/import mix-up is preserved and corrected as a harness failure,
not a production cause or weakened oracle. Stage C has since adopted e286/policy9e558; the private proof retains its original b204/0b0d before scope.

Stage C's actual42-target adoption is pinned by
`stage-c-canonical-adoption-v1/adoption.private.json` (SHA-256
`ed41525cdd58151ddd4775d5fc1d7dae88ac0be33a13b4ba7eb2b1b3313fa81d`).
Its first canonical88 run has two errors, original raw
`stage-c-canonical-adoption-v1/focused-88.stderr` SHA-256
`bbdf8964b239509f3e0f3343fb1a298ea752e3fb60e2bde7b49d4e443e80b9d4`:
stdout-EOF and dual-EOF routing setup cannot inspect `guest.qualify_instance` source.
That original aggregate stays FAILED. The demonstrated cause was a staged guest
module retained through the canonical test's global alias/package binding after
its temporary source was deleted. It is one fixture-isolation failure family, not
a product/native defect. Handoff
`recipe-routing-canonical-failure-private-preparation-v1/handoff-final.private.json`
(SHA-256 `c095504a2dea32bfbf22bc9efcdbf5bda82b91485df9cd35ba2088aad6e1dd5f`)
preserves authentic before-boundary ea3ba3 and the original failed run. The same
strengthened routing oracle gives actual old-boundary RED3 failures/0 errors in a
preloaded worker; boundary41806/helper0a51 give five-method GREEN, covering cold
three variants, warm normal, and exact aliases/path restoration. An earlier
preloaded-old PASS demonstrated masking only. Two private pretest import/setup
mistakes were preserved separately and corrected without changing product code.

Stage D adoption `stage-d-canonical-isolation-adoption-v1/adoption.private.json`
(SHA-256 `421242a931c19fa6a335ea22f2097308bc2bdb3d0a6e432ea93872a8005ede4e`)
changes only those two fixture/test files plus policy3a4eaf; productione286 is
unchanged. Fresh joined validation
`stage-d-canonical-isolation-adoption-v1/joined-validation.private.json` (SHA-256
`e0d15f8f9224e060b5b3381c19a9089e96c121bbb671e72d3b8543f973b72e37`) records
88 PASS16.885s (program37+retirement/diagnostic46+recipe5), platform2import/7capability
PASS and all43 held full-generation/hash closings unchanged. These source-current
routine-enrollment gates are CLOSED. At that checkpoint, fixed-source native first
fresh T had not started; the later refused caller is recorded below. Remaining six
callers and push remain OPEN; prepush has no final receipt.

The later first post-adoption caller is a separate native admission failure:

| Failure / observation | Preserved evidence and known limit | TEST-001 disposition |
| --- | --- | --- |
| Original4835 first-caller selected-channel refusal | `windows-fixture/post-program-adoption-prerequisite-preparation-v1/native-run-v1/first4835-unknown-preservation-v1/preservation-index.private.json` (`86702dc6`) preserves original UNKNOWN and all84 reviewed pins. Automatic b9 staged a130341-byte wrapper carrying114293 source bytes; journal complement `b6c8df1f` records execution-intent/submission-returned absent. Original diagnostic `08afc0f6` records typed `master_closing` / `fd_changed` before the program loader; program launch capture is null. | Exact changed FD/master type and original cause UNRESOLVED; no speculative cause/fix or causal regression claimed. Preserve original without replay. A separately qualified local FD-enumeration case below does not establish the original cause; adoption and original native acceptance remain OPEN. |
| Controlled listed-FD disappearance falsely refuses an otherwise positively observed listener | Whole before providerfb8dfa sees real listener3 before real removed listed99, then returns `fd_changed`; candidate179c97 skips only that entry's `FileNotFoundError` and positively joins the required listener. `master-fd-enumeration-private-v1/handoff-final-v2.private.json` (`009c4f96`) binds the unchanged same case's natural whole-before-as-CURRENT `fd_changed` ERROR/exit1, current GREEN and private55+4=59 PASS16.824s. | Missing required listener, changed birth/lost stat and `PermissionError` remain refusals. Actual267 ENDED precedes four-source Stage B adoption6ed71d3b; fresh provider59+retirement50=109 PASS14.526s (original7246 natural0) closes this source-current routine-enrollment gate. Original4835 cause and native acceptance remain OPEN. The skipped entry remains unclassified and proves no original4835 FD identity/type/cause. Private test-placement, witness-order and report-writer preparation failures are retained separately, not native causes. |
| Gateway writer-alive test oracle expires before late observation | Original frozen8e55 prepush90637 naturally FAILED1 at `writerAliveAtReturn`; managed workers closed/root exit1. The old injected writer slept .16s; the actual original scheduling cause remains unrecorded. Handoff `gateway-stage-prepush-failure-private-v1/handoff-routine-final.private.json` (`f0d24c0a`) preserves authentic full before plus the identical three-line routine delayed-base-join fixture condition, naturally RED1F/0E, then owned Event-release current GREEN and14-case private GREEN. | Same existing regression retains the causal condition; no producer/production timer changes. Stage A adopted testa854 and canonical source-stage52 passes. Routine mechanism CLOSED at that source; original4835 FD/native cause is separate. The controlled late-observation source is not claimed byte-identical to the unmodified original test. |
| Normal `SystemExit(0)` skips the held loader's post-exec source guard | Found in source review before native submission. Whole authentic getter0a51 emits d03; same positive oracle naturally exits1 before, while candidatec016 emits f9d5 and naturally exits0. `windows-fixture/held-sdk-systemexit-routine-preparation-v1/handoff.private.json` (`85c7f8e0`) and natural-process summaryb7025b55 bind actual causal RED/GREEN; the same five-case family passes privately. | Engineering21's finally loader guarded the later four actual SSH tool programs. Stage F actually adopts six paths/policy688 last (receipt9e20ef17); the existing five-case family canonically PASS5.678s/original25904 natural0 (output3cfcd30e). This live-source unit regression gate is CLOSED. Selected source16/core/e286 are unchanged; four tool proofs remain valid in consumed-runtime-source scope. This is a pre-submit loader-review failure, with no production/native failure claim. Windows-seven rebinding/runs remain OPEN. |

Twelve-source retirement/gateway Stage A is adopted under policy21df, receipt
`stage-e-profile-gateway-adoption-v1/adoption.private.json` (`468884d6`). Canonical
retirement50+source-stage52=102 PASS36.782s; `canonical-64.stderr.bin` is the retained
historical filename, not64 tests. Local real-original17/50 preflight and both absent
execution markers pass (`local-original-preflight.private.json`, `4ec358ff`), with
zero native calls/exit claims/source16 changes. Later once-only actual267 retirement
3f7beb36 returns ENDED, originalexec11155 natural0, complete native exit/status,
independent absence and98 full-generation/hash records closing unchanged, including
all50 historical proofs and16 sources. Root receipt
`windows-fixture/267-retirement-preparation-v1/retire-call-preparation-v1/root-qualification.private.json`
(`f49f564a`) closes original267 only; original4835/c79/b7 outcomes are unchanged.
FD179c Stage B then actually adopted four reviewed sources (provider179c/teste5b5/
fixturea3ab), no policy write/21df unchanged, receipt
`stage-b-fd-adopter-private-preparation-v1/adoption.private.json` (`6ed71d3b`).
Fresh109 (59+50) PASS14.526s on originalsession7246 natural0, retained
`canonical-focused.stderr.bin` SHA-256
`eeebbd4eb137ec7ce422c37fdc320e714346cdd5c239dfb96d7aeaf40b16af68`.
At that checkpoint, four-tool proof/native-seven successor plans were private and
no new channel had been created; the subsequent current-tool qualification follows. No passing current
prepush or push exists. All other native callers are unstarted; all64 memberships/
58 scenes remain OPEN.

Fresh channel11dda7ac's current four tool programs subsequently qualify, receipt3af388db,
joined proof `program-tool-native/post267-stage-b179c-native-v1/native-direct-mcp-qualification.private.json`
(`e85c9f44`), root closinge1840795. Four starts/66 SDK RPC servers,33 source closings,
exact streams/deliberate exit7/full EOF/duplicate/conflict qualify tool behavior only;
zero Windows guest actions and no installed app; all64 memberships/58 scenes remain OPEN.

Current DIRECT canonical call `0694` (`bc3b2867`) and read-only kernel call `8b47`
(`b1bf4497`, boot GUID `71b057dc-cbc9-11f1-8859-a65f36bf1d50`) passed component
qualification. Evidence below is under
`windows-fixture/post267-closure-current-native-preparation-v1/` unless noted.

| Failure / limit | Original evidence | TEST-001 disposition |
| --- | --- | --- |
| DIRECT `8ced` owner-before helper execution error | RPC 83 records `QGAGenericError: Failed to execute helper program (Invalid argument)`, source `e007`, phase `967a`. Read-only `9b3732fd` completed once (original exec `39218`, natural 0/full EOF/source closure); qualification `host-rpc83-readonly-preparation-v1/native-run-v1/actual-readonly-two-file-qualification.private.json` (`5c8eb8f0`) binds the exact 32,805-byte request (`8db1`) and full 214-byte capture (`639e`). Normal delimiter resynchronization and matching nonce ACK precede the helper error; they are not a second failure or a 214-byte final reply. Preservation `d995bdd2` retains 856 files/85 source closings; capsule/journal `b72b` and completion `7fc2` remain separate. | Canonical builder `2938` reserves supported 1,024-unit helper headroom and automatically selects existing saved-source STDIN transfer. The actual 12,122-byte failed script (`e007`) produces natural whole-before `297b` RED/current GREEN, causal result `windows-fixture/windows-spawn-budget-cause-private-v1/causal-results.private.json` (`b7f487a2`). Adoption `windows-spawn-budget-adoption-v1/adoption.private.json` (`2ae5892b`); four canonical consumers: 94 total, 91 pass/three native skips, including artifact suite 20 total/17 pass/three skips. Current DIRECT and matching MCP canonical/six-case/XML prerequisites and exact old-three cleanup below pass; installed-package acceptance remains OPEN. Later metadata supports the bounded overflow explanation below, with no exact historical helper trace or universal helper-bound claim. Guest UNKNOWN/no replay/no-child inference unchanged. |
| Identity collector refuses closing observation before retaining it | First read-only `7d6385a0`, whole source `81f3`, refuses `collector_actor_closing_changed`; its closing fields were not emitted, so the exact original difference is UNOBSERVED. Preservation `host-rpc83-actor-identity-preparation-v1/native-run-v1/first-readonly-closing-refusal-preservation-v1/preservation-index.private.json` (`9881f0d0`) retains the beforeimage and failure. | Diagnostic `65f4ce7a` retains both observations while still refusing identity; original exec `94242` naturally 0/full EOF/source and owner closure. Qualification `host-rpc83-actor-identity-preparation-v1/closing-diagnostic-preparation-v1/native-run-v1/actual-diagnostic-delivery-qualification.private.json` (`c1027a5b`) qualifies delivery only, not actor identity or signal authority. It cannot reconstruct 7d's discarded closing fields. |
| Namespace mtime/ctime changes falsely fail actor identity | Actual `65f4` opening/closing observations differ at exactly 18 fields: namespace target mtime/ctime across nine namespaces. Namespace device/inode and all other compared fields, including full process-root generation, match. | Private collector `c836` and wrapper preserve raw observations and exclude only namespace timestamp indexes 7/8 from identity equality. `host-rpc83-actor-identity-preparation-v1/namespace-stability-preparation-v1/qualification-inert-v1/summary.json` (`ea16799d`): 11 focused cases pass, with natural whole-before `81f3`/diagnostic `200b` RED, fixed GREEN using actual timestamp pairs, and eight strict refusal controls. Native identity call `29650277` qualifies (`6a2ac133`): original exec `7711` natural 0, dual EOF/full closure, 18 raw timestamp differences and empty identity difference. Seventeen-path routine adoption `namespace-projection-adoption-v1/adoption.private.json` (`f2efec5e`), followed by six canonical checks passing in 5.852 seconds, closes this routine gate. One exact host-only pidfd disposition `c9721074` (`67147aee`, natural completion `257b55cf`) closes the parked observer while original `8ced` guest UNKNOWN/no replay remain unchanged. No generic actor-identity relaxation or guest-outcome promotion. |
| Diagnostic result `PSCustomObject` rejects generated properties | V3 `92260053` guest PID `6244` exits 1 with `bootstrapOpening` missing-property error; the original host operator remains UNKNOWN. `v3-diagnostic7479-preservation-v1/preservation-index.private.json` (`7e25917a`) retains 1,017 files/32 actual source pins; the earlier 33-input handoff claim is separate. Exact host-only disposition `b5d626cc` (`e69e4b10`) observes its parked observer exit/absence and new source closure without promoting the original operation. | Whole before body `b076` naturally REDs/exit 1 and current getter body `ba72` GREENs/exit 0 in real PowerShell 7 with declared own-child CIM peers; qualification `windows-fixture/diagnostic-bootstrap-shape-cause-private-v1/real-powershell-pair-final-v1/qualification.private.json` (`2454d2b9`). Full corrected boot-bound Windows PowerShell 5 call `fa759687` naturally returns 0 (original exec `78237`, 4,061 stdout/zero stderr, dual EOF/full closure): `diagnostic-result-container-preparation-v1/diagnostic-packets-v1/packet/direct-canonical-original-operator/qualified.json` (`8332ffce`), completion `bd44754c`, all 35 current runtime inputs close unchanged. Nine-path routine adoption `diagnostic-result-routine-adoption-v1/adoption.private.json` (`e7bac21a`), policy last, and seven canonical tests with real PowerShell/no skips (`canonical-focused.qualified.private.json`, `db34bfd4`) close the routine gate. Original failure evidence and operator UNKNOWN remain unchanged. |

Corrected current DIRECT `a8a4278c` passes all six causal cases with expected
three RED/three GREEN: progress CLIXML 1,297 bytes becomes zero, atomic before fails
while current creates/refuses repeat with 183, and BA owner ACL refusal becomes SY
acceptance. Both owner cases use automatic saved-source transport (30,746 UTF-16
units). All six PS5 actor/boot closings, 32,211 stdout/zero stderr, full EOF and
owner/source closure qualify; exactly three probe scopes remain retained without
cleanup. `native-causal-direct-root-review-v1/review.private.json` (`fe41c7f1`)
joins qualification `eddd8948` and natural completion `70425414`. Current DIRECT
XML `7df75025` also qualifies actual before `TOKEN_TASK_XML` followed by 14 GREEN
controls, including extra-action refusal: root review
`native-xml-direct-root-review-v1/review.private.json` (`7d21da7e`), qualification
`57254f24`/completion `a69e4ae7`, natural 0, 9,298 stdout/zero stderr and full
PS5 actor/boot/stream/source/owner closure, with no task/install/product effects.

Exact old-probe cleanup `48c2d2b4` (`ce48724d`, completion `3c3e1461`) deletes only
three prequalified old `VpnControlTransferProbe` child/root pairs by held handles;
all six known closes and absence-2 checks qualify. Original exec `36347` naturally
returns 0, 3,593 stdout/zero stderr/full closure, all 76 pins unchanged. Original
UNKNOWNs remain unchanged; fresh causal scopes and the later MCP probe remain
retained. Matching fresh-SDK MCP canonical `c3f67b0f` (`78f7e9c9`/`311cb77d`) and
six-case `bdbaa9d3` (`6e31e535`/`af7f8438`) naturally return 0/full EOF/source and
owner closure: respectively 130 source/33 SDK-server closings and 83 source/44
SDK-server closings. Matching MCP XML also qualifies (`5279c8cd`, completion
`e936e9cd`): original exec `4735` natural 0, authentic before `TOKEN_TASK_XML`, all
14 current GREEN controls, 9,298 stdout/zero stderr/full EOF/source and owner
closure, both PS5 SYSTEM actor/boot closings, 136 source pins and 34 SDK-server
closures. These complete the current DIRECT/matching-MCP infrastructure and
old-three cleanup gates; they close no installed-package acceptance or scene.

The native metadata diagnostic observes QGA `110.0.2`, loaded GLib `2.82.2.0`, and
both adjacent helpers, each 26,496 bytes with SHA-256 `4bfe48e0`. Under that layout
and matching upstream implementation, RPC 83's exact 32,710-unit target requires
at least 32,781 units (console: 32,789), above 32,767. This source-supported overflow
explanation is not a retrospective trace of actual helper selection, internal
arguments, original environment or Win32 error; version/hash does not attest an
exact upstream implementation. Join
`windows-fixture/windows-spawn-budget-cause-private-v1/actual-glib2822-native-join-v1/primary-source-minimum-overhead-join.private.json`
(`5340b22c`) preserves those limits, no native file-ID admission and original
UNKNOWN/no replay/no child-absence claim.

The existing 180-second local deadline is an expected UNKNOWN observation stop,
not another product failure. Original `8ced` guest outcome and original `9226`
operator remain UNKNOWN; PID `6244` exit 1 is retained separately. Neither host
observer disposition establishes child absence or replay authority. The current
native source window is closed. Prepush `47576` was intentionally
cancelled and fully closed (`checkpoint-prepush-stage-f-v1/controlled-stop-preparation-v2/after-signal-v1/summary.json`,
`4f43d318`): six complete batches recorded 1,665 tests (zero failures/errors,
seven skips), plus 172 finished observations in an incomplete batch. There is no
final receipt; the cancellation is not a product failure. At this evidence
checkpoint, fresh final prepush was pending and no commit or push had occurred.
The app remains uninstalled; all 64 installed-package memberships and all 58
visual scenes remain OPEN.

### Next checkpoint prepush and host-observer repairs

Managed prepush `93618`/PID `81475` naturally returns 1 at the first
release-hygiene command and fully closes; original stdout/stderr and completion
remain in `checkpoint-prepush-current-prerequisites-v1/`. No later full-suite or
passing prepush receipt is inferred. The following finite repairs preserve the
original failure evidence and beforeimages before changes.

| Failure / cause | Actual causal coverage | Routine and native limits |
| --- | --- | --- |
| Isolated diagnostic recipe imports unavailable `agent_tools`; checker expects five cases although authentic E3 discovers seven; early `unittest.main` omits the diagnostic class in direct execution | Authentic `e3df` whole capability run is RED: seven cases, six POSIX skips plus missing-package ERROR, then stale expected-five assertion; old direct entry actually runs six and omits diagnostic. Current `b86a` reads producer file bytes without the unused package import, declares seven POSIX/one independent diagnostic cases, honors explicit PowerShell and moves main to EOF. Preserved before/current direct-entry and named-runtime controls qualify; four new capability regressions pass. POSIX without PowerShell: seven pass/one honest skip; explicit runtime: eight pass/no skips; Windows-like absent runtime: eight skips; Windows-like explicit runtime: seven POSIX skips/diagnostic pass. | Combined handoff `windows-product-runner/host-asset-shadow-recipe-preparation-v1/handoff.private.json` (`128a4428`), portability handoff `ecb1f0b9`, causal receipts `3084d5de`/`2de25849` and four-control result `fa737258`. Wrong expected total nine still refuses. Core nine-path adoption `host-shadow-and-portability-routine-adoption-v1/adoption.private.json` (`a714b1e0`) uses helper `b86a`/policy `226c`; canonical recipe eight/platform sixteen pass with explicit PowerShell/no skips before the later alias successor below. Loader `f9d5` and prefix `b109` are unchanged. Local own-child PowerShell is not native WinPS5/installed acceptance; fresh final-source prepush remains required. |
| Source-whitespace checker rejects authentic failed-script beforeimage `e007` | The exact 12,122-byte `qga-helper-length.failed.ps1.source` is preserved unchanged. Existing `SourceWhitespaceTest.test_only_exact_authenticated_historical_bytes_are_exempt` actually REDs/exit 1 against whole before checker `812569`, then current checker `0894ef` and test `760bdb` GREEN across all six suite cases/no skips. Qualification `source-whitespace-archive-correction-v1/qualification.private.json` (`e9bb6599`) retains original prepush logs and full beforeimages. | Only the existing `HISTORICAL_BYTE_ARCHIVES` exact path/SHA exception is extended; no byte rewrite, rename or broad exemption. Exact archive, tamper and unlisted controls remain in release hygiene/Fast Checks; checker and diff check pass. This repair supplies no passing replacement prepush receipt. |
| Host observer overwrites callable `generation(s)` with a module-level opening-generation list | Subsequent `terminal.json` hold calls the list and raises TypeError before that FD enters the cleanup list. Authentic whole before `115836` actually REDs (`0947ce50`); rename-only `97e28` GREENs. New routine whole-pair `af77ef7a` preserves the actual traceback and one leaked virtual FD before, all FDs closed after, plus three custody refusal controls; its focused method passes. | Actual host read separately qualifies (`windows-product-runner/baseline-two-host-revalidation-preparation-v1/packet/direct-baseline-two-host-revalidation-original-operator/qualified.json`, `3b46c5e7`; natural completion `5a2ae30f`). Virtual peer leakage is not asserted as an observed native FD leak. Combined handoff `128a4428` is enrolled by core nine-path adoption `a714b1e0`; the existing packet recipe retains complete before/current callers and custody controls. The later two-path alias successor below is separate. Preparation requests remained unsubmitted at this evidence checkpoint; source-current full prepush/product acceptance is still required. |
| Test-fixture Path alias mapping is reset by Python 3.14 initialization | The inherited `PurePath.__init__` receives the original arguments after subclass `__new__`, resetting its mapped path. Authentic preserved boundary `117de` constructor actually returns the Mac root RED for the declared alternate root; current `42933` constructor function returns the alternate root GREEN against real `PurePosixPath`, receipt `a203a42b`. The root's Mac checkout previously matched the literal, so the original local positive had not exercised relocation. | Two-path successor `host-shadow-path-alias-adoption-v1/adoption.private.json` (`e39a449b`) changes only boundary and policy hash (`939e`), leaving helper/platform scripts unchanged. Current routine always executes the alternate-root constructor assertion plus whole host before-TypeError/current-GREEN and three custody controls; standard-module focused test passes one/no skips (`canonical-module-focused.qualified.private.json`, `df9b69b5`). Constructor proof uses a declared peer; no complete alternate-checkout or native/product defect claim. Original whole native host PASS remains separate; fresh prepush is required. |

These fixes and host-read observations close no installed-package membership or
scene. At this evidence checkpoint, the source hold was released to renew bindings
for four unchanged, unsubmitted DIRECT preparations (MSI endpoint/transfer and
Python endpoint/transfer), two physical copies only. Product-scenario MCP remains
required. The app remains uninstalled; all 64 memberships and 58 scenes remain OPEN.
Original UNKNOWNs, retained scope boundaries and the failed prepush remain unchanged.

The seven-callers preparation receipt is
`windows-fixture/current-bf05-seven-preparation-v1/preparation-handoff.private.json`
(SHA-256 `8c62731500d554cd1f6327d82f673c7f261ecdb2e9af34e0a562eab12182ed51`):
local guest17, actual-request7 and whole-outer18 controls, before native submission.
The later b7 component recovery is joined by root89b4 without promoting the original
UNKNOWN operator or launching the other six. Final recipe S is
`windows-fixture/native-packet-recipe-successor-v1/final-successor-handoff.private.json`
(SHA-256 `e85de32ad4f637f8e04ca9a0e75efca393750d6c5728341c929891a316d2db3f`):
five methods, 31 adoption targets/32 current readers, local actual RED/GREEN;
missing-POSIX old3 ERROR/current5 SKIP demonstrates capability guarding only.

Existing canonical UAC foundations remain unchanged. Private31 foundation plus13
whole-outer cases pass under
`windows-visual-context/minimum-uac-foundation-v2/outer-preparation-v1/handoff-outer.final.private.json`
(SHA-256 `2794222695e5dbf6e526fe19fc323fb5670aba325570d01d91f58e7931f2f6dc`),
with local peers, no actual backend/control socket, visual VM or screenshot. No new
canonical feature or native acceptance is claimed. Task/all64 memberships/all58
scenes remain unfinished; no app installed, push or current prepush started.

The remaining native gaps still require final-source inspection and acceptance.
The source-current routine gates described above are closed; private preparation
alone does not establish native acceptance.

| Failure / known or unresolved cause | Coverage / retained evidence | Remaining gate |
| --- | --- | --- |
| Android a96b native1: ancestry changed; exact ancestor/field unretained. Secondary missing `traceback` demonstrated. | Exact emitted-module packet `continuous-entry-traceback-causal-ff7397e5-1c43-4bf9-8d5d-98e717e5b892` beneath WIP Android successor path: RED2 errors → GREEN3 passes. | Map genuine emitter/consumer to canonical routine checks; retain all ancestry fields and add finite diagnostics. Native rerun belongs to subsequent parity. Installer0dd UNKNOWN/held. |
| Linux pending raw-first/anchored capture/inline DTO/observer binding/wrapper path. Compact/cache beforeimages differ from canonical; proposed files absent. | `.runtime/linux-compact-final-review-203e3bf4-ab1a-4711-91cd-99f742342ab1/`; cache `.runtime/linux-negative-cache-review-6ab7354d-a806-4fe6-bf18-a81efb710622/final-naming-addendum.public.json`; [retained enrollment limits](archive/parity/2026-10-14/failure-regressions-through-3944739.md#android-complete-retained-observations-2026-10-140107). | Reconstruct whole delta; map actual consumer and causal routine RED/GREEN for each failure. Later whole settlement does not rewrite original incomplete capture UNKNOWN. |
| Windows bounds/layout/trust/intent/window/cleanup and retained-record components locally corrected; complete caller exceeded 60,000 characters before check. | WIP Windows private batch; [input records](archive/parity/2026-10-14/failure-regressions-through-3944739.md#windows-direct-input-and-readback-faults-2026-10-12) and [retained observations](archive/parity/2026-10-14/failure-regressions-through-3944739.md#android-complete-retained-observations-2026-10-140107). | Confirm existing-versus-missing canonical enrollment; finish caller/server locally before timer. Preserve bounds/quit/f52 history. No check/download/install acceptance. |
| Android dictionaries reached tuple actor helper, falsely checking `/proc/pid`; Windows SYSTEM2020 closing predicate lacks exact opening generation. | [Observations](archive/parity/2026-10-14/failure-regressions-through-3944739.md#android-complete-retained-observations-2026-10-140107) and [collection/resource record](archive/parity/2026-10-14/failure-regressions-through-3944739.md#rich-resource-proof-and-retained-result-collection-2026-10-132359). | Invalid qualification remains excluded; causal routine/native qualification separate. Preserve source/raw; no invented auth/network cause or cleanup replay. |
| Earlier API35 harness/attribution faults coexist with unexplained native failures. | [Source-closure/read-only route](archive/parity/2026-10-14/failure-regressions-through-3944739.md#reviewed-source-closure-schemas-and-read-only-route); exact private raw/source packets. | Distinguish demonstrated harness causes from unproved native/product causes. Collector GREEN does not grant retirement/full routing parity. |

## Delivered routine prevention layers

Use current source and test-matrix mapping rather than replaying archived commands
with historical identities. Complete linked records preserve causal beforeimages/results/skips.

| Cause / routine owner | Complete historical record | Native limitation |
| --- | --- | --- |
| Runner self-input/generation closing, SSH managed fixture roots, Android current-owner bundle identity, downstream physical-batch source pin | [Follow-up integration](archive/parity/2026-10-14/failure-regressions-through-3944739.md#reviewed-follow-up-integration-2026-10-140506) | Complete native scenarios/matching MCP still required. |
| Linked actor/import and 16,384-byte durable JSON/LF bounds | [Actor/import record](archive/parity/2026-10-14/failure-regressions-through-3944739.md#linked-actor-and-isolated-import-coverage-2026-10-140212) | Collector portability does not qualify remote actor or retire installer. |
| Retained binary framing/strict bool-int pins, package Active/Finalized projection | [Complete observations](archive/parity/2026-10-14/failure-regressions-through-3944739.md#android-complete-retained-observations-2026-10-140107) | Partial/error output remains non-admitting; package data remains private. |
| `test_android_current_cli_process_epoch.py` | [Observation fixes](archive/parity/2026-10-14/failure-regressions-through-3944739.md#completed-observation-fixes-and-remaining-native-gates-2026-10-132339) | Recorded21-record facts are engineering observations, not installer/routing acceptance. |
| Rich executable/EACCES census and protected consumer: `test_ssh_tmux_resource_admission`, `test_tmux_resource_routes`, `test_native_engineering_tmux_future`, `test_native_engineering_entrypoint` | [Resource proof](archive/parity/2026-10-14/failure-regressions-through-3944739.md#rich-resource-proof-and-retained-result-collection-2026-10-132359) | No budget admission, reservation release or build follows from census GREEN. |
| Windows receipt/task/parser/bounds and portable fixture guards | [Historical CP117](archive/parity/2026-10-14/failure-regressions-through-3944739.md#cp117-protected-service-recovery-and-retirement-2026-10-01), [full ledger](archive/parity/2026-10-14/failure-regressions-through-3944739.md) | Historical certificates resolve only exact originals; unrelated UNKNOWN remains. |

## Cleanup delivery failures and causal coverage

Original logs/fixture beforeimages: `.runtime/parity-evidence/solo-handoff-2026-10-14/evidence/manifest.json`.
New causal receipts: `.runtime/parity-evidence/docs-cleanup-ci-prerequisites-2026-10-14/`.
Fast Checks' blanket whitespace boundary rejected four byte-authenticated historical
`.source` beforeimages. The actual old workflow produces RED; the repaired workflow
uses the existing exact path/hash checker, including drift/unlisted/untracked refusal.
Four routine whitespace controls pass; original fixture bytes remain unchanged.
Windows baseline selection's locale decoding is reproduced with UTF-8 push/PR
events under cp1252: old selector gives two RED errors, fixed selector's72 controls
pass with malformed/missing/zero/unavailable baselines still refused. Original
Windows log exposes only generic baseline error, so its exact exception is unobserved;
the decoding attribution to that job is an inference. Final exact-SHA CI remains required.
No native scenario or old job was replayed for these fixes.

The first cleanup delivery's Windows run failed in the new whitespace test because
bare `bash` selected the Windows WSL launcher with no installed distribution.
Original full CI log and test/workflow beforeimages are retained at
`.runtime/docs-cleanup-2026-10-14/windows-bash-boundary/`. The portable repair executes
the exact reviewed Python checker command with the test interpreter, refuses
unexpected commands and retains the poisoned-PATH causal RED/GREEN control.
The original four fixture bytes/hashes and whole-whitespace failure evidence remain intact.
Final delivery still requires new content-bound prepush and all five new exact-SHA CI successes.

The next Windows run passed those prerequisites, then its PowerShell5.1 manifest
oracle failed at `Get-FileHash`. The `pwsh` → Python → `powershell.exe` chain inherits
PS7 module paths; the exact original competing path was unobserved. The test-only
repair removes case-insensitive `PSModulePath` from that child environment while
preserving the parent and PS7 route. Real inert-child environment controls give
four RED cases on the preserved helper and six GREEN cases on the fix; they stop
before any PowerShell/hash result and fabricate no success receipt. The unchanged
209-file hash/count/size/tree oracle remains required in Windows exact-SHA CI.
Evidence: `.runtime/docs-cleanup-2026-10-14/windows-hash-oracle/`.

A further Windows package run reached the ordinary desktop test tier and failed
`SuccessfulReceiptWaitsForCoordinatorGateRelease`: its inert fixture still expected
three admission checks. The unchanged adapter now checks during completed-input
cleanup (three checks, two scheduled pauses), then revalidates before relaunch
(fourth check). The fixture-only correction retains two pauses, cleared stage2,
one install/result/relaunch and one disposal; production sources are unchanged.
Original full CI log, beforeimages and causal receipts:
`.runtime/docs-cleanup-2026-10-14/windows-package-build/`. The eight existing
original-user fixture cases remain in routine Windows `:desktopApp:test`; this
inert regression does not run or accept an actual installer/owner-return scenario.

Current custody retrieval still promoted historical instructions after prose moves.
One narrow RAG classification repair demotes archived/retained history for ordinary
queries and keeps explicit history queries discoverable. The same5-test suite gives
three RED failures on preserved code and5 GREEN on the fix, including cache-version
refresh. Evidence: `.runtime/docs-cleanup-2026-10-14/rag/`; native gates remain unchanged.

## Optimization checkout failure and causal coverage

Windows package run `38571387487` at `41da3612c012f98f1e2358e68d81a2e40ce18676`
refused the runner's reviewed dynamic import at line405. Original logs and source
beforeimages are in
`.runtime/agent-tools-optimization-2026-10-14/windows-selection-failure/`.
Actual Git autocrlf checkout reproduces the same RED refusal; the exact-blob
attributes repair gives GREEN for all 55 reviewed loaders without changing the
68 accepted pins. `test_reviewed_source_checkout_bytes` also requires an
unprotected CRLF control, unchanged historical bytes and continued tamper refusal.
The actual attribute-only selector control gives RED0 → GREEN449 consumers;
`.gitattributes` is now recognized as an agent input. Routine affected checks,
managed prepush, Fast Checks and the native Windows managed-check stage enroll
the new test. Full native installer acceptance remains separate; new exact-SHA
Windows package CI must rerun the original failed stage before delivery.

The source checkout controls then passed in Windows run `38578867402` at
`a7a13d395357f6feeb256e419dd1d84f4d07d3d4`. A distinct test fixture failure
expected successful prepush on a host whose private-retention capability is
intentionally unsupported. The native assertion exposed only `ok=false`.
The real-child retainer-only capability seam reproduces the original test RED
and corrected test GREEN with `unsupported_private_retention`, child exit0,
complete captured streams and no validation receipt. The ordinary
`test_mcp_server.FingerprintTest` suite now exercises both actual supported
private output/fingerprint preservation and Windows/missing-API refusal. No
production gate is weakened or replaced with a mocked success. Evidence and
beforeimages remain in the packet's `second-attempt/`; original native Windows
stage rerun remains required before exact-SHA delivery.

## Merge of the paused parity work into `dev` (2026-11-07)

Failures found while merging `a9aed701` and porting the paused worktree. All are
local defects and none is native acceptance. Evidence is under
`.runtime/windows-parity-20261107/merge/`.

| Failure type | Regression | Notes |
| --- | --- | --- |
| Private test runner inherits the caller's stdin | `fixtures/runner_stdin_isolation/managed_agent_check.before.source`; `test_runner_stdin_isolation.test_whole_before_managed_runner_launcher_consumed_stdio_current_child_gets_eof` | A runner launched by MCP read the protocol stream. RED on the preserved `managed_agent_check`; GREEN with `stdin=subprocess.DEVNULL`. |
| Timed-out half with parsed failures reruns only those modules | `test_mcp_failed_first_reruns.test_timed_out_private_runner_with_parsed_failures_reruns_its_whole_half` | A timeout means the unlisted modules never finished, so a failed-first rerun must cover the whole half. |
| Windows-only proof of a shared requirement cannot be recorded | `test_native_acceptance_matrix.test_limited_single_platform_receipt_records_on_a_shared_row_without_closing_it` | `matrix-record` refused every receipt on a cross-platform row unless its artifacts covered all four platforms, so the 16 Windows document scenarios had no recordable form. RED on the preserved source; GREEN lets a `limited` receipt carry a platform subset. It stays open and reports `limitedPassedScenarios`; `full-native` and `component` still refuse. |
| Gateway failure path after the merge: drain behaviour and frame loss | `WindowsDeploymentGatewayCustodyTests.test_windows_gateway_failed_drain_still_names_the_closed_reason`, `test_windows_gateway_spawn_failure_is_one_closed_unknown_with_no_child`, `test_windows_gateway_large_echoing_output_is_refused_without_any_stream_in_the_frame` | Review finding, no native failure. The preserved `f38835e5` handler prints only after its drain, so a raising drain loses the whole frame (RED). `a9aed701` refused the prompt during the drain; `dev` never did, and refusing would leave that prompt waiting forever, so the merge keeps answering it and reports `finalCapture.credentialSent` truthfully. The spawn test is a guard, shown by mutation to lose the frame if the no-child branch goes. |
| Visual clone qualifies without the no-update policy | `VisualQualificationTests.test_visual_clone_without_the_update_policy_is_not_ready` | The merge joined `dev`'s update policy with `a9aed701`'s separate visual validator, which never checked it. RED: `setupReady` true with the policy off. GREEN: not ready, and no session binding is written. |
| Hosted Windows capture never names its target | `test_visual_platform.test_hosted_capture_wrappers_name_the_target_the_parser_requires` | `capture-local` requires `--target`. The Linux and macOS wrapper passes `native:<platform>`; the Windows wrapper did not, so every hosted Windows capture would end "Windows visual capture is incomplete" after taking its frames. Found by reading, before any hosted run. |
| Windows remote visual driver rejects the shared `--target` and relative `--output` | `fixtures/windows_remote_visual_capture/`; `test_windows_remote_visual_capture.test_preserved_*` and `test_documented_capture_local_command_with_relative_output_collects_the_frame` | RED: exit 2 `unrecognized arguments: --target`, and `[Errno 2]` for the relative scene path. GREEN adds the capture-only `deployment:<id>` target, allowlisted by the deployment's own retained `windowsUacVisual` intent. Local lifecycle paths still refuse it. No VM was contacted. |

### Windows scenario route, offline build (2026-11-07)

Before any VM contact. Evidence and before-images are under `.runtime/windows-parity-20261107/step2/`; 28 constructed mutations of the driver and host job all go RED (`mutation_red.py`). These are review findings, not native failures.

| Failure type | Regression | Notes |
| --- | --- | --- |
| Frozen bundle keeps only `scripts/` | `test_native_scenario_bundle` | `prepare_bundle` moved only the `scripts` tree, so a bundle holding `agent_tools` paths lost them. RED: 4 errors of 15. |
| Fence could close on an unknown task outcome | `test_windows_scenario_host_job` | An owner whose journal opened with neither a terminal nor a refusal now ends UNKNOWN, and the next job refuses. |
| A SYSTEM program could follow a lost reply | `test_windows_scenario_host_job` | After a lost ack or terminal, or a passed deadline, no further guest program is sent. |
| Free guest text could reach a public reply | `test_windows_scenario_host_job`, `test_native_scenario_windows` | Only closed `RUN_`, `TASK_`, `TOKEN_` and `PUB_` codes cross; the raw message stays in the private index on the host. |
| Status file stops updating after one poll | `test_the_status_file_is_really_replaced_on_every_poll` | `$null` reached `File.Replace` as an empty string; it now passes `[NullString]::Value`. Skips without PowerShell, so CI is its first run. |

### Windows scenario family, offline build (2026-11-08)

Before any VM contact. The first five rows stopped the unchanged case modules
against the real 2.2.15 macOS packaged CLI with a private temporary
`--state-dir`; none is a native Windows failure. Their before-images are
`fixtures/windows_cli_case_rules/*.before.source`, and each oracle of
`test_windows_cli_case_rules` is RED on the preserved module and GREEN on the
current one. The other rows are review findings. `StageProgramTests`,
`PublicEvidenceTests`, `PackageAdmissionTests` and `PackageSubmitTests` are in
`test_native_scenario_windows`; `ProductAdmissionTests`, `PinBoundTests` and
`FamilyJobTests` in `test_windows_scenario_host_job`; `PlannerTests` in
`test_windows_ordinary_task`.

| Failure type | Regression | Notes |
| --- | --- | --- |
| A human parser refusal was read as a bare code | `CaseRuleTests.test_disconnected_cases_follow_the_product_rules` (static oracle), `CaseRuleTests.test_the_human_refusal_shapes_are_the_recorded_ones` | The real refusal is one stderr line, `INVALID_ARGUMENT: invalid state directory or command.`. `static_cases` required the bare code and stopped at `human-static-streams`; `human_error_is` accepts `CODE` or `CODE: reason`. |
| Location edits ran in subscription mode | `CaseRuleTests.test_disconnected_cases_follow_the_product_rules` (location oracle) | A subscription add selects subscription mode again, and the owner answers `READ_ONLY_SOURCE` to location edits. `location_cases` first selects current locations with a guarded, revision-checked `source set current-locations`. |
| A transfer imported into a fresh subscription workspace | `CaseRuleTests.test_disconnected_cases_follow_the_product_rules` (transfer oracle) | The destination workspace starts in subscription mode, so `locations import` answered `READ_ONLY_SOURCE`. The second owner selects current locations first. |
| Reads and exports passed `--if-revision` | `CaseRuleTests.test_disconnected_cases_follow_the_product_rules` (diagnostics oracle) | The predicted defect. `diagnostics export`, `operations wait` and `operations status` answered `INVALID_ARGUMENT`: the owner takes the guard only on the writes `capabilities` lists in `revisionGuardOperations`. Every reply still checks its revision metadata. |
| The streaming module expected current locations on a fresh workspace | `CaseRuleTests.test_streaming_cases_select_current_locations_once_on_a_fresh_workspace` | A new workspace starts in subscription mode, so `run` stopped at `fresh-current-locations-before-streams`. One guarded write selects current locations, and every later log pulse stays a known no-op. |
| The staging program refused the cache folder it had just created | `StageProgramTests.test_a_first_staging_under_a_login_umask_creates_private_directories_and_stages_once`, `StageProgramTests.test_a_cache_open_to_other_users_still_refuses` | `os.makedirs` gives its mode only to the last folder, so under a umask-022 login the new cache parent was 0755 and the same program exited 3. It now sets umask 077 first; an existing folder open to other users is still refused, never repaired. |
| A product row stopped after publish claimed installed-package | `ProductAdmissionTests.test_a_product_row_stopped_before_its_task_claims_nothing`, `PublicEvidenceTests.test_a_job_stopped_before_its_task_never_proves_an_installed_package`, `PackageSubmitTests.test_a_job_stopped_after_publish_is_collected_without_an_installed_package_claim` | The receipt claims `installedPackage` only when the task ran and passed its check and nothing stopped the job, and `public_evidence` also refuses a job with `stoppedAfter`. |
| A joint pin excess was refused only by the planner, after every tree read | `PinBoundTests.test_one_file_over_the_bound_refuses_before_any_tree_pin`, `PinBoundTests.test_one_directory_over_the_bound_refuses_before_any_tree_pin`, `PinBoundTests.test_a_product_row_at_both_planner_bounds_runs` | The tree limit was per tree. Both trees are now listed first and counted with the worker request's fixed pins; above 4,096 file or 1,024 directory pins the row ends `worker_pin_bound` before any tree pin and before any task. |
| Leftover files in the install folder joined the recorded base | `FamilyJobTests.test_a_base_install_never_takes_files_it_did_not_install_into_its_baseline`, `PlannerTests.test_owner_reset_installs_nothing_over_files_the_removal_left`, `PlannerTests.test_reset_names_one_exact_product_code_two_private_logs_and_the_folder_it_empties` | A base install refuses with `installed_files_present` when the install folder holds any file. A reset names that folder as `uninstallRoot`, and its worker installs nothing if the removal left files there (event `uninstall-left-files`, exit 1). |
| The submit admission was shorter than the calls under it | `PackageSubmitTests.test_every_call_keeps_its_whole_budget_inside_the_one_submit_admission` | One 180 s admission carried calls budgeted at 390 s, or 1,350 s with a package. It is now their sum, so a slow but in-budget staging cannot clip the submit into an unknown outcome. |
| A scenario input could name another version than its frozen set | `PackageAdmissionTests.test_an_input_naming_another_version_than_its_frozen_set_is_refused_before_any_journal` | Review finding, implemented when the family and UAC tracks were joined. Admission checked source, kind and set membership but never the version, so a mislabelled input was admitted. It now refuses with `windows_scenario_package_version` before any journal. This catches mislabelling, not a substituted package. |

### Windows UAC decision, offline build (2026-11-08)

Before any VM contact; these are review findings, not native failures. Before-images
and the RED/GREEN log are under `.runtime/uac-before/` of the build clone, and for
the review fixes under `.runtime/uac-review/`. All regressions are in
`test_windows_uac_decision`.

| Failure type | Regression | Notes |
| --- | --- | --- |
| TUN finish parks while a prompt is still up | `TunFinishTests.test_the_wait_outlasts_a_prompt_that_the_default_would_park_on` | `finish_operation` parked at its 120 s default, about a prompt's lifetime; TUN finish now waits 300 s. |
| An expired prompt on a TUN grant ends unknown | `TunFinishTests.test_a_cancelled_grant_is_known_and_keeps_the_same_active_runtime` | A grant accepted only `OK`. A CANCELLED that kept active A is now a known failure in the stages; the dispatcher admits a grant only with the collector stage. |
| An expired prompt on an update grant parks the clone | `CancelledGrantUpdateTests.test_a_cancelled_grant_is_closed_and_known_where_it_used_to_park_the_clone`, `CancelledGrantDriverTests.test_a_proven_cancelled_grant_retires_its_unused_hold_and_exits_one` | The handoff check failed with the fixture open. The case now closes what it started and returns 1; the dispatcher retires the unused collector hold. |
| An UNKNOWN input closed its fence | `LostOwnerTests.test_status_never_keys_and_an_unknown_input_keeps_its_fence_open` | Status wrote exit 3 for a dead owner, and any integer exit lets reboots and new jobs through. It now records only the gone prompt. |
| A known input's lost fence close blocked the clone | `LostOwnerTests.test_a_known_input_whose_fence_close_was_lost_is_closed_by_status` | Status returned the input terminal before any closer. It now closes the fence under the lock, with the owner's pid. |
| A receipt was readable half written | `OwnerAdmissionTests.test_the_parent_never_reads_a_terminal_still_being_written` | The final name was created before its bytes, so the parent reported a completed input as unknown. Receipts are now linked from a complete file. |
| The caret refused a good prompt | `ProofBeforeKeyTests.test_a_caret_in_the_field_is_read_again_and_the_prompt_is_answered` | One dark frame of the field refused the attempt; it is now read again within the gate. |
| A prompt could be past 90 s at the first key | `ProofBeforeKeyTests.test_the_age_rule_holds_at_the_burn_and_counts_the_frames_read_after_the_census` | Frames after the second census could add up to the gate's 30 s. The rule is checked again at the burn. |
| A polling client spent every attempt | `ExecuteInputTests.test_a_refusal_that_saw_the_prompt_due_ends_the_submits` | Any refusal allowed a new decide packet, up to 16. Only a "not yet" refusal does now. |
| Protected storage ended known | `CancelledGrantUpdateTests.test_a_cancelled_protected_storage_install_still_parks`, `CancelledGrantDriverTests.test_a_cancelled_protected_storage_grant_still_parks` | An expired prompt returned 1 with the counterfeit root still on the clone. It parks again. |
| An async installer CANCELLED ended known | `CancelledGrantUpdateTests.test_a_cancelled_installer_wait_stays_on_the_parking_path` | No native terminal rules out a running helper there, so it parks until the collector stage. |
| A TUN grant started with no way to finish | `CancelledGrantDriverTests.test_a_tun_grant_waits_for_its_collector_and_starts_nothing` | An approved grant needs its native ready record and would park over VPN B; only `restart-deny` is admitted. |
| TUN inputs could name another variant | `CancelledGrantDriverTests.test_the_tun_inputs_must_name_the_same_variant` | The stages chose restart or find-best, deny or grant, from their own inputs. Both must now name the same variant. |
| A deny row could pass with no decision | `DenyRowAdmissionTests.test_a_deny_row_is_refused_before_any_journal_until_collect_joins_the_decision` | An expired prompt is the same `CANCELLED` as Esc. Deny rows are refused at admission until collect joins the decision terminal. |

### Windows reboot tools and the idle allowance, offline build (2026-11-08)

Before any VM contact; these are review findings and port corrections, not native
failures. The unfixed bytes and the RED/GREEN logs are under `.runtime/reboot/` of the
build clone; the idle census before-image is tracked as
`fixtures/windows_product_allowance/idle.before.source`.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The idle census refused every running product | `test_readiness_windows_idle.CensusDecisionTests` and `NativeAllowanceTests`, Windows only; `ProductAllowanceTests.test_before_the_census_blocked_every_running_product_and_now_only_an_undeclared_one` is a source guard | `protected_processes` followed the name alone, so a reboot with the app running was impossible even for an app a passed preboot started and declared. The allowance accepts only a current-boot SYSTEM-owned declaration and checks pid, birth, image, image hash, owner SID, session and a tree rooted at the Task Scheduler service. `CensusDecisionTests` runs the census's own `_OBSERVE` row decision over declared stub facts, on the fix (GREEN) and on the tracked before-image (RED, asserted in the same run); its first run is Windows CI, none ran on the Mac. `NativeAllowanceTests` covers an undeclared process, a wrong hash, SID or session, an owner child, `consent.exe`, a stale boot and a foreign owner. Native only: real WMI rows, `GetOwnerSid`, the SYSTEM owner of the declaration file and the Schedule service parent. |
| The planner refused the updater's tree role | `test_windows_ordinary_task.RebootAndRoleTableTests.test_the_updater_installed_application_tree_role_is_accepted` | `update_receipts.py` leases `installed-application`; the planner knew only `installed-app`. RED `tree-role-schema` on the before-image. Both roles are accepted. |
| A preboot could never finish | `test_windows_postboot_dispatch.MainTests.test_a_returned_preboot_finishes_its_owner_and_prints_nothing` | The candidate owner parked on every preboot return and printed a guest bundle. The app now runs from its own autostart task, so the owner has no live child and finishes; the SYSTEM program collects evidence. |
| Any reboot-action failure parked the clone | `test_windows_postboot_dispatch.MainTests.test_a_known_failure_finishes_with_exit_1_and_is_never_run_again`, `test_an_unknown_effect_parks_before_anything_could_finish` | Only an effect whose outcome is unobserved parks. These peers have no live child; a refusal with one was still parked, see the review rows below. |
| A new boot was proved by the boot identifier | `test_windows_reboot_actions.DeclarationTests.test_a_new_boot_is_a_later_boot_time_never_another_boot_identifier` | Native fact of 2026-11-08: the kernel boot identifier is the same on every boot of a clone. The join and the `.post` admission compare the boot FILETIME. |
| Reboot actions named the wrong owner and compared salted IDs | `test_windows_reboot_actions.PostbootActionTests` | The candidate looked for `vpn-control-cli.exe serve` as the at-logon owner and compared location IDs, which are salted per owner. It now selects the launcher and its JVM child for GUI and `--headless-controller`, and compares location names. |
| An omitted RunLevel was refused | `test_windows_reboot_actions.DeclarationTests.test_an_omitted_run_level_is_the_limited_default` | Exported task XML omits RunLevel for the limited default. `DesktopAutostartManager.kt` may still answer CONFLICT there: a product risk for the first native run. |
| The owned profile was added before its source | `test_windows_reboot_actions.PrebootActionTests` | A fresh workspace reports subscription, so `source set current-locations` now precedes `locations add`. |
| The JVM trust options reached every later child | `test_windows_document_responsive.Qualification.test_a_child_after_serve_that_inherited_the_trust_options_is_refused` | Only serve may inherit them; the owner removes them right after starting serve. |
| A responsive wait timeout was refused | `test_windows_document_responsive.Qualification.test_complete_two_public_protocol_flows_original_child_and_document` | The CLI's local TIMEOUT has a null `controllerId` and `OWNER_METADATA_UNAVAILABLE` (`DesktopCliJson.kt`). Accepted for that call only, with the same operation ID. |

### Windows reboot rows, review of the offline build (2026-11-08)

Review findings before any VM contact. The unfixed bytes, one before-image per fix
step, and the RED/GREEN logs are under `.runtime/review/` of the build clone.

| Failure type | Regression | Notes |
| --- | --- | --- |
| Every reboot row needed a loose installed `sing-box.exe` | `test_windows_scenario_host_job.RebootFamilyTests.test_the_runtime_digest_comes_only_from_the_installed_record`, `test_each_pair_declares_its_app_and_its_postboot_needs_a_new_boot` | The package ships its runtime only as `bin/windows-amd64/sing-box.exe` inside an app jar. RED `installed_runtime_artifact` at publish on the real jar layout. The role is now `runtimeAuthority`, the installed `native-helpers.json` beside the GUI; host and guest take `runtimeAuthority.runtimeSha256` from its pinned bytes. |
| The query row waited for `status` to start an owner | `test_windows_reboot_actions.PrebootActionTests.test_the_query_row_starts_a_transient_owner_by_a_config_query_and_never_reboots_or_declares` | `status` is a no-startup operation (`DesktopCli.kt`), so the body parked: RED `postboot-public-discovery-unknown-no-replay`. Now `status` must answer UNAVAILABLE and `locations list` starts the transient owner. The next RED in the same body was `one-query-started-controller`: the controller launcher and its JVM child share the argv, so the launcher is the one whose parent is neither. The real body now runs offline. |
| A known refusal with a live child parked the clone | `test_windows_reboot_actions.PrebootActionTests.test_a_refused_legacy_fixture_finishes_the_owner_with_exit_1`, `test_a_known_refusal_after_the_query_gui_started_finishes_with_exit_1`, `test_a_known_refusal_retires_the_upstream_and_its_own_serve_and_raises`; `PostbootActionTests.test_a_known_refusal_in_the_traffic_window_stops_the_upstream_and_finishes_with_exit_1` | Run through the real owner `main` and `Owner.run` dispatch. RED `scenario-failure-with-retained-child`: the preboot's own serve (the legacy-fixture gate) or query GUI, or the postboot's upstream, was still live. Now the action stops its upstream and ends its serve or GUI with the journaled public quit to that controller, and the owner finishes with exit 1. |
| A `.post` was admitted after any later boot | `test_windows_scenario_host_job.RebootFamilyTests.test_only_the_readiness_reboot_from_the_preboot_boot_admits_its_postboot` | RED exit 0 after a boot readiness-reboot never submitted. Now exactly one `readiness-recovery-<id>` reboot journal from the `.pre`'s boot, whose idle census knew every declared product process, must exist; the `.post` receipt names it. The boot FILETIME equality rests on `LastBootUpTime` staying the same within one boot, which only a native run shows. |
| A `.post` could follow a `.pre` of another install | `test_windows_scenario_host_job.RebootFamilyTests.test_a_postboot_refuses_a_preboot_that_ran_on_another_install` | RED exit 0. The `.pre` receipt's install record and package must equal the `.post`'s: `prior_preboot_other_install`. |
| A failed or open `.pre` let the next reboot row run | `test_windows_scenario_host_job.RebootFamilyTests.test_a_preboot_that_changed_autostart_holds_reboot_rows_until_its_postboot_passes` | RED: the next `.pre` was admitted while the first one's task named its workspace, and would have parked in its own first snapshot. Now a `.pre` whose journal shows an autostart or product-start intent holds the machine until a passed `.post` names it (`reboot_chain_open`). |

### Windows proxy-lifecycle family, offline build (2026-11-08)

Before any VM contact; these are review predictions proved RED on the preserved
`0f5f3680` modules (a scratch commit whose files landed unchanged as `ce2bc407`),
not native failures. Before-images, `red_green.py` and its logs
for Python 3.14 and 3.12 are under `.runtime/proxy-before/` of the build clone. All
regressions are in `test_windows_proxy_lifecycle`, over a fake process table that
models the launcher pair the old fixture's owner census recorded
(`windows_msi_owner_census.py`: the lock-file PID's parent is a second
`vpn-control-cli.exe`) and `DesktopAppChildProcess.kt` describes. That shape is
not yet proved on this route.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The runtime was sought under the serve launcher, not the JVM it relaunched | `LauncherPairTests.test_the_runtime_is_found_under_the_jvm_the_serve_launcher_relaunched`, `test_a_second_relaunch_or_a_stale_parent_pointer_is_never_taken` | RED `one-exact-owned-proxy-runtime`: sing-box is the JVM's child. `capture_proxy_actors` now returns `owner`, `jvm` and `runtime`; a launcher that did not relaunch is its own JVM, and a child born before its parent is never taken. Every variant met this in `start_runtime`. |
| The sibling census refused the owner's own JVM | `LauncherPairTests.test_the_census_names_the_owner_jvm_beside_the_launcher_and_the_two_runtimes` | RED `machine-census-unexpected-or-duplicate-actor`: the JVM is a second `vpn-control-cli.exe`. The census now names it as `ownerJvm`. |
| GUI windows were sought on the launcher, and a crash ended only the launcher | `LauncherPairTests.test_gui_continuity_follows_the_jvm_each_relaunched_gui_runs_in`, `test_a_frontend_crash_ends_the_jvm_that_runs_the_gui` | RED: `gui_continuity` parks `gui-visibility-unresolved-no-replay` at attach, before its crash. The crash has its own RED: the before-image's `crash_frontend`, called as its `gui_continuity` called it (the runner drops the new keyword), terminates the launcher and leaves the GUI's JVM running. `gui_continuity` now opts in to the relaunched JVM for windows, WM_CLOSE and the crash, which ends the JVM through the handle that identified it; the launcher reports its JVM's code. Whether a terminated launcher takes its JVM with it is unknown, so the old crash could leave the frontend running. The authentic `local` controls keep the launcher-is-its-JVM default. |
| A fresh workspace refused its first location | `SourceOrderTests.test_a_fresh_workspace_takes_locations_only_after_its_source_is_current_locations` | RED `runtime-public-cli-exit-stderr`: `locations add` returns `READ_ONLY_SOURCE` while the source is the default subscription (`DesktopAppService.saveControlLocation`). `start_runtime` now sets `current-locations` first. |
| A finished wrong outcome parked the clone | `KnownFailureTests.test_a_finished_wrong_find_best_outcome_closes_what_the_row_started_and_ends_one`, `test_every_variant_but_tun_closes_a_known_failure`, `test_a_running_sampler_is_waited_for_and_kept_as_evidence` | RED: the failed oracle left serve and the fixture running, so the owner parked and the job ended UNKNOWN. A reviewed oracle failure now runs the row's own closing (off, sibling, fixture files, fixture, quit) and ends 1. The failed oracle never runs again and no unknown outcome is replayed; the closing's own off and quit go out once more when an off left the runtime running or a quit was refused (`test_an_off_or_a_quit_that_had_no_effect_is_issued_once_more_by_the_closing`). Unknown errors, a child with an open outcome, a failing closing step and TUN rows still park. |

Not fixed here, for the update track: `update_cases.py` and `failing_msi_cases.py`
call the same `start_gui` with its launcher-only default, so with a relaunching GUI
launcher an update row would park at attach as `gui_continuity` did. The dedicated
driver loads this lifecycle module for update rows too. Passing `relaunching=True`
there needs its own RED and the update `CASE_SHA` cascade; no update row exists yet.

### Windows proxy-lifecycle family, review of the offline build (2026-11-08)

Review findings on the build commit `2ff432f6`, proved RED on its preserved
dedicated driver (`8714d3bb`), not native failures. The before-image,
`red_green.py` and its logs for Python 3.14 and 3.12 are under
`.runtime/proxy-review/` of the build clone. All regressions are in
`test_windows_proxy_lifecycle`.

| Failure type | Regression | Notes |
| --- | --- | --- |
| A proxy row claimed installed-package without `--version` under the ordinary token | `InstalledVersionTests.test_a_row_asks_the_installed_launcher_for_its_version_before_its_runtime_starts`, `test_a_launcher_that_reports_another_version_ends_the_row_before_its_runtime`, `test_a_probe_that_left_owner_state_ends_the_row_before_its_runtime` | The owner's dedicated route returns before its static `--help`/`--version` probe, and no lifecycle module ran one, yet the host job claimed `installedPackage` for every passed proxy row. RED: no probe, a wrong version and created owner state all passed. The driver now runs that same probe, as the ordinary user, before `start_runtime`; a wrong version or created state ends the row 1. |
| The known-failure closing parked when the fixture had ended by itself | `KnownFailureTests.test_a_fixture_that_ended_by_itself_still_closes_a_known_failure`, `test_a_fixture_lease_that_ends_as_the_closing_stops_it_is_still_known` | A fixture past its 1,800 s lease, or one that crashed, exits 1, and the closing's `stop_fixture` required exit 0, so the AssertionError left serve running and the owner parked: every oracle that saw a dead fixture ended UNKNOWN. RED `original-owned-fixture-terminal`. The closing now stops only a live fixture, excuses only the fixture's own nonzero terminal (its lease ending as the stop went out), records that exit and closes the fixture's data leases. `test_a_stop_that_fails_before_the_fixture_ends_is_not_excused` keeps any other stop failure on the parking path. |

### Windows public-update family, offline build (2026-11-08)

Before any VM contact; these are review findings, not native failures. Before-images
and the RED/GREEN log are under `.runtime/updater/` of the build clone, and the
tracked before-images under `agent_tools/tests/fixtures/windows_public_update_defects/`.
The pairs are in `test_windows_public_update_defects`.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The planner refused the updater's installed tree | `DefectPairs.test_the_updater_tree_role_is_one_the_planner_admits` | `update_receipts.InstalledApplicationLease` reads one `installed-application` tree, but `validate_closure` admitted only `installed-app`, so every update request ended `tree-role-schema`. Both roles are admitted; the CLI rows keep `installed-app`. |
| `locations add` refused on a fresh workspace | `DefectPairs.test_a_fresh_workspace_takes_current_locations_before_its_first_location` | The reconnect branch added its location while the workspace read subscriptions, which the product answers `READ_ONLY_SOURCE`. It now sets `source set current-locations` first. |
| `on` refused with a revision guard | `DefectPairs.test_on_carries_no_revision_guard` | The branch passed `--if-revision` to `on`, which the CLI answers `UNSUPPORTED` outside its guarded operations. `on` now goes without one. |
| A prompt token vanished after 16 events | `StatusWindowPair.test_a_prompt_event_outlives_the_sixteen_event_window`; `test_windows_uac_decision` `StatusTokenTests.test_the_token_lasts_until_the_decision_has_its_input_terminal` | The run status named only the last 16 event kinds, and the owner's child events push the prompt out within seconds, so a client polling every 5 s could miss `uac-pending`. The status now names the row's prompt kinds from every event, and the token lasts until the decision terminal exists. RED/GREEN under PowerShell 7.4; skips without PowerShell. |
| The failing-MSI fault has no producer | `FailingMsiProof.test_the_real_execute_sequence_is_refused_before_any_derivation` | Proof, not a fix: the product's MSIs carry no LaunchCondition table or action, so the derivation refuses them. `native-install-failed` is refused at admission until a producer exists. |

Review of that build, still before any VM contact. Before-images are the build's
own files, kept under `.runtime/review/before/` of the build clone with their
RED/GREEN log. The driver test is in `test_native_scenario_windows`, the others in
`test_windows_scenario_host_job`.

| Failure type | Regression | Notes |
| --- | --- | --- |
| A deny row was admitted though its collector request could never be read natively | `UpdateAdmissionTests.test_the_deny_row_is_refused_until_its_collector_can_take_a_request_and_read_the_disposition`, `UpdateFamilyTests.test_a_published_file_reads_back_auto_inherited_so_a_collector_row_stops_before_its_task` | The pinned collector chain (`collector_contract.file_policy`, the bootstrap and release templates) takes its request file only as `O:SYD:P(...)`. A file the publisher creates and then protects with `SetAccessControl` reads back `O:SYD:PAI(...)`: every native `worker-request.json` pin so far. The fake returned `P`, so `uac-denied` passed offline and would have ended at publish natively. The fake now returns `PAI`, and the driver refuses the row with `windows_scenario_update_collector_unproven`. RED on the build's driver: admitted. |
| SYSTEM cannot read the product's own not-started disposition | `UpdateFamilyTests.test_system_cannot_open_the_owner_only_disposition_so_terminal_actors_ends_unknown` | `terminal-actors` opens `.install-not-started-*.json` as SYSTEM, in the publisher and in the pinned `native_collector`. The product creates it `O:<owner>G:<owner>D:P(A;;FA;;;<owner>)` and nothing enables `SeBackupPrivilege`, so the open is refused while the owner waits on that stage: UNKNOWN, clone blocked. The fake now refuses that open. With the request form supposed, the row ends `collector_stage_failed:terminal-actors`. Only a native run can show the refusal itself. Same refusal token as above. |
| A collector need was served beside a parked owner and after the run returned | `UpdateFamilyTests.test_a_need_beside_a_parked_file_starts_nothing`, `UpdateFamilyTests.test_a_need_read_after_the_run_returned_starts_nothing` | The status handler served every need it read, even when the same status named `owner-parked.json`, and once more after the SYSTEM run returned. A terminal-actors collector started that way waits on a hold the parked caller never writes. It now serves only while the run is open and the status names no parked file. RED on the build's host job: a collector ran in both cases. |
| The update rows were built on the MSI readers the first native contact proved broken | `PublisherFunctionOutputTests.test_the_msi_reader_has_no_bare_method_call_statement`, `RegistrationReaderTests`, `FamilyJobTests.test_a_registration_row_without_a_package_code_is_refused` | Merged from the recovery checkout's natively proven reader fix (its own rows describe those failures): no bare COM calls, one enumeration of every user and context, `InstalledProductName`, a scan count. This build adds `PackageCode` to each row of that reader and requires it in the receipt check, and update rows still check the registration against `baseVersion`. RED for the package code on the live fix's template, RED for the readers on the build's. |

### First full CI run of the merge (run 42392787639 and siblings, 2026-11-07)

These commits had never run in CI, so tests skipped on the Mac met Linux and Windows for the first time. Logs are under `.runtime/windows-parity-20261107/ci/`.

| Failure type | Regression | Notes |
| --- | --- | --- |
| Windows helper build refuses a vulnerable toolchain | The Windows Desktop Package workflow itself | `Microsoft.DotNet.ILCompiler 10.0.11` gained high-severity advisory GHSA-p3jp-9v83-76w9 on 2026-11-03 and audit warnings are errors. Pins move to runtime 10.0.14 and SDK 10.0.403. Never suppress the audit. |
| Packaged smoke assumes the wrong start state | `test_packaged_cli_harness.SourceModeSmokeTest` and the packaged smoke on each platform | A new workspace starts in subscription mode. The script expected current-locations, and an exact error line, and had never run on a real package. RED on Linux and macOS CI; GREEN on a real macOS package. The product is unchanged. |
| Linux-only stand-ins lag dev's sign-in changes | `test_windows_login_credential_continuation_execution`, `test_readiness_windows_login` | The stand-in lacked `LOGIN_OWNER_REMAINING`, and a fake owner typed without the credential intent the real flow writes first. Both skip on the Mac. |
| Retirement fixture root collides with the modeled Linux `/tmp` | `test_ssh_owned_channel_retirement` | On Linux a real root under `/tmp` is remapped into itself. It moves to `/var/tmp`; the preserved fixture is redirected without changing its bytes. |
| Stale pin of a changed client | `test_ssh_acceptance_owner_readiness` | dev's client change touched read and follow timeouts, not the request this case proves, so the pin is renewed. |
| Tests assume an order or a moving clock | `test_native_host_observation`, `test_android_persisted_start` | `/proc` listing order is arbitrary, and a Windows clock can return the same value twice. |
| Probe budget too short for real PowerShell | `scripts/check_python_platform_contracts.py` | 30 s cannot fit the complete helper on a hosted Windows runner. |
| Byte pin breaks on a Windows CRLF checkout | `windows-main-input-bridge-test-suite` in `scripts/check_python_platform_contracts.py` | `scripts/capture_visual_windows_qemu.py` is pinned by hash but had no `-text` rule, so a Windows runner saw different bytes. |
| Oracle budget too short for real PowerShell | `test_complete_msi_metadata_recipe_suppresses_com_method_success_values` on Windows | 20 s cannot fit the 28-case oracle on a hosted runner. |
| Windows text mode changes a rendered here-string's hash | `test_actual_powershell_literal_bytes_match_child_and_native_hashes` in `windows_main_input_bridge/v3/controls.source` | Exit 3 on real PowerShell: `write_text` added CRLF, so the parsed literal no longer matched the child and native hashes. The control now writes exact bytes; one line differs from the preserved original. |
| Legacy intent now keeps closed exit facts | `test_readiness_windows_sockets` | dev retains metadata for a legacy intent, so the test asserts that it holds no output rather than that no file exists. |

### Nested reconnect after an ended candidate (Windows deploy status, 2026-11-07/08)

A native failure. The replies are `.runtime/windows-parity-20261107/direct/status-1.json` to `status-3.json`. The retained terminal is `.rag_index/ssh-direct-nested-channel/hosts/archlinux/d5cf3d8a77c08a866afdfa89cd1142a1.terminal.json`. The unfixed adapter that ran is kept byte for byte as `fixtures/nested_ended_candidate/readiness_transport.before.source` (`536fc249`, the campaign's own source pin).

| Failure type | Regression | Notes |
| --- | --- | --- |
| A nested reconnect whose candidate channel ended never became a terminal failure | `test_readiness_transport.NestedEndedCandidateTests.test_whole_before_keeps_the_ended_candidate_pending_current_ends_it_and_reconnects` | The Arch VM was off, so candidate `d5cf3d8a` of recovery `5c310c42` (operation `34e354eb`, the deployment UUID) ended with no receipt. The nested branch of `reconcile_recovery` returned None for every status but ready, so the dispatch stayed pending and each later status call of that operation waited out its budget with `recovery_outcome_unknown`. RED on the preserved whole adapter. GREEN records `ended-<recovery>` with the SHA-256 of the exact retained terminal bytes, then reconnects once under a new recovery. The controls `test_unknown_candidate_status_is_never_ended_and_grants_no_dispatch` and `test_ready_candidate_whose_launch_reply_was_lost_is_selected_not_ended` keep an unknown status and a live candidate unended. Only the remote endpoint is fake, so the status route still needs a native rerun. |

### First native contact of the first family (2026-11-08)

`windows-python-install` passed on all four clones. The first `windows-msi-base-install` of the 2.2.16 target ended exit 1 in its publish stage, before any task or `msiexec`: operation `3a4c2735` with failure `publisher_msi_receipt` and nothing more. The receipts and journals are under `.rag_index/native-scenario-executions/` and `.runtime/windows-parity-20261107/family/`; the unfixed template is kept as `.runtime/windows-parity-20261107/family/diag/before/`.

| Failure type | Regression | Notes |
| --- | --- | --- |
| A publisher receipt failure lost its cause | `test_windows_scenario_host_job.PublisherReceiptCheckTests` | The failed receipt carried only `publisher_msi_receipt`, and the reply stayed in a guest terminal on the host. The MSI and signer checks now name the check that failed as a finite code (`keys`, `state`, `package_shape_<type>`, `properties_shape_<type>`, `pin_<planner code>`, `held_path`, `held_sha256`, `held_size`), never guest text. A rerun (operation `f9f257f6`) named `package_shape_list`. |
| The MSI reader returned a list, because PowerShell returns everything a function does not capture | `test_windows_scenario_host_job.PublisherFunctionOutputTests.test_the_msi_reader_has_no_bare_method_call_statement` | `Get-MsiProperties` called the COM `$view.Execute()` and `$view.Close()` as bare statements, so their output joined its result and `package` became a list. RED on the template at `ce2bc407` (both bare calls); GREEN discards both. The next native install (operation `67902930`) passed the publish stage and ran `msiexec`. |
| The SYSTEM registration reader missed a per-user install | `test_windows_scenario_host_job.RegistrationReaderTests`, `FamilyJobTests.test_a_registration_read_that_could_not_name_products_says_so` | `msiexec` installed 2.2.16 per user, unmanaged, for the ordinary SID (its log: status 0, `ARPINSTALLLOCATION` set), yet the after-install read found no row: `installed_registration_differs`, then `installed_product_state:count_0` on a reset (operation `d811bdc4`), which refused before any task. The reader enumerated each context by the user's SID, named products by `ProductName` and silently dropped any product whose name it could not read. It now enumerates every user and context at once (`S-1-1-0`, 7) and reads `InstalledProductName`, as the natively proven reader in `windows_tertiary_guest_stage.py` does, and it reports how many products it considered and which name reads failed. A wrong count names both. RED on the template at `ce2bc407`. |

### Windows CLI arguments after the launcher restart (2026-11-08)

A native product failure. On the Windows 11 guest the installed 2.2.16 CLI (runtime
17.0.21) answered `INVALID_ARGUMENT` to the family's `routing set direct-domains`
with `["Example.test"]`, which Python passed correctly (operation `98c8c95a`:
`.runtime/windows-parity-20261107/family/diag/evidence-98c8c95a/`, events 1521
to 1525 and `child-0299.stderr.raw`). Since JDK 17.0.10 (JDK-8301247) the
jpackage launcher restarts itself whenever PATH lacks `<image>\app`, and its
Executor quotes only values holding a space or tab, so `main` received
`[Example.test]`. An empty value disappears the same way, and a quoted value
ending in a backslash swallows the values after it. macOS and Linux are
unaffected. Before-images and the RED/GREEN Gradle output are under
`.runtime/fix-cli-args/` of the fix clone, and those of the review fixes under
`.runtime/fix-cli-args-2/`.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The restarted Windows launcher handed `main` re-quoted arguments | `DesktopWindowsLauncherArgumentsTest.windowsMainHandsTheCliTheJsonArrayTheUserTypedAfterTheLauncherRestart` and `windowsMainHandsTheCliTheEmptyNameTheUserTypedAfterTheLauncherRestart`, with the escape, restart-model, refusal and detection cases of the same class; `launcher_argument_smoke` in `scripts/test_packaged_cli.py` with `LauncherArgumentSmokeTest` | `main` first takes the waiting parent's command line: only from a parent with the same image that was not created after it, and only when jpackage's re-quoting of it reproduces exactly what `main` received. Anything else keeps the received arguments. RED with the unfixed handoff (arguments passed on unchanged): the native `[Example.test]`, and `--name` left without its empty value. GREEN: `["Example.test"]`, which the CLI parser and the routing logic accept as `example.test`, and `--name ""`. Removing any guard (image, birth, reproduction, platform) turns its case RED. A quoted value ending in one backslash now keeps its `CommandLineToArgvW` meaning, a deliberate trade-off (`aQuotedValueEndingInOneBackslashKeepsWhatCommandLineToArgvMakesOfIt`, `cli.md`). The JNA reads (NtQueryInformationProcess, QueryFullProcessImageNameW, GetProcessTimes, CommandLineToArgvW) run only on Windows: there the packaged CLI smoke, which Windows Desktop Package runs against the real restarting launcher, sets a JSON array and clears a name with an empty value, and fails whenever recovery falls back. `LauncherArgumentSmokeTest` shows each of the two writes failing under a modeled restart without recovery. The family's routing case still needs a native rerun. |
| A parent with exactly its child's creation time was refused, unlike OpenJDK | `DesktopWindowsLauncherArgumentsTest.onlyAParentOfTheSameImageNotBornLaterIsTheRestart` | Found by review of `86a6d163`; theoretical, not observed natively. `86a6d163` refused `parentBorn >= born`, while OpenJDK's `ProcessHandleImpl` (`children`, `descendants`) and `readiness_windows_processes.py` keep an equal time. Only a parent created strictly later is refused now; the image and exact re-quote checks still apply. A genuine restart does not produce an equal time: native creation times are finer than 1 ms (in the recorded guest census `agent_tools/tests/fixtures/windows_desktop_background_roles/native-before.json`, sibling processes 6216 and 4148 were created 90.3 microseconds apart), and the launcher runs before it creates its child. The one recorded restart pair (`scripts/testdata/windows-persistent-*`) was 370 ms apart. So the change removes a theoretical refusal, not an observed or timing-dependent one. RED on the `86a6d163` source: an equal creation time kept the mangled arguments. GREEN on the fix; dropping the birth check turns the strictly later case RED. |

### Native CLI rows of the first family (2026-11-08)

`windows-disconnected-cli-config` (operation `98c8c95a`) and `windows-streaming-client-interrupt` (operation `866c885f`) both ended `job_exit_unknown:owner-parked`, and each consumed its clone. Their events, `child-*.raw` streams and `owner-parked.json` are under `.runtime/windows-parity-20261107/family/diag/evidence-98c8c95a/` and `evidence-866c885f/`. The unfixed owner and streaming module are tracked as `fixtures/windows_cli_native_failures/*.before.source`; the preserved owner's `main()` and the run path of these two actions equal those of `ce2bc407`, the owner that ran. The regressions are in `test_windows_cli_native_failures`, RED on those bytes and GREEN on the fix, with inert peers only. The disconnected row stopped because `["Example.test"]` reached the JVM without its quotes. That is a product defect, fixed separately in the app; the case keeps its product expectation.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The console helper refused the client launcher's own restart child | `ConsoleFenceTests.test_the_launchers_restart_child_is_admitted_as_the_one_third_member`, `test_a_refusal_names_every_member_in_one_finite_stderr_record`, `test_every_other_member_still_refuses_before_any_intent_or_signal`, `test_an_uncertain_signal_still_forbids_a_second_attempt_with_three_members`, `test_a_failure_once_the_intent_exists_is_recorded_unknown_never_refused`; `ReceiptTests` | The helper refused with `only-two-owned-console-members`, so the stream client was still running when the case failed. The installed jpackage launcher (OpenJDK 17.0.21) restarts itself on almost every launch. The launcher the owner started creates a child launcher of the same image in the same console, with inherited handles and a kill-on-close job. It waits for that child, ignores Ctrl+C and exits with the child's code; the child runs the JVM. The helper now admits exactly one more member: the client's direct child, with the client's full image path and session, born after the client. It holds that child's handle until the one signal. The receipt names the child, and the case checks it before it waits for the client to exit with the JVM's 130. Every other member still refuses: a foreign process, another parent, another image or folder, another session, a child born at or before the client, an ended child, a second child, and any change before the signal. A refusal is one finite stderr record naming each member's pid, parent pid, image basename and session, so the next native run shows them; it no longer prints a traceback. Once the create-only intent exists, a failure is recorded as `unknown`, never `refused`, with `intentCreated` and `signalAttempted`; a failed signal call may still have been delivered. The single signal and the create-only intent are unchanged. RED: the preserved helper refuses the native three-member console. Native only: the real launcher pair's parentage, image path and console membership. |
| A known case failure parked the owner while its own children ran | `KnownFailureTests.test_a_known_disconnected_failure_quits_the_owners_serve_and_ends_one`, `test_a_known_streaming_failure_quits_the_serve_and_the_client_ends_by_its_own_close`, `test_a_second_serve_a_case_started_is_quit_first_by_the_controller_its_status_names`, `test_a_serve_the_case_already_quit_is_awaited_and_never_quit_again`, and the parking controls in the same class | Both rows parked with `scenario-failure-with-retained-child`. In `98c8c95a` the serve was still running after `human-exit-code`; in `866c885f` the serve and the stream client were still running after `owned-console-helper-failed`. Nothing was uncertain. The tests run the real owner `main()` and `Owner.run`. A case oracle failure (`AssertionError`) in these two CLI actions now closes what the owner started, as the reboot actions already do, and the owner exits 1. Their case modules start every child through the owner. No child process then has an open outcome, and the product answers a quit `BUSY` while any mutation is in flight. A read-only operation still pending, such as an admitted `--async diagnostics export` whose report stays in memory, ends with its owner. Each serve ends by the journaled public quit to its own controller, after a status admits it. A serve the case already sent a quit, whatever that quit answered, is never sent another: the closing waits up to 120 s for its exit and otherwise parks. A stream client ends by its own close once that owner is gone, because `DesktopCliStream` polls one owner and never starts or rebinds one. A child that already exited is collected. Nothing is killed, signalled or replayed. The owner still parks for a public call or console helper that is still running, for a quit that is refused (`BUSY`) or not admitted, and for a serve or client that has not exited after 120 s. Unknown errors keep the old park, and so do the source-mode and `document-acceptance` actions, whose case modules were not reviewed for a closing. RED: both preserved owners park; GREEN: exit 1 with every child terminal and one quit. Review of the fix found two more defects, RED on its first bytes (owner `3dfa1dfc`, streaming module `50568199`), which never landed: the helper recorded a failed signal call as `refused`, and the closing sent a second quit to a serve whose own quit had answered `OUTCOME_UNKNOWN`. |

### First native and Windows CI contact of round 2a (2026-11-09)

`windows-msi-base-install` of the 2.2.16 MSI built from `04ca7553` ran on two fresh
clones (operations `729de3fc` and `ef5567de`) with the integrated tools of `ea670fe4`.
On both, `msiexec` installed the package (task exit 0), and then the job ended exit 1
with only `publisher_refused:after-registration`. The guest program's own terminal,
read afterwards from the clone's folder and kept privately under
`.runtime/windows-scenarios/<operation>/terminal-after-registration.json`, said
`PUB_MSI_INFO:PackageCode:1608`. The unfixed template, host job and test module are
kept under `.runtime/windows-parity-20261107/family/diag/before-packagecode/`.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The SYSTEM registration reader could not read a per-user install's package code | `test_windows_scenario_host_job.RegistrationReaderTests.test_each_row_carries_the_package_code_of_its_own_registration` | As SYSTEM, `MsiGetProductInfoExW` answered 1608 (`ERROR_UNKNOWN_PROPERTY`) for `PackageCode` of the per-user unmanaged product, while the installed properties `InstalledProductName`, `VersionString` and `InstallLocation` of the same product read. The reader now takes the installed property `LocalPackage`, requires a flat `.msi` in `%windir%\Installer`, and reads the revision number (PID 9) of that cached package through `MsiGetSummaryInformationW`, which is the installed package code. RED on the template of `ea670fe4`; GREEN on the fix. The native read of the new path is still owed: the next install or reset of a clone that already holds the package reads it in its publish stage, before any task. |
| Windows-only causal harnesses ran the idle census without its allowance prelude | `NativeWindowsProcessTests` (`test_readiness_windows_processes`), `NativeWindowsDesktopBackgroundTests`, `NativeWindowsDefenderServiceTests` | Found by the first Windows Desktop Package run of `ea670fe4` (run 42530357879, 11 failures, log kept privately under `.runtime/windows-parity-20261107/ci/`): `Read-ProductAllowance` was not recognized. Production composes `ALLOWANCE + _OBSERVE` in `readiness_windows_idle.powershell_source`, so the shipped census was complete, but round 2a's census calls the allowance reader and these three harnesses ran `_OBSERVE` alone. They now prepend `ALLOWANCE` as production does. With no declaration on the runner the reader returns an empty allowance, so their census verdicts are unchanged. These tests run only on Windows: the RED is that run, and the GREEN is the next Windows run. |
| A failed publisher program lost its own refusal code | `FamilyJobTests.test_a_failed_publisher_names_the_templates_own_refusal_code`, `test_only_the_templates_own_codes_and_words_cross_from_publisher_stderr` | The template throws finite codes (`PUB_MSI_INFO:<property>:<code>`), but any publisher program that did not exit 0 became `publisher_refused:<label>`, so the cause stayed in a guest terminal on the host. The failure now names the template's own `PUB_` code from the program's stderr, with its detail word and Win32 code only when that word occurs in the template; nothing else of the guest text crosses. RED on the host job of `ea670fe4` (all five cases); GREEN on the fix. |

### First native proxy row and the first output read (2026-11-09)

Two rows on the 2.2.16 install with the tools of `74f80d15`. `windows-proxy-lifecycle.find-best-success`
(operation `6a0a73b8`) ended `job_exit_unknown:owner-parked`; its owner parked with
`scenario-failure-with-retained-child` (`AssertionError`), children 2 (the owned fixture) and 3 (the
serve) without EOF. Evidence: `.runtime/windows-parity-20261107/family/diag/evidence-6a0a73b8/`;
`child-0010.stdout.raw` is the owner's reply. `windows-disconnected-cli-config` (operation `1ee00956`)
got through 298 public commands and ended exit 1 through its known-failure closing; evidence:
`.runtime/windows-parity-20261107/family/diag/evidence-1ee00956/`, events 1585 to 1590. The unfixed
modules, the RED tree and the RED/GREEN logs are under `.runtime/` of the fix clone
(`fix-proxy-start`). RED is the three changed test modules run against the `74f80d15` production
bytes: 59 tests, 24 failures and 11 errors on Python 3.14 and on 3.12, every control passing. GREEN
is the same 59 tests on the fix, OK on both. The proxy row then ran on that fix (`a51ae1b1`, operation
`b3d71dca`, clone `9059be98`) and met the fourth row below; evidence:
`.runtime/windows-parity-20261107/family/diag/evidence-b3d71dca/`, events 131 to 134 and
`child-0040.*.raw`.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The proxy rows' owned locations were links the product's parser refuses | `test_windows_proxy_lifecycle`: `SourceOrderTests.test_a_fresh_workspace_takes_locations_only_after_its_source_is_current_locations`, `SourceOrderTests.test_each_owned_location_is_a_socks_link_the_product_parser_takes`, `LinkRuleTests.test_the_fake_product_refuses_a_scheme_its_parser_does_not_dispatch`; `test_windows_reboot_actions`: every test that runs the real preboot body (RED `postboot-public-known-terminal` at its `locations add`), and the control `PrebootActionTests.test_a_profile_the_product_parser_refuses_is_a_known_refusal_that_retires_the_serve` | `start_runtime` published `socks5://127.0.0.1:<port>#Owned%20A`, and the preboot action `socks5://...#Owned%20Reboot`. `ProxyLinkParser.parseProxyLink` dispatches only `vless://`, `trojan://`, `ss://`, `vmess://` and `socks://`, so `--if-revision 1 locations add --input <root>\Owned-A.txt` answered exit 1 `INVALID_ARGUMENT` (child 10). The test worlds' products took any link, so the proxy track passed offline. Both now read the dispatched prefixes from `ProxyLinkParser.kt` (`agent_tools/tests/product_link_schemes.py`) and answer any other scheme exit 1 `INVALID_ARGUMENT` with the revision unchanged; both tools publish `socks://`, which the product renders as a SOCKS5 outbound for the SOCKS5 upstreams. The update cases still require a `socks5://` connection profile, but the host job always passes `initialIntent` `off` with no profile, so no update row reaches it yet. Native only: traffic through the product's `socks://` outbound to the guest fixture. |
| A failure inside `start_runtime` parked the owner over a known outcome | `test_windows_proxy_lifecycle`: `StartFailureTests` | The `AssertionError` of the refused add was raised inside `start_runtime`, before `run_lifecycle`'s known-failure route, so the fixture and the serve kept running and the clone was consumed. Once its serve answers as its controller, `start_runtime` keeps the partial state the closing needs on the owner (`runtime_start_state`: workspace, controller, inputs, fixture, ready record, serve), and `run_lifecycle` sends an `AssertionError` from the start to `known_failure`, unchanged: status, off only while status shows the runtime running, the fixture's own stop record, quit, exit 1. The refused step is never sent again. TUN rows take the same route at start: no TUN stage has begun there, so no pending location, restart, prompt or broker exists, and the fixture and serve are all there is to close; a TUN row's failure after its stages begin still keeps its own ends. A failure before the serve's controller answered (the fixture's ready record, the serve's readiness) and any error that is not an `AssertionError` (an unreadable reply) still escape and park. The real driver, stage and closing run over the world, so the stage's record and the driver's route are covered together. RED on `74f80d15`: the refused add escapes `run_lifecycle` (three tests). Each half is needed on its own: the unfixed driver with the fixed stage, and the fixed driver with the stage's record removed, each fail the same three tests, the runtime-on case at its own `one-exact-owned-proxy-runtime`. |
| The first read of a product-written output compared the path's stat with the handle's | `test_windows_output_reads` | `routing export --output` (human) exited 0 with 184 stdout bytes, and `Cases.output` refused the file with `output-changed-during-read`. That oracle required the path's `lstat` before the open and after the read to equal the handle's `fstat` in dev, inode, mode, size, write and creation time. On Windows, CPython can answer a path stat from the directory entry (`GetFileInformationByName`), whose size and times may lag the file's own while another handle, a scanner's for one, is open: the cause is a hypothesis, unproven natively, and which field differed is unknown. Change is now judged on the handle's stats before and after the read and on the byte count; the path stat gives only the type and the name's identity (volume and file id), which a directory entry holds as the file's own reference. Each refusal names its check and field (`output-changed-during-read:identity-open-ino`, `:handle-size`, `:count-size`, ...), and a passing read records the path-stat fields that differed as `pathStatLag`. The same comparison was in the document fixture worker's `read_exact` (`work-input-closing:<check>`) and the responsive cases' `raw_child` (`original-public-raw-join:<check>`), and the work-event read compared a path size with the bytes read; all now use the handle. The tests model the split over real files: one file's path stat reports a stale size or write time while its handle is current. A file that grows, or whose write time moves, through another handle during the read, and a name that denotes another file at opening or at closing, are still refused. RED on `74f80d15`: each split is refused, except the write-time split of the work-event read, which compared only a size, and no refusal names its check; the refusal controls pass there too. Native only: whether the guest's path stat lags, and in which field; the next run's `pathStatLag` shows it. |
| The explicit-off second serve's line was expected on stdout | `test_windows_proxy_lifecycle`: `DisconnectedServeTests.test_the_existing_owners_line_on_stderr_is_the_known_result`, `DisconnectedServeTests.test_stdout_output_a_second_line_or_a_nonzero_exit_still_refuses` | On `b3d71dca` the runtime started with the `socks://` locations and find-best was accepted and observed. `off_proxy_and_disconnected_serve` then refused the second `serve` on the same workspace, which exited 0 with nothing on stdout and exactly `VPN Control is already running.\n` on stderr (child 40; event 134 `second-serve-existing-owner-result`), and the start's known-failure closing closed everything: exit 1, not parked. The oracle wanted that line on stdout with stderr empty, but the product prints every headless-controller line on stderr: `DesktopHeadlessController.handleArgs` defaults `printLine` to `writeDesktopCliLine(System.err, ...)`, one line ending in LF, and `DesktopExistingService.adopt` prints this one and returns 0 once the running owner accepts `ControlServe`. The oracle now requires exit 0, empty stdout and exactly that one stderr line. The proxy world's product now adopts a running owner on a second `serve` with that reply, and an explicit `off` remembers `resume_connection_on_launch` false, so the real oracle runs over it. RED on `a51ae1b1`'s case bytes: the native refusal, and the control's stdout reply, which that oracle took; GREEN on the fix, Python 3.14 and 3.12. A reply on stdout, a second stderr line, a refused adoption (`OUTCOME_UNKNOWN`, exit 2) and a nonzero exit still refuse. No other headless-controller or human-mode product line is expected in `windows_lifecycle_cases.py`, `windows_runtime_branch_cases.py`, `windows_lifecycle_runtime_stages.py`, `windows_preboot_action.py`, `windows_postboot_action.py` or the responsive document modules: their other stream checks read `--json` replies on stdout, where the product writes them, or the streams of our own helpers. No reboot or postboot world starts a second serve. Native only: the rest of the row after this step. |

### Idle census roles of image 637199a5 (native, 2026-11-09)

The enrollment of NV3 (clone `a218e890`) stopped at its full idle census `6d2447bc`: three
refusals in three minutes with `unknown_jobs`, for `OneDrive.exe` and `WidgetService.exe`
in console session 2. A read-only role probe of NV4 (clone `9059be98`, never signed in by
the tools; operation `8c7ef46c`) found `AppActions.exe`, `OneDrive.Sync.Service.exe` and
`WidgetService.exe` unknown there. Evidence is under
`.runtime/windows-parity-20261107/enroll-a218e890/` and `roles-9059be98/`. The unfixed
roles and census of `74f80d15` and a synthetic projection of the facts are tracked in
`fixtures/windows_console_session_roles/`. `test_windows_console_session_roles` composes the
whole census as production does (the module's native reader with only its six OS calls
answered, the roles, `ALLOWANCE` and `_OBSERVE`): the unfixed program reproduces NV4's
unknown set exactly (RED), the fixed one knows all four roles (GREEN), and 36 controls that
differ from the native facts by one fact stay unknown while the two forms of the 2026-11-06
probe stay known. That program runs in Windows PowerShell only on the Windows runner. It
also ran under PowerShell 7.4.20 on the Mac with two non-Windows seams, where removing any
one of eight checks of the new rules turned exactly that check's controls known.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The widget board's service of the Web Experience package had no rule | `test_windows_console_session_roles` (`NativeConsoleSessionCensusTests`, Windows only; `ConsoleSessionRoleSourceTests` everywhere) | On this image `WidgetService.exe` runs from `MicrosoftWindows.Client.WebExperience_424.1301.270.9_x64__cw5n1h2txyewy\Dashboard\`, not from `Microsoft.WidgetsPlatformRuntime`, as a COM server (`-RegisterProcessAsComServer -Embedding`) started by a session-0 `svchost.exe`. `Test-RecoveryComServer` requires the Windows-signed package family from the process token, the exact image under its install folder, the exact COM arguments, a Microsoft Authenticode signature, the ordinary owner SID, the console session, and a live session-0 System32 `svchost.exe` parent that is Microsoft-signed and born no later. The Widgets Platform Runtime rule is unchanged. |
| `AppActions.exe` had no rule | as above | The `MicrosoftWindows.Client.CBS` COM server in `SystemApps` (`-Embedding`), with the same parent as the widget service; the same checks with its own family, image and arguments. |
| The unconfigured OneDrive's sync helper started without its image on the command line | as above | NV4 read `/silentConfig` alone; the 2026-11-06 probe read `"<image>" /silentConfig`. The rule accepts exactly these two forms; its folder, account, owner, session and signature checks are unchanged. Its parent had exited in both probes, so it has no parent check. |
| `OneDrive.exe` unknown on NV3 only | none: unresolved; the `ONEDRIVE_*` controls pin the unchanged rule | Already unknown in census `5f5acb26`, six hours after logon and before the first sign-in, so the sign-in is not the cause. NV4's `OneDrive.exe` (`" /updateInstalled /background"`, parent exited) passes the rule, which reads neither command line nor parent. What it does read, and so what can differ: the `Accounts` slot names, the slot and value-name counts, the seven configured-account field names, the owner and profile lookups, the exact image path and the signature. NV3 kept no role facts, so the cause is unproven, nothing is relaxed, and NV3 stays blocked by `OneDrive.exe` until a read-only probe of those names shows it. |

Finding, no change: NV4's `OneDrive.exe` started 155 s after logon with `/updateInstalled`,
the argument OneDrive's update installer passes when it restarts it, from a parent that had
already exited. The fixture user's OneDrive is `26.198.1011.0006`, a 2026 build, while the
image's Administrator profile keeps the 2025 build `25.087.0506.0001`, and the fixture
user's `OneDrive Standalone Update Task` is `Ready` while the Administrator's is `Disabled`.
`UPDATE_POLICY` disables only the update tasks that exist when it runs; nothing stops
OneDrive from registering the fixture user's task later, when it installs or updates itself
for that user. Whether NV4's run changed the installed build is unproven: its startup task
still names `26.198.1011.0006`, as on 2026-11-06.

### Windows Defender Firewall prompt in the idle census (native, 2026-11-09)

After a proxy row on NV4 (clone `9059be98`) whose `on` made the product bind a wildcard
listening socket (a product defect, fixed separately by binding loopback), its plain census
`d82d82a4` had one unknown process, `PickerHost.exe` in console session 2. The read-only
role probe `3a0442dc` (operation `7e74021a`) found the COM server of the Windows Defender
Firewall's allow-access prompt, which stays open until answered, so the full idle census
refuses `unknown_jobs` and the clone can be neither enrolled nor rebooted. That census ran
the roles of `f80b3378` (alias pin `6adbd689`) and knew `AppActions.exe`,
`OneDrive.Sync.Service.exe` and `WidgetService.exe`: the first native run of the rows above.
Evidence is under `.runtime/windows-parity-20261107/enroll-9059be98/`. Those roles are
tracked as `fixtures/windows_console_session_roles/processes-firewall.before.source`, and
the facts joined the same synthetic projection. Under PowerShell 7.4.20 on the Mac, with the
same two seams, both unfixed programs reproduced their native sets, and removing any one of
the prompt rule's five checks, or the shared owner or parent check, turned exactly that
check's controls known.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The firewall's allow-access prompt had no rule | `test_windows_console_session_roles` (`NativeConsoleSessionCensusTests.test_first_fix_census_leaves_the_firewall_prompt_unknown_RED_and_the_fixed_census_knows_it_GREEN` and the `PICKER_*` controls, Windows only; `ConsoleSessionRoleSourceTests` everywhere) | `Test-RecoveryFirewallPrompt` requires the image `%SystemRoot%\System32\PickerHost.exe` exactly, the command line `<that image> FirewallNotificationDialogServer -Embedding` and nothing else (case-insensitive; the native line spells `PickerHost.Exe`), no package (`packageError` 15700), a Microsoft Authenticode signature, the ordinary owner SID and the console session. It then takes the owner and parent tail of `Test-RecoveryComServer`, now `Test-RecoveryServiceStarted`: a live session-0 System32 `svchost.exe` parent with a valid identity, Microsoft-signed and born no later. A quoted image, another server, and a missing or extra argument stay unknown. The unfixed census over the later session, the four roles and the prompt, reproduces `d82d82a4`'s unknown set exactly (RED); the fixed one knows it (GREEN); 14 `PICKER_*` controls stay unknown. The probe recorded only that the signer is one of the three accepted Microsoft publishers, so the rule uses the shared signature check, not one subject. |

### Windows document family, offline (2026-11-09)

The review predicted these defects, and they were proved offline when the document
rows landed. No native run has reached them. Before-images are tracked under
`agent_tools/tests/fixtures/windows_document_acceptance/` with their provenance. The
RED runs on them are in the build clone's `.runtime/evidence/`.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The export relay parsed the product's plain-text acknowledgement as JSON | `test_windows_document_acceptance.ExportRaceAckTests.test_the_products_plain_text_acknowledgement_is_relayed`, `test_only_the_first_export_read_is_the_barrier` | `DesktopControlDocuments.downloadExport` acknowledges with `ack:<id>:<sha256>` as the command text. `is_export_read` raised `JSONDecodeError`, the relay dropped the acknowledgement and `close_known()` refused, so the parent race parked its owner on every run. RED on the before-image: the client read EOF instead of `ACKNOWLEDGED`. The relay now forwards an acknowledgement unchanged, as the product orders it. The relay runs over socket pairs, so no listener opens. |
| A document case's own oracle failure parked the owner with only its serve running | `test_windows_document_acceptance.DocumentKnownFailureTests.test_a_document_oracle_failure_closes_the_serve_and_ends_one` and its controls (`test_anything_in_flight_keeps_every_original_for_the_park`, `test_only_the_modules_own_finite_codes_are_known`, `test_a_harness_oracle_on_a_completed_public_call_is_known_too`, `test_a_failed_release_is_unknown`) | `document-acceptance` caught only `AssertionError`, while the document modules raise `RuntimeError` codes. A case module now opts in with `close_known`. It counts the harness's oracle and its own `document-` codes only after every client socket closed, every export relay stopped and both fixtures were released, then releases its endpoint and workspace observers before the reviewed `close_known_failure`. The responsive cases define no `close_known` and still park. |
| The closing counted a quit sent before a serve started as that serve's own | `test_windows_document_acceptance.ReopenedOwnerTests.test_a_serve_started_after_the_cases_quit_is_quit_not_awaited`, `test_the_owner_closes_the_workspace_a_cold_case_reopened` | A cold case quits the original serve and reopens the workspace. `close_known_failure` keyed case quits by workspace, so it only awaited the reopened serve, which never exits unasked, and parked after 120 s. Only quits with a later ordinal than the serve count now. The owner closes a reopened owner on a pass as well. |

Review of these rows found five more defects in their first bytes (`d84f391c`),
which never landed. Each is RED on those bytes (kept, with the RED output, in the
build clone's `.runtime/`) and GREEN now. The probe rows share one harness: it
runs the publisher template's own probe function under PowerShell against a fake
Task Scheduler, with stand-ins for the Windows-only SID types, so nothing reaches
a real scheduler. The same review renamed the cold variant `gui-transfer` to
`gui-owner`: it runs only the CLI half of gui-cli-transfer, which stays open.

| Failure type | Regression | Notes |
| --- | --- | --- |
| A probe that failed after its task existed ended without a reply, and the job closed the fence | `test_windows_scenario_host_job.PrincipalProbeProgramTests.test_the_reply_names_every_task_that_may_still_exist_and_only_an_absent_one_is_known`; `DocumentFamilyTests.test_a_probe_program_that_ends_without_its_reply_is_unknown_and_keeps_the_fence_open`, `test_a_probe_task_left_registered_is_unknown_and_keeps_the_fence_open`, `test_the_publishers_own_boot_refusal_runs_nothing_and_is_a_known_refusal` | A refused `DeleteTask` threw out of the program with no stdout, and the job read every failed program as `document_principal_refused`, exit 1, closing the fence over a task that may still exist. A `Run` that threw counted as never run, so its task was deleted; a registration that threw was not counted. The action now always replies: as in the run template, the task counts as registered before `RegisterTaskDefinition` and as run before `Run`. The job reads a program without its reply as UNKNOWN unless the boot check refused before any effect. RED: no reply for a refused delete or a leftover task, a deleted task after a throwing `Run`, and a known exit 1 with the fence closed. |
| Any failed lookup counted as the probe task's deletion | The same harness test (`lookup-denied`) | `GetTask` failing for any reason set `deleted`, so a task still registered could close the fence. Only `0x80070002`, the run template's `Is-TaskAbsent`, proves absence now. RED: `deleted` true with the task still registered. |
| An ended probe task that wrote no result was left registered | The same harness test (`ended-without-result`); the `result-missing` case of `DocumentFamilyTests.test_a_probe_that_proves_no_denial_by_another_principal_fails_the_row` | The wait needed the result file, so it ran the full 120 s, left the task and ended the job UNKNOWN, blocking the clone. A task seen to end (no instance and a final `LastTaskResult`) is deleted now, and its row fails with `document_principal_result_missing`. RED took the full 120 s; GREEN takes seconds. |
| On a pass the owner awaited a GUI-started owner's exit without a bound | `test_windows_document_acceptance.ColdCaseTests.test_a_gui_owner_that_stays_after_its_acknowledged_quit_parks_within_the_bound` | After the acknowledged quit, the owner called the unbounded `wait()`, so a GUI that stayed would hold it until the row deadline. It now gets the closing's 120 s, then the owner parks with `document-gui-owner-exit-unknown`. RED: the inert peer refuses an unbounded wait on a live child, so the first bytes parked with `scenario-failure-with-retained-child`. |
| The joint pin bound missed a document row's guest-made document | `test_windows_scenario_host_job.DocumentPinBoundTests.test_the_document_input_counts_toward_the_joint_bound_before_any_tree_pin` | The document joins the worker's pins after the bound is checked. RED: one pin over the bound passed, both trees were pinned, and the planner refused (`planner_refused:pin-list-schema-or-bound`). GREEN: `worker_pin_bound` before any tree pin, and exactly 4,096 pins still run. |

### The document probe harness on the first CI run of `529cc610` (run 42656925414, 2026-11-09)

Fast Checks, job `Agent Tools Shard 5` (Linux, Python 3.12, PowerShell):
`PrincipalProbeProgramTests.test_the_reply_names_every_task_that_may_still_exist_and_only_an_absent_one_is_known`
failed with `ParserError` at `probe.ps1:212`, the line
`'@ -ReferencedAssemblies @('System','System.Core')`: `Unexpected token '-ReferencedAssemblies' in
expression or statement`. The log is kept privately as
`.runtime/windows-parity-20261107/ci/failed-42656925414.log`. The Mac has no PowerShell, so the test
skipped there and CI was the first to run it against the changed template.

The defect is in the test's helper, not in a guest program. `principal_probe_program` compiles its
body from a single-quoted here-string, and it took that body from the publisher template as
everything between `function Get-EndpointFacts(` and `function Get-CollectorObservation`. `957cab0e`
added four functions between those two, and one of them, `Add-ObserverType`, holds an
`Add-Type -TypeDefinition @'` here-string of its own. A here-string cannot hold another of its kind:
the inner terminator on line 212 ended the helper's here-string, opened on line 41, and the helper's
own terminator on line 275 was left over.

Production is not affected. No production code slices the publisher template: the job fills the
whole template. Its three slicers (`fragments`, its `block` and `held_program_type`) read the owner
script and the emitter's bodies. The native slice is the owner's one here-string cut before
`RetainedRawPump`; `CREATE_DIRECTORY` and the held type are, byte for byte, the whole here-strings of
the emitter that hold the class each needs; `READONLY` is the held type without `Identity`, renamed.
Checked offline with the reader named below, on the production sources of `529cc610`: the 6,035
distinct guest programs the module's tests render from the templates (every publisher action, among
them `principal-probe` and `collector-observe` of all four stages, the SYSTEM run, the context
program, the collectors and their releases) close every here-string, hold no terminator outside one,
and compile only their intended types. On the same CI run
`SourceTests.test_every_rendered_source_parses` and
`UpdateFamilyTests.test_the_collector_and_release_programs_parse` passed under PowerShell. The sweep
and comparison scripts, the RED worktree and the logs are under `.runtime/probe-parse/` of the fix
clone (`fix-ci-probe`).

| Failure type | Regression | Notes |
| --- | --- | --- |
| The probe test's helper wrapped a template function that holds a here-string in a here-string of the same kind | `test_windows_scenario_host_job`: `PrincipalProbeProgramTests.test_the_program_is_two_whole_here_strings_and_compiles_only_what_the_probe_needs`, `test_every_function_of_the_template_is_selected_whole_by_its_own_name`; `HereStringTests` (4); controls on the rendered guest programs: `SourceTests.test_every_rendered_source_keeps_its_here_strings_whole`, `UpdateFamilyTests.test_the_collector_program_is_the_rendered_template_on_the_stdin_route` | The helper now takes the four functions the probe needs (`Read-Bounded`, `Get-EndpointFacts`, `Is-TaskAbsent`, `Invoke-PrincipalProbe`), each by its own name: `template_function` ends a function where the next top-level statement begins and never takes a line of a here-string for a statement. The program it renders is byte for byte the one the unfixed helper rendered before `957cab0e`. The probe code and those four functions are unchanged since `70ed16cc`, and CI run 42598475217 passed that program under PowerShell. `here_strings` is a pure-Python model of how PowerShell delimits quoted strings, comments and here-strings, so this defect shows where no PowerShell is installed. It reads only that layer and is not a parser. On the 71 PowerShell files of the repository it agrees with a plain line scan everywhere except three lines where a quoted string ends in `@'`, which the line scan misreads as a header. RED is the fixed module with only the helper of `529cc610` put back (235 lines added to the `529cc610` module, none removed), in a worktree of `529cc610`: 17 tests, 1 failure, 3 skipped, on Python 3.14 and 3.12 alike, `here_string_terminator_outside:line 275:the one opened at line 41 ended at line 212`, the line PowerShell named. GREEN on the fix: the same 17 OK, 3 skipped, and the whole module, 172 tests OK, 4 skipped, on both. Six mutants of the host job's slicers and of the template (a terminator taken from the wrong place, a lost header, a lost terminator) each turn one of the two controls RED. Only CI proves the PowerShell run itself: the module's four PowerShell tests still skip on the Mac. |

### Windows scoped-TUN family, offline build (2026-11-09)

`windows-scoped-tun.<variant>` rows adapt `windows_tun_stages` to the scenario route; only `restart-deny` is admitted (see `agent_docs/tools/visual-and-platform-evidence.md`). Nothing here has run natively. Two existing behaviors would have parked a clone over a known outcome, the class the spec predicted as "parking on known failures". The unfixed bytes are `.runtime/tun-before/windows_ordinary_dedicated_driver.py.before` and `.runtime/tun-before/windows_tun_stages.py.before` in the build clone; RED ran in an isolated worktree at `ea670fe4` (`.runtime/red-base`), and the RED and GREEN output is under `.runtime/tun-logs/`. Review of the build found six more defects, RED on its first bytes (`ffad8f0e`, which never landed): the unfixed bytes are in `.runtime/review-before/` of the build clone, RED ran in an isolated worktree at `ffad8f0e` (`.runtime/red-review`, removed after use), and the RED and GREEN output is under `.runtime/review-logs/`. The review also found that the fixture provenance of `stages/controls.source` still named its historical original without recording that the bytes differ; the entry now records `originalSourceBytes`, `originalSourceSha256` and `currentRoleAdjustment` (metadata only, no regression).

| Failure type | Regression | Notes |
| --- | --- | --- |
| A TUN row parked on a refusal before it asked for anything | `test_windows_proxy_lifecycle.KnownFailureTests.test_a_tun_refusal_before_its_request_closes_the_proxy_like_any_known_failure`, with `test_a_tun_row_keeps_its_own_known_ends` and `test_windows_tun_stages.BeginTests` | The driver re-raised every `AssertionError` of a TUN row, so a refusal in `begin` before the request (a broker or TUN route already present, a changed active A) parked the owner, although only the row's own proxy ran. `begin` now marks `tun_operation_requested` just before it asks for the restart or Find Best; until then a refusal closes like any proxy known failure (off, fixture stop, quit, exit 1). After it, any failure parks until the operation settles, including a lost, transport or foreign reply to the request; a final refusal from the row's own controller is a known end (below). RED on the `ea670fe4` driver: the refusal propagates. GREEN: exit 1 with one off and one quit. |
| A TUN row parked on a final product code its variant did not expect | `test_windows_uac_decision.TunFinishTests.test_a_refused_preparation_on_a_denial_is_a_known_end_not_a_parked_owner`, `test_windows_tun_stages.FinishTests` and `CancelledGrantDriverTests.test_a_known_tun_end_that_is_not_the_variants_own_closes_by_its_census_and_exits_one` | `finish` passed only the variant's own codes to `finish_operation`, which refuses any other final code, so a denial whose preparation failed before any prompt (`RUNTIME_FAILED`) parked. `finish` now reads every final code the stages know. One the variant does not expect is a known failure only when active A is unchanged, owner and runtime are unelevated and the census finds no broker, no new runtime, no new stage and no TUN route; the driver then closes the row by the same steps as a pass and exits 1. A denial that connected (an `OK` that changed A), or anything scoped left behind, still parks. RED on the `ea670fe4` stages: `original-operation-unexpected-terminal`. GREEN: `knownFailure` `RUNTIME_FAILED` with no park. Native only: which codes the product returns for each refused preparation. |
| A TUN row parked on an oracle failure after its denial had settled | `test_windows_proxy_lifecycle.KnownFailureTests.test_a_failure_once_the_denial_settled_closes_with_its_census_after_the_off`, `test_a_failure_after_the_census_closes_without_reading_it_again` and `test_anything_scoped_left_behind_parks_with_the_rest_kept`; `test_windows_tun_stages.ClosingTests.test_an_operation_settles_on_a_denial_a_known_end_or_a_grants_exact_off` | `tun_operation_requested` was never cleared, so once `finish` had read the denial's final code with A intact, a later oracle (`off_proxy_and_disconnected_serve`, the fixture stop, the quit) still re-raised and parked, where a proxy row ends 1. The driver now re-raises only until `windows_tun_stages.settled(lease)`: the denial's own code, a known end, or a grant's exact off. A later failure closes through `known_failure`, whose census reads right after its off; a census that finds a broker, runtime, stage or route left behind parks at once with serve and fixture kept, in a pass too. RED on the `ffad8f0e` driver: the oracle failure propagates. GREEN: exit 1, with one census between the off and the fixture stop. |
| The closing census refused a grant that brought no TUN up | `test_windows_tun_stages.FinishTests.test_a_grant_that_ended_without_its_tun_closes_by_its_census_alone`; `test_windows_uac_decision.CancelledGrantDriverTests.test_a_known_tun_end_that_is_not_the_variants_own_closes_by_its_census_and_exits_one` | `closing` took a grant lease only after its exact off, but a cancelled grant (its prompt expired) or an unexpected final code has no TUN and no off, so the known end the driver promised raised `scoped-tun-closing-once` and parked. The earlier driver regression passed only because its fake `closing` accepted anything, and it gave a denial the `cancelled` outcome the real `finish` never returns. `finish` now records `knownEnd`, and `closing` takes any settled lease. The driver regression runs the real `closing` with a grant lease; the driver admits that grant only inside the test. Latent: grants are refused at admission. RED on `ffad8f0e`: `scoped-tun-closing-once`. |
| A denial passed with pending B no longer selected | `test_windows_tun_stages.FinishTests.test_a_denial_must_keep_pending_b_selected`, with `BeginTests.test_a_refusal_that_moved_a_or_left_anything_scoped_still_parks` | The denial check compared A's runtime, location, mode and config bytes, `restartRequired` and the configured VPN mode, but not the selection, so a product that reselected A on the denial with VPN mode still pending passed. Every known end now also requires B's selection from the lease's pending status. RED on the `ffad8f0e` stages: no failure. |
| A final synchronous refusal of the TUN request parked | `test_windows_tun_stages.BeginTests.test_a_final_refusal_of_the_request_from_this_controller_is_a_known_end`, `test_any_other_reply_to_the_request_leaves_its_outcome_open` and `test_a_refusal_that_moved_a_or_left_anything_scoped_still_parks` | `begin` marks the request before `runtime.result`, which fails the same way for a lost reply and for a final refusal. So `BUSY` at admission, or a job that ended before its reply was built (the product's `acceptedResponse` then returns its terminal), parked. On a failed check `begin` now reads the request's own public child: a final envelope from the row's own controller with an exit 1 or 130 code and that exit is a known end once status shows A intact and B selected and the census is clean; the flag is cleared and the driver closes the proxy. A transport code, a reply from no or another controller, another exit, any stderr or a reply that is not JSON keeps the outcome open and parks. RED on the `ffad8f0e` stages: `runtime-public-cli-exit-stderr` propagates. Native only: which codes the product returns synchronously. |
| A grant's sampler ran without a reviewed digest | `test_windows_uac_decision.CancelledGrantDriverTests.test_a_grant_runs_only_the_reviewed_sampler_beside_the_driver` | `traffic` runs `samplerPath` under the pinned interpreter, and only its presence among the held files was checked, while every other helper role carries a digest. The driver now requires a grant's sampler to be the bundle's `windows_tun_direct_sampler.py` beside itself, held at `SAMPLER_SHA`, before the runtime starts. Latent: no admitted row is a grant. RED on the `ffad8f0e` driver: no refusal, and the runtime starts. |
| A deny row without a decision row could pass on an expired prompt | `test_native_scenario_windows.ScopedTunAdmissionTests.test_a_deny_variant_without_a_decision_join_is_refused_whatever_its_refusal` | The deny-join gate keyed only on the row's `uac` decision, and `find-best-deny` has none, so only its refusal entry kept an expired prompt's `CANCELLED` from passing as its denial. A `-deny` name now counts as a deny row and is refused without a deny decision and its join. Latent while the refusal stays. RED on `ffad8f0e`: admitted. |

### Windows matrix observation and SSH row review (2026-11-09)

Found by review of the local commit `4bea309b` (the SSH import and routing row and the matrix observation helper), which never landed; nothing here was observed natively. The `4bea309b` bytes, the RED output on them and the GREEN output are under `.runtime/climatrix-review/` of the build clone. The docs had also said every Windows requirement has an unmapped scenario; `windows-installer-lifecycle` maps all eight, and `TableTests.test_no_update_row_can_prove_a_scenario_today` now checks that every update variant it names is refused at admission.

| Failure type | Regression | Notes |
| --- | --- | --- |
| A harness failure after the task was classed a product failure | `NeverCountsTests.test_a_harness_failure_after_the_task_never_counts_or_fails_the_requirement` | Any failed receipt whose task finished was `failed`, so an evidence copy that failed after a passed task, a malformed task journal, a missed command-line read or a crashed worker became a failed record, which blocks every equivalence link of its requirement and source. `failed` is now only `task_exit_code` with owner and terminal exit code 1, which a case oracle failure ends with; the rest is `failed-after-task`, never counted and never recorded. RED on the `4bea309b` bytes: all four classed `failed`. |
| The SSH row alone proved `ssh-import-routing` | `TableTests.test_the_table_names_every_windows_scenario_and_only_built_rows`, `FailedAndUnknownTests.test_with_the_real_table_ssh_import_routing_needs_both_ssh_rows` (formerly `test_with_the_real_table_the_ssh_row_proves_no_scenario_alone`) | The row's last event lists a relayed transfer and a stdin key import as `remainingProcedures`, and smoke step 11 also needs refreshes through a real relay. The scenario mapped to no row. RED: the table named the row, and a lone failed SSH row made a failed observation instead of a refusal. Trade-off: a failure of this row was not recordable through the matrix until the scenario's other rows existed. Since the SSH relay row (below) the scenario maps to both rows, passes only with each passed through both routes, and a failure of either is recorded at once. |
| A missing owner, a host boot or an overflowed stream refused every observation | `FailedAndUnknownTests.test_a_missing_owner_a_host_boot_or_an_overflowed_stream_is_unknown_at_once` | The spec makes these UNKNOWN and records them at once, but the matrix refused `original_owner_missing`, `boot_changed` and `output_overflow` as `windows_matrix_row_unsettled`, so they could only be left out. They are `unknown` now; a missed read (`observer_unavailable`) stays unsettled (`test_an_unsettled_row_refuses_the_whole_observation`). The durable observe reads `terminal.json` before the owner, so an owner that exits between the two reads `original_owner_missing` once: the matrix reads journals only, and the docs say to call `scenario-status` for every row first. RED: `windows_matrix_row_unsettled:<id>` for all three. |
| A pass could leave out a failed or unknown run | `FailedAndUnknownTests.test_a_pass_needs_every_failed_or_unknown_run_of_its_package_recorded_first` | The observation read only the rows its caller named. A passed one now reads every journal of its counted rows on the same target package and refuses `windows_matrix_unrecorded_outcome:<id>` while a settled failed or unknown run is in no recorded observation of that requirement and source. Runs on another package, rows the requirement does not count, harness failures and unsettled runs do not hold it. Once those are recorded, the pass stands beside them as `conflicting` until a reviewer retracts one. Refusing every pass of the package instead would make one host reboot permanent. RED: the pass was observed with a failed and an unknown run left out. |
| An interrupted evidence write left part of a document under its digest name | `InputTests.test_an_interrupted_evidence_write_leaves_nothing_under_its_name` | The evidence file was created under its final name and written there, so a full disk (modelled as half the bytes, then `ENOSPC`) left a partial file, and every later observation of the same rows refused `windows_matrix_evidence_differs`. It is now published by the ledger's own `_exclusive_write`: a synced temporary file linked create-only. RED: `windows-native-cli-<sha12>.json` remained. |
| A ledger or evidence error ended the entry point with a traceback | `InputTests.test_the_entry_point_refuses_a_ledger_or_evidence_failure_finitely` | `main` caught only the module's own refusals, and the ledger reads and the evidence write ran outside them. A foreign file in the ledger or a failed write now exits 1 with `windows_matrix_ledger_unavailable` or `windows_matrix_evidence_unavailable`. RED: `OSError` (`ENOSPC`) escaped `main`. |
| The SSH case test's product wrote platform text that Windows turns into CRLF | `CaseTests.test_the_fake_product_writes_bytes_as_the_product_does_on_every_platform` | `stored_key` compares exact bytes, as the product writes them (`Files.writeString` of the trimmed key and one LF). The in-memory product used `write_text`, so on Windows the faithful product would fail `stored-key-differs`; Windows CI runs only included test IDs and would not have shown it. Every file of the in-memory product is now written as bytes. RED under modelled Windows text mode: `stored-key-differs`. |

### Round 2b integration, offline (2026-11-09)

Applying the document, scoped-TUN and CLI-matrix commits onto `a51ae1b1` (the
result was then rebased onto `3e19d794`) joined main's start-failure closing with
the TUN track's stricter driver inputs, and the CLI matrix's classifier with the
document row's principal probe. Nothing here ran natively. The failing logs and before-images are kept under
`.runtime/integ/evidence/tun-start-join/` and `.runtime/integ/evidence/principal-verdict/`
of the integration clone (`integrate-2b`).

| Failure type | Regression | Notes |
| --- | --- | --- |
| A TUN start-failure test gave the joined driver TUN inputs it refuses | `test_windows_proxy_lifecycle.StartFailureTests.test_a_tun_row_whose_start_fails_closes_the_same_way_before_any_tun_stage` | Main's test gave the `restart-deny` driver only `schemaVersion` and `variant` as its TUN inputs. The TUN track's driver requires them to name the runtime's own install, context and product config, so `lifecycle_inputs` refused (`dedicated-tun-same-admission-references`) before `start_runtime`, and the test ended in that `ValueError` instead of the closing it checks. The job's real harness (`windows_scenario_proxy.tun_inputs`) always names the three. The test now builds them as the TUN track's own tests do; no production code changed. RED on the unadapted test with the joined driver: `Ran 6 tests`, `FAILED (errors=1)`. GREEN: `Ran 6 tests`, `OK`. |
| The matrix filed the document row's principal verdict as the harness's | `test_native_scenario_windows_matrix.PrincipalVerdictTests` (`test_a_probe_that_proved_no_denial_fails_its_own_scenario_at_once`, `test_the_row_s_other_scenarios_never_count_that_run`, `test_it_holds_a_later_pass_of_the_package_until_it_is_recorded`) | Only in the merged tree: `wrong-principal-owner-context-kind` maps to `windows-document-acceptance` alone, and the CLI matrix's classifier files every failure after a finished task other than the owner's exit 1 as `failed-after-task`, which never counts. A DOC run whose owner passed but whose LOCAL SERVICE probe proved no denial (`document_principal_not_denied`) therefore yielded no failed observation and held no later pass of its package. Such a run is now `failed-principal`: a failure of that scenario alone (`MATRIX_PRINCIPAL`), recorded at once, and a hold on a pass of `document-persistence-transfer` until it is recorded. The probe's other ends stay the harness's. RED on the integration commit `b6ca22e8`: `Ran 8 tests`, `FAILED (failures=3, errors=1)` (the error is the new table guard's missing `MATRIX_PRINCIPAL`). GREEN: `Ran 8 tests`, `OK`, and the module `Ran 33 tests`, `OK`. Offline only: no native DOC run has met the probe yet. |

### Windows Defender Firewall prompt at a proxy `on` (native, 2026-11-09)

On clone `9059be98` with the installed 2.2.16 MSI, the proxy row's public
`vpn-control-cli ... on` (operation `b3d71dca`, child 28, pid 6560, born 02:38:37.41Z;
events 87 and 88 of `.runtime/windows-parity-20261107/family/diag/evidence-b3d71dca/`) was
followed at 02:38:38.67Z by `C:\Windows\System32\PickerHost.Exe FirewallNotificationDialogServer -Embedding`
(pid 6752, console session 2, parent session-0 `svchost.exe` pid 320; `roles-summary.json` of
`.runtime/windows-parity-20261107/enroll-9059be98/roles-probe-3a0442dc-dca7-468c-b2d6-be20cebc57f2/`),
the Windows Defender Firewall prompt to allow network access, 9.3 s before the runtime
`sing-box.exe` started (02:38:47.97Z, event 93). The prompt stayed open and blocks that clone's
idle census. The unfixed sources of `3e19d794`, the RED and GREEN logs and their JUnit reports
are under `.runtime/` of the fix clone (`fix-loopback-ports`).

| Failure type | Regression | Notes |
| --- | --- | --- |
| The app's free-port probes listened on every interface | `DesktopLoopbackListenerTest.everyListenerAndPortProbeOfTheAppBindsTheLoopbackOnly` (`:desktopApp:test`); control `DesktopLoopbackTest` | Ports were found with `ServerSocket(0)`, which binds the wildcard and listens: `DesktopProxyRuntimeManager.allocateListenPort` (twice on a proxy-only `on`, once on a VPN `on` without a verification port), `DesktopDirectProbeProxy.useProxy`, `DesktopProxyValidationRuntime.allocateListenPort` and the SSH bootstrap proxy of `DesktopSubscriptionDownloadClient`. Windows raises the prompt when a program without a rule listens beyond the loopback; sing-box itself listens on `127.0.0.1`, and the control endpoint already bound the loopback. All four now take `DesktopLoopback.freePort()`: `127.0.0.1`, with the same backlog (50), retry loop and exceptions; the `127.0.0.1` port check moved there unchanged (`CONFIG-012`). The test runs the real proxy-only `on`, direct probe, validation, SSH bootstrap and control endpoint in a child JVM whose `ServerSocket` factory records each bind's address and opens no OS socket. No sing-box resolves there, so no runtime starts, and the runtime's two inbound ports and the endpoint's port must come from recorded binds. RED on `3e19d794`: 1 test, 1 failure, five `0.0.0.0` binds (`DesktopProxyRuntimeManager.kt:365` twice, `DesktopDirectProbeProxy.kt:27`, `DesktopProxyValidationRuntime.kt:409`, `DesktopSubscriptionDownloadClient.kt:140`). GREEN on the fix: 1 test, no failure, every bind `127.0.0.1`. Native only: that a proxy `on` of a package built from the fix raises no firewall prompt, shown by the next proxy row on a fixed MSI and a clone without an open prompt. Not changed: Android's SSH bootstrap probe (`AndroidHomeSshBootstrapProxy`, `ServerSocket(0)`); Android has no such prompt. |

### OneDrive self-update on Windows fixtures (native, 2026-11-09)

The finding recorded under the idle census roles above, by user decision "disable updates".
Read-only probe `3a0442dc` on clone `9059be98` (`roles-summary.json` of
`.runtime/windows-parity-20261107/enroll-9059be98/roles-probe-3a0442dc-dca7-468c-b2d6-be20cebc57f2/`):
the fixture user's `OneDrive Standalone Update Task-<SID>` is `Ready` and its OneDrive is
`26.198.1011.0006`, restarted with `/updateInstalled /background`, while the Administrator's task,
present when secure reapplied the policy, is `Disabled` with OneDrive `25.087.0506.0001`. OneDrive
has no supported switch that stops its updates: the running sync app updates itself and registers
its update task again for that user after the policy last ran. The unfixed policy is the
beforeimage `agent_tools/tests/fixtures/windows_onedrive_update_policy/windows_vm_unattend.before.source`.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The fixture user's unconfigured OneDrive updated itself and re-enabled its update task | `test_windows_update_policy.OneDriveSelfUpdateTests` | `UPDATE_POLICY` now sets `HKLM\SOFTWARE\Policies\Microsoft\OneDrive` `PreventNetworkTrafficPreUserSignIn=1` (Microsoft's policy: no network traffic, update checks included, and no automatic start until a user signs in to OneDrive; the fixture user never does) and disables `OneDrive*Standalone Update Task*` (per user, per machine, v2) instead of the per-user name only. Clones run the policy from `SetupComplete.cmd`, before the first logon, and secure reapplies it. RED on the beforeimage: 3 failures (two task names not disabled, no policy for the running app); GREEN 18 tests on Python 3.14 and 3.12. Native proof belongs to the next clone created from these sources: policy value set, the fixture user's update task `Disabled`, no `OneDrive.exe` running at idle, the image's build unchanged. Clones created before this change keep the old state. |

### First native gui-pending row: a GUI reopened after a crash got no window (2026-11-09)

`windows-proxy-lifecycle.gui-pending` (operation `90dd6d45`, clone `9059be98`, installed 2.2.16,
tools of `3e19d794`) ended exit 1 through its known-failure closing, not parked, with
`original-gui-child-handle-required`. Evidence:
`.runtime/windows-parity-20261107/family/diag/evidence-90dd6d45/`. The GUI sequence
passed natively up to its reopen: child 34 (launcher 9932, whose restart child JVM 5704 owned
the windows) attached (event 116), hid, showed twice, closed to the tray on WM_CLOSE and showed
again; the crash ended JVM 5704 and the launcher ended with `0xE0421001` (events 161 to 163).
The reopen's `start_gui` then read status (events 168 to 170) and started child 48, launcher
1528 (events 171 and 172), 4.7 to 8.2 s after the crash: the case's own reopen, not a restart
child or a GUI the product started. Event 173, its first window poll, shows 1528 with its
restart child JVM 9976 and no window yet. Before the next poll launcher 1528 had exited 0 with
exactly `UNAVAILABLE: could not attach graphical frontend.` on stdout and nothing on stderr
(`child-0048.*.raw`, terminal at event 206), so that poll's `gui_record` refused. The closing
then quit the serve, which exited 0. This is a product defect: a user who reopens the app
seconds after a GUI crash gets no window for up to 15 s. The before-images, RED trees and logs
are under `.runtime/` of the fix clone (`fix-gui-pending`).

| Failure type | Regression | Notes |
| --- | --- | --- |
| An ATTACH after a GUI crash answered BUSY while the dead GUI's lease ran on | `DesktopFrontendReattachTest.a_new_frontend_attaches_once_the_crashed_frontends_captured_process_is_gone` (`:desktopApp:test`); controls `a_live_captured_frontend_keeps_its_lease`, `an_uncaptured_frontend_keeps_its_lease`, `the_same_registration_attaches_again` and `DesktopFrontendReattachObservationTest` (an UNKNOWN observation, an uncaptured lease until expiry, a GONE observation) | The owner captures an attached GUI's authenticated process identity (`captureProcessIdentity` after `controlInstallFrontend`), and `DesktopOwnerFrontendLifecycle.revokeIfCapturedProcessDead` releases a lease only when that exact generation is proven gone, but only `quitForControl` used it. An ATTACH from another registration answered `BUSY` (`DesktopControllerOwner.execute`, `ControlFrontendLease`) until the dead GUI's lease ran out, `LEASE_MILLIS` (15 s) after its last heartbeat, and `Main.kt` then printed that line and exited 0 with no window. Now the ATTACH reads the held registration under the owner monitor and, outside it, as `quitForControl` does, lets `revokeIfCapturedProcessDead` release that lease when the default observation proves the captured generation GONE; the ATTACH is then granted once. A live, UNKNOWN or uncaptured identity keeps its lease until expiry, the in-progress `UPDATES_INSTALL` BUSY still comes first, and an invalid ATTACH or one for another owner observes nothing. DESKTOP-001 now says so. RED on the owner of `b081beae`: 4 tests, 1 failure, `expected:<OK> but was:<BUSY>`; the three controls of that class pass there, and the observation class, which needs the fix's two seams, was set aside. GREEN: 7 tests, 0 failures. Product mutants that release any captured lease, or any held lease, each turn controls RED. Whole suites on the final tree: `:desktopApp:test` 1306 tests, 0 failures (111 skipped), and `:shared:core:desktopTest` 238 tests, 0 failures. Native only: a package built from the fix reopening after a real GUI crash on the guest. |
| An ended GUI launcher was refused without naming the owner's refusal | `test_windows_proxy_lifecycle`: `FrontendReattachTests.test_an_owner_that_still_refuses_is_named_and_never_started_again`, `GuiPendingRowTests.test_a_reopen_the_owner_refused_ends_the_row_one_with_everything_closed`; controls: the rest of `FrontendReattachTests` (the fake owner's release, a dead GUI it cannot prove gone, the reopen right after the crash, any other launcher end, a GUI the owner started), `GuiPendingRowTests.test_the_row_reopens_at_once_runs_its_pending_selection_and_closes_known`, `LauncherPairTests.test_gui_continuity_follows_the_jvm_each_relaunched_gui_runs_in` | `gui_continuity` keeps reopening right after it sees the crash terminal, as a user would. A GUI launcher that ends before its window is now collected where it ended (`lifecycle-gui-ended`): exit 0 with exactly the product's line and an empty stderr refuses as `gui-attach-refused-by-owner` and is never started again, and any other end keeps `original-gui-child-handle-required`. The world models the fixed owner and, behind a switch, the owner of 2.2.16; the lease, the heartbeat and the line are read from the Kotlin source, and the world also models the frontend lock, `gui show` and `hide`, the owner's own frontend start, a pending restart, `runtime-config.json` and a quit that closes the attached GUI, so the real driver runs the whole gui-pending row offline. RED on the `3e19d794` tool bytes, Python 3.14 and 3.12: 50 tests, 2 failures, each `original-gui-child-handle-required` where `gui-attach-refused-by-owner` is due. GREEN: 50 OK on both. Three loosenings of the name each turn a named test or a control RED. With the fixed owner the old tool's immediate reopen attaches too, and its row closes 0. The driver, `pending_selection` and `gui_record` are unchanged. Native only: a gui-pending row on a package built from the fix; until then the installed 2.2.16 ends the row `gui-attach-refused-by-owner`, and the rest of the row after the reopen stays unproven. |

### Windows deployment reservations never released (native, 2026-11-09)

`windows-vm-deploy-start` of clone `f69643fe` was refused before any effect:
`reservation_admission_refused`, "configured guest memory plus build headroom exceeds
physical host memory (65536MiB > 61674MiB)". The same refusal hit `a5dcd318` on
2026-11-08. The inventory `.rag_index/native-environments/reservations.json` held 11
rows, all `running` with 4096 MiB each, while only `be766f0c` and `9059be98` were alive.
`a218e890`, `66ad4aad`, `db6df990` and `4b28776f` had been stopped by
`windows-vm-deploy-stop` with `stopped-observed` and `positiveAbsence`. `34e354eb`,
`7bb1f0c0`, `7039b09d`, `60dc6c97` and `ffef40d7` died when the Arch host rebooted;
their later stops ended UNKNOWN with `instance_host_epoch` and are never replayed.
Admission adds every running claim to the live census: 11 × 4096 + 2 × 4096 + 4096 +
8192 = 65536 MiB. The two refusals, the reservation listing, the `a218e890` stop output
and the unfixed `windows_vm_deploy.py` are under
`.runtime/windows-parity-20261107/evidence/reservation-leak/` of the recovery checkout.
The fix leaves `windows_vm_deploy.py`, `native_environment.py`, `windows_vm_resources.py`
and `windows_vm_deploy_remote.py` byte for byte unchanged: `readiness_windows._source_pins()`
binds them, and the first sign-in of `9059be98` froze its packets at `70ed16cc`. The
unfixed tool is therefore `70ed16cc` itself. The RED and GREEN logs are under `.runtime/`
of the fix clone (`fix-reservation-release`).

| Failure type | Regression | Notes |
| --- | --- | --- |
| No deploy operation released a stopped or rebooted-away clone's reservation | `test_windows_vm_deploy_release.ReservationReleaseTests` (`test_clean_stop_same_boot_RED_no_release_route_keeps_start_refused_GREEN_proof_a_admits`, `test_reboot_ended_epoch_RED_no_release_route_keeps_start_refused_GREEN_proof_b_admits`) and the controls of the same module | `_prepare_reservation` reserved pending and `_mark_running` marked running, but stop and status never released, and `release_environment` refuses a running row without fresh terminal evidence. The only reviewed release-after-stop path, `ResourceAdmission.release_stopped`, serves readiness admissions alone. The new closed action `windows-vm-deploy-release` (CLI and MCP, module `windows_vm_reservation_release`) releases the deployment's own row only on (a) a read-only status `stopped-observed` with `positiveAbsence` for the bound original actors on the reservation's own boot, with no original QEMU in a fresh census of that boot, or (b) a fresh census on another boot with no original QEMU, which never needs the UNKNOWN stop. Under the inventory lock with an unchanged digest it records its authorization, marks the job absent with a correlated receipt and releases through `release_environment`. The regression replays the native history on physical coordinator state with the real start, admission, status, stop and ledger; only the host is simulated (boot epoch, census, instance replies). The new clone is refused with the exact native text, the generic ledger release refuses the running row, and then one public CLI release, of `a218e890` by (a) or of `7bb1f0c0` by (b), lets the same start be admitted at 61440 MiB of 61674 MiB. RED on an isolated copy of `70ed16cc` holding only the new test module, on Python 3.14 and 3.12: `Ran 16 tests`, `FAILED (failures=2, errors=17)`. Both causal tests keep the start refused with the native text, and the 17 errors are `ModuleNotFoundError` for the absent release module. GREEN on the fix: `Ran 16 tests`, `OK` on both. Controls in the module: unknown, unreachable or running status, a live clone (`be766f0c` and `9059be98` keep their rows), the same boot without positive absence, a status about other actors, a foreign token on the row, another deployment's private file, a pending row, an inventory change during status or census, a held lock and an absent row all block and release nothing; a repeat returns the retained terminal; a lost reply reconciles by reading with `release_environment` called once; an interrupted release keeps the row and re-proves. Native only: the real census and status replies of the Arch host, the transport, and the coordinator's release of the nine clones followed by the `f69643fe` start. A VM of a deployment restarted outside the tool on a new boot is not identified, since no route restarts one. |

### First native document row: a refused harness fixture parked its clone (native, 2026-11-09)

`windows-document-acceptance` (operation `2df348bd`, direct, clone `be766f0c`, installed 2.2.17 of
`70ed16cc`) ended `job_exit_unknown:owner-parked` after 304 s and blocked its clone. Its owner parked
with `scenario-failure-with-retained-child` and `errorClass` `PermissionError`, nothing more, while the
serve (child 2) ran. Evidence: `.runtime/windows-parity-20261107/family/diag/evidence-2df348bd/`
(2,631 events, the last `event-002630-document-large-import-readback`, and `owner-parked.json`) and
the bundle that ran, `.runtime/windows-parity-20261107/family/bundle-2df348bd-6878-41c8-8061-60c87f7e301e/`.
A read-only listing of the row's folder afterwards showed `document-race-parent` and
`document-export-client-parent`, no `document-race-parent-moved` and no `activation.port` in the proxy
folder; Defender real-time protection was on. So the parent race's own fixture failed after both
folders were made and before its descriptor was written, before the product's export child started.
In that window of the preserved race two calls can raise `PermissionError`: the probe's first rename,
`parent.rename(renamed)` on line 145 (a sharing violation, 32, or access denied, 5), and the relay's
loopback listener, lines 69 to 71 through line 149 (`WSAEACCES`, 10013, maps to errno 13). The folders
cannot tell them apart, because a probe that renamed away and back leaves the same names; the second
rename would have left `-moved`. The probe is the likelier; what held the folder, if anything, is
unproven. The race, CLI cases, Windows module, client and harness that ran are the `f76e02fc` bytes;
the owner that ran is `70ed16cc`'s, which differs from `f76e02fc`'s only in the dedicated-driver
literal. Before-images and provenance are in `fixtures/windows_document_native_failures/`, the
regressions in `test_windows_document_native_failures`. RED is that module on the `f76e02fc`
production bytes (`.runtime/red-f76e02fc` of the fix clone, `build-docs-harness`): 12 tests,
12 failures and 4 errors with subtests, on Python 3.14 and 3.12. GREEN is the same module on the fix:
12 tests, OK on both. Logs and 14 mutants of the fix, each failing its named tests, are under
`.runtime/logs/` of the fix clone.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The owner's records named only the error class | `FailureDetailTests` (`test_a_park_names_the_failing_line_and_its_win32_code`, `test_a_known_failure_records_its_frames_and_the_refused_call`, `test_a_raw_capture_park_names_the_streams_own_error`, `test_the_record_is_finite_private_and_never_raises`) | `owner-parked.json` and the `known-failure-closing`, `owner-terminal` and `child-no-process` events now carry `failure`: the class, an OS error's `winerror` and `errno`, and at most 12 innermost frames outside the standard library as `<file basename>:<line>` (on the guest, the agent_tools modules the owner runs and the held harness), with its cause, explicit or the error it was raised while handling, recorded the same way one level deep. No message, argument, path or local value. A raw-capture park names the failed stream's own error instead of a dict. Building the record never raises; one it cannot build names only the class. RED on the `f76e02fc` owner: over the preserved race the park has no `failure`, nor has a known failure's closing over the fixed race. GREEN: `PermissionError`, `winerror` 32, `errno` 13, innermost frame `export-race-fixture.before.source:145`, the native line, and no standard-library frame or message text. |
| A harness fixture step the OS refused parked the clone as an unknown product state | `HarnessFixtureFailureTests` (`test_a_refused_rename_probe_closes_as_the_named_harness_failure`, `test_a_refused_relay_listener_is_closed_and_known`, `test_a_refused_descriptor_closes_the_listening_relay_first`, `test_a_refused_persistence_fixture_releases_its_holds_and_closes_known`, `test_a_refused_export_parent_hold_is_known`, `test_fixture_refused_names_only_os_refusals`) and the controls in `test_what_is_not_a_harness_os_refusal_keeps_its_old_end` | An `OSError`, or a refused native open, of the race's own fixture before its export child starts is the known failure `document-race-fixture-refused:<step>:<code>`, the code being the Win32 error, else `errno-<n>`. The steps: `absences`, `mkdir-parent`, `mkdir-proxy`, `probe-open`, `rename-away`, `rename-back`, `probe-reopen`, `relay-listen`, `descriptor-create`, `descriptor-hold`. The CLI cases' `close_known` counts it, so the owner quits its serve once and ends 1. A listening relay has accepted nothing of the product yet, so it and an open descriptor handle are closed before any failure of those steps propagates, a `document-` code such as `document-private-create-new` included, which then closes known as well; a relay that cannot be closed parks (`document-race-fixture-closing-unknown`). A listener that fails to open closes itself and reads stopped. The scan of the other document modules found the same window twice in `windows_document_native.py`: `persistence_fault` held `workspace.json` and created and held the empty recovery leaf before its request, and `private_export_no_overwrite` opened its observer of the operation root before the first export. They are now `document-persistence-fixture-refused:<step>:<code>` (`primary-hold`, `recovery-create`, `recovery-hold`), after releasing the holds so the product can persist at the quit, and `document-export-fixture-refused:parent-hold:<code>`. The CLI and cold cases open no fixture of their own; the responsive cases have no known-failure closing and still park by design. A failure once the product's child started, a refusal that is not the OS's (the owner's native identity check) and any error not named by the module's own codes still park. RED on the `f76e02fc` bytes: each parks, the race with the native signature (`scenario-failure-with-retained-child`, `PermissionError`), the relay still listening, the primary still held. GREEN: exit 1 with the named code, one quit and every fixture handle closed. |
| The positive rename probe had one attempt | `test_a_folder_held_only_briefly_is_renamed_on_a_later_attempt_and_every_attempt_is_recorded`, `test_a_refused_rename_probe_closes_as_the_named_harness_failure`, `test_what_is_not_a_harness_os_refusal_keeps_its_old_end` | Decision: the probe exists to prove that the ordinary context can rename its own fixture before the product opens it. A short-lived handle of another process on the just-created folder, a real-time scan for one, refuses an attempt without disproving that. The probe now retries access denied (5) and sharing violations (32) only, at most six attempts in under 4 s (0.1, 0.25, 0.5, 1 and 2 s apart), and journals every attempt in `document-race-rename-probe` (step, attempt, elapsed ms, class, `winerror`, `errno`), on success too. Any other code is not retried. The product's race step, the rename while the product holds the folder, is unchanged and stays one attempt. RED on the `f76e02fc` race: the first refusal parks. GREEN: after a 32 and a 5 the third attempt renames, the folder is restored, and the race starts the product's export child, whose early exit still parks (`document-public-export-race-unknown`) with the relay and descriptor kept. Native only: whether the folder was held, by what, and for how long; the next run's probe event shows it. |

### Windows owner-lifecycle rows, offline build (2026-11-09)

Before any VM contact, on `f76e02fc`. `MATRIX_SCENARIOS` mapped `close-detach-traffic`,
`scheduled-without-gui` (`windows-owner-lifecycle`) and `gui-attach-detach`
(`windows-native-cli`) to no row: design.md wants `PRX(no-tray-close)` and
`PRX(scheduled-refresh)`, which the dedicated driver refused. These are review gaps,
not native failures. The RED tree is `git archive f76e02fc` with only the new and
updated test modules and the new case module (which has no unfixed version) copied
in; `red_green.py` and its logs for Python 3.14 and 3.12 are under
`.runtime/owner-rows/` of the build clone (`build-owner-rows`).

| Failure type | Regression | Notes |
| --- | --- | --- |
| No row could prove scheduled work in the owner with no GUI | `test_windows_scheduled_refresh`: `ScheduledRowTests.test_the_row_observes_one_scheduled_refresh_with_no_gui_and_closes_known` and `test_a_run_first_seen_final_is_bracketed_by_the_listing_before_it`, `AdmissionTests`; `test_windows_proxy_lifecycle.HarnessTests.test_every_variant_the_driver_accepts_has_an_admitted_harness`; `test_native_scenario_windows` `TableTests` and `PackageAdmissionTests.test_every_new_row_admits_before_any_journal`; `test_native_scenario_windows_matrix.TableTests.test_the_table_names_every_windows_scenario_and_only_built_rows`; `test_native_scenario_execution.NativeScenarioExecutionTest.test_windows_names_are_closed`; controls: `ScheduledControlTests` (12) | New row `windows-proxy-lifecycle.scheduled-refresh`, mapped to `scheduled-without-gui` alone. Its case module `windows_lifecycle_scheduled_cases.py` is a new pinned driver role (`SCHEDULED_SHA`), so `windows_lifecycle_cases.py`, the runtime stages and every other row's pins are unchanged. After `start_runtime` it turns proxy A off, adds the fixture's own subscription, refreshes it once, runs its one location, starts the same traffic worker (1,800 samples, 0.25 s), proves no frontend (`gui hide` NOT_FOUND, `DesktopGuiVisibilityControl`) and no installed GUI process, arms a five-minute custom policy and reads `operations list` until the owner's own `subscriptions.refresh` with a `scheduled-refresh:` request ID (`DesktopHeadlessSession`) is final; then the oracles of the tool doc: terminal OK, the same runtime, location and actors (DESKTOP-005), still no GUI, the subscription refreshed, every product fetch (`VPNControlDesktop/1.0`) inside the run's bracket, and samples before, during and after it. The world's product models the scheduler, the ledger, the fetches and the revision-guard rule read from `DesktopControlSupport.kt`. Each control makes the product answer wrong once (no run, a failed run, a restart, a stop, a pending change, no fetch, no manual fetch, another controller's run, dropped traffic, an attached frontend, a running GUI) and the row ends 1 with everything closed and the policy off; a run still open at its deadline parks. RED on `f76e02fc`, Python 3.14 and 3.12 alike: 36 tests, 6 failures and 20 errors: 15 are the driver's `dedicated-finite-proxy-variants-only` (the row in both of its timings, its 12 controls and the guard check), one the admission's `windows_scenario_not_allowlisted`, and the rest the closed name lists, the missing `SCHEDULED_*` driver roles and `scheduled-without-gui` still unmapped; the two `NoTrayCloseDecisionTests` pass on both trees. GREEN: 36 OK on both. |

Superseded by the no-tray close row below: this build first left
`close-detach-traffic` and `gui-attach-detach` mapped to no row, because no public
setting, flag or command turns the Windows tray off and the older
`windows_no_tray_desktop.py` could not place a GUI on its private desktop (the Owner's
`owned_desktop` seam passed only a `handle_list` startup attribute, and Python's
`subprocess` has no `lpDesktop`). An owned desktop with no `Shell_TrayWnd` is that
missing state, and DESKTOP-002 says what a close must do there.

Not changed here: `windows_lifecycle_runtime_stages.scheduled_setup_and_observe`, never
run and called by no row, sends `--if-revision` with `subscriptions refresh`, which
`DesktopCli` answers UNSUPPORTED (`SUBSCRIPTIONS_REFRESH` is not in
`revisionGuardOperations`), and observes through `windows_lifecycle_cases.scheduled_refresh`
and a curl collector. The new row replaces both; removing them would move the
runtime-stage and lifecycle-case pins of the proxy, document, reboot and update rows.
`ScheduledRowTests.test_no_write_this_row_makes_carries_a_guard_the_product_refuses`
keeps the new row from repeating it.

### Windows public-update deny and grant collectors, offline (2026-11-09)

Built offline in the scratch clone `build-update-grant` on `70ed16cc`; nothing here has run
natively. The unfixed sources are the clone's `.runtime/update-grant/before/`. RED ran in a
worktree of `70ed16cc` (`.runtime/red-base`) with only the new and changed tests copied in, one
unittest process per failure type, on Python 3.14 and 3.12 with identical counts (subtests
included). The logs are `.runtime/update-grant/logs/{red,green}{314,312}-<type>.log`. This
resolves the refusal and the unreadable disposition that the review of the first update build
recorded above. It also replaces `windows_scenario_update_grant_unproven` with what each
still-refused grant lacks. The regressions those rows name were rewritten as the ones below.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The collector chain refused the request form every native publish produces | `test_windows_update_grant_collectors.RequestFormTests`; `test_windows_scenario_host_job.UpdateFamilyTests.test_the_collector_takes_its_request_in_the_form_the_publisher_writes`, `test_a_request_in_any_other_form_stops_the_row_before_its_task` | `collector_contract.file_policy`, the SYSTEM bootstrap and the release program demanded `O:SYD:P(...)`, while a file the publisher creates and protects with `SetAccessControl` reads back `O:SYD:PAI(...)`. The readers now take exactly that form: SYSTEM owner, protected DACL, the three explicit ACEs, nothing inherited. `O:SYD:P` is refused. The release program checks the release it publishes against the same form, and the job checks the owner's pin before any task. The writer is unchanged. `test_windows_system_collector`'s current controls body builds its request pins in that form too. Its whole-source oracle rebinds only the drifted pins of current sources before it runs the authenticated before source, as `DedicatedCleanupCausalControls` does; before-images keep their exact pins. RED (5 tests): failures=4, errors=1, among them `collector-machine-writer-file-policy` on the native form and a deny row ending at publish. GREEN: OK. |
| SYSTEM could not read the product's owner-only not-started disposition | `test_windows_update_grant_collectors.BackupReaderTests`, `PublisherJournalTests`; `UpdateFamilyTests.test_the_owner_only_disposition_is_read_through_the_backup_privilege_alone`, `test_a_publisher_without_the_backup_reader_leaves_terminal_actors_unknown`, `test_a_backup_read_that_kept_the_privilege_or_changed_the_process_token_is_never_used`, `test_a_deny_row_serves_both_collector_stages_inside_the_run_and_releases_the_hold` | The product writes `.install-not-started-*.json` as `O:<owner>G:<owner>D:P(A;;FA;;;<owner>)` by design, and that ACL is left alone. The publisher's `Read-BackupPin` (`VpnScenarioObserver.BackupOpen`) and `native_collector.backup_open` enable `SeBackupPrivilege` on their own thread's impersonation token for one read-only backup-semantics open, disable it and revert before reading. Each open is journaled; a journal with the privilege left on, a failed revert or a changed process token is never used. The Win32 here is a declared model. `WindowsReaderTests` runs both readers against Windows itself, only on Windows, and has not run yet. RED (11 tests): failures=13, errors=8. The `70ed16cc` collector's plain open is refused (`[Errno 5]`), and the job-level tests stop earlier, at the request form. GREEN: OK. |
| No stage discovered a grant's installer actors | `test_windows_update_grant_collectors.CensusTests`, `OwnerProcessTests`, `InstallActorTests`, `ReturnedActorTests`, `InstallHelperTests`; `UpdateFamilyTests.test_a_grant_row_discovers_its_installer_actors_and_serves_every_stage`, `test_authorization_takes_only_the_jobs_own_live_coordinator_and_worker`, `test_before_install_finds_the_controller_the_helper_will_name`, `test_later_stages_take_only_the_authorized_job_and_the_cases_own_returned_owner`, `test_the_real_collector_takes_every_request_a_grant_builds` | `collector-observe` now takes a SYSTEM census of one installed image and reads the job's own product records. `before-install` finds the controller the helper names: the serve, or its one relaunched child. `authorization` takes exactly one live elevated coordinator under the approving administrator's SID and one live unelevated worker under the ordinary SID, both running the helper the installed `native-helpers.json` declares, plus `worker-ready.json`. `terminal-actors` asks for the same two beside `status.json`, and `returned-cleanup` for the owner the case recorded. Parents are recorded in `update.installer`, never required. RED (15 tests): failures=33, errors=37. The discovery functions are absent, and every grant need ends `collector_stage_unserved:before-install`. GREEN: OK. |
| Rows whose every stage is tooled stayed refused, and the refused ones did not say what they lack | `test_native_scenario_windows.UpdateAdmissionTests.test_the_deny_row_and_the_tooled_grant_rows_are_admitted_before_any_journal`, `UpdateTableTests.test_only_rows_with_a_producer_for_their_evidence_are_admitted`, `UpdateTableTests.test_the_rows_agree_with_the_dedicated_driver_and_the_decision_table`, `UpdateObservationTests`, `UpdateCollectionTests`; `test_native_scenario_windows_matrix.TableTests.test_no_update_row_can_prove_a_scenario_today` | `uac-denied`, `success-off`, `wait-client-loss` and `installer-wait-client-loss` are admitted. The others keep exact refusals: `install-cancelled` `windows_scenario_update_cancel_actors_unobserved`, `participating-copy-lock` `windows_scenario_update_copy_lock_fixture_unavailable`, `success-reconnect` `windows_scenario_update_reconnect_fixture_unavailable` and `different-admin` `windows_scenario_update_second_administrator_unavailable`. The fault rows are unchanged. An admitted update row still claims no installed-package evidence, so the matrix stays unproven. RED (7 tests): failures=10, errors=6, refused with `windows_scenario_update_collector_unproven` and `windows_scenario_update_grant_unproven`. GREEN: OK. |

### Hosted Fast Checks races of `529cc610` (run 42656925414, offline, 2026-11-13)

Agent Tools Shard 5 (Linux, CPython 3.12, one serial worker) failed two cases that pass alone.
Neither is a product defect, and neither case nor its source changed in the three commits
before `529cc610`; those add test modules, which moves the shard partition. Fixed offline in
the scratch clone `fix-ci-flakes`; nothing ran on a VM. The unfixed test modules are
`agent_tools/tests/fixtures/hosted_environment_races/*.before.source`, and the provenance
beside them holds the hosted traces, the local reproductions and what stays inferred. RED ran
in the clone's `.runtime/red-base` (`529cc610` `agent_tools` plus only the new regression and
its fixtures), GREEN in the clone, on Python 3.14 and 3.12 with identical counts. The logs are
the clone's `.runtime/flaky-logs/`.

| Failure type | Regression | Notes |
| --- | --- | --- |
| A collection or a stall inside the high-descriptor case hides the unfixed readiness failure | `test_hosted_environment_races.HighDescriptorCaseTests` | `Fixed546RetirementTests.test_whole_high_fd_reader_writer_red_and_scalable_outer_inner_green` failed `False is not true` at its inner capture, here and on `251184fe`. The unfixed owner records `ValueError` only if its first step runs inside the .08 s budget and `select()` gets a descriptor above its limit. Earlier serial cases leave custody owners in mock call records, 30 or 40 descriptors per `test_ssh_gateway_tmux_reconciliation_status` case. On CPython 3.12 `inspect.getsource` parses the whole beforeimage between the two captures, so the case's first collection runs exactly there: 10 of 10 runs, against 0 of 10 on 3.14. Four returned numbers put the inner child's pipes below the limit. A stall of .08 s before the first step fails the same line. The case now opens `descriptor_window` before it fills the table, asserts that the table stays full, and counts the unfixed owner's clock reads instead of wall time. Which trigger the hosted runner met is inferred, not recorded; the window line names pending descriptors on the next run. RED (4 tests): failures=3. GREEN: OK. |
| The low-disk case compares two samples of a live filesystem | `test_hosted_environment_races.LowDiskCaseTests` | `SourceInventoryTest.test_actual_destination_and_low_disk_refuse_without_hash` failed `ValueError not raised` after 2 ms. It sampled the available bytes and asked the observer to refuse one byte more, so any gain between the two samples admits the request. Here 400 runs of the unfixed case fail 3 to 17 times, with or without a thread deleting files beside it; the fixed case fails 0 of 1600. The observer's own sample now refuses a minimum above the filesystem's capacity, and one actual sample handed to the observer refuses a missing byte and admits its own bytes. The observer is unchanged. Which actor freed space on the hosted runner is not known. |
| The preparation core's disk-budget case compares two samples in the same way | `test_hosted_environment_races.LowDiskCaseTests.test_unfixed_budget_peer_misses_its_refusal_when_the_filesystem_gains_space_and_the_current_case_passes` | Not a hosted failure: found by looping the peer of the row above. `QemuPreparationTest.test_source_drift_and_disk_budget_refuse_before_any_namespace` reserved every available byte it had sampled, so a gain of the 198144-byte source between the samples passes the budget gate and the core stops later with `source-lock-birth`. Here 150 runs of the unfixed case fail 2 to 5 times beside a thread deleting files and 0 or 1 time without it; the fixed case fails 0 of 600. It takes the same two refusals as the row above, and the core is unchanged. RED with this row (5 tests): failures=4. GREEN: OK. |
| The free-space regression compares two samples of the live filesystem itself | `test_hosted_environment_race_neighbours.NeighbourCaseTests` | Not a hosted failure: found by reviewing `68d59e2a`. `test_hosted_environment_races.LowDiskCaseTests` proved its real gain with two `statvfs` samples around each deleted megabyte. A neighbour that took the space back in between failed the current-case arm, let the unfixed case pass and failed that arm, or skipped the unfixed arm. Here 400 runs of the low-disk regression at `68d59e2a` fail 2 times with nothing injected (`False is not true : [1101824, 1040384, -4349952]` and `(1, 1, 0, 2) != (1, 0, 0, 2)`), and 300 runs beside a thread writing 512 KiB files fail 1 time and skip 1 time. An attempt whose own samples show no gain, or whose gain the unfixed case did not meet, is now repeated, at most four times, and named on stderr; the current case must still pass in every attempt. The fixed regression fails 0 of 600 runs beside that thread, with 8 attempts repeated, and 0 of 400 without it. The new cases write one real 4 MiB neighbour file at one chosen moment and compare no samples themselves; a fourth puts the unfixed case in place of the current one and requires the regression to fail still. RED ran in a worktree of `68d59e2a` plus only the new module, GREEN in the clone, on Python 3.12 and 3.14; the logs are the clone's `.runtime/review/`. RED (4 tests): failures=3. GREEN: OK. |

### Second native document row: the rename probe was refused on every attempt (native, 2026-11-09)

`windows-document-acceptance` (direct run `83484649`, clone `ea86866f`, package 2.2.17 discovery
build) ran the fix of the section above and no longer parked. Its job ended `task_exit_code` with
owner exit 1 after 393 s. `document-race-rename-probe` recorded six attempts over 3.9 s at
`rename-away`, each `PermissionError`, errno 13, `winerror` 32. The row closed as
`document-race-fixture-refused:rename-away:32` with frames `windows_document_export_race.py:192` and
`:154`, and the serve was quit. Evidence:
`.runtime/windows-parity-20261107/family/diag/evidence-83484649/`, events 2631 to 2644; the bundle
that ran, `family/bundle-83484649-990b-44ef-a66f-cf77392eef10/`, holds the `529cc610` race, Windows
module and owner. The first run (`2df348bd`, another clone) stopped at the same rename, so the refusal
is deterministic, and it was the rename, not the relay listener the section above left open.

The cause is read from the product source and not yet shown on a guest.
`DesktopControlTransferSpool.create` spools every transfer under `java.io.tmpdir`, which the document
rows set to `<operation root>\document-temp`, and keeps a `DesktopWindowsTransferPins` until the
transfer is erased: one handle on every ancestor of that folder, the operation root among them, opened
as `CreateFile(0x00120081, share 1, OPEN_EXISTING, 0x02200000)`. `FILE_LIST_DIRECTORY` makes the handle
take part in share checks, and it shares read only. The row begins one transfer for its 301 s idle
expiry before its exports and races and retains it. A rename by path (`os.rename`, `MoveFileExW`) has
the I/O manager open the folder of the new name for write access, sharing read and write; the pin does
not share write, so that open ends in a sharing violation. The probe renamed `document-race-parent`,
a direct child of the operation root. The product renames by leaf for this reason
(`JnaWindowsInstallNative.publishExportNoReplace`: "without reopening a directory for write access,
which would conflict with our strict ancestry pins"). No harness handle takes part: its directory
pins and its closed probe hold attributes and `READ_CONTROL` only (`0x20080`). So, by this reading,
the holder is the product's own serve, neither a scanner nor the harness, and no retry could have
helped.

Before-images (the bytes that ran) and provenance: `fixtures/windows_document_fixture_holders/`. The
regressions are in `test_windows_document_fixture_holders`, whose world is that reading as a model:
directory opens judged as `IoCheckShareAccess` judges them. RED is that module and the updated
`test_windows_document_native_failures` on the `529cc610` production bytes
(`.runtime/red-529cc610` of the fix clone, `builders/build-docs-holders`): 18 tests with 12 failures
and 7 errors (subtests counted), and 12 tests with 2 failures, on Python 3.14 and 3.12. GREEN is the
same two modules on the fix: 18 and 12 tests, OK on both. 30 mutants of the fix each fail their named
tests. The logs are under `.runtime/logs/` of the fix clone.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The race's fixture lay where the serve's transfer pins refuse every rename by path | `NestedStageTests.test_the_probe_passes_in_its_stage_while_the_serve_pins_the_operation_root`, `test_the_stage_keeps_the_fixture_out_of_every_folder_the_serve_pins` | The destination parent and its renamed name were direct children of the operation root, so the positive probe could never pass while a transfer lived, and a refusal in the race itself would not have been the public writer's own. Each race now has a stage folder, `<operation root>\document-race-<mode>`, holding `parent` and `moved`; the serve pins neither the stage nor what is in it. The race step is unchanged and stays one attempt: there only the public writer's own pins can refuse it. RED on the bytes that ran, with the retained transfer modelled: six refusals at 0, 100, 350, 850, 1850 and 3850 ms and `document-race-fixture-refused:rename-away:32`, the native record; the same bytes pass when no transfer lives. GREEN: both probes pass at their first attempt, the parent race is refused by the writer's pin (32), the destination race ends `PERSISTENCE_FAILED`, and the owner exits 0. Native only: that the installed product accepts a destination under a stage of the harness's own, and that its writer pins it. |
| A fixture step refused as held named its code but not its holders | `RefusalEvidenceTests.test_a_refused_rename_names_its_holders_at_the_first_refusal_and_at_the_last`, `test_a_holder_that_was_only_passing_is_named_and_the_probe_goes_on`, `test_every_fixture_refused_as_held_gets_its_census_and_no_other_refusal_does`; `HolderNativeTests`, `CensusRecordTests`, `HeldModeTests`, `PinModeTests` | Every `document-<fixture>-fixture-refused` step that has a path and was refused with 5 or 32 journals `document-fixture-holder-census` before the fixture releases anything; the rename probe journals one at its first refusal too, before it waits, so a holder that is only passing by is still there. For the refused path and its folder it records the PIDs that have it open (`NtQueryInformationFile` class 47 on a handle that shares everything), each with its image leaf name, parent PID and role: `worker`, `task-owner`, `serve`, `work-fixture`, `cli-child`, `<role>-child` for a live known child's own child (the launcher's JVM), else `other`. A known PID counts only with its recorded birth. The image comes from `QueryFullProcessImageNameW` where the ordinary token may open the process, and from `NtQuerySystemInformation` class 88 where it may not, which is the case that matters for a scanner. It also lists the harness's own open handles (`document_retained_handles` and the owner's directory pins) with path, access and share mode; `Held` and the owner's `Pin` now keep the modes they were opened with. No command line is read and no process list is walked. The record is bounded (64 holders and 32 handles per list, with counts) and never raises: what fails inside is named in `censusError`. A refusal with any other code, or without a path (the relay listener), gets none. RED on `529cc610`: no census anywhere. Native only: every native read (class 47 on a folder, class 88, what an ordinary token may open). |
| A refused rename did not show where a rename by path works | `RefusalEvidenceTests.test_the_differential_tells_the_folder_of_the_new_name_from_the_probes_handle_and_the_place`, `test_a_differential_never_removes_a_folder_it_did_not_make`, `test_the_differential_never_uses_a_temp_folder_inside_the_operation_root`; `NestedStageTests.test_the_root_control_records_the_refusal_and_who_holds_the_operation_root` | A refused rename probe journals `document-fixture-rename-differential`: beside the refused folder, in the operation root and in a folder of its own in the worker's temp folder, one fresh folder that no handle opened and one opened, inspected and closed as the probe does are each renamed away and back, every step recorded and every folder removed by its exact name; a name that exists is left alone, and a temp folder inside the operation root is not used. It tells the probe's own handle, the folder of the new name and the place apart. A passed probe is followed by `document-fixture-rename-control`, never a gate: one fresh direct child of the operation root renamed by path, with the census of the root if that is refused as held. It is how the next native run shows the cause: the control refused with 32 while the probe passed one folder down, and the serve's JVM (`serve-child`) among the root's holders. RED on `529cc610`: neither is journaled. |

Finding for the product, not changed here: with the default `java.io.tmpdir`, the same pins hold
`%TEMP%` and each of its ancestors up to the volume root with read sharing only for as long as any
transfer lives. By the source that is until its discard, or until its 300 s idle expiry is pruned,
for up to 32 transfers. Meanwhile a rename or hard link by path into any of those folders, by any
program, would end in a sharing violation. This is read from the source, not observed; the control
above would be its first native witness. Whether that is acceptable is the product's decision. It is
changed in "Folder pins refused other programs' renames into the user's folders" below, which also
turned that control into a gate.

No retry policy changes. The probe's bounded retry stays, although neither native run showed a
holder that left. Evidence that would justify changing it: a first-refusal census that names a
process that is neither the harness's nor the product's, a later attempt of the same probe that
succeeds with nothing changed, and a differential whose fresh folders rename in the same place.

### Third native document row: the work fixture never became ready (native, 2026-11-13)

`windows-document-responsive` (direct run `b9aa4616`, fresh clone `07831787`, package 2.2.17
discovery build of `f31ab987`) was the row's first native run and ended UNKNOWN,
`job_exit_unknown:owner-parked`. The worker ran `--help` and `--version`, published
`document-work-input.json` (908 bytes) and started child 2, the gated HTTPS work fixture (pid 6416),
13.3 s after its own start. `read_ready` parked 30 s later with
`runtime-fixture-readiness-unknown-no-replay`. `owner-parked.json` has `errorClass` and `failure`
null and child 2 without EOF. The evidence zip was made about 37 s after the fixture's start, and
`child-0002.stdout.raw` and `child-0002.stderr.raw` are empty in it. Evidence:
`.runtime/windows-parity-20261107/family/diag/evidence-b9aa4616/` (10 events); the bundle that ran,
`family/bundle-b9aa4616-fc57-4aaa-bbf7-f8864a32f44a/`, holds the `529cc610` fixture and cases.

The cause is not identified. The unfixed fixture wrapped its whole start in
`except BaseException` and slept forever without a word, so a start that failed and one that stalled
leave the same record; the evidence zip lists the operation root only, so whether
`fixture\ready.json.publishing` existed is not recorded. What reading rules out:

- The ready file is written and read at one path, `<operation root>\fixture\ready.json`, through
  `ready.json.publishing` and a rename inside that folder.
- The fixture blocks on nothing: its stdin is NUL and never read, and its input is a regular file
  read once.
- Share modes. The owner holds the input and every source and TLS file for reading with read
  sharing (`0x80020000`, share 1). The fixture opens them through the CRT, for reading while
  sharing read and write, which that admits; the input and both producer sources were read that way
  before the swallowed part, where a refusal would have ended the child with a traceback. The owner
  holds the fixture folder for attributes only (`0x20080`), which takes no part in share checks, and
  no serve exists yet, so no product pin does either. This is not the rename probe's class.
- Slow first-run work. The key and certificate are made by the job on the host. The proxy rows'
  fixture runs the same unchanged `start()` (TLS context, two loopback listeners) and was ready 1.2
  to 2.0 s after its start on three native runs, one of them the first run of a cold clone
  (`6a0a73b8`, `90dd6d45`, `b3d71dca`). The 30 s was a literal, never measured.

What is this fixture's own between the listeners and readiness is the certificate's re-read
(`read_exact`, with its link-count and before-and-after checks) and the ready file's creation and
rename. If one of them had raised, the unchanged `start()` would have closed its HTTPS socket under
the serving thread, which on Windows ends that thread with a `WinError 10038` traceback on stderr,
and stderr was empty. That is a reading of CPython and Winsock, not an observation. It speaks for a
stall, or for a failure before the listeners in code the proxy rows share, and shows neither. The
next native run names the step: the fixture now says each one before entering it.

Before-images (the bytes that ran) and provenance: `fixtures/windows_document_work_fixture/`. The
regressions are in `test_windows_document_work_fixture`: the fixture's `main` over a declared peer
of its producer sources, and the cases over the real `Child`, real pipes and the runtime stages' real
`read_ready`. RED is that module and the updated `test_windows_document_responsive` on the
`529cc610` production bytes (`.runtime/red-529cc610` of the fix clone, `builders/build-docs-holders`):
28 tests with 7 failures and 25 errors (subtests counted), and 12 tests with 1 error, on Python
3.14 and 3.12. GREEN is the same two modules on the fix: 28 and 12 tests, OK on both. 40 mutants of
the fix each fail their named tests. The logs are under `.runtime/logs/` of the fix clone.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The work fixture kept a failed start to itself and slept | `FixtureStartTests.test_a_failure_while_the_listeners_are_made_is_said_and_ends_the_fixture`, `test_a_failure_of_the_publication_stops_the_listeners_in_order_and_says_its_step`, `test_a_refused_input_is_said_too`, `test_a_start_names_every_step_in_order_before_its_ready_line`, `test_a_failure_after_readiness_stays_and_says_why_once`, `test_only_this_sources_own_codes_are_copied_as_a_reason` | The fixture prints `owned-work-fixture-step` before each of `input`, `sources`, `tls-context`, `https-listen`, `relay-listen`, `listening`, `certificate-digest`, `ready-create` and `ready-rename`; the two listener steps are named by wrapping the producer's two constructors in the privately loaded module, as the proxy rows' worker substitutes its relay there, so the producer source and its pins are unchanged. A start that fails before the ready file is published has served nobody: it prints `owned-work-fixture-failed` (step, error class, `winerror`, `errno`, and a reason only for this source's own `Refusal` codes), puts the traceback on stderr, shuts its listeners down in order and exits 3. A failed publication is raised only after the unchanged `start()` returned, so no socket is closed under its serving thread. A failure after readiness stays, as before, since a request may be in flight, and now prints `owned-work-fixture-retained` once. RED on the bytes that ran: every start failure sleeps with empty stdout and stderr, the native record; a failed publication also closes the HTTPS socket under its serving thread; a start prints no step; a refused input is raised; a failure after readiness is silent. |
| A fixture that was not ready parked the owner although no serve existed | `ReadinessTests.test_a_fixture_that_never_becomes_ready_is_journaled_ended_and_known`, `test_the_unfixed_cases_park_over_a_fixture_that_never_becomes_ready`, `test_a_silent_fixture_is_known_by_no_step`, `test_a_fixture_that_ended_before_ready_is_read_to_its_end_and_known`, `test_a_ready_record_an_oracle_refuses_ends_the_fixture`, `test_a_fixture_that_outlives_its_one_termination_parks`, `test_another_generation_of_the_child_is_never_terminated`, `test_only_the_finite_fields_of_what_the_fixture_said_are_kept`, `test_a_ready_fixture_is_journaled_with_its_measured_wait_and_no_census`; `CensusRoleTests` | `prepare_before_serve` runs before the serve, so the product has no part in it. The cases now wait for the ready file themselves for `READY_SECONDS` (30, stated as a bound) and call the stages' `read_ready` only once the file exists, so its park is not reached; the stages module is unchanged, and the proxy rows' start still parks there. A fixture that is not ready in time, ended first, or published a ready record an oracle refuses is journaled, ended and awaited, and the owner finishes with exit 1 and `document-work-fixture-not-ready:timeout:<last step>`, `:ended:<exit>:<failed step>` or `:refused:<code>`. Journaled first: `document-fixture-holder-census` (fixture `work`, step `readiness`) over the fixture folder, the ready file, its `.publishing` name, the input, the fixture script, both producer sources, the certificate and the key, with the fixture named by role `work-fixture` and the owner's data leases listed with their modes; then `document-work-fixture-not-ready` with the child's pid, `alive`, exit code, `readyExists`, `publishingExists`, the folder's names, the steps and failure the fixture said (finite fields only), the waited seconds and `heldByFixture`. A live child gets one termination of its original Popen handle after its birth is checked again (`document-work-fixture-terminate-intent`), and 15 s to reach its terminal and EOF (`document-work-fixture-closed`); one that outlives it parks (`document-work-fixture-end-unknown`), and any other doubt parks as `document-work-fixture-closing-unknown`. A ready fixture journals its measured wait (`document-work-fixture-ready`). RED on the bytes that ran, over the stages' real `read_ready`: the park `runtime-fixture-readiness-unknown-no-replay` with the fixture alive and nothing journaled, the native record; a fixture that ended, and a refused ready record, escape as the oracle's error with the child unobserved, which the owner's `main` parks. Native only: the census calls and `TerminateProcess` on the fixture, and what the step lines show. |
| The responsive row had no closing after its serve started | `ClosingTests`; `LongWorkTests.test_each_phase_is_open_from_its_refresh_until_it_is_known_final`, `test_an_oracle_failure_before_any_refresh_is_left_to_the_closing`, `test_an_oracle_failure_between_the_phases_is_left_to_the_closing`, `test_a_failure_while_a_refresh_is_open_still_parks`, `test_an_error_no_oracle_raised_still_parks`; `test_windows_document_responsive.Qualification.test_a_child_after_serve_that_inherited_the_trust_options_is_refused` | `windows_document_responsive_cli_cases.close_known` now closes an `AssertionError` of the harness or the cases on a completed public call, and the module's own `document-` and `responsive-` codes, when every exchange closed its socket and no refresh is open: the work fixture is ended as above (`document-work-fixture-ending`), the endpoint and workspace observers are released, and the owner's closing quits the serve and exits 1. The lease marks a phase open before its refresh client starts and clears it when the work is known final and the handler's end was read; `run` parks only for a failure in that window or an error that is no oracle's. An open phase, open sockets, a client termination whose end was not observed and any other error type still keep every original. RED on the bytes that ran: no `close_known` exists, and `run` parks over a failed status call before any refresh. Native only: the quit after a terminated fixture, and every step of the long-work cases. |

Not changed: the proxy rows' fixture start. `start_runtime` uses the same `read_ready`, which still
parks a fixture that is not ready after 30 s, also before any serve. Their worker does not swallow
a start failure, and no native run failed there. The same closing would need the runtime stages and
the dedicated driver, which the proxy, reboot and TUN rows pin.

### A sleeping display at a UAC prompt, and the visual scene's prompt (native, 2026-11-09)

Setup run `73974d99` of `windows-scoped-tun.restart-deny` on clone `f452f353` (unenrolled,
discovery package) reached `uac-pending:vpn-broker:deny`. The clone's display was asleep and
the live prompt did not wake it: the frames of the reviewed frame route before and during
the prompt (operations `13cf0672`, `2083a262`, `f8e3622e`, `67befe7f`) are byte-identical,
1280x800 and all zero. The clone had no reviewed profile, so `windows-uac-decision` refused
`uac_profile_unreviewed` three times before any contact, each CLI call taking 33.6 to 35.3 s
on the loaded coordinator, and the prompt expired. The only reviewed wake at a prompt was
the decision's own pointer move, which needs a profile. On the `windowsUacVisual` clone
`39242640` the frame route returned the same black frame (operation `337d5cde`), and the
`windows-uac` scene had no reviewed route: `windows-uac-qualification.*` is a direct table
rung with no recipe, the public action refuses that prompt name, and the decision's context
needs an ordinary-user root. Evidence: `.runtime/windows-uac-nv7-20261109/`,
`.runtime/windows-parity-20261107/family/uac/73974d99-1fd8-469f-9990-42943b3a6509.jsonl` and
`.runtime/windows-uac-vis-39242640-20261109/` of the recovery checkout.

Built offline in `builders/build-uac-review` on `529cc610`; nothing below has run natively.
The unfixed tools are `529cc610` itself, where `windows_uac_decision.py` and `mcp_server.py`
are byte-identical to `bdfa98dd`. RED ran in an archive of it holding only the new and
changed test modules, on Python 3.14 and 3.12 with identical counts (subtests included).
The before-images and the logs are `.runtime/uac-review-before/` and
`.runtime/uac-review-logs/` of the build clone.

| Failure type | Regression | Notes |
| --- | --- | --- |
| A sleeping display at a live prompt left an unenrolled clone no reviewed wake and no frame to review | `test_windows_uac_decision`: `ReviewFlowTests.test_a_sleeping_display_with_no_profile_gets_one_post_wake_frame_and_no_key_or_burn`, `ReviewExecuteTests.test_a_clone_with_no_profile_gets_a_reviewed_frame_without_key_burn_or_credential`; controls: the rest of `ReviewFlowTests`, `ReviewPacketTests` and `ReviewExecuteTests`, `RouteTests.test_the_review_is_a_sibling_closed_route_with_the_decisions_admission`, `test_a_review_route_reply_is_never_an_answer` | The sibling closed action `windows-uac-review` runs the decision's admission without a profile, makes the decision's single journaled pointer move for a black frame, keeps the post-wake frame privately and stops. The pointer journal is the decision's own file, so a repeat, or the decision after a review, refuses `instance_uac_display_black` instead of moving again. For a review that refusal permits another call, which only reads (`ReviewExecuteTests.test_a_display_still_black_permits_a_later_review_and_still_ends_the_decision`), so a slow wake costs a call and not the run; it still ends the decision's submits. It writes no burn, input journal, fence or decision terminal and opens no credential; the decision then answers the same consent process. A lost reply is only read by a status packet, and `retained_review_frame` hands the kept frame to `reviewed_uac_profile`. Every census and local refusal of the decision is asserted for the review beside the decision's own. RED (22 tests): failures=1, errors=70; the module has no `review`, `review_id` or `retained_review_frame`, `program()` takes no review mode and the route does not exist, and `test_lease_provider_policy.LeaseProviderPolicyTests.test_manifest_delta_is_only_the_reviewed_provider_group` errors on the missing action. GREEN: OK. Native only: that a pointer move wakes a display the prompt did not, how long that takes (the reply's `wakeMilliseconds`; the unchanged decision gives its own move one second, so a slower clone needs its prompt reviewed first in the run that answers it), the frame's size through the transport, and what the frame shows, including whether a prompt raised by the scenario's task-owned process is on the secure desktop at all. |
| Each call of the action spent its time before the first packet | `test_windows_uac_decision`: `RouteAdmissionTests.test_a_local_refusal_never_waits_on_the_transport_admission`, `ReviewExecuteTests.test_the_binding_is_the_drivers_binding_without_the_sign_in_stack`, `RouteTests.test_the_server_source_is_compiled_once_and_still_checked_on_every_adapter_load`, `RouteTests.test_a_one_shot_cli_command_never_imports_the_mcp_package`; `test_mcp_tool_launcher.McpToolLauncherTest.test_only_serve_pays_for_importing_the_mcp_package`; controls: `RouteAdmissionTests.test_a_call_that_must_reach_the_host_is_admitted_first`, the changed-source refusals in the compile test and the launcher's other tests | The route admitted the host's transport before the action looked at its own journal, so `uac_profile_unreviewed` waited on SSH. Reading the binding imported `readiness_windows_registration` and with it 43 modules of the sign-in stack, each compiled fresh and re-hashed by every later custody guard. `_agent_module` compiled the server's 10 000 lines on every adapter load. Every one-shot CLI command imported the MCP package twice, in the launcher's probe and in the server. Now both UAC actions answer what local files decide before the admission and run every gate again once admitted. The binding comes from the same file through the same reader without that import, held to the driver's binding and refusals by the test, and the scenario driver loads at the first contact. The loaded server bytes are compiled once per process, with the digest and the executing-code comparison still made on every load. Only `serve` and importers import the MCP package; a one-shot command's probe still imports `cryptography` and still requires the MCP package to be installed. Offline and interleaved on the loaded coordinator (load average 23 to 34), the call that refused `uac_profile_unreviewed` took 52.6 to 66.5 s (median 58.3 s, 5.5 s CPU) on `529cc610` and 17.0 to 19.8 s (median 18.6 s, 1.5 s CPU) with the change, over five rounds; the launcher's probe before it took 9.9 to 16.0 s and takes 0.05 to 0.44 s; a decision that passes the local gates reached its first host read in 36.3 to 54.3 s and does in 17.2 to 20.4 s, over three rounds. What remains is the interpreter compiling the server and the custody loader compiling 20 adapter modules from their held bytes, which is the custody itself. The SSH of a native call is unchanged and unmeasured. RED (5 tests): failures=5; the refusal had passed the transport admission (`(['windows-uac-decision'], [], [])`) and loaded `native_scenario_windows`, `readiness_windows` and `windows_scenario_host_job`, three adapter loads compiled the server three times, a one-shot command imported `mcp.server.fastmcp`, and the probe was `import cryptography, mcp`. GREEN: OK. |
| An owned `windowsUacVisual` clone had no reviewed route to raise, show and cancel the scene's prompt | `test_windows_uac_visual`: `RouteAdmissionTests.test_an_owned_visual_clone_has_a_reviewed_route_that_raises_and_cancels_its_prompt`, `RaiseTests.test_a_sleeping_visual_clone_gets_the_prompt_raised_shown_and_left_open`, `CancelTests.test_cancel_sends_one_esc_to_that_prompt_proves_it_closed_and_closes_the_fence`; controls: the rest of the module | The closed setup action `windows-uac-visual` (`windows_uac_visual.py`) takes `deploymentId`, `operationId` and `step`. `raise` proves the deployment's own qualified filtered-administrator session, parks the pointer once, which wakes the display, proves the Run dialog before it types the visual driver's command, and proves the prompt by a census and a dimmed frame; `cancel` sends one burned `Esc` to that prompt while it is younger than 90 s, or lets it expire, and proves it closed with no shell left. A repeat is a settle packet with no pointer, key or frame code. The controls refuse an unqualified or changed session, a prompt or shell already there, a display that stays black, a screen that is not the Run dialog, a prompt waiting in the taskbar, a foreign prompt and a shell left behind, each with no key beyond what the step allows. RED (40 tests, the census parse skipped for want of a PowerShell parser on this Mac): failures=8, errors=93, the module being absent; `RouteAdmissionTests.test_the_dispatch_names_the_deployments_own_host` is a control that holds on `529cc610` too. GREEN: OK. Native only: all of it, first of all the Run dialog's place, the foreground prompt, the dimming, the relative pointer's park and whether the frame shows the arrow. |

### Windows no-tray close row, offline build (2026-11-13)

Before any VM contact, on `529cc610`. These are review gaps and
tool defects found offline, not native failures. The RED tree is `git archive 529cc610`
with only the new and updated test modules and their new fixtures copied in;
`red_green.py` and its logs for Python 3.14 and 3.12 are under
`.runtime/windows-parity-20261107/evidence/no-tray-close/` of the recovery checkout.

| Failure type | Regression | Notes |
| --- | --- | --- |
| No row could prove a detach by window close on Windows (DESKTOP-002) | `test_windows_no_tray_close`: `NoTrayRowTests` (`test_a_gui_without_a_usable_tray_closes_detaches_and_ends_while_the_runtime_serves`, `test_the_proof_of_the_desktop_needs_no_handle_like_the_guis_own`, `test_a_window_destroyed_while_it_was_listed_is_no_window_of_the_desktop`), `AdmissionTests` (2), `NoTrayDecisionTests` (4); `test_windows_proxy_lifecycle.HarnessTests`; `test_native_scenario_windows` `TableTests` and `PackageAdmissionTests.test_every_new_row_admits_before_any_journal`; `test_native_scenario_windows_matrix.TableTests`; `test_native_scenario_execution.NativeScenarioExecutionTest.test_windows_names_are_closed`; `test_native_scenario_bundle.NativeScenarioBundleTest.test_inventory_outside_scripts_moves_every_top_level_name`; `test_windows_scenario_host_job.ProxyFamilyTests.test_every_proxy_row_runs_on_one_installed_base_and_refuses_each_mutated_request`; controls: `NoTrayControlTests` (20) | New row `windows-proxy-lifecycle.no-tray-close`, mapped to `close-detach-traffic` alone and, with `gui-pending`, to `gui-attach-detach`. Its module, the rewritten `windows_no_tray_desktop.py`, is a new pinned driver role (`NO_TRAY_SHA`) with the scheduled row's six input fields. With proxy A on and the sampler running it creates an owned private desktop, starts only the installed GUI with `--state-dir` there, proves the GUI's window is there (its thread too, where `GetThreadDesktop` can name it for another process) and nothing of it is on Default, watches the window stay visible past the product's last tray-install attempt (75 s against 60 x 1 s read from `DesktopTray.kt`), reads the decision as `gui hide` UNSUPPORTED (`Main.kt`), posts one `WM_CLOSE` from a thread of that desktop, and requires the owner's `gui hide` NOT_FOUND less than 9 s after that post (a lease nobody released is held until 15 s after its last 5 s heartbeat), exit 0, the JVM gone, no window left, status, actors and one owned runtime unchanged, and samples around the attach, the probe and the close. A live GUI with its main window hidden fails `gui-hidden-without-usable-tray`. The world models Default with Explorer's tray host, the private desktop, the message rule between desktops and the product's tray decision read from the source, with the JDK's answer to an icon without a tray host as a switch: AWT refusing it passes the row, AWT taking it (what `installTrayIcon` then marks available at once) fails it named, as does a tray taken at a later retry. The world's native peers convert every argument by its declared type, as ctypes does for the real call, and its journal takes the module's events only as the strict JSON the real Owner writes. Eighteen controls each make the product or the guest answer wrong once (icon taken, taken late, a close that hides, an ignored close, an exit that keeps the lease, a late exit that never detached, a stopped runtime, a second runtime, dropped traffic, windows on Default, a close posted from Default, a refused window census, a new desktop that already lists a window, another process's window beside the GUI's, a window left after the GUI ended, a launcher that ended before its JVM, a census callback that raised on the private desktop and on Default) and the row ends 1 with every child it started terminal and the desktop closed, after one `no-tray-close-failed` event that names the stage it stopped in and, for a refused Win32 call, the error code; a callback that raised makes its census a refusal with the exception named, where ctypes alone would drop it and list less. A refusal over a census or over the JVM's exit records what it saw first (`no-tray-runtime-census`, `no-tray-desktop-not-empty`, `no-tray-foreign-window-on-private-desktop`, `no-tray-jvm-exit-unproven`). A GUI that exits nonzero after its close keeps that terminal, so the closing ends on `dedicated-known-failure-terminal-and-eof` with every child terminal. The twentieth shows that a settle shorter than the product's retries would pass a GUI that later hides. RED on `529cc610`, Python 3.14 and 3.12 alike, over the 65 tests of the three rows: 18 failures and 37 errors, in 54 tests (one fails in two subtests). Twenty end on the driver's `dedicated-finite-proxy-variants-only` (the three row tests and seventeen of the controls), and the nonzero-exit control fails on that same refusal where it expects its closing's; the rest are the admission's `windows_scenario_not_allowlisted`, the generator's `proxy_variant`, the missing recipe and driver names, the module's missing desktop API and constants, the closed name lists, the bundle count, the two scenarios still unmapped, the host job's family test, which finds no such row, the owner's missing `CreateProcessW` structures, flags, signatures and environment block, and its Popen seam in seven of the ten child-seam tests and in the capture test, among them the causal REDs of the two rows below. The other eleven hold on both trees: the reading of `Main.kt`'s close decision, two lease refusals, the census that refuses on an error, the mutated-harness refusal and six table tests of other rows. GREEN: 65 OK on both. |
| The owned desktop's GUI child started through Popen, which names no desktop | `test_windows_owned_desktop`: `ChildSeamTests.test_the_popen_seam_named_no_desktop_actual_red_and_createprocess_green` and `test_exact_lease_desktop_child_and_popen_custody`; controls: the rest of `ChildSeamTests` (default and console children unchanged, a foreign or equal lease, console conflict and closed argv, one launch per lease, a failure after `CreateProcessW` keeps the process handle and pipes, a refused `CreateProcessW` closes only what it made, the environment block), `CaptureTests.test_a_desktop_child_has_the_same_raw_capture_and_terminal_accounting` and `NativeLayoutTests` (5) | The Owner and lease of `529cc610` passed the desktop handle in a Popen `handle_list` and no `lpDesktop`, so the GUI would have started on the Owner's own desktop. `Child` now starts a lease's one GUI child through `DesktopProcess`: `CreateProcessW` with `STARTUPINFO.lpDesktop` `WinSta0\<name>` from `desktop_for_child` (closed argv: the installed GUI with `--state-dir`), DEVNULL input, two pipes, exactly those three inheritable handles in `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, `CREATE_UNICODE_ENVIRONMENT`, `EXTENDED_STARTUPINFO_PRESENT`, `CREATE_NO_WINDOW`, the Owner's environment and root; the process handle is retained, the thread handle and child ends closed, and `poll` is Popen's. Every other child keeps the same Popen call, without the `startupinfo=None` it passed before. The capture control runs the real pumps over local pipes. `NativeLayoutTests` checks what a host without Windows can of the one native call: the three structures' amd64 sizes and offsets (104, 112 and 24 bytes, from fixed-width fields), the creation flags, the refusal to construct off Windows, and `create()` itself against a declared kernel32 that converts each argument by its declared type as ctypes does (the desktop name, the three handles in the list and as standard handles, the UTF-16 block, the flags, and the attribute list deleted after a refusal too). The RED oracle loads the whole `529cc610` Owner and lease (fixtures `owner-popen-seam.before.source`, `no-tray-handle-list.before.source`, digests in the fixture provenance): 1 failure, `started through Popen, which names no desktop`, no error; GREEN passes. The older missing-API RED keeps its own error. Native only: the call itself, on the guest. |
| A fresh private desktop's window census refused itself | `test_windows_owned_desktop.EmptyDesktopTests.test_an_empty_desktop_lists_no_window_before_red_current_green`; control `test_a_false_census_that_sets_an_error_still_refuses` | user32's `InternalEnumWindows` answers FALSE without an error when it lists no window, so the old census, which required TRUE, refused the new desktop before any GUI started (`owned-desktop-window-census`). The census now zeroes the last error first and takes FALSE with no window, no callback failure and no error as empty; a FALSE that sets an error still refuses. RED on the `529cc610` module bytes, GREEN on the current one; the user32 behaviour is read from its known source, natively unproven. |

The authentic stage controls (`windows_lifecycle_runtime/stages/controls.source`,
`DesktopCases`) now call `no_tray_close_case` with its six input fields and the
runtime stages and take the lease's `lpDesktop` from `desktop_for_child`, refusing an
`--autostart` or foreign argv; their provenance records the adjustment and keeps the
historical digests. Not proved here: whether AWT on Windows takes a tray icon on a
desktop without `Shell_TrayWnd` (`Shell_NotifyIcon` has no host there, and as the JDK
source reads, its tray peer ignores that call's result), so whether the installed
product passes this row or fails it `gui-hidden-without-usable-tray`; Java and Compose on a desktop that
never takes input; and the private desktop's `CreateProcessW`, the relaunched JVM's
inheritance of it, and the window reads and posted close from a thread of that desktop.

### Windows SSH relay row, offline build (2026-11-09)

`windows-disconnected-cli-config.ssh-relay-transfer` does what the ssh-import-routing
row left as `remainingProcedures`: a stdin key import and refreshes through a real SSH
relay, connected and disconnected (see `agent_docs/tools/visual-and-platform-evidence.md`).
The relay runs in the guest: the image has no SSH server, sing-box 1.13.4 has no SSH
inbound (`sing-box check`: "unknown inbound type: ssh") and fixtures install no Windows
feature, so `agent_tools/windows_ssh_relay_fixture.py` is a standard-library SSH server
written here. Nothing here has run natively. Before any native run the relay ran on one
Mac's loopback against the bundled sing-box revision (`d0918261`, its darwin build) with
`HomeSshRouteConfigBuilder`'s bootstrap configuration and a reduced proxy-only runtime,
and against a JDK 17 `HttpURLConnection` built as `DesktopSubscriptionDownloadClient.execute`
builds it: HOME_RELAY, the connected chain and a second HOME_RELAY fetch passed, and an
unpinned host key and a stopped relay each ended in a `SocketException` with no origin
request. The interop script and its three runs, the RED runs on `f31ab987` and the GREEN
runs are under `.runtime/ssh-rows/` of the build clone.

| Failure type | Regression | Notes |
| --- | --- | --- |
| No row did a transfer through a real SSH relay or a stdin key import, so `ssh-import-routing` mapped to no row | `test_native_scenario_windows.PackageAdmissionTests.test_the_ssh_relay_row_is_admitted_with_the_artifacts_of_the_ssh_import_row`, its `TableTests`; `test_native_scenario_windows_matrix.FailedAndUnknownTests.test_with_the_real_table_ssh_import_routing_needs_both_ssh_rows`, `TableTests.test_the_table_names_every_windows_scenario_and_only_built_rows`; `test_windows_scenario_host_job.SshRelayFamilyTests`; `test_windows_ssh_relay_cases` | The relay row adds the case module, the relay and two owner doors (below), and `MATRIX_SCENARIOS` names both SSH rows for `ssh-import-routing`. RED on `f31ab987` with these tests, Python 3.14 and 3.12 alike: `test_native_scenario_windows` `TableTests` and `PackageAdmissionTests` `Ran 16 tests`, `FAILED (failures=3, errors=2)`, the admission refusing `windows_scenario_not_allowlisted`; `test_native_scenario_windows_matrix` `Ran 33 tests`, `FAILED (failures=2)`, the scenario `unmapped`; `test_native_scenario_execution` `FAILED (failures=1)`; `test_native_scenario_bundle` `FAILED (failures=1)` (62 sources against 60); `SshRelayFamilyTests` `FAILED (errors=3)` (the row's sources absent); the new case and relay test modules fail to import. GREEN: every one passes, with the modules run listed in the build clone's batch summaries. The case module's controls: 26 product defects in `CaseTests.test_each_defect_is_caught_by_its_oracle`, each stopped by its own reason, and the owner's known-failure closing quits the serve without a park after a failure while connected, because the module turns the runtime off first (`test_a_known_failure_while_connected_is_closed_by_the_owner_without_a_park`; control `test_an_owner_left_connected_parks_the_closing_with_every_original_kept`). |
| Every child of the ordinary owner had an empty stdin, so no public call could import a key from stdin | `test_windows_owner_stdin_launch.StdinChildTests` | A public call may now take one regular, single-link file of at most 64 KiB under the operation root as its whole stdin; the owner closes its own handle once the child holds an inherited one, and the intent records only `stdinBytes`. Every other child keeps `DEVNULL` and its intent unchanged. RED on `f31ab987`: `Child.__init__() got an unexpected keyword argument 'stdin'`, the same for `Owner.invoke`, and no `STDIN_MAX_BYTES` (3 errors of `Ran 8 tests`, `FAILED (failures=2, errors=3)` with the next row). |
| A CLI case module could not scope JVM options to its serve, so the serve could not trust an in-guest HTTPS origin | `test_windows_owner_stdin_launch.LaunchHookTests` | The owner of `disconnected-cli-config` and `streaming-client-interrupt` now loads the case module before the serve; a module that defines `configure_launch` sets `JAVA_TOOL_OPTIONS` after the static probes, and the owner removes it right after starting the serve, also when the start fails. RED on `f31ab987`: the serve started without the options for both actions, `[('help', False), ('version', False), ('serve', True)] != [... ('serve', False)]` (the 2 failures of the same run). |
| The pinned HTTPS fixture's 0.25 s TLS handshake ended a JVM's first handshake through the relay | `test_windows_ssh_relay_fixture.OriginTests.test_the_pinned_fixtures_handshake_ends_after_a_quarter_second_without_a_client_hello` (the pinned fixture's own accept path) and `test_a_handshake_has_more_than_the_pinned_fixtures_quarter_second` | Found by the first interop run, whose origin was `https_subscription_relay_fixture`: the bootstrap fetch ended `SSLHandshakeException: Remote host terminated the handshake` with only the SOCKS handshake through the channel, and the connected fetch passed only on the JDK's second connection. The pinned fixture is unchanged; the relay row's origin is the relay module's `HttpsOrigin`, which gives a handshake 60 s. The control is RED by design: the pinned fixture refuses a client silent for 0.25 s. The second and third interop runs passed every step. |
| Closing the relay waited on a thread blocked in a socket another thread had shut down and closed | `test_windows_ssh_relay_fixture.LifetimeTests.test_start_binds_two_listeners_and_stop_ssh_refuses_new_sessions_while_socks_stays` | Found in the module's first offline draft, which was never committed and not kept: on macOS neither a shutdown nor a close by another thread woke a SOCKS handler waiting on a socket pair with a timeout, and a closed descriptor number was reused at once, so `close(10)` returned False. Only the thread that owns a socket closes it now, every wait polls its stop flag every 0.25 s, and `stop_ssh` returns only after the listener's own thread closed the SSH port. |

### First native query-owner row: the query's controller is its own JVM (2026-11-09)

`windows-query-owner-gui-reconnect` (direct operation `f56f4a4c`, clone `31f97559`, installed
2.2.17 built from `f31ab987`, tools of `f31ab987`) ended exit 1 with `ValueError` through its
known-failure retirement, not parked: event 85 `preboot-refusal-quit-intent`, and the quit to the
transient controller (child 27) ended GUI child 24 with 0. Evidence:
`.runtime/windows-parity-20261107/family/diag/evidence-f56f4a4c/`. Every product step passed:
`status` with no owner answered exit 2 `UNAVAILABLE` (child 20); `locations list` started the
transient controller `03e8d846` (child 21); two statuses kept it disconnected (22, 23); the GUI
(child 24, launcher 3576 with restart child JVM 1068) attached, and the next status (25) was
running, proxy-only, on `03e8d846`. The census (child 26) lists `vpn-control.exe
--headless-controller --state-dir <workspace>` pid 3676, whose parent 4780 is not in the census,
with `sing-box.exe` 2528 as its direct child and no `vpn-control.exe` under it. The case then
wanted exactly one same-image JVM child under that controller and raised
`one-query-controller-jvm` on zero. A replay of the recorded children 17 to 26 through the
`windows_postboot_action.py` of the run's bundle (sha256 `8eb8d4d6...`, the bytes of
`f31ab987` and of `529cc610`) raises exactly there, with every earlier check passing. This is a
tool defect. No contract fixes the controller's process shape, and the product's launch path
explains the recorded one: the jpackage launcher relaunches only while PATH lacks `<image>\app`
(the launcher restart entry above), and `DesktopHeadlessController.startForCliCommand` starts
the controller from the CLI's JVM with the inherited PATH (`desktopAppChildProcess` removes only
`_JPACKAGE_LAUNCHER`). That 4780 was that CLI JVM is inferred: no census ran while the query
lived. The product met DESKTOP-004 (the transient start never connected; the GUI restored the
intent once) and DESKTOP-008. The before-images and the RED, GREEN, mutation, replay and pin
logs are under `.runtime/` of the fix clone
(`.runtime/windows-parity-20261107/builders/fix-query-owner` of the recovery checkout); the patch
and its report are under `.runtime/windows-parity-20261107/evidence/query-owner/`.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The query-started controller had to relaunch into a JVM child | `test_windows_reboot_actions.QueryControllerCensusTests`: `test_the_recorded_native_census_reaches_the_runtime_of_a_controller_that_is_its_own_jvm` (the recorded serve and children 17 to 26, `fixtures/windows_query_owner_native/f56f4a4c-query-first.json`, each stream checked against its recorded digest), `test_the_query_row_closes_known_where_the_controller_is_its_own_jvm`, and `PrebootActionTests.test_the_query_row_starts_a_transient_owner_by_a_config_query_and_never_reboots_or_declares`, now over the native shape; controls `test_a_controller_launcher_that_relaunched_is_still_followed_to_its_jvm`, `test_a_second_relaunch_or_a_runtime_born_before_its_claimed_parent_is_never_taken` | `query_then_gui` now takes the rule `capture_proxy_actors` already follows: a controller that did not relaunch is its own JVM, at most one same-image child born after it is its relaunched JVM, and the runtime is the one `sing-box.exe` born after that JVM under it. A parent PID outlives its process, so a child born before its claimed parent is never taken. The world's transient controller is now the recorded shape: the CLI's JVM starts it and ends with the query, leaving a stale parent PID. RED on isolated copies of `529cc610`, the base of this change, and of `f31ab987`, the tools that ran, each holding only the new test module and fixture, Python 3.14 and 3.12: `Ran 17 tests`, `FAILED (failures=2, errors=2)`, each `one-query-controller-jvm` (the stale-runtime control fails there for the same reason). GREEN: 17 OK on both. Three loosenings (no birth guard, no relaunch, no relaunch bound) each turn one named control RED. Pins renewed: the owner's `_POSTBOOT_ENTRY_SOURCES` and the planner's `POSTBOOT_ROLE_HASHES` (`postbootAction`), `readiness_vm_dispatch.json` `sourcePins.windows_ordinary_task`, and the selector's `nonPythonResources` entry for that manifest; no file of `readiness_windows._source_pins()` changed. Native only: the rest of the row past the census (traffic through the runtime under 3676, explicit off, runtime exit, the quit that ends the GUI, the closing census) on a direct rerun of these tools. The closing census then waited only for the GUI child while the controller's exit raced it; the follow-up below waits for every product generation first. |

### Reboot rows' declared tree and the query row's closing census, offline (2026-11-13)

Two defects predicted from the census of `f56f4a4c` and from the product source, not yet met
natively, fixed before any reboot row runs. The GUI starts its controller through the same
`DesktopHeadlessController.startForCliCommand` (`DesktopGuiOwnerConnection.connect`) from its own
JVM, itself a relaunch (1068 under 3576 in that census), so the GUI-started controller is expected
to run its own JVM too. That shape at a reboot is inferred, not recorded: no GUI-started controller
has been censused. The product releases a transient owner's exit only once the GUI acknowledged
its quit (`DesktopOwnerExitGate.releaseQuit`) and notices it within a second
(`HeadlessLifecycle.awaitExit`), so the controller can outlive the GUI child. The RED, GREEN and
mutant logs are under `.runtime/logs/c2/` of the fix clone.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The reboot rows' declared tree required the controller to relaunch | `test_windows_reboot_actions.RebootTreeTests`: `test_a_preboot_over_the_recorded_shape_declares_its_own_jvm_controller_and_never_parks`, `test_a_postboot_over_the_recorded_shape_retires_its_own_jvm_controller`, `test_the_recorded_tree_is_declared_and_the_host_job_allows_it`, `test_the_host_job_allows_a_declared_controller_that_is_its_own_jvm`, and `PrebootActionTests.test_each_reboot_preboot_leaves_the_autostarted_app_declared_and_no_child_of_its_own` and `PostbootActionTests`, now over that shape; `test_windows_scenario_host_job.RebootFamilyTests.test_a_controller_that_is_its_own_jvm_is_declared_and_admits_its_postboot`; controls `test_a_relaunched_controller_is_still_taken_with_its_launcher_row`, `test_a_second_relaunch_or_a_child_born_before_its_claimed_parent_is_never_taken`, `test_the_host_job_refuses_a_declared_tree_out_of_shape` | The offline world's autostart tree is now `recorded_product_tree`: the four pids of the census, the GUI's one relaunch with its births, a controller with no same-image child and the runtime as its child at its recorded birth; substituted are the autostart argv, the scheduler as root and, inferred, the GUI JVM as the controller's parent, 1.144 s after it (the recorded gap from the query CLI's start to its controller). `product_tree`, through the shared `own_jvm` and `born_children` the query row now uses too, takes a controller that did not relaunch as its own JVM, at most one same-image child born after it as its relaunched JVM, and never a child born before its claimed parent; a `controllerLauncher` role exists only for a relaunched controller. `product_rows` declares 3 to 5 rows, and the host job's `product_declaration` takes the roles in `DECLARED_ROLES` order with the launcher row optional, the controller under it or under the GUI JVM, every child born at or after its parent; the idle allowance, unchanged, already follows declared parents of any role. RED on the `529cc610` bytes and on `2a1e8a1e`, each an isolated copy holding only the new test modules and fixture, Python 3.14 and 3.12: every preboot over the recorded shape parks (`preboot-product-start-unresolved-no-replay`; the offline world's park raises, so its handler re-parks as `original-preboot-effect-unknown-no-replay`), and the host job refuses the declaration (`product_declaration_refused`, `declaration_tree`). GREEN on the fix: the module and the host job test pass on both. Native only: the GUI-started controller's own shape, which the first `.pre` records in its checkpoint. |
| The query row's closing census raced the controller's exit | `QueryControllerCensusTests.test_the_closing_census_follows_a_controller_that_ends_after_the_gui`; control `test_a_product_generation_past_the_bound_is_a_known_failure_never_a_park` | After its census the case now holds, by native handle, every other product generation of that census, the controller included, and after the quit and the GUI child's end awaits each against one 60 s bound before the closing census. A generation still running at the bound is journaled (`query-first-product-exit-timeout`, naming it) and refused as a known failure; the quit's reply and the GUI's end were already observed, so it never parks. The world now lets the controller run on after the GUI ends (`controller_linger`). RED on `2a1e8a1e` (Python 3.14 and 3.12): `query-first-product-fully-retired`, and no named timeout; on `529cc610` the row fails earlier (`one-query-controller-jvm`). GREEN on the fix. |

Eight loosenings each turn a named test red: no birth guard, no relaunch, no relaunch bound, no
closing wait, a timeout that parks, a host job that needs the launcher row again, a host job
without the birth order, and `product_rows` needing four rows again. Pins renewed to a fixpoint:
the owner's and planner's `postbootAction`, the planner's `autostart`,
`readiness_vm_dispatch.json` `sourcePins.windows_ordinary_task` and
`sourcePins.windows_scenario_host_job`, and the selector's entry for that manifest. No file of
`readiness_windows._source_pins()` changed.

### An autostart GUI that runs its own JVM, offline (2026-11-13)

The tree check still required the GUI launcher the autostart task starts to relaunch exactly once.
Recorded in `f56f4a4c`: an owner-started GUI that relaunched (3576 to 1068, the same argv).
Inferred, not recorded: what the GUI the task starts does, since its PATH comes from the task's
environment. A `.pre` must not park on whichever it is. The logs are under `.runtime/logs/c3/` of
the fix clone.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The reboot tree required the autostart GUI launcher to relaunch | `test_windows_reboot_actions.AutostartGuiShapeTests`: `test_a_preboot_over_a_gui_that_is_its_own_jvm_declares_it_as_the_root_and_never_parks`, `test_a_postboot_over_a_gui_that_is_its_own_jvm_retires_it`, `test_every_gui_and_controller_shape_is_declared_with_its_row_count`; `test_windows_scenario_host_job.RebootFamilyTests.test_a_gui_that_is_its_own_jvm_is_declared_and_admits_its_postboot`; controls `test_a_second_gui_relaunch_or_a_gui_child_born_before_its_parent_is_never_taken`, `test_the_host_job_refuses_a_gui_root_out_of_shape` | `product_tree` now takes the GUI by the controller's rule: a GUI launcher that did not relaunch is its own JVM, at most one child born after it is its relaunch, and a child born before its claimed parent is never taken. `own_jvm` now takes as a relaunch only a same-image child with the launcher's own argv, as jpackage relaunches it: a GUI that runs its own JVM has its controller as a same-image child. On `5b5bca8e` that controller was taken as the GUI's JVM: a GUI and controller that both ran their own JVMs were refused (`one-gui-started-controller-launcher`, which the preboot retries and parks on), and a GUI that did not relaunch with a controller that did was declared wrongly, its controller launcher as `gui`. The `guiLauncher` role exists only for a GUI that relaunched; otherwise the GUI is the tree's root. Declared rows: `gui` and `controller` always, `runtime` exactly for reconnect, and a launcher row for each of the GUI and the controller that relaunched: `product_rows` 2 to 5, the host job reconnect 3 to 5 and explicit-off and autostart-migration 2 to 4; the root (`guiLauncher`, else `gui`) has no declared parent. The offline world gains `relaunch_gui`; `recorded_product_tree(gui_relaunch=False)` drops 1068 and hangs the controller under 3576. RED on `5b5bca8e`, an isolated copy holding only the new test modules and fixture, Python 3.14 and 3.12: the module `Ran 31 tests`, `FAILED (failures=10, errors=2)`: every preboot over a GUI that runs its own JVM parks, the shapes test fails for each such GUI, and the host job refuses (`declaration_tree`); its host-job test `FAILED (failures=2)`, `product_declaration_refused`. GREEN: 31 OK and 2 OK on both. Native only: the autostart GUI's own shape, which the first `.pre` records. |

Fourteen loosenings over the three commits each turn named tests red; the six new ones are a GUI
that must relaunch again, a relaunch matched by image alone, a host job that needs `guiLauncher`
again, no root check, no GUI-to-launcher pair, and `product_rows` needing three rows again. Pins
renewed to a fixpoint on the same chain as before; no file of `readiness_windows._source_pins()`
changed.

### Windows visual review of `f31ab987`: Material default surfaces, stale mode copy, catalog typo (2026-11-13)

The agent review of the hosted Windows capture of `f31ab987` recorded four product defects
(`.runtime/windows-parity-20261107/evidence/visual-f31ab987-verdicts.json`: scenes
`routing-import-menu-desktop`, `routing-export-menu-desktop`, `update-checking` and
`settings-app-mode`). All four predate that SHA: the 2.0.0 baselines of `602ea10d` hold the same
pixels and the same sentence, so the comparator passed them. Checking the claims against the
sources of `529cc610` widened two of them and added a fifth finding. Every `DropdownMenu` and
`AlertDialog` without a `containerColor` was affected, not only the routing menus and the update
dialog: the Locations menus, the desktop settings menu, the desktop rename-subscription dialog
(`profile-rename-dialog`, the same `#2B2930` in its Windows baseline), two desktop failure dialogs,
and on Android the import and export menus and three dialogs. The direct-domain hint is one
English sentence in all 66 catalogs, so each carried the typo. The desktop settings menu's
subtitles were `#4A6070`, which the review did not record.

Three unfixed sources are kept as `scripts/testdata/ui-theme/*.before.kt`. RED ran the tests of the
fix on the production bytes of `529cc610` (`app/src/main`, `desktopApp/src/main` and
`shared/ui/src/commonMain` checked out from it): 10 Kotlin tests, 10 failures. GREEN on the fix: 10
tests, no failure. The guard and its test ran on exports of both trees. Logs, JUnit reports, the
theme defaults Material resolves before and after, and local before/after captures of the 50 desktop
app scenes are in `.runtime/windows-parity-20261107/evidence/visual-defects/`.

Whole suites on the fix: `:shared:core:desktopTest` 238 tests, `:shared:ui:desktopTest` 54 and
`:app:testDebugUnitTest` 594 without a failure, `:app:compileDebugKotlin` and
`:app:compileDebugAndroidTestKotlin` passed, and `:desktopApp:test` 1309 tests, 111 skipped, 5
failed. The five are `DesktopAndroidAdbClientTest` cases whose fake-adb exchanges ran past their
deadlines on a host at load 17 to 25. Two reruns of the class alone failed 1 and then 3 of them, and
four of the five passed in a rerun. The fifth,
`interactiveFindBestPollsDelayedConsentForSynchronousAndAsynchronousRequests`, failed in all seven
runs on the fix and in 3 of 4 runs on the production bytes of `529cc610`, at 21 to 24 s against its
20-second deadline, so it follows the host and not this change.

| Failure type | Regression | Notes |
| --- | --- | --- |
| Dropdown menus and dialogs painted Material's default dark surfaces | `VpnControlThemeColorSchemeTest` (`:shared:ui:desktopTest`); `VisualCaptureTest.menusAndDialogsPaintTheContractSurfaces` (`:desktopApp:test`); `scripts/test_check_ui_theme.py` with the extended `scripts/check_ui_theme.py` (release hygiene) | `VpnControlColorScheme` assigned 23 of Material's 36 color roles and let `surfaceTint` follow `primary`. The other 12 kept Material's dark defaults: `surfaceContainer` `#211F26` (dropdown menus), `surfaceContainerHigh` `#2B2930` (dialogs), `surfaceContainerHighest` `#36343B` (the track of an unchecked `Switch`), the two other surface containers, `surfaceDim`, `surfaceBright`, the three inverse roles and the tertiary container pair. A menu or dialog that set no `containerColor` showed them, and `check_ui_theme.py` looked only at the palette literals. The scheme now assigns all 36 roles from `VpnControlColors`. Dropdown menus resolve to the elevated surface `#1D2B3B` and dialogs to the base surface `#141F2D`, by default and through an explicit `containerColor` at the twelve call sites that had none; UI-002 now says so. An unchecked `Switch` track becomes `#1D2B3B`. The theme test reads the scheme, `MenuDefaults`, `AlertDialogDefaults` and `SwitchDefaults` in a composition under `VpnControlTheme`, lists the color properties of `ColorScheme` by reflection and takes the defaults from Material's own `darkColorScheme()`, so a role that a later Material adds is compared too. The desktop test renders five real scenes and reads the dominant color behind a tagged element. The script refuses a surface role on the other surface, an unassigned role, and a dialog or dropdown menu that does not name its surface; its test runs it on the three before sources. RED: theme test 4 tests, 4 failures (the 12 roles; menu `#211F26` and dialog `#2B2930`; switch track `#36343B`); desktop test 1 failure (`#211F26` three times, `#2B2930` twice); script test 19 tests, 8 failures on Python 3.14 and 3.12, and the guard itself 25 findings. GREEN: all pass. Native only: the same surfaces in hosted Windows, Linux and macOS captures and in an Android capture. Nothing was rendered on Android here; Android's Material 1.3.1 has the same 36 roles and the same menu, dialog and switch tokens. |
| The mode dialog said that changing mode stops the session | `DesktopPendingConnectionCliTest.liveModeSaveKeepsTheSessionAndTheWarningSaysSo` (`:desktopApp:test`); `CatalogCopyRegressionTest.modeChangeWarningSaysTheSessionContinuesUntilARestart`, `noCatalogKeepsItsRetiredModeChangeWarning` (`:shared:ui:desktopTest`) | `APP_MODE_DESKTOP_CHANGE_WARNING` dates from `f2657326` (2026-04-30). `4d8a2e7a` (2026-09-06) made a mode save keep the live runtime, commit the next mode and leave a restart pending (STATE-005), and the sentence stayed. The desktop test starts a recording runtime through the public CLI path, saves `mode vpn` with `settings set` and asserts one start, no stop, the same runtime id, the committed VPN mode beside the active proxy-only one and `restartRequired`; then the sentence; then that `restart` applies the mode. RED on `529cc610`: every behavior assertion passes and the test fails at the sentence, "Changing mode while connected stops the current session first."; all 66 catalogs still carry their retired sentence. GREEN: both pass. Each translation is derived from that catalog's own retired sentence and its `CONNECTION_RESTART_PENDING` text; no native speaker has read them. |
| `some_stie.com` in the direct-domain hint | `CatalogCopyRegressionTest.noCatalogContainsTheDirectDomainExampleTypo` (`:shared:ui:desktopTest`) | `21804192` (2026-05-04) replaced the translated hint with one English sentence in every catalog, typo included. It now reads `some_site.com`. The test reads every generated UI and status catalog. RED: 66 entries. GREEN: none. The hint itself is still untranslated in 65 catalogs; `check_localization.py` reports the same 4987 warnings before and after. |
| Desktop settings-menu subtitles at 2.48:1 | `VisualCaptureTest.settingsMenuSubtitlesMeetNormalTextContrast` (`:desktopApp:test`) | The second line of each item was `#4A6070`, on no palette text color; the Android menu uses `#D3E3EE`. The geometry gate measures only the first text of an item, so it reported 16.3. The subtitles now use `VpnControlColors.TextSecondary`. RED on `529cc610`: all nine at 2.48. GREEN: none below 4.5 (10.95 measured in the local capture). Found while verifying the menu container, not by the review. |

Scenes expected to differ from the baselines because of these fixes, beyond the changes the review
already listed: the four import and export menus and `main-settings-menu-desktop` (menu surface;
there also the subtitles and the unchecked switch), the eight `update-*` scenes and
`profile-rename-dialog` (dialog surface), `settings-ssh-disabled`, `settings-ssh-key` and
`profile-current-locations` (unchecked switch track), `routing-domains` and `routing-desktop-note`
(the corrected example), and `settings-app-mode` (the sentence wraps to two lines and the dialog
grows). The local macOS render of the Windows scene list changed in exactly these 20 scenes and in
no other of the 50. On Android the same holds for the update dialog, the import and export menus,
the two QR-too-large dialogs and every unchecked switch; that is unproven until a capture.

### Folder pins refused other programs' renames into the user's folders (product, from 83484649, 2026-11-13)

The product finding of the second native document row. Run `83484649` (package 2.2.17 of `f31ab987`,
whose `desktopApp/src/main` equals `245b61a7`) had six renames of a direct child of the operation root
refused with `WinError` 32 while the serve retained one transfer: event 2631 of
`.runtime/windows-parity-20261107/family/diag/evidence-83484649/`, unpacked from
`.runtime/windows-scenarios/83484649-990b-44ef-a66f-cf77392eef10/evidence-1.zip`. Microsoft's file
system specification confirms the reading. A rename or hard link by path opens the folder of the new
name for `FILE_ADD_FILE` (a folder: `FILE_ADD_SUBDIRECTORY`), sharing read and write ([MS-FSA]
2.1.5.15.12 and 2.1.5.15.7 with Appendix A <185> and <183>); only `READ_DATA`, `EXECUTE`, `WRITE_DATA`,
`APPEND_DATA` and `DELETE` take part in sharing ([MS-FSA] 2.1.5.1.2.2). Every product folder pin was
`CreateFile(0x00120081, share 1)`, so it refused every such open, while creating an entry opens no folder
and was never refused. The same mode reached further than transfers: the installer's pins of
`%LOCALAPPDATA%` and its ancestors during an installation, its cleanup, the workspace registry and
exports, the installer store's `C:\` and `C:\ProgramData`, and the process admission, which every
packaged process holds until it exits over every folder down to its own image. The per-user package
lives in `%LOCALAPPDATA%\vpn-control`, so while the GUI or the serve ran, no program could rename into the
home folder (`git config --global` replaces `.gitconfig` that way), `AppData`, `%LOCALAPPDATA%`,
`C:\Users` or `C:\`. Folder pins now share writes and never delete: `WindowsInstallNative.PINNED_DIRECTORY`,
taken by the transfer pins, the installer store's ancestry and witnesses and the admission's folders
(`WindowsAdmissionNative.openDirectory`). Images, helpers and manifests (`openFile`) keep `INSPECT` and
deny writers: the coordinator's readiness probe (`TryReady`, a write open of each image) and the
elevated launch of a digest-checked helper rely on that. `READ`, `PINNED_READ` and the private transfer
folder's `DELETE` handle are unchanged. The old comment that folder pins denied reparse mutation was
half right: `FSCTL_SET_REPARSE_POINT` accepts `FILE_WRITE_ATTRIBUTES`, which takes no part in sharing,
or `FILE_WRITE_DATA` ([MS-FSA] 2.1.5.10.37), which a pin denying write sharing refused and a pin sharing
writes admits (the hardening below). A pinned folder keeps its identity because it cannot be renamed or
deleted and, kept non-empty by its retained child or witness, cannot become a junction. Logs, JUnit
reports and the RED tree are under `.runtime/transfer-pins/` of the fix clone (`builders/fix-transfer-pins`).

| Failure type | Regression | Notes |
| --- | --- | --- |
| Folder pins denied write sharing, so other programs' renames and hard links into the pinned folders failed | `DesktopWindowsPinSharingTest` (transfer chain with a witness and the private folder, the installer's three input pin sets, the installer store's chain), `DesktopWindowsAdmissionPinSharingTest`, `DesktopWindowsVpnHelperAdmissionTest.imagesHelperAndManifestDenyWritersWhileTheirFoldersOnlyDenyDeletion` (`:desktopApp:test`); Windows-only: `DesktopWindowsTransferParentNativeTest` (three tests) and `DesktopWindowsInstallAdmissionNativeTest.admissionLetsOtherProgramsRenameIntoItsFoldersButKeepsItsImageFromWritersAndMoves` | `SharingVolume` judges every open as [MS-FSA] 2.1.5.1.2.2 does, the product's own through the real `windowsInstallOpenOptions`, and models a rename or link destination as Windows 11 opens it and a rename or deletion of a pinned object as an open with `DELETE` sharing everything. The tests require the destination admitted in every pinned folder, `DELETE` refused on every pinned folder, witness and private folder, a retained undeletable child in every pinned folder, and the running image refusing the readiness probe's write open. RED on `245b61a7`: 3 tests, 3 failures, each `refused by open(C:\, access=0, rights=0x120081, share=1)`. The admission tests need the fix's `openFile` and the `JnaWindowsInstallAdmission(pins)` seam, so their RED is the fix with the preserved unfixed mapping line (`INSPECT`) restored: 1 failure at `C:\`; and with the unfixed routing restored, images opened as folders: 2 failures. Mutants of the fix, each failing named tests: folder pins sharing delete (7), folder pins without `READ_DATA` (6), object pins sharing writes (3). GREEN: 62 focused Windows classes, 415 tests, 0 failures (96 Windows-only skipped on macOS). Native only: the OS behaviour itself, run by the Windows-only tests in the Windows package workflow's `:desktopApp:test`, and the document row on a package built from the fix. |
| The root control recorded a refused rename into the operation root and the row passed | `test_windows_document_fixture_holders.RootGateTests` (5 tests) | After a passed probe, `windows_document_native.root_rename_gate` journals the control (with the census of the root on a refusal as held) and `document-fixture-rename-gate`, whether the product's private transfer folder existed before and after it, and ends the row known with `document-race-root-rename-refused:<step>:<winerror>`, `document-race-root-control-failed:<step>:<code>` or `document-race-root-control-without-transfer`. The races stay in their stage folders. The world models the package that ran (folder pins share read) and the fix (read and write). RED on the `245b61a7` race and native module: 22 tests, 6 failures (5 tests, one with two subtests), on Python 3.14 and 3.12; the package that refused every rename into the root, and a row with no live transfer, both passed with exit 0. GREEN: 22 OK on both. Native only: the gate on a guest. |
| The native helpers' folder pins denied write sharing: while VPN mode was connected (the broker's admission), during an installation (the install helper) and for each runtime resource capture or publication (`PinParents`), other programs' renames and hard links into those folders failed | `DesktopWindowsNativeHelperPinSharingTest` (5 tests, `:desktopApp:test` on every platform); Windows-only: `DesktopWindowsNativeHelperPinSharingNativeTest` (`windows-native-pin-sharing-probe.ps1`) and the routing case of `windows-vpn-helper-admission-probe.cs` (`DesktopWindowsVpnHelperNativeAdmissionTest`, `PACKAGED_BROKER_ADMISSION_OK:17`) | There is no C# compiler on the Mac. The test reads each helper's C#, resolves the access, sharing and flags each `CreateFile` receives for the role of its call site (the admission's `PinAncestry` routing condition is evaluated per path element) and judges them with `SharingVolume`; every open compiled into the helpers that may name a folder (`FILE_FLAG_BACKUP_SEMANTICS`) must be one it judges. RED on the preserved `a3223603` sources with the final test bytes: 5 tests, 3 failures (install helper 20 problems, broker admission 6, resource folder chain 2), each a folder pin with `share=1` refusing renames and links into its folder; the broker's runtime pins and the completeness check pass on both. GREEN: 57 `DesktopWindows*` classes, 356 tests, 0 failures (95 Windows-only skipped). Nine mutants of the fix each fail the intended test: folder pins sharing delete or metadata-only, image pins sharing writes, the owner's image opened as a folder, the routing condition inverted, `PinParents` sharing delete, file reads sharing writes, the broker's runtime pins denying writers, an unjudged open that may name a folder. Native only: compilation (`csc.exe` and `Add-Type` in the Windows package workflow's `:desktopApp:test`, then the NativeAOT publish of `prepareWindowsNativeHelpers`), the OS behaviour, and a rename into the home folder of a per-user installation while VPN mode is connected. |
| `DesktopWindowsResourceAdmission`, the JVM twin of `PinParents`, pinned a resource's folder chain denying write sharing; the change above missed it because it calls `CreateFileW` directly | `DesktopWindowsPinSharingTest.aRuntimeResourceAdmissionLetsOtherProgramsRenameIntoItsFolderChain` | Its access and sharing are named (`FOLDER_PIN_ACCESS`, `FOLDER_PIN_SHARE`) and judged by `SharingVolume` over `C:\` to the workspace. RED: the fix with `a3223603`'s sharing value (1) restored, refused at `C:\` (`rights=0x81, share=1`). GREEN in the run above. Native only: the pins live only while a resource is admitted at VPN start. |

The native helpers took the same split afterwards (`builders/fix-native-pins`, logs under its
`.runtime/native-pins/`). Their folder pins also used `FILE_LIST_DIRECTORY` with read sharing only: the
elevated VPN broker's admission (`windows-vpn-helper-admission.cs`) holds every folder from `C:\` to its
owner's image and to its own image, and `C:\ProgramData`, for as long as VPN mode is connected, so renames
into the home folder of a per-user installation still failed then; the install helper held the
installation, `C:\ProgramData`, the installer store, `%LOCALAPPDATA%` with its ancestors and private input
folders, and its own image's ancestry while its original-user child started; the broker's
`windows-vpn-user-files.cs` `PinParents` held a runtime resource's folder chain for each capture and
publication. `VpnInstallNative.OpenDirectory` and `PinParents` now share read and write and never delete,
which also covers `PinNonEmptyAncestor`'s witness. The new `VpnInstallNative.OpenFile` keeps the old mode for
the broker admission's images (the owner's image, the image ending each admitted path, the broker's own
image): `PinAncestry` decides per element, and the owner's image stays the installer readiness probe's
fence. `OpenRead` (the install helper's own image, requests, packages, records), the private input deletion
handle, the private stage files and the broker's runtime `Pin` and `PinWitness`, which already shared
writes, are unchanged. No native pin relied on denied write sharing of a folder: the coordinator writes only
in the protected store, and every publication into a user folder creates its file exclusively and renames by
leaf without replacement, which opens no folder. The JVM's twin of `PinParents`,
`DesktopWindowsResourceAdmission` (missed by the change above), now shares writes as well.

The review of these changes (pins-security, confirmed by two skeptics) found the price of sharing writes
(`builders/fix-pins-hardening`, logs, JUnit reports and mutant overlays under its `.runtime/pins-hardening/`).
A pin that shares writes also admits another principal's `FILE_ADD_FILE` open of the folder, which is
`FILE_WRITE_DATA`, and `FSCTL_SET_REPARSE_POINT` accepts `FILE_WRITE_DATA` as it accepts
`FILE_WRITE_ATTRIBUTES`. The ancestor policies still took another principal's `FILE_ADD_FILE` for harmless
child creation and asked for a witness only for attribute or EA writes, and the last folder of a transfer pin
chain (the spool parent, an export's folder) holds no product child until the product creates one by path. A
local user granted `FILE_ADD_FILE` on an empty export folder (a drop box) or spool parent (`C:\Windows\Temp`
for a CLI run as SYSTEM) could make it a junction between the pins and the creation, and the transfer folder
or export partial was created, and the export published, in that user's folder; the share-read pins of
`529cc610` had refused that open. Two independent layers close it. `WindowsInstallTrust`,
`VpnInstallNative.ValidateSecurityDescriptor` and the VPN broker runtime's `VerifyDirectory` admit another
principal's `FILE_ADD_FILE`, attribute or EA writes on a pinned folder only beside a retained witness;
`FILE_ADD_SUBDIRECTORY` alone stays harmless (`C:\` grants it to Authenticated Users). A last folder that
grants them and keeps no witness fails closed (see the review below for which entries can be one), while
per-user folders (`%TEMP%`, `%LOCALAPPDATA%`, the home folder) grant no such right and keep their share-write
pins with no witness. And what the product creates by path in a pinned folder is proven by handle to be its child, the
folder still no reparse point, before it is used, or it is deleted and the operation fails:
`DesktopWindowsTransferPins.requireLinkedChild` after the private transfer folder and after an export's
partial, and `Linked` in the broker's runtime resource publication, whose `PinParents` checks no ACL. The
helpers' other creations are in folders no other principal can write (the installer store and job folders,
the broker's private stage, the original user's private input folder) or already prove their linkage
(`InspectLinkedAncestor`, the stage's final path). The review's second finding, `DesktopWindowsResourceAdmission`
denying write sharing, was fixed by `e0dcfcb9` on every folder it holds; it creates nothing by path.

The review of that hardening (three findings, `4dcad563`, logs under `.runtime/pins-hardening/followup/` of the same
clone) found the witness rule stricter than its tests and report said. A witness is opened like any product open
(`PINNED_DIRECTORY`: `READ_CONTROL`, `FILE_READ_DATA`, `FILE_READ_ATTRIBUTES`, `SYNCHRONIZE`) with no privilege
enabled, so an entry private to another user refuses it with 5: the files other users drop in a drop box are never a
witness. A drop box holding only such files was refused with the internal `Unpinned mutable transfer ancestor`, which
the GUI shows verbatim as the export's status, and only an empty one got the clear message. `SharingVolume` checked no
DACL for the product's own opens, so two tests retained another user's private entry and published the export beside
it, and neither message was asserted. The product still fails closed, as the hardening's brief asked: any last folder
that keeps no witness, empty or not, reports `Cannot use <folder>: other accounts can write to it and it holds nothing
you can open. Add a file of your own to it, or choose a folder only you can change.`, and an intermediate folder keeps
`Unpinned mutable transfer ancestor`. Open: letting an export's own partial, created by one `CREATE_NEW`, held without
delete sharing and proven linked, serve as the last folder's witness would let such exports succeed; that reverses the
brief's fail-closed decision and is the product's call. The message stays English like every pin and export failure,
which the GUI shows raw; typed, translated export failures would be their own change.

| Failure type | Regression | Notes |
| --- | --- | --- |
| Folder pins sharing writes let another principal granted `FILE_ADD_FILE` turn an empty pinned last folder (a transfer's spool parent, an export's folder) into a junction between the pins and the product's creation by path, which then landed in that principal's folder | `DesktopWindowsPinSharingTest` (`anotherUserCannotRedirectATransferOutOfAnEmptyPinnedFolderThroughAJunction`, `aFolderGrantingAnotherPrincipalAddFileIsPinnedOnlyWhileAWitnessKeepsItNonEmpty`, `aTransferFolderCreatedByPathIsProvenInsideThePinnedFolderOrDeleted`), `DesktopWindowsTransferPinsTest.aPrivateDirectoryCreatedOutsideThePinnedFolderIsDeletedAndRefused`, `DesktopWindowsInstallJobBackendTest.unrelatedAncestorChildCreationIsAllowedButProductDirectoryMutationIsNot`, `DesktopWindowsExportPinSharingTest` (3 tests); Windows-only: `DesktopWindowsPinnedFolderJunctionNativeTest` (3 tests) | `SharingVolume` models mount points: another principal's open with only the rights its DACL grants, `FSCTL_SET_REPARSE_POINT` with `FILE_WRITE_DATA` or `FILE_WRITE_ATTRIBUTES` on an empty folder, path resolution through mount points, and a hook as the product creates by path. The race is a drop box granting Users `0x1200AF` and an emptied `C:\Windows\Temp` (Users `0x100026`, the CLI as SYSTEM). RED on `480700c8`'s product bytes with the final test bytes (the two files that need the fix's `WindowsExportNative` seam set aside): 4 classes, 38 tests, 5 of these failures; the drop box race left the transfer folder in `C:\Users\mallory\hideout` while the product reported `C:\drop`. The export tests' RED is the fix with the policy and both linkage checks put back to `480700c8`'s behaviour: 34 tests, 8 failures, the export reporting success while `routing.json` was published in `C:\Users\mallory\hideout`. One layer removed at a time, each mutant fails its own tests while the race tests still pass through the other layer: `FILE_ADD_FILE` harmless again 3 failures (the witness rule, the trust policy, the drop box export's retained entry); no linkage after the private folder 2, after the export's partial 1; no recheck of the pinned folder 1; an unlinked folder kept 2. GREEN: 72 focused classes (`DesktopWindows*` and the export, transfer, endpoint, correlation and installer consumers), 473 tests, 0 failures (100 Windows-only skipped). Native only: a `FILE_WRITE_DATA` handle setting a mount point on an empty folder the product pins (32 under the old share-read pin, 145 once the folder holds an entry), `createDirectory` and an export racing a real junction, in the Windows package workflow's `:desktopApp:test`. |
| The native helpers' ancestor policies admitted another principal's `FILE_ADD_FILE` on a pinned folder without a witness, and the broker's runtime resource publication wrote its temporary, created by path in a folder `PinParents` holds sharing writes, before proving it was there | `DesktopWindowsNativeHelperPinSharingTest` (`theHelpersAdmitAnotherPrincipalsAddFileOnAPinnedFolderOnlyBesideANonEmptyWitness`, `aRuntimeResourcePublicationProvesItsTemporaryIsInThePinnedFolderBeforeWritingIt`); Windows-only: the `Linked` case of `windows-native-pin-sharing-probe.ps1` (`DesktopWindowsNativeHelperPinSharingNativeTest`) | No C# compiler on the Mac: the test evaluates both policies' ancestor rights with and without a witness, and reads `Publish` and `Linked`. RED on `480700c8`'s C# sources: 2 failures in that class (both policies admit `FILE_ADD_FILE` without a witness; `Publish` proves nothing); the same with those sources as a classpath overlay of the compiled test. Six source mutants, each failing the intended test once: either policy admitting `FILE_ADD_FILE` without a witness, the broker refusing it beside one (`C:\ProgramData`), `Publish` without `Linked`, `Linked` keeping the child or skipping the folder's recheck. `windows-install-native.cs` changed by one character: its compressed command lines keep 29224 (LF) and 29272 (CRLF) of 30000 characters. Native only: compilation and the probe's junction case in the Windows package workflow. |
| A last folder others may write that held only entries the user's token cannot open (other users' private files in a drop box) was refused with the internal ancestor message; the model let the product open any entry, so the tests and the report said the operation went on beside such an entry, and neither refusal message was asserted | `DesktopWindowsPinSharingTest.aLastFolderHoldingOnlyEntriesTheUserCannotOpenIsRefusedWithAClearMessage` and the message of `aFolderGrantingAnotherPrincipalAddFileIsPinnedOnlyWhileAWitnessKeepsItNonEmpty`, `DesktopWindowsExportPinSharingTest` (`anExportIntoAFolderOthersMayWriteIsRefusedWithAClearMessageWhenItHoldsNothingTheUserCanOpen`, and `anExportIntoADropBoxHoldingAFileOfTheUsersStaysInThePinnedFolder`, which replaces the export test that retained another user's entry); Windows-only: `DesktopWindowsPinnedFolderJunctionNativeTest.nativeFolderOthersMayWriteIsUsedOnlyBesideAnEntryTheUserCanOpen` | `SharingVolume` judges every open of an existing object, the product's included, with its token's access check: the owner's implicit rights, the DACL in order, `FILE_READ_ATTRIBUTES` and `DELETE` through the folder. Witness fixtures are entries the token can open (the user's own file; in `C:\Windows\Temp` one inheriting SYSTEM's full control); the installer store test runs elevated and the admission test's `C:\ProgramData` grants Users read, as Windows ships it. RED on `814c50aa`'s product with the final tests: 7 classes, 48 tests, 3 failures (that drop box as a transfer and as an export, `but was: Unpinned mutable transfer ancestor`; the empty folder's old wording); with only `814c50aa`'s condition kept under the new wording, the 2 behavioural failures. `814c50aa`'s own tests with only the access check added: 45 tests, 4 failures (both witness tests `Unpinned mutable transfer ancestor`, the installer store and admission fixtures 5). Mutants of the fix, judged by the new tests: the ancestor message always, `last` inverted and `last` as the first component fail 3 each, `last` always 1; the first three applied to `814c50aa` pass all 45 of its tests. GREEN: 72 focused classes, 476 tests, 0 failures (101 Windows-only skipped). Native only: the witness open's 5 on an entry only another SID may read, the message and the user's own file retained, in the Windows package workflow's `:desktopApp:test`. |

### Windows region capture, review of the offline build (2026-11-13)

The review wave of 2026-11-13 (`.runtime/windows-parity-20261107/evidence/review-wave-1113/workflow-result.json`,
dimension `capture-and-ssh`) confirmed two defects in the region capture of `8a5602e3` (branch
`region-capture`, integrated as `62507b1e`). Both were found by reading; nothing here has run
natively. They were fixed offline in the clone `builders/fix-capture-review` on branch
`capture-fixes` (`051fc195`, `96f17932`). The unfixed sources are kept in
`.runtime/windows-parity-20261107/evidence/capture-fixes/before/`. RED ran the final
`NativeRegionCaptureTest` against the four production files of `8a5602e3` (`NativeRegionCapture.kt`,
`NativeRegionCaptureEngine.kt`, `WindowsRegionDesktop.kt`, `DesktopNativeVisualCaptureTest.kt`) with
one compile shim: the test's named `enabled =` arguments of `NativeControl` are dropped, because the
unfixed census has no enabled flag (its glue read `IsWindowVisible` only). RED: 36 tests, 6 failures,
exactly the six new ones; the 30 earlier tests pass on the unfixed engine with the new fixture. A
second RED against `051fc195` (the first fix alone, no shim) failed only the three rerun regressions.
GREEN on the fix: `NativeRegionCaptureTest` 36 and `DesktopNativeVisualCaptureTest` 2, no failure.
Both run in ordinary `:desktopApp:test`. Scripts, logs and JUnit reports are in
`.runtime/windows-parity-20261107/evidence/capture-fixes/`. The earlier regressions of the
region-capture series have no rows here yet; their RED and GREEN are in
`.runtime/windows-parity-20261107/evidence/region-capture/`.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The installer readiness gate accepted WixUI's PrepareDlg | `NativeRegionCaptureTest.aStablePreparingWizardPageIsRefusedInsteadOfPublishedAsTheInstaller`, `theWelcomePageThatReplacesThePreparingPageIsPublished`, `aWizardPageWhoseNextIsDisabledFailsTheReadinessGate` | With `dirChooser = true` jpackage uses WixUI_InstallDir, which shows PrepareDlg before the Welcome page. It is titled `[ProductName] Setup` and shows the same visible Back, Next and Cancel, with Back and Next disabled while the installer costs. `NativeControl` had no enabled flag and `ControlRule.matches` compared class, caption and visibility, so the target rule (the started `msiexec` pid plus ` Setup`) and the readiness gate before the stable-frame loop and before publishing accepted it, and its static page gave the first stable, painted pair: `windows-msi` and `windows-update-installer` could publish the "please wait" page, or refuse once it closed under the capture. The census now records `IsWindowEnabled`, the wizard's Next must be enabled, and `placeWindow` waits past a window that lacks its role's controls (`awaitTarget` takes an `unready` reason), so the Welcome page, which MSI creates as a new window, is the one placed and published. A last census that still shows such a page refuses `target-controls-missing`, and its detail marks hidden and disabled controls. `FakeDesktop` models PrepareDlg replaced by the Welcome page after a number of censuses. RED on `8a5602e3`: the stable PrepareDlg and the page handed straight to `capture()` were published ("completed successfully"), and the replaced one was refused `target-missing` once PrepareDlg closed under the capture. GREEN: the stable PrepareDlg is refused at location with its own frame and is never placed, the Welcome page `0x2A` is published, and the gate refuses a disabled Next before the stable-frame loop. Native only: the `IsWindowEnabled` glue, the WiX captions, and how long PrepareDlg shows on a VM or hosted runner. |
| A rerun kept an earlier run's refusal and evidence | `NativeRegionCaptureTest.aRerunRefusedBeforeCaptureRecordsItsOwnReasonAndFrame`, `aRefusalIsRecordedUnlessThisRunAlreadyRecordedIt`, `aSceneKeepsNoEvidenceOfAnEarlierRunBesideItsNewOutcome` | `recordRefusal` wrote a refusal raised before `capture()` only when `<scene>.refusal.json` was absent, taking an existing file for one that `capture()` had written in this run. Nothing clears the output between runs: `captureRequestedNativeScenes`, `capture_visual_desktop.ps1` and `visual_platform.run_local_driver` only create it. So a rerun refused before capture kept the earlier run's reason and frame, a scene published on a rerun kept its earlier refusal beside the image, and one refused on a rerun kept the earlier image and region record. A refusal now carries `recorded`, set once its record and frame are written, and `recordRefusal` checks that flag. `runRegionCaptureScenes` removes a requested scene's `.png`, `.frame.png`, `.region.json` and `.refusal.json` before the scene runs, and before a session refusal names `capture-session.frame.png`; the files of scenes the run does not request stay. RED on `8a5602e3` and on `051fc195`: the rerun kept `outside-work-area` instead of its own `target-missing`, the engine kept an earlier `occluded` record instead of `target-ambiguous`, and the published rerun kept its earlier refusal. GREEN: each holds, a refused rerun keeps no earlier image or record, and a session refusal keeps no earlier scene frame. Hosted jobs start from a fresh checkout and were not affected. |

### First native no-tray close row: the GUI hid into a tray its desktop did not have (product, from 6c7250f6, 2026-11-13)

`windows-proxy-lifecycle.no-tray-close`, direct operation `6c7250f6` on the 2.2.17 package of `f31ab987`,
ended exit 1 through its known-failure closing (`dedicated-proxy-lifecycle-known-failure`, event 146) with
`gui-hidden-without-usable-tray` at stage `decision-probe`. The evidence is kept unchanged at
`.runtime/windows-scenarios/6c7250f6-7fc6-4c3f-ab0f-42a5ef1c1bef/evidence-1.zip`. The row worked up to its
decision: the GUI started on the owned desktop through `CreateProcessW` (events 102 and 103), its relaunched JVM
showed its main window there and nothing of it on Default (event 104). That desktop has no `Shell_TrayWnd`, yet the
JVM's windows there included AWT's `SunAwtTrayIcon` message window and a hidden 136x39 `SunAwtFrame`, the tray
peer's popup parent: AWT had taken the icon. After the 75 s settle `gui hide` answered OK with exit 0 (event 112) and
the main window was hidden (event 113): a live GUI with no window and no tray icon. The census of Default in
event 104 found no `Shell_TrayWnd` there either (no tray host among 69 windows).

Cause, product. `AwtTrayRegistrationTarget.install` took an icon that `SystemTray.add` accepted and
`getTrayIcons` listed for installed, and `AwtTrayHandle.installTrayIcon` marked every tray but Linux's available
at once, so `canHideToTray` turned true at the first attempt; `Main.kt`'s close and `gui hide` read nothing else.
`DesktopTray.kt` of `f31ab987` and `450b8764` are byte-identical, and `Main.kt` differs only in colours. Cause,
JDK 17, the bundled runtime: `SystemTray.isSupported` is the toolkit's `isTraySupported`, which `WToolkit` answers
true, and `SystemTray.add` fails only when `TrayIcon.addNotify` throws (`java/awt/SystemTray.java` lines 212 to 279
and `java/awt/TrayIcon.java` lines 695 to 709 of the local JDK 17.0.20.1 `src.zip`). `WTrayIconPeer`'s native
`create` (`awt_TrayIcon.cpp`, `AwtTrayIcon::Create`) sends `NIM_ADD` through `SendTrayMessage`, which returns
`Shell_NotifyIcon`'s BOOL, and drops it; `Shell_NotifyIcon` hands an icon to the `Shell_TrayWnd` window of the
caller's desktop and fails where there is none. The Windows sources are cited from OpenJDK
(`src/java.desktop/windows/`), with no local copy on this Mac; the run shows the behaviour they describe. The JDK
does read `TaskbarCreated`: `AwtTrayIcon::WmTaskbarCreated` adds every icon again when a new Explorer starts.
Linux has no such gap: X11 `isTraySupported` needs a `_NET_SYSTEM_TRAY_S<n>` owner, `XSystemTrayPeer.addTrayIcon`
throws without one, and the product waits for AWT's embedded frame to show (PLATFORM-006); the native Linux
backend keeps dorkbox's own detection, and macOS always has its status bar. Neither changed.

Fix. `WindowsNotificationArea` asks `FindWindowW` for `Shell_TrayWnd`, which searches the calling thread's
desktop, and every thread of the GUI is on the desktop it started on. On Windows `NotificationAreaTrayRegistration`
reads that window every second until it exists, without limit and reporting nothing meanwhile (the window stays
visible, a close detaches, `gui hide` is refused), and offers the icon at the first read that finds it; only AWT's
refusals count towards the 60 attempts a second apart (`unavailable` at the last). Once the icon is in it reads the
window every second again: the tray is lost while it is gone, which shows a hidden window (`withTrayLost`), and
available again once it is back, when AWT has added its icon again. The close and `gui hide` ask for it at that moment
too (`DesktopTrayWindow.closeToTray` and `guiVisibility`, through `canHideToTrayNow`): without it a close detaches and
`gui hide` answers UNSUPPORTED. The availability decision of every platform now lives in `AwtTrayRegistration`, and
`AwtTrayHandle.installTrayIcon` only starts Linux's visibility monitor. The answer to the icon itself, the BOOL AWT
drops, is still not read: `Shell_NotifyIconGetRect` needs `TrayIcon.id`, package-private, which the packaged JVM
cannot read without opening `java.awt`, and its launcher configuration is pinned by tools. `TaskbarCreated` is not
received by the product either; the one-second read sees the new taskbar instead, and AWT's own window takes the
message. DESKTOP-002 now states the Windows rule. Logs, JUnit reports and the RED patch are under
`.runtime/tray-detection/` of the fix clone (`builders/fix-tray-detection`) and in
`.runtime/windows-parity-20261107/evidence/tray-detection/` of the recovery checkout, with the beforeimages of both
Kotlin files and of the world's test module.

| Failure type | Regression | Notes |
| --- | --- | --- |
| A Windows tray was taken for usable because AWT accepted its icon, so `gui hide` and a close hid the only window on a desktop with no notification area | `DesktopTrayNotificationAreaTest` (`:desktopApp:test`): `aGuiOnADesktopWithoutANotificationAreaNeverHidesItsWindowAndItsCloseDetaches`, `anAutostartedGuiStaysVisibleUntilTheNotificationAreaExistsAndHidesOnlyThen`, `aCloseOrAGuiHideReadsTheNotificationAreaAtThatMoment`, and `DesktopTrayWindowStateTest.closeOrHideNeedsTheTrayHostAtThatMoment`; controls `aDesktopWithANotificationAreaHasItsTrayAtTheFirstAttempt`, `anIconRefusedWhileTheNotificationAreaExistsEndsUnavailableAfterTheLastAttempt`, `stoppingTheTrayStopsTheWatchAndRemovesTheIcon`, `onMacOsTheIconAwtTakesIsTheTrayWhateverTheWindowsAreaSays`, `onLinuxTheRegistrationLeavesTheDecisionToTheVisibilityMonitor`, `DesktopTrayWindowStateTest.onlyWindowsAsksTheNotificationArea`; Windows-only `DesktopTrayNotificationAreaNativeTest` (3) | The world is that desktop on a virtual clock: AWT takes and lists every icon and the notification area is a switch. Everything between them and the window is the product's: `startDesktopTray` (DesktopTrayIcon's effect) with the installer, the AWT backend's `AwtTrayRegistration` and `DesktopTrayAvailability` (java.awt.SystemTray and Swing's timers replaced), and `Main.kt`'s `DesktopTrayWindow`, whose `closeToTray` and `guiVisibility` DesktopApplication's close and `gui hide` handlers call. The decisive test asks, every second of the row's 75 s settle, what `gui hide` and a close do. RED on the decision of `450b8764` itself: a seams-only tree, `450b8764` with those entry points added and its own decision moved into them unchanged (every platform but Linux available once AWT takes the icon; the close and `gui hide` read `canHideToTray` alone; no host asked, no lost report), made by `make_seams_only.py` from the fix by removing every part of it (diffs against `450b8764` kept as `seams-only-*.diff`): `DesktopTray*`, 38 tests, 5 failures, the decisive one `expected:<[]> but was:<[0, 1, 2, ... 75]>`. GREEN on the fix: 44 tests, 0 failures, 3 skipped (the native class). The first RED, the fix with the decision restored in its own new code (`red-unfixed-decision.patch`, 40 tests, 5 failures), is superseded: it could not fail on the decision of `450b8764`. The native class runs in the Windows package workflow's `:desktopApp:test`: on a private desktop of its own, `WindowsNotificationArea` must find nothing while a census of this thread's desktop agrees with it, and the product's AWT backend in a child JVM started there with `lpDesktop` must report nothing within 10 s (it waits for an area) with no AWT icon offered; started on the session's desktop it must be available exactly when that desktop has `Shell_TrayWnd`. Native only: a package built from the fix on the no-tray row, below. |
| A notification area that appeared more than a minute after the GUI started was never used: the absent area spent the 60 attempts, the tray was reported unavailable and left the composition for the session (found in review, not met natively; an autostart ONLOGON task does not wait for Explorer) | `DesktopTrayNotificationAreaTest.aNotificationAreaThatAppearsLongAfterTheGuiStartedStillGetsTheTray`, and `aGuiOnADesktopWithoutANotificationAreaNeverHidesItsWindowAndItsCloseDetaches` now also requiring no report and the area still read | RED on the first fix (`46e2ff09` with only the tests changed): 41 tests, 2 failures, both `expected:<[]> but was:<[(59000, unavailable)]>`. GREEN: 41 tests, 0 failures, 3 skipped. Native only: Explorer starting after an autostarted GUI. |
| A window hidden in the tray stayed hidden after the notification area went away (Explorer ended or is restarting): predicted from the same cause, not met natively | `DesktopTrayNotificationAreaTest.aWindowHiddenInTheTrayIsShownWhenTheNotificationAreaGoesAwayAndTheTrayComesBackWithIt`, `DesktopTrayBackendTest.everyBackendReportReachesTheWindowOnTheEventThreadUntilTheTrayStops`, `DesktopTrayWindowStateTest.lostTrayShowsTheWindowAndComesBackWithoutHidingIt` | Before the fix nothing read the tray again after the first attempt. RED: the seams-only run above (the first test). Each link of the lost report broken alone on the fix (`lost_mutants.py`): `DesktopTrayWindow.onTrayLost` ignoring it, `AwtTrayRegistration` dropping it or passing it as unavailable, `DesktopTrayAvailability.markLost` never reporting, `startDesktopTray` dropping it: each 44 tests with 1 failure (2 for the last). `DesktopTrayIcon` now takes the window's `DesktopTrayEvents` with no default, so `Main.kt` cannot leave a report out. Not covered by a JVM test: `AwtTrayBackend.install` handing its `onLost` to `AwtTrayRegistration` (AWT only). GREEN: all pass. Native only: an Explorer restart under a hidden GUI; nothing here ends Explorer. |

The offline world of `test_windows_no_tray_close` reads the product's decision from the source, so it was
reviewed with it: `tray_rules()` now requires the Windows rule (`Shell_TrayWnd`, the gate, the watch, `installTrayIcon`
leaving Windows alone) and the world's `Main.kt` facts the moment check; AWT taking the icon is the default answer of
the JDK switch, as the run saw it, and the decision of 2.2.17 stays the product switch `tray_decision = "awt-list"`
for the oracle's controls, whose first control now also checks the run's decision answer (OK, exit 0). Three new row
tests pass the row whatever AWT answers. On an isolated tree holding the fix's tools, Python 3.14 and 3.12 alike: the
new module on the `450b8764` Kotlin files `Ran 32 tests`, `FAILED (failures=28)`: 27 `the tray decision is not where
the fake GUI reads it` and the close's regex; on the fix's, OK. The `450b8764` module passes 29 on its own sources
and fails 25 on the fix's, which is the review this change made. `windows_no_tray_desktop.py` is unchanged, so no pin
moved; its docstring still describes the decision of 2.2.17.

What the next direct discovery run of `windows-proxy-lifecycle.no-tray-close` must show on a package built from
this fix: `no-tray-gui-desktop-observed` as in `6c7250f6`, but the private desktop lists no `SunAwtTrayIcon` window
and no hidden 136x39 `SunAwtFrame`, since no icon is offered there; the main window visible at every settle
observation; no `no-tray-decision-probe-answer` (the probe got UNSUPPORTED, exit 1, and left the window visible);
`no-tray-wm-close-posted` with `posted` true, the GUI terminal exit 0 with both EOFs within 30 s, `no-tray-lease-read`
NOT_FOUND with `secondsFromPost` under 9, the JVM's exit observed, the desktop empty, status, actors and the one
runtime unchanged, and `no-tray-close-detach-observed`, the row closing through its own off and quit with exit 0. The
same run's census found no `Shell_TrayWnd` on Default either. On such a session the fixed product also has no tray
on Default: `gui-pending`'s `hide` and `wm-close-to-tray` steps, which passed in `90dd6d45` on 2.2.16, would then get
UNSUPPORTED and a detach. Those steps need Explorer's taskbar on the fixture session's Default desktop, which no row
records yet.

### SSH Routing bootstrap files left after a refresh (product and harness, from 584d9f4c, 2026-11-13)

The first direct run of `windows-disconnected-cli-config.ssh-relay-transfer`, `584d9f4c` on package
2.2.17, ended known failure `bootstrap-files-left` right after its first HOME_RELAY refresh answered
`OK` with one location: events 237-248 of
`.runtime/windows-scenarios/584d9f4c-20c1-4e10-a485-4ae5f2c2b535/evidence-1.zip` (sha256
`1f87b003…`). The check ran after the `subscriptions list` that followed the reply (the list child
started 9.0 s after the refresh child, the next status child 2.4 s after it), so the files outlived
the product's final reply by at least a second; the serve quit with exit 0 and its stderr holds only
the JVM options notice and the readiness line. The evidence names no file. On 450b8764 `DesktopHomeSshBootstrapProxy.useProxy`
created `home-ssh-bootstrap-*.json` and `.log` in the runtime folder before it resolved sing-box and
outside its `try`, sent sing-box's output to the log, and in `finally` called `destroy()`,
`waitFor(2 s)` and, on a timeout, `destroyForcibly()` without waiting, then one
`Files.deleteIfExists` per file inside `runCatching`. The causes, read from the code and the
platform (the evidence cannot say which held): the log is the child's stdout and stderr through a
handle the JVM opens sharing read and write only, so Windows refuses its deletion while any process
holds it; the JDK's timed `waitFor`, `isAlive` and `onExit` answer from `GetExitCodeProcess`, and
by the kernel's order of process exit the exit code can be set before the child's handles are closed
(inferred, not observed; only the untimed `waitFor` waits for the process object), and after
`destroyForcibly()` nothing waited; a scanner may open a file just written or closed; and whatever
refused that one attempt, the refusal was swallowed and never retried, so the files stayed.
Separately, on every platform a missing sing-box left two empty files. The configuration names the
key by path (`private_key_path`) and holds no key material; it does hold the relay's host, port,
user and pinned host keys. sing-box starts no child process for this configuration (its ssh outbound
is Go code), so inheritance into a grandchild is not a cause.

The bootstrap (`DesktopHomeSshBootstrapProxy.kt`) now resolves sing-box before it creates a file,
discards sing-box's output (no log file), deletes the configuration as soon as sing-box listens and,
with `DesktopBootstrapCleanup`, waits for the child's process object (the untimed `waitFor` on a
daemon thread, at most 5 s after the stop) before it deletes, and retries, eight times over 3.2 s, a
deletion the file system refuses (`FileSystemException`, which carries Windows' sharing violation and
access denied) or whose name is still listed afterwards (a delete-pending name on a volume without
POSIX delete semantics). Whatever still fails is one line on the owner's stderr (the serve's stderr,
`headless.log` of an owner a CLI started) naming the file's leaf and the refusal, never a folder or
the contents. The configuration stays owner-only on POSIX (`Files.createTempFile`); on Windows it
keeps the profile's inherited ACL like the runtime's other configurations, since it holds no key.
Android was checked (PRODUCT-002): its bootstrap already sends sing-box's output to `/dev/null` and
writes its configuration to the app's private cache, where an open file never blocks an unlink, so
the cause cannot occur there; it still creates the file before `SingBoxInstaller.resolveBinary`
(a missing bundled library would leave one empty file) and ignores `delete()`'s result, recorded
here as unchanged. The desktop direct-probe proxy (`DesktopDirectProbeProxy`) and the Find Best
candidate runtime (`DesktopProxyValidationRuntime.benchmarkCandidate`) had the same pattern, worse
in the candidate: it created `validate-<remarks>-<n>.json`, which holds the candidate's
credentials, and its `.log` before it resolved sing-box and prepared the probe copy, outside its
`try`, so `sing_box_missing` and `probe_binary_failed` returned with both files left, with no
report and no later sweep (review of `1fe2ddab`). No native run has shown it; it is fixed with
the same parts below.

The row's `leftovers()` still fails at the first look after the reply: the product deletes before
the download returns and the bootstrap exists only for that one download while no runtime is active
(CONFIG-004's direct exception; an active runtime's management inbound carries it, CONFIG-005), so a
settle before the verdict would pass a product that answers before its cleanup ends. Only after the
verdict, `bootstrap_left` settles for at most 10 s and records `ssh-relay-bootstrap-leftovers`: each
left file's name, size and age by `lstat` and its hold, at the verdict and after the settle, the
live runtimes under the workspace, the settle's actual length, and the offset at which a held
file became free (`freedAfterSeconds`) or a name went away (`goneAfterSeconds`). A census that
fails keeps the verdict. The first form of this settle (`1fe2ddab`) recorded only whether the
files were still listed, and its key read "gone after the settle: a scanner past 3.2 s; still
there: a holder that never let go". Both readings were wrong for a refused deletion: nothing in
the product deletes the file again, so it stays listed whether its holder let go a moment after
the product's last retry or never did, and with POSIX delete semantics it cannot go away. The
hold tells them apart: an open for DELETE access alone sharing read, write and delete, not
following a reparse point, closed at once and never given a delete disposition, answers `held`
(a sharing violation: a holder without `FILE_SHARE_DELETE`), `denied` (access denied: a
delete-pending name or an ACL), `free` or `gone`; off Windows `unprobed`. `held` then `free` with
`freedAfterSeconds` t: a holder let go t s after the verdict, so the product's retry bound was too
short; `held` at both looks: a holder that never let go within 10 s (with `runtimes` 1, the
bootstrap's own sing-box); `free` at the verdict: nothing held it when judged (no retry, a package
before the fix, or a holder gone between the last retry and the verdict); a name in
`goneAfterSeconds`: a delete-pending name whose last handle closed.

Two more gaps of the fix's first form (`1fe2ddab`), from its review. The bootstrap was cleaned up
only by its owner's own `finally`: an owner ended any other way (SIGTERM, End task or
`taskkill /F`, SIGKILL, a crash) left its sing-box running with an authenticated SSH session
behind a loopback mixed inbound without users, which any local process could use as an egress
through the user's SSH Routing server, and before readiness also left the configuration; no
owner start ended or removed either, nor the files packages 2.2.17 and 2.2.18 already left. Each
short-lived sing-box of the owner (the SSH Routing bootstrap, a Find Best candidate, the direct
probe) is now a
`DesktopShortLivedRuntime`: registered with `DesktopShortLivedRuntimes` before its first file
exists, so one JVM shutdown hook ends every live child and removes its files and admits no new
one, and finished once, whoever comes first (the hook waits for a `finish` under way). On Windows
the child is put in a job of its own with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` right after it
starts (`tieToOwnerLifetime`, `DesktopWindowsNativeJob.assign`), so the kernel ends it when the
owner's last handle to the job closes, which an End task or `taskkill /F` does; a child that cannot
be tied is reported on stderr and still carries its download. At owner start, under the
single-instance lock (`DesktopAppServiceFactory.default`), `reapShortLivedRuntimesAtOwnerStart`
ends each sing-box of the same user whose arguments are `run -c <folder>/<prefix>*.json` in the
runtime folder (`home-ssh-bootstrap-`) or the validation folder (`validate-`, `direct-probe-`),
which Linux and macOS report, then removes those files (the pre-fix `.log` too) with the bounded
retries, one stderr line per process by pid and per file by leaf. It never matches the main
runtime's `runtime-sing-box-*.json` or `candidate-*` names. A Windows orphan of a package before
this fix is not found by its arguments (the JDK reports none there); its files are still removed.
The candidate and the direct probe now resolve sing-box and prepare the probe copy before any
file, discard sing-box's output, delete the configuration once sing-box listens, and end and
clean up through `DesktopBootstrapCleanup` labelled `Find Best validation` and `Direct probe`.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The bootstrap deleted each file once, at once, and swallowed a refusal, so a file the OS still held after the child was told to end stayed | `DesktopHomeSshBootstrapCleanupTest` (`:desktopApp:test`, POSIX): `deletionsRefusedUntilShortlyAfterTheBootstrapEndedLeaveNoBootstrapFile`, `aBootstrapThatIgnoresTerminationIsKilledAndAwaitedBeforeItsFilesAreDeleted`; `DesktopBootstrapCleanupTest` (14 cleanup decisions over fake processes and file systems, all platforms); Windows-only `DesktopHomeSshBootstrapCleanupNativeTest` | The first two drive the public download client with a stand-in sing-box that makes the runtime folder read-only until 0.4 s after it is gone, while the test answers the download as its proxy. RED on `450b8764`, which this public-API class compiles against unchanged (`:desktopApp:test`, the class alone: 4 tests, 4 failures): in these two the `.json` and the `.log` were both left once the download returned, for a child that ended at the request and for one killed after the 2 s grace. GREEN on the fix: 4 of 4; `DesktopBootstrapCleanupTest` 14 of 14 (refusals and still-listed names retried eight times over 3.2 s, the process object awaited although the exit code was set at the request, a kill after the grace, a child past the bound reported, reports without folder or contents); 25 tests in seven neighbouring classes (`DesktopLoopbackListenerTest`, the SSH key and persistence tests, the subscription service, refresh and CLI tests); the four Windows-only tests skip on macOS. Eight loosenings of the fix each turn named tests red: no retry (8 tests), a wait by the exit code instead of the process object (4), a kept log (4), no early deletion (2), files created before the resolve (1), reports dropped (4), no listing check after a deletion (2), no kill after the grace (2). |
| A missing sing-box left two empty bootstrap files | `DesktopHomeSshBootstrapCleanupTest.aMissingSingBoxLeavesNoBootstrapFile` (all platforms) | RED on `450b8764` in the same run: an empty `.json` and `.log` left. GREEN: none. |
| The configuration lived, and the log existed, for the whole download | `DesktopHomeSshBootstrapCleanupTest.theConfigurationIsGoneOnceTheBootstrapListensAndNoLogIsWritten`, `DesktopBootstrapCleanupTest.theBootstrapRuntimeKeepsNoOutputOnDisk` | Also pins that the configuration names the key by path, holds no key line and is `rw-------` on POSIX (true on both trees). RED on `450b8764` in the same run: both files present while the download ran. GREEN: none. |
| `bootstrap-files-left` named no file and said nothing of its age, of a bootstrap still running or of a later release | `test_windows_ssh_relay_cases.CaseTests`: `test_left_bootstrap_files_are_named_sized_and_aged_and_the_row_fails`, `test_files_a_holder_lets_go_of_after_the_first_look_still_fail_the_row`, `test_a_bootstrap_process_left_with_its_files_is_counted_beside_them`, `test_a_census_that_fails_while_describing_keeps_the_verdict`, `test_the_description_holds_metadata_only` | RED on `450b8764`'s module with the final test bytes in an isolated `git archive` tree, Python 3.14 and 3.12 alike: `Ran 15 tests`, `FAILED (failures=5)`, each `one description of the bootstrap files left` (none was recorded); the ten earlier tests pass. GREEN: 15 OK on both. Three loosenings each turn named tests red: a settle before the verdict (5, among them the holder that lets go after the first look), no census (3), a census error that escapes (5). |
| The settle after the verdict could not tell a holder that let go from one that never did (review of `1fe2ddab`) | `test_windows_ssh_relay_cases.CaseTests`: `test_a_holder_that_lets_go_during_the_settle_is_told_from_one_that_never_does`, `test_a_holder_that_never_lets_go_stays_held_at_both_looks`, `test_a_file_nothing_held_when_judged_is_free_at_the_verdict`, `test_the_hold_is_asked_by_an_open_for_delete_alone_that_is_closed_at_once`; updated `test_left_bootstrap_files_are_named_sized_and_aged_and_the_row_fails`, `test_files_a_holder_lets_go_of_after_the_first_look_still_fail_the_row`, `test_the_description_holds_metadata_only` | The world answers each hold through the module's `HOLD` seam; the Win32 open is checked against a fake kernel (DELETE alone, every share mode, `OPEN_EXISTING`, `FILE_FLAG_OPEN_REPARSE_POINT`, closed at once; error 32 `held`, 5 `denied`, 2 and 3 `gone`). RED on `1fe2ddab`'s module with the final test bytes in an isolated `git archive` tree, Python 3.14 and 3.12 alike: `Ran 19 tests`, `FAILED (failures=6, errors=1)` (no `hold` in a row, no `freedAfterSeconds` or `goneAfterSeconds`, no `_windows_hold`); the twelve other tests pass. GREEN: 19 OK on both; `SshRelayFamilyTests` and `test_native_scenario_bundle` 18 OK on both. |
| The SSH Routing bootstrap outlived an owner ended without its `finally`, and no owner start ended it or removed its configuration (review of `1fe2ddab`) | `DesktopHomeSshBootstrapOwnerEndTest` (`:desktopApp:test`, POSIX): `anOwnerShutDownBeforeTheBootstrapListensEndsItAndRemovesItsConfiguration`, `anOwnerShutDownDuringTheDownloadEndsTheBootstrap`, `theNextOwnerStartEndsABootstrapAKilledOwnerLeftAndRemovesItsConfiguration`; `DesktopShortLivedRuntimeTest` (6 seam tests, all platforms); Windows-only `DesktopHomeSshBootstrapCleanupNativeTest.nativeAnOwnerEndedByTerminateProcessTakesItsTiedBootstrapChildWithIt` | A child JVM is the owner: it refreshes through the public download client with a stand-in sing-box that reports its pid and port, and the test sends it SIGTERM before readiness or while it holds the download's request, or SIGKILL and then starts a second child JVM through `DesktopAppServiceFactory.default()` under that workspace. RED on `1fe2ddab` (production sources and the native test as there, `DesktopShortLivedRuntimeTest` set aside; this class compiles against them unchanged): 3 of 3 fail, `the bootstrap's sing-box still ran` after each shutdown and after the next owner start. GREEN: 3 of 3, the next owner's stderr naming the pid it ended and the leaf it removed. The seam tests pin one hook for every live runtime and no admission after it, one finish whoever comes first with the tie closed after the child, a tie refusal reported, and a reaper that ends only `run -c <folder>/<prefix>*.json` of the same user (not the main runtime's `runtime-sing-box-*.json`, `candidate-*`, another folder, a `.log`, `check`, another user or itself) and removes only prefixed regular files, the pre-fix `.log` among them. |
| The Find Best candidate left its credential-bearing configuration and log when sing-box or the probe copy was missing, kept the log redirect and swallowed a refused deletion; the direct probe the same (review of `1fe2ddab`) | `DesktopValidationRuntimeCleanupTest` (`:desktopApp:test`): `aFindBestCandidateWithoutSingBoxLeavesNoCredentialFile`, `aFindBestCandidateWhoseProbeCopyFailsLeavesNoCredentialFile`, `theDirectProbeWithoutSingBoxLeavesNoFile` (all platforms), `aFindBestCandidateKeepsNoLogAndRemovesItsFilesOnceRefusalsEnd` (POSIX) | Public validation runtime and direct probe; the last uses a stand-in that lists the folder when it starts, makes it read-only until 0.4 s after it is gone and never listens. RED on `1fe2ddab` in the same run: 4 of 4 fail, each with a `validate-fixture-*.json` and `.log` (or `direct-probe-*`) left, the stand-in seeing the log beside the configuration. GREEN: 4 of 4. The focused GREEN run on the final sources: 86 tests in 19 classes, 0 failures, 5 skipped (the Windows-only native tests). |

Native only: Windows' refusal itself and its timing (sharing violation, exit code before the
handles close, a scanner), shown by the Windows-only tests in the Windows package workflow's
`:desktopApp:test` and by the row. The next direct discovery run on a package built from this
fix must end with all six groups complete and no known failure; the serve's stderr must hold
no `SSH Routing bootstrap:` line; and if a file is left again, `ssh-relay-bootstrap-leftovers`
names it with its hold at both looks, the runtimes and `freedAfterSeconds`, before
`known-failure-closing`. Also native only: the job tie (End task or `taskkill /F` ending the
child, the Windows-only test above), and the owner-start reaper on Linux (`/proc` arguments; the
POSIX tests ran on macOS). Routine suites: `:desktopApp:test` in
Fast Checks and every desktop package workflow, and `test_windows_ssh_relay_cases` in the affected
agent tier. Logs, JUnit reports, the mutant summary and the beforeimages are under
`.runtime/windows-parity-20261107/evidence/ssh-bootstrap-cleanup/`.

### A runtime candidate folder left after `off` (product and harness, from d71253c2, 2026-11-16)

A native failure. Row `windows-disconnected-cli-config.ssh-relay-transfer`, DIRECT discovery run
`d71253c2-2588-4735-8222-6d1dd0dd2e27` on the 2.2.18 MSI from `60017226` (whose product sources equal
`3e559abd`'s), evidence `.runtime/windows-scenarios/d71253c2-2588-4735-8222-6d1dd0dd2e27/evidence-1.zip`
(sha256 `63895a15...e21e2e2`, unchanged). With the bootstrap fix above the first HOME_RELAY refresh
passed, and the row reached `ssh-relay-connected`: proxy-only `on` (exit 0, `OK`), a refresh through
the runtime's session (`OK`), `status` running, `off` (child 80, exit 0, `OK`) and `status` with
`runtimeRunning` false, all within ~2.2 s calls. Then `leftovers(c, False)` found a `candidate-*`
folder in the workspace's runtime folder and raised `runtime-candidates-left`
(`windows_ssh_relay_cases.py:561` via `:680`). The serve exited 0 and its stderr (236 bytes) held only
the trust-store notice and the ready line. The evidence did not name the folder's entries, their
holds or whether sing-box still ran: the check failed before the runtime census and recorded nothing.

The check counts what the product must remove: `DesktopProxyRuntimeManager.retireLaunch` deletes the
candidate's captured SSH key copy, its configuration (the location's credentials), its log and the
folder when `off` stops the runtime, before `off` answers; nothing in the product is asynchronous
there, no restore lease is held by `on`, a refresh that keeps the active location, or `off`, and a
refused retirement is retried only at that owner's next start or stop (the owner-start reaper of
the bootstrap fix deliberately skips `candidate-*`). So the folder after `off` is a PRODUCT defect,
not a race of the check. Cause (from code and platform behaviour; the evidence cannot say which
holder refused): `DesktopRuntimeTransition.dispose` stopped the child with the timed
`Process.waitFor`, which on Windows answers from the exit code, set before the kernel closes the
child's handles, and `DesktopLocalRuntimeProcess.close` waited for nothing more; the log is the
child's output redirect, which the JVM opens without `FILE_SHARE_DELETE`; a scanner may hold a file
just closed. `retireLaunch` then tried each deletion once, threw at the first refusal (the
transition swallowed it and retried once at once in the same stop), and wrote nothing. The same
failure type as the bootstrap's `bootstrap-files-left`, on the main runtime, which that fix left
alone; it is worse here, since the key copy is key material and the configuration holds
credentials.

`DesktopLocalRuntimeProcess.close`, which the transition calls once the exit is established, now
waits for the process object (`DesktopBootstrapCleanup.awaitEnded`: the untimed `waitFor` on a
daemon thread, at most 5 s), and reports a child not seen to end. `retireLaunch` keeps the log as
`runtime-sing-box.log` when it can (a failure is reported and never keeps the credential-bearing
files), then removes the key copy, the configuration, the log and the folder with
`DesktopBootstrapCleanup.removeAll`: each pass tries every path still present, passes follow the
same 3.2 s backoff, so the set takes one bound; a folder refused only while it still holds a file
goes in the same pass as its last file; still no recursive removal. What stays is one stderr line
per leaf, `Connection runtime: <leaf> was not removed after N attempts (...)`, never a folder path
or contents, and the retirement fails, so the transition keeps the launch for its next start or
stop. `removeCounting` (the bootstrap's) shares the single-attempt decision and is unchanged in
behaviour. Android (PRODUCT-002) was not changed: its file system never refuses an unlink because a
handle is open, so this cause cannot occur there.

The harness keeps the verdict at the first look after `off`, with no settle before it. After the
verdict `candidates_left` settles for at most 10 s, like `bootstrap_left` (both now through
`describe_left`), and records `ssh-relay-runtime-candidate-leftovers`: each left `candidate-*`
folder and each entry one level down by relative name (`candidate-x/runtime.log`), size and age by
`lstat`, each regular file's hold (a folder's hold is null: an open for DELETE without backup
semantics is refused on every folder), the live runtimes at both looks, `freedAfterSeconds` and
`goneAfterSeconds`; no byte is read. `leftover_rows` gives the bootstrap's rows the same null hold
for a non-regular entry.

| Failure type | Regression | Notes |
| --- | --- | --- |
| `off` left the runtime's candidate folder (key copy, configuration, log) when a deletion was refused for a while after the runtime ended | `DesktopRuntimeRetireCleanupTest` (`:desktopApp:test`): `deletionsRefusedUntilShortlyAfterTheRuntimeEndedLeaveNoCandidateFolder` (POSIX), `theRuntimesProcessObjectIsAwaitedOnceItsExitCodeIsSet` (all platforms); controls `aRefusalThatOutlastsTheRetriesIsReportedByLeafAndRetiredAtTheNextStop` (POSIX), `aCandidateTheOsKeepsRefusingTakesOneRetryBoundAndIsReportedPerLeaf`, `aFolderRefusedOnlyUntilItsFilesAreGoneIsRemovedInTheSamePass` | The first drives the public `DesktopProxyRuntimeManager` (production preflight, launch with the log redirect, stop and retirement) with SSH Routing on and a stand-in sing-box served as the bundled resource, which makes its candidate folder read-only until 0.4 s after it is gone; the test listens on the configuration's inbound ports. The second wraps a `Process` whose exit code is set while its untimed `waitFor` blocks. RED on `3e559abd` (production sources unchanged, the first three tests added), `./gradlew --offline --continue -Pcompose.desktop.packaging.checkJdkVendor=false :desktopApp:test --tests '...DesktopRuntimeRetireCleanupTest'`: 3 of 3 fail, `runtime candidate folders left once off returned expected:<[]> but was:<[candidate-5268944738333424768]>`, `close never waited on the process object`, and no stderr line for the refusal. GREEN on the fix, the same command with 10 classes (this one, `DesktopProxyRuntimeManagerTest`, `DesktopRuntimeRestoreLeaseTest`, `DesktopRuntimeRestoreCredentialTest`, `DesktopBootstrapCleanupTest`, `DesktopHomeSshBootstrapCleanupTest`, `DesktopHomeSshBootstrapOwnerEndTest`, `DesktopValidationRuntimeCleanupTest`, `DesktopShortLivedRuntimeTest`, `DesktopHomeSshBootstrapCleanupNativeTest`): 68 tests, 0 failures, 5 skipped (the Windows-only native tests). |
| `runtime-candidates-left` named no folder or entry and said nothing of holds or of a runtime still running | `test_windows_ssh_relay_cases.CaseTests`: `test_a_left_candidate_is_described_by_folder_and_entry_and_the_row_fails`, `test_a_left_candidate_is_described_by_metadata_only`, `test_a_candidate_entry_whose_holder_lets_go_is_told_from_the_folder_that_stays`, `test_a_runtime_left_beside_its_candidate_is_counted_at_both_looks` | RED with the preserved `3e559abd` module in place, Python 3.14 and 3.12 alike: `Ran 4 tests`, `FAILED (failures=4)`, each `one description of the runtime candidate left` (none recorded). GREEN: the whole module, 23 tests, both Pythons. The existing `candidate-left` defect keeps its reason. |

Native only: Windows' refusal itself and which holder it was. The next direct discovery run on a
package built from this fix must end with all six groups complete and no known failure, and the
serve's stderr must hold no `Connection runtime:` and no `SSH Routing bootstrap:` line. If a
candidate is left again, `ssh-relay-runtime-candidate-leftovers` precedes `known-failure-closing`
and names each entry with its hold at both looks: a file `held` at the verdict (more than 2 s after
`off`, which already waited 5 s and retried for 3.2 s) is a holder that outlasts both bounds;
`free` at the verdict with the runtimes 0 means the product gave up before its holder let go or is
a package before this fix; a folder alone with no entry is a refused folder deletion. Routine
suites: `:desktopApp:test` in Fast Checks and every desktop package workflow, and
`test_windows_ssh_relay_cases` in the affected agent tier. Logs, JUnit reports and the beforeimages
are under `.runtime/windows-parity-20261107/evidence/ssh-relay-left/`.

### An unreadable saved workspace was replaced with defaults (product, offline, 2026-11-13)

Found by reviewing `DesktopStateStore.loadWorkspace` on `00d1e64b`, not by a native run. The load read
`workspace.json` and `workspace-recovery.json` newest first and, when neither decoded, wrote the defaults:
that replaced `workspace.json` and deleted the recovery file, so every subscription, location, rule and
setting was gone and neither the GUI nor `status` said so. The same path took a file that exists but cannot
be opened (an owner-only file of another account, for example after a `sudo` run) and a workspace of a newer
build that this build cannot decode, so a downgrade destroyed it (`PRODUCT-003`). A newer unreadable copy
beside an older readable one survived the load and was replaced by the next ordinary save. A first run and an
additive newer workspace were already right.

The load now keeps every copy it tried and could not read before anything is written. It renames it to
`<name>.unreadable-<UTC yyyyMMddTHHmmssZ>-<8 hex>` in the same private folder (bytes, owner and Windows ACL
unchanged; POSIX group and other bits removed, never added); when a rename is refused, as by a Windows sharing
lock, it writes an owner-only copy and the original is superseded like any older copy. If neither works,
nothing is written and the load fails with `PERSISTENCE_FAILED`, as an unwritable first run already did. Reads
are retried like writes, invalid UTF-8 counts as unreadable, and an older copy that was never tried stays
superseded as before. The loaded workspace gets the typed status `SAVED_SETTINGS_UNREADABLE_DEFAULTS_LOADED`
or `SAVED_SETTINGS_UNREADABLE_OLDER_COPY_LOADED` naming the kept files, as its status line and one log entry,
and is saved at once, so a GUI attaching to a later owner still shows it. Both templates are translated in all
66 status catalogs (`check_localization.py` reports the same 4987 warnings before and after, none for them).
While a kept copy remains, desktop `status` adds warning `UNREADABLE_WORKSPACE_KEPT`; every `status` lists
the folder (since the follow-up below), so later owners report it too and the warning ends when the copy is
gone. When the older copy that loads had a reconnect intent, the status line shows the pending restore instead;
the warning remains, and the GUI log shows the entry only as its raw key (open, see the follow-up).
`PRODUCT-003` now states the rule.

RED: `DesktopStateStoreUnreadableWorkspaceTest` uses only API the unfixed store had. On the production sources
of `00d1e64b` with only the new tests added, `./gradlew --offline --continue
-Pcompose.desktop.packaging.checkJdkVendor=false :desktopApp:test --tests
com.kardinal.vpncontrol.desktop.DesktopStateStoreUnreadableWorkspaceTest` ran 12 tests with 9 failures, each
"not kept", "replaced", "deleted", "destroyed" or "status warnings were []"; the 3 guards passed. GREEN on the
fix: 12 tests, no failure; with 18 neighbouring classes (store durability, service, headless session, status
clients, owner, guarded persistence failures) 120 tests, no failure; `:shared:model:desktopTest` 30 and
`:shared:ui:desktopTest` 54 tests, no failure. Logs and JUnit XML are in
`.runtime/windows-parity-20261107/evidence/workspace-corruption/` of the recovery checkout.

| Failure type | Regression | Notes |
| --- | --- | --- |
| An existing workspace that does not decode was overwritten with defaults, silently | `DesktopStateStoreUnreadableWorkspaceTest`: `undecodableWorkspaceIsKeptAsideAndReportedInsteadOfBeingReplacedWithDefaults`, `undecodableRecoveryFileIsKeptWhenNoReadableCopyExists`, `bothUnreadableCopiesAreKeptAndNamed` (`:desktopApp:test`) | The kept bytes equal the original and are owner-only; the notice survives a restart and is logged once; a readable reload keeps nothing more. |
| A newer unreadable copy beside an older readable one was replaced by the next save | `newerUnreadablePrimaryIsKeptWhileTheOlderReadableRecoveryLoads`, `newerUnreadableRecoveryIsKeptWhileTheOlderReadablePrimaryLoads` | The older copy loads with the older-copy notice; each test saves once more, as the next mutation would. |
| A workspace that exists but cannot be opened was replaced | `workspaceThatCannotBeOpenedIsKeptWithoutWideningItsPermissions` (POSIX, not root) | Mode `000` stays `000` on the kept copy. |
| A newer build's workspace that this build cannot decode was destroyed (downgrade) | `workspaceFromANewerIncompatibleBuildIsKeptForThatBuild` | An object where this build expects a list. |
| The loss was reported neither to the GUI nor to the control status | `guiPresentationCarriesTheNoticeWithTheKeptName`, `controlStatusWarnsWhileAKeptUnreadableWorkspaceRemains`; facade: `StatusMessageDomainFacadesTest.settingsDomainEncodesExpectedKeysAndArgs` (`:shared:model:desktopTest`) | The presentation carries the key with the name unredacted and English renders it; a second owner still warns, and the warning ends when the copy is gone. |

Guards that pass on both trees: `firstRunStartsFromDefaultsWithoutKeepingOrReportingAnything`,
`newerAdditiveFieldsStillLoadWithoutBeingKeptOrReported`, and
`workspaceThatCannotBeKeptIsNeitherReplacedNorReportedAsLoaded` (read-only folder: `PERSISTENCE_FAILED`, the
original unchanged, nothing else written).

Android (`PRODUCT-002`) differs and is not changed. Its DataStore (`vpn_control.preferences_pb`,
`AndroidPreferencesSerializer`) has no corruption handler, so an undecodable file fails every committed read and
write with `CorruptionException` and is never replaced:
`AndroidConfigurationStoreTest.undecodableProductionStoreFailsReadsAndWritesAndKeepsItsBytes` pins it, through
the production construction since the follow-up below (`:app:testDebugUnitTest`: that class 14 tests and
`AndroidPreferencesSerializerTest` 20, no failure). By code
reading only: `MainViewModel` collects that failing flow in `viewModelScope` without a handler, so the app is
expected to stop at launch; the legacy `ProfileStorage.state` maps the failure to empty defaults; ADB control
reads fail. Android keeps the data but neither stays usable nor says why. That is a separate Android defect
that needs its own product decision and causal regression; it is unproven natively, as no emulator was used.

Downgrade residuals, pre-existing and not changed: this build's next save drops fields it does not know and
saves the default for an enum value it does not know; a newer build's structural change is kept aside only when
that build raises `format` (follow-up below), otherwise it is read like an additive one and the next save loses
what this build cannot represent; builds before this fix ignore `format` and still overwrite a workspace they
cannot decode. Older builds ignore the kept files and cannot render this build's two new status keys (an empty
status line through the owner presentation, the raw encoded text elsewhere); nothing is lost.
Not proven natively: the Windows sharing-lock path (its decision is covered by a fault-injection regression since
the follow-up), ACL preservation, and any native or packaged run. Routine coverage: `:desktopApp:test`,
`:shared:model:desktopTest`, `:shared:ui:desktopTest` and `:app:testDebugUnitTest` in Fast Checks and the
managed pre-push tier.

### Review follow-up to the unreadable-workspace keep (product, offline, 2026-11-13)

Independent review of `5ba8efaa` found four product defects and four test gaps. Each was verified by reading
the code and by a regression with an actual RED on the production sources of `5ba8efaa`. Faults that a real
folder cannot produce on demand come from `FaultInjectingFileSystem`, a test-only view of the default file
system that fails chosen operations (a sharing lock, a full disk, a flaky mount) under the unchanged store.

Product defects, all in `DesktopStateStore`:

- Interrupted keep. The keep renames the unreadable file before the save that carries the notice. When that
  save failed (a full disk) or the process died in between, the next start found no saved copy and loaded the
  defaults as a first run, or silently loaded an older recovery file; only `status` named the kept file. The
  load now lists the kept copies first. A kept copy whose data (its modification time, which the rename keeps)
  is newer than the copy that loads, or any kept copy when the defaults load, is named in the same typed notice,
  saved at once; after that save the loaded copy is newer, so nothing is named twice.
- Unknown existence. `Files.exists` is also false when existence cannot be determined, so a brief I/O or
  stale-handle error on `workspace.json` took the first-run branch and the save atomically replaced the real
  file with defaults (the gate was unchanged from `00d1e64b`). Each saved copy is now classified with
  `readAttributes`: only `NoSuchFileException` means absent; other errors are retried like reads and then fail
  the load with `PERSISTENCE_FAILED` without writing.
- Downgrade structure. Protection held only when decoding threw; a newer structure that decodes without an
  exception was read as empty and overwritten by the next save. `workspace.json` now records `format` 1; any
  other `format` is not decoded and is kept aside with the notice, and no `format` (every earlier build) still
  loads. `PRODUCT-003` states the rule, including that a change older builds would misread raises `format`.
- Cached warning. `UNREADABLE_WORKSPACE_KEPT` was computed once per owner, so a long-running owner kept warning
  after the kept file was deleted. Every `status` now lists the folder again.

Test gaps, where `5ba8efaa` was already right but no test would notice a regression: the fail-closed keep
(the read-only-folder guard also failed the later save, so carrying on after rename and copy failed passed),
the copy fallback (never run), the save of the older-copy notice by the load itself (both tests saved
explicitly), strict UTF-8 and read retries (all fixtures ASCII, no transient failure), and the Android pin (it
built its own DataStore, not the one `ProfileStorage` builds).

| Failure type | Regression | Notes |
| --- | --- | --- |
| A kept copy whose load stopped before saving was not reported on the next start | `DesktopStateStoreUnreadableWorkspaceTest`: `keptCopyIsReportedOnTheNextStartWhenTheSaveAfterKeepingFails` (temp-file creation fails as on a full disk), `keptCopyOfAnInterruptedLoadIsReportedWhenNoSavedCopyRemains`, `keptCopyOfAnInterruptedLoadIsReportedWhenAnOlderCopyLoads` | The notice survives a reload and is logged once. |
| A saved copy whose existence could not be determined was replaced with defaults | `workspaceWhoseExistenceCannotBeDeterminedIsNeitherReplacedNorKept`, `briefMetadataFailureIsRetriedAndTheWorkspaceLoads` | Bytes unchanged; only the error class is logged. |
| A newer build's workspace that decodes without an error was misread and overwritten | `workspaceOfAnotherFormatIsKeptEvenWhenItsFieldsWouldDecode`, `savedWorkspaceRecordsItsFormatAndOneWithoutAFormatStillLoads` | `format` 2 with compatible shapes is kept byte for byte; a workspace without `format` still loads. |
| A running owner kept warning about a deleted kept copy | `runningOwnerStopsWarningOnceTheKeptCopyIsDeleted` | The same owner, before and after the delete. |
| Fail-closed keep and copy fallback were unguarded | `workspaceThatCanNeitherBeRenamedNorCopiedFailsClosedWhileTheFolderStaysWritable`, `workspaceThatCannotBeRenamedIsCopiedPrivatelyBeforeTheDefaultsReplaceIt` | The copy is byte-identical, named, and requested owner-only at creation, so a umask-dependent copy fails even under umask `077`. |
| The load's own save of the older-copy notice was unguarded | `newerUnreadablePrimaryIsKeptWhileTheOlderReadableRecoveryLoads`, `newerUnreadableRecoveryIsKeptWhileTheOlderReadablePrimaryLoads` (now check the disk and a reload before any explicit save) | |
| Strict UTF-8 and read retries were unguarded | `workspaceThatIsNotValidUtf8IsKeptByteForByte`, `briefReadFailureIsRetriedInsteadOfKeepingAReadableWorkspace` | One raw `0xFF` inside a string value. |
| The Android pin did not run the production store | `AndroidConfigurationStoreTest.undecodableProductionStoreFailsReadsAndWritesAndKeepsItsBytes` (`:app:testDebugUnitTest`) | Clears the application singleton so `ProfileStorage` builds the production DataStore, then restores it. |

RED on the production sources of `5ba8efaa` with the final tests, `./gradlew --offline --continue
-Pcompose.desktop.packaging.checkJdkVendor=false :desktopApp:test --tests
com.kardinal.vpncontrol.desktop.DesktopStateStoreUnreadableWorkspaceTest`: 24 tests, 8 failures, exactly the
four product defects ("status was not a typed notice", "expected SAVED_SETTINGS_UNREADABLE_DEFAULTS_LOADED but
was CONNECTION_READY_ON_COMPUTER", "Expected ... DesktopPersistenceException ... completed successfully", the
saved subscription replaced by `[]`, "read as this build's", "does not record its format", "still warned about a
deleted copy"); the gap tests pass there. Mutants of `5ba8efaa`, run with the 12 tests of `5ba8efaa` under
another class name: carrying on after rename and copy failed, a copy with umask permissions, an older copy not
saved, lenient UTF-8 and a single read attempt together gave 14 failures (the 8 plus each gap test); a copy
without bytes gave 9; the 12 tests of `5ba8efaa` passed on both runs. GREEN on the fix: 24 of 24, and 226 tests
in 53 store-related desktop classes with no failure. Android: with `ReplaceFileCorruptionHandler` added to the
production factory the new pin fails ("expected CorruptionException but was null") while the replica pin of
`ffa03e94` passes; on the unchanged Android sources `AndroidConfigurationStoreTest` passes 14 of 14.

Its deferred GUI half, the notice hidden by the launch restore and the GUI log's raw typed statuses, is fixed
under "Desktop unreadable-workspace notice in the GUI status and the GUI log" below.

### Windows in-guest desktop test, review of the offline build (2026-11-13)

Review findings on the build commit `89a059e6` (`windows-desktop-test-start`/`-status`,
branch `guest-desktop-test`), not native failures: nothing here has reached a VM. The RED
tree is `git archive 89a059e6` with only the three updated test modules copied in. The
before-images, `red_green.sh` and one log per failure type and interpreter
(`{red,green}{314,312}-<type>.log`) are under `.runtime/review-1113/` of the build clone
`build-guest-desktop-test`. RED and GREEN counts are the same on Python 3.14 and 3.12. The
regressions are in `test_windows_desktop_test_host_job` (`DesktopJobTests`),
`test_windows_desktop_test` and `test_windows_desktop_test_guest` (`RunnerTests`).

| Failure type | Regression | Notes |
| --- | --- | --- |
| The worker request did not pin the worker's own source | `test_the_worker_request_pins_its_interpreter_its_own_source_and_every_input_it_reads`, `test_a_complete_run_publishes_runs_reads_back_and_cleans_in_order` | `windows_ordinary_process_owner.Owner` admits a request only if its file pins hold `sys.executable` and the worker's own `__file__` (`owner-interpreter-source-pins`). The scenario rows' module pins include the worker; the desktop job's worker request did not, so every native run would have ended `results`/`desktop_runner_summary_missing` before Gradle. The job now pins it, and the fake peer models that admission (worker and owner exit 1, no runner output). RED (2 tests): failures=2, `(1, 'owner-interpreter-source-pins')` and `desktop_runner_summary_missing`. GREEN: OK. Native only: the worker's admission itself. |
| Pushed archives stayed in the guest after a known failure | `test_a_fixture_without_the_scenario_python_refuses_before_any_archive_is_pushed`, `test_a_python_tree_past_the_worker_pin_bound_refuses_before_any_archive_is_pushed`, `test_a_run_refused_before_launch_still_deletes_the_pushed_archives`, `test_a_push_lost_inside_an_archive_deletes_every_archive_endpoint_by_its_identity` | The cleanup ran only after a finished task, but the four archives (0.5 to 1 GB, SYSTEM-owned, read-only to the user) were pushed before the Python tree and the pin bound were checked, and `planner_refused`, `refused_before_launch` and a lost push come after the push too. The tree is now listed and bounded before anything is pushed. Each archive endpoint's identity is kept as the publisher creates it, and after any known exit with no open program and no task launched (none, or refused before launch) the same identity-checked program deletes the archives: a verified one by volume, file index and size, one whose push or verification did not complete by volume and file index (`sizeKnown` false). An UNKNOWN exit keeps everything. RED (4 tests): failures=4, endpoints made before the listing, and no `desktop-cleanup` after a refused launch or a lost push. GREEN: OK. Native only: the C# delete by handle, including the `sizeKnown` branch. |
| The export task was never selected under configure-on-demand | `test_windows_desktop_test.ExportSelectionTests` | The init script registered `:desktopApp:vcdtExportResolution` in `projectsEvaluated`. With `org.gradle.configureondemand=true` (`gradle.properties`), Gradle 8.10.2 looks a requested task up before it fires that, so `prepare` always refused `dependency_export_gradle_failed`. The task is now registered as `:desktopApp` itself is evaluated (`gradle.afterProject`). The test runs the pinned distribution from the wrapper's own dists folder, offline in a fresh user home, against a two-project build with this checkout's `gradle.properties`, whose `:app` throws if configured. It skips without that distribution and a JDK: the coordinator's routine local pre-push runs it; the CI agent shards have neither. RED: exit 1, `Cannot locate tasks that match ':desktopApp:vcdtExportResolution' as task 'vcdtExportResolution' not found in project ':desktopApp'`. GREEN: OK, `:app` never configured. Native only: the real build's export with network. |
| A dependency the offline repository lacks read as the source's failing tests | `ResultTests.test_the_tool_outcome_and_the_test_outcome_are_apart`, `StatusTests.test_a_dependency_the_offline_repository_lacks_is_the_tools_failure_though_gradle_names_the_test_task`; characterization `ResultTests.test_the_console_says_what_kind_of_build_failure_it_was` | Captured from the pinned Gradle offline against a file repository without a test runtime jar, then without the module: both read `Execution failed for task ':desktopApp:test'. > Could not resolve all files for configuration ':desktopApp:testRuntimeClasspath'.`. `outcome()` tested the failing task before the resolution failure, so both were `completed`/`failed`. Failing tests still come first, then a resolution failure (`failed`/`gradle-dependencies`), then the failing test task. The console pattern already matched that header; the `Could not resolve all task dependencies` wording is not 8.10.2's, so the pattern is unchanged. RED (3 tests): failures=3, `('completed', None, 'failed')`. GREEN: OK. |
| An UNKNOWN exit's copy-back could stay cut for good, and two status reads wrote one partial file | `StatusTests.test_an_unknown_exit_whose_copy_back_was_cut_is_copied_back_by_a_later_status`, `StatusTests.test_one_copy_back_at_a_time_so_two_status_reads_never_write_one_file` | Status pulled an UNKNOWN exit's files once, swallowed any failure and still wrote `summary.json` create-only, which stopped every later pull; and that pull appended to the same `.partial` as a concurrent status. Its summary is now `summary-unknown.json`, written only once every file the receipt names is pulled and verified; until then `copyBack: incomplete` and the next status resumes. A per-operation lease (`.copy-back.lock`, non-blocking `flock`) covers the terminal collection's pull, the UNKNOWN copy-back and either summary; a held lease answers `copyBack: busy`, or leaves the executor's collection to retry. The executor's own collection lease cannot serve here: its journal admits `collectionLease` on terminal records only. RED (2 tests): failures=2, a summary frozen after one lost pull reply, and a second reader that appended its chunks into the first reader's partial (in other interleavings its create-only summary raised `FileExistsError`). GREEN: OK. |
| The guest lacks CI's .NET SDK, so its tests' failures read as the source's | `RunnerTests.test_the_build_gets_a_dotnet_that_does_not_exist_and_no_inherited_dotnet_root`, `StatusTests.test_tests_that_could_not_start_the_guests_absent_dotnet_are_reported_apart`; control `StatusTests.test_any_other_failure_to_start_a_program_still_fails_the_source` | 24 tests in 8 Windows-only classes start `VPN_CONTROL_TEST_DOTNET`, else `dotnet.exe`; CI installs SDK 10.0.403 (`toolchain.lock.json`) first, and two of them restore from nuget.org. Not provisioned here (a pending decision): the runner names a missing `dotnet.exe` in its work folder and drops an inherited `VPN_CONTROL_TEST_DOTNET_ROOT`, so the outcome is the same on every fixture and no fixture SDK reaches the network. Exactly that `java.io.IOException` (that program, `CreateProcess error=2`) is listed in `excludedTests`; `passed-except-excluded` needs Gradle's "There were failing tests" and every counted failure excluded. RED (3 tests): failures=2, the fixture's SDK reached the build and the outcome was `failed`; the control passes on both trees. GREEN: OK. Until the SDK is provisioned these 24 tests run only on CI. |

Not fixed, a decision: the exported dependency set is trust-on-first-use. `files_to_repository`
checks each file only against the SHA-1 Gradle named its cache folder by, and the manifest's
digests come from that same export; the repository has no `gradle/verification-metadata.xml`.
That is CI's own posture, so it adds no risk over CI, but no dependency has an independently
known digest. Closing it means committing Gradle dependency verification (sha256) and running
both the export and the guest build with `--dependency-verification strict`, which changes every
build of the repository, or committing a reviewed export manifest that `prepare` must match.

### Windows in-guest desktop test, CI's .NET SDK and an offline NuGet seed (2026-11-13)

The user's default decision on the row above: the 24 Windows-only .NET tests run in the guest,
offline, instead of being excluded. Built in `4aa1293f` on `guest-desktop-test`; nothing here has
reached a VM. The RED tree is `git archive dd3d30ab` with only the three updated test modules copied
in. `red_green.sh` and one log per failure type and interpreter are under `.runtime/followup2/` of
the build clone. RED and GREEN counts are the same on Python 3.14 and 3.12. The real-SDK
regression runs the osx-arm64 SDK 10.0.403, verified against the SHA-512 Microsoft's release
manifest lists, through `VPN_CONTROL_TEST_DOTNET`, and skips without it.

| Failure type | Regression | Notes |
| --- | --- | --- |
| CI's SDK was not staged | `InputTests.test_the_dotnet_pin_is_this_checkouts_toolchain_lock_and_global_json`, `ToolchainTests.test_a_publisher_sha512_is_checked_with_the_size_and_sha256`, `PrepareTests.test_prepare_keeps_cis_sdk_and_the_nuget_seed_as_the_fifth_and_sixth_archives`, `PrepareTests.test_an_sdk_zip_the_runner_could_not_use_is_refused_by_prepare`, `StartTests.test_cis_sdk_and_the_nuget_seed_are_staged_and_given_to_the_job_with_their_pins`, `DesktopJobTests.test_cis_sdk_and_the_nuget_seed_are_pushed_pinned_by_the_worker_and_named_in_the_runner_request` | `dotnet-sdk-10.0.403-win-x64.zip` (300745255 bytes) is used only after the lock's SHA-512 and the recorded size and sha256 match, and an SDK zip without its muxer, SDK or runtime is refused by `prepare`. RED (6 tests): failures=4, errors=3, no `DOTNET` and four archives staged. GREEN: OK. |
| No offline NuGet seed | `SeedTests` | `Microsoft.NET.ILLink.Tasks` 10.0.14 (1535193 bytes), the one package the probes restore from nuget.org (the SDK's `KnownILLinkPack` for net10.0 that `EnableAotAnalyzer` adds), is pinned by the `packageHash` and `packageSize` of its nuget.org catalog entry and zipped into a deterministic flat-folder seed. RED (2 tests): errors=2, no `nuget_seed`. GREEN: OK. |
| The build saw no SDK and could reach nuget.org | `RunnerTests.test_the_build_gets_cis_pinned_sdk_and_a_nuget_configuration_with_only_the_seed_folder`, `RunnerTests.test_the_users_own_nuget_folders_are_compared_before_and_after`, `OfflineRestoreTests.test_a_probe_restores_only_from_the_seed_folder_and_nothing_reaches_its_own_remote_source` | `VPN_CONTROL_TEST_DOTNET`, `DOTNET_ROOT`, the first-run, telemetry and logo switches, `RestoreConfigFile` naming a NuGet.Config whose only source is the seed folder, and refused loopback proxies. The real SDK restores a probe whose own config names a decoy feed: with the seed it succeeds and the decoy sees no request; with an empty seed it fails NU1101 against the seed source only. RED (3 tests): failures=1, errors=2, the RED runner read the probe's own config (NU1301 from the decoy). GREEN: OK. |
| An incomplete SDK or seed had no stage of its own | `RunnerTests.test_an_sdk_archive_without_its_pinned_layout_fails_its_own_stage`, `test_a_seed_that_is_not_the_requested_packages_fails_its_own_stage`, `test_an_sdk_that_does_not_run_as_the_source_pins_it_fails_the_dotnet_check`, `RequestTests.test_the_windows_request_is_closed_and_derived_from_its_operation` | `extract-dotnet`, `extract-nuget` and `dotnet-check` are tool failures before Gradle. RED (4 tests): errors=4, the request has no `dotnet`. GREEN: OK. |
| The exclusion hid real failures, and a missing package read as the source's | `StatusTests.test_a_test_that_could_not_start_dotnet_is_a_failure_like_any_other`, `StatusTests.test_a_package_the_offline_seed_lacks_is_the_tools_failure_not_the_sources`, `ResultTests.test_only_a_restore_error_naming_the_seed_marks_a_failure_as_the_tools`, `ResultTests.test_the_tool_outcome_and_the_test_outcome_are_apart`; controls `StatusTests.test_restore_words_that_do_not_name_the_seed_stay_the_sources_failure`, `test_any_other_failure_to_start_a_program_still_fails_the_source` | `excludedTests` and `passed-except-excluded` are gone. A NuGet resolution error (NU1101 to NU1103) naming the seed's source is `failedStage: dotnet-packages`, the tests' own outcome kept. RED (4 tests): failures=3, errors=2, `('completed', None, 'failed')`. Controls pass on both trees. GREEN: OK. |
| A commit pinning another SDK would run with this one | `SourceTests.test_a_commit_whose_dotnet_sdk_pin_is_not_the_tools_is_refused_before_anything_else` | The commit's own `toolchain.lock.json` and `global.json` must name the tool's SDK, url and SHA-512 (`desktop_test_dotnet_sdk_unpinned`). RED (1 test, 7 subtests): failures=7. GREEN: OK. |

Native only: extraction and `dotnet --version` on Windows, the seed restore with the win-x64 SDK,
the 24 tests' own outcome, and the user's NuGet migration folder comparison.

### Update rows never claim installed-package, offline (2026-11-13)

Built offline in the clone `build-update-counting` on `b809c279`; nothing here has run natively.
GAP-UPD of the 2026-11-13 coverage audit: `Job._finish` claimed installed-package only for a row
that was `not self.update`, and nothing read what an update task left installed, so every
`windows-public-update.*` run stayed `installed-package-unproven`. The twelve scenarios that name
update rows could never pass `matrix-status`: all eight of windows-installer-lifecycle, and
msi-installer, public-update, operation-progress-cancellation and traffic-continuity of
windows-native-cli. The 17 recorded native update runs (public-ready, download-cancelled and
checksum-rejected: eleven on S_T, six on S_T2) each passed, and before its task each matched
the registration and tree of S_B that its input's base reset recorded. None read what its task
left and none ran `--version`, so under the rule below all 17 stay unproven and need a rerun. The six S_T2 runs and the two installs they
name (base reset `c3da662a`, target install `c693352b`) are the fixture
`fixtures/windows_update_native/st2-update-runs.json`: the input byte for byte, the route and
the receipt with its context set to null. The originals are named there by digest and kept
under `.runtime/update-counting/native/` of the clone, beside the RED, GREEN, pin and selector
logs. RED ran in a worktree of `b809c279` holding only the new and changed test modules and the
fixture, one unittest process per failure type, on Python 3.14 and 3.12 with identical counts
(subtests included).

| Failure type | Regression | Notes |
| --- | --- | --- |
| Update rows never claimed installed-package | `test_windows_scenario_host_job.UpdateInstalledTests` (five tests), `UpdateFamilyTests.test_a_no_system_row_runs_the_case_with_its_fixture_and_no_collector`; `test_native_scenario_windows.PublicEvidenceTests.test_an_update_row_claims_the_package_its_variant_ends_with`, `TableTests.test_setup_rows_are_never_evidence_and_product_rows_name_their_package`, `UpdateTableTests.test_each_row_ends_with_the_package_its_case_leaves_and_reads_it_back`; `test_native_scenario_windows_matrix.UpdateRowTests.test_a_passed_update_run_counts_with_the_package_read_after_its_task`, `test_the_update_scenarios_pass_matrix_status_once_their_rows_are_proven`, `RecordedNativeUpdateTests.test_the_recorded_runs_count_with_what_the_fixed_job_writes_after_the_task`, `TableTests.test_the_update_rows_prove_their_scenarios_through_what_they_read_back` | The row table now names what a passed variant leaves (`update.ends`): the target for `update_cases.SUCCESS_VARIANTS` (success-off, success-reconnect, different-admin, wait-client-loss, installer-wait-client-loss), the base for every other. Every update row has the `installed` stage. After the task, the job reads the registration and the complete installed tree as an installer row reads what it installed (`_registration`, `_listed`, `_tree`). It names the result by the one declared install it exactly is (product code, version, package code, tree digest and count): the target install the input names, or the base install it started from. A passed row that read another package ends `update_installed_differs:<role or check>` and claims nothing. Otherwise it claims that package: the target after a granted install, whose `--version` the case asks after the update, or the base, unchanged, whose `--version` the driver now asks first. A known failure after the task was deleted, such as a grant whose prompt ended CANCELLED, is read back the same way and named beside the failure. A lost reply of that read leaves the outcome unknown with the fence open. `public_evidence` takes, for an update row, the package its variant ends with. RED (13 tests): `FAILED (failures=52)`. GREEN: OK. |
| The record did not bind the base the update started from | `RecordedNativeUpdateTests.test_the_recorded_runs_stay_unproven_and_their_record_names_the_base_they_started_from`, `UpdateRowTests.test_a_failed_update_run_names_the_package_it_left`, `test_an_update_run_without_its_bound_proof_never_counts` | The base, S_B of `32d32706`, is a package of another source, so it cannot be an artifact of the record (`_verify_artifacts` needs the record's source). `_matrix_row` binds it through the base install's own collected journal on the same clone. That journal must be a passed `windows-msi-base-install` or `-reset` whose admitted `basePackage` is the package its receipt recorded, at the input's `baseVersion`, and its recorded install must be exactly what the update found before its task. The target's install is bound the same way. Each update row's evidence entry names `baseInstall`, `basePackage`, `targetInstall` and `installedPackage`, a failed row's too. An update run counts only when the package read after its task is one of those installs, its variant's own, claimed exactly. Anything else stays `installed-package-unproven`, and so does every receipt the job wrote before this. On `b809c279` an unbound target claim passed and no entry named a base. RED (3 tests): `FAILED (failures=11)`. GREEN: OK. |
| The update route asked the base for no `--version` under the ordinary token | `test_windows_ordinary_task.DedicatedDriverControls.test_an_update_asks_the_installed_base_for_its_version_before_any_hold_or_case`, `test_an_update_whose_launcher_reports_another_version_never_arms_or_runs_its_case` | `run_update` now calls `installed_version`, the lifecycle route's `--help` and `--version` of the installed launcher, before any hold or case. The launcher here is the base, the request's `productVersion`. A launcher that reports another version ends the row 1 before the update. RED (2 tests): `FAILED (failures=13)`. GREEN: OK. |

Control: `UpdateInstalledTests.test_a_task_that_never_finished_or_never_ran_is_never_read_back`
passes before and after. A parked owner, or a job stopped at publish, is never read back.

No new collector was needed. The reads after the task are the publisher actions the installer
rows already use (`msi-registration`, `list-tree`, `read-directories`, `read-pins`), natively
proven after `msiexec` installs. Pins renewed to a fixpoint: the planner's
`DEDICATED_DRIVER_SHA`, the owner's held-driver literal, the selector's reviewed driver versions
(appended), the `readiness_vm_dispatch.json` `sourcePins` of `windows_ordinary_task`,
`windows_scenario_host_job` and `native_scenario_windows`, and the selector's entry for that
manifest. No file of `readiness_windows._source_pins()` changed.

Native only:

- The four reads after an update task.
- The base's `--version` on the update route.
- That the registration after the product's own upgrade is exactly one per-user row of the
  target.
- That the tree after that upgrade is the one a clean `msiexec` install of the target recorded
  (the case already requires the same membership and bytes).
- Every grant stage.

The next update discovery run must show, after `system-run`, the programs `after-registration`,
`after-installed-tree`, `after-installed-directories-1` and `after-installed-read-pins-1` before
`evidence-zip-1`. In its evidence, the children `help` and `version` must come before
`update-public-serve`, with the base version in the version child's stdout. In its receipt,
`update.baseInstall` and `targetInstall` must equal its input's, and `installedAfter` must be
the base install's recorded facts (role `base`) or, after a grant, the target install's (role
`target`), with `windows` claiming that package.

### Windows scoped-TUN grant, offline build (2026-11-13)

Built offline in the scratch clone `builders/build-tun-grant` on `1d9d239b`; nothing here
has run natively. The unfixed sources are the clone's `.runtime/tun-grant-before/`,
byte-identical to `1d9d239b`. RED ran in an archive of `1d9d239b`
(`.runtime/tun-grant-red`, removed after use) holding only the new and changed test
modules, one unittest process per failure type, on Python 3.14 and 3.12 with identical
counts (subtests included). The publisher type also ran in a copy of the fixed tree whose
only change is the `1d9d239b` publisher template (`.runtime/tun-grant-red-template`,
removed after use). The logs are the build clone's
`.runtime/tun-grant-logs/{red,red-template,green}-{314,312}-<type>.log`, copied to
`.runtime/windows-parity-20261107/evidence/tun-grant/test-logs/` of the recovery checkout.
The cancelled-grant driver regressions no longer patch the driver's variants, since the
grant is the driver's own now, so the "latent" notes of the grant rows in the scoped-TUN
family above no longer hold.

| Failure type | Regression | Notes |
| --- | --- | --- |
| A restart grant had no admitted row, so no scenario could name an approved TUN | `test_native_scenario_windows.ScopedTunTableTests`: `test_the_restart_rows_are_admitted_and_each_find_best_row_names_what_it_lacks`, `test_the_grant_collector_modules_are_the_contract_roles`, `test_the_rows_are_the_stages_variants_on_the_proxy_action`, `test_the_tun_files_and_the_collector_pin_are_in_the_bundle`, `ScopedTunAdmissionTests.test_every_refused_row_is_refused_before_any_journal`; `test_native_scenario_windows_matrix.TableTests`: `test_the_table_names_every_windows_scenario_and_only_built_rows`, `test_the_document_tun_and_responsive_rows_prove_only_what_their_evidence_holds`, `test_the_update_rows_prove_their_scenarios_through_what_they_read_back`; `test_native_scenario_bundle.NativeScenarioBundleTest.test_inventory_outside_scripts_moves_every_top_level_name` | Both grant rows were refused `windows_scenario_tun_grant_unproven`, and `scoped-uac-tun-traffic`, `exact-child-stop` and `scoped-elevation` mapped to `()`. `restart-grant` now carries the direct sampler, the TUN collector (`windows_tun_native_observer`, the contract's `COLLECTORS["tun"]`), the receipts module and the update rows' collector chain, and names its one collector stage, `tun`; the driver bundle holds the observer (62 files on `1d9d239b`, 65 on the integration base). The matrix maps `scoped-uac-tun-traffic` to it, `exact-child-stop` to it beside `windows-proxy-lifecycle.sibling-off`, and `scoped-elevation` to it beside `windows-public-update.success-off`, which counts with the target its job reads back after the task (the update-row counting of the section above). `find-best-grant` and `find-best-deny` keep `windows_scenario_tun_find_best_unproven`, which now says what they lack. RED (9 tests): failures=8, errors=3: `restart-grant` refused `windows_scenario_tun_grant_unproven`, the three scenarios mapped to `()`, a bundle of 61 files, no collector roles. GREEN: OK. |
| A grant could be admitted with no reviewed broker profile, and its prompt would expire into a failed run | `test_native_scenario_windows.ScopedTunAdmissionTests.test_the_grant_is_admitted_only_with_the_deployments_reviewed_broker_profile` | Without a profile `windows-uac-decision` refuses `uac_profile_unreviewed` (native, 2026-11-09, above). A grant whose prompt expired ends `CANCELLED`, exit 1, which the matrix records as failed, and a failed record blocks every later equivalence link of its requirement and source. Admission now refuses `windows_scenario_uac_profile_unreviewed` before any journal unless `windows_uac_decision._load_profile` admits the deployment's private `vpn-broker` profile. A deny row needs none: its run is the one `windows-uac-review` captures the frame from. RED (1 test): failures=1, refused `windows_scenario_tun_grant_unproven` instead. GREEN: OK. Native only: that a profile reviewed on a denial's prompt reads the approval's prompt on the same clone. |
| A passed grant needed no decision terminal | `test_native_scenario_windows.TunGrantDecisionTests`; `ScopedTunTableTests.test_each_prompt_is_the_decision_tables_and_a_denial_joins_its_terminal` | Collect joined the decision's input terminal for deny rows only. A grant's receipt proves the approved broker, not who typed the credential. A grant row now asks exactly as a deny row does (`uac-pending:vpn-broker:approve`), and collect passes it only with that decision's own input terminal (`approve-acknowledged-prompt-closed`); a failed grant needs no join. RED (4 tests): failures=9, errors=5: no join for a grant (`a grant joins its approval too`), a pending approval read as `job_not_discovered` since the row was refused, and the driver had no grant variant. GREEN: OK. |
| The dedicated driver had no close hold and no record handoff for a grant | `test_windows_tun_grant.DriverGrantTests`; `test_windows_uac_decision.CancelledGrantDriverTests`: `test_a_tun_grant_without_its_collectors_close_hold_starts_nothing`, `test_a_known_tun_end_that_is_not_the_variants_own_closes_by_its_census_and_exits_one`, `test_a_grant_runs_only_the_reviewed_sampler_beside_the_driver`, `PacketTests.test_table_values_are_what_the_case_modules_publish`; `test_windows_tun_stages.GeneratedInputTests`: `test_only_a_grant_names_its_collectors_close_hold`, `test_a_tun_harness_names_the_stages_and_the_route_inputs_only`, `test_the_grant_sampler_expects_the_rows_own_upstream_body` | The driver refused `restart-grant` itself, and nothing could give `finish` its ready record or the off stage its off record. A grant's harness alone now names `SYSTEM_COLLECTOR_CLOSE_HOLD` (scope `tun`, stage `off`). Before any effect the driver binds it to its pinned hold protocol, contract, SYSTEM worker and `TUN_COLLECTOR_SHA`, and to the receipts module beside itself; it arms the caller hold before the request. When the stages ask for the ready record, the handoff publishes one `update-native-observation-needed` event (stage `tun`) and polls the machine-written `ProgramData\tun-evidence-<operation>\ready.json`, and after the product's own off it polls `off.json`. The driver then hands its result to the hold and requires the release. A grant that ends without its TUN retires the unused hold and exits 1; once its collector was asked, any failure parks with the hold kept. RED (15 tests): failures=2, errors=25: the harness takes no hold and writes a grant's harness without one, the driver has no `TUN_COLLECTOR_SHA`, and its variants hold the denial alone. GREEN: OK. |
| `finish` took the grant's ready record before its broker could exist | `test_windows_tun_stages.FinishTests.test_a_grant_asks_its_collector_for_the_ready_record_only_once_its_tun_came_up` | `finish(native_record=...)` required the record as an argument, before it read the operation's terminal. The collector finds the broker and its runtime only once the approval started them, so no caller had a record to give. `finish` now takes `handoff` and calls it only after the product ended the operation `OK`. RED (1 test): errors=3, `finish()` takes no `handoff`. GREEN: OK. |
| A grant's machine record joined a source the worker request never carries | `test_windows_tun_stages.NativeRecordSourceTests` | `read_native_record` compared the record's `sourceSha` with `owner.request['sourceSha']`. The ordinary worker request (the planner's common fields) has none, so every grant would have raised `KeyError` right after its collector published, and parked. The driver keeps the lifecycle inputs' `sourceSha` on the lease, and the stages join that; a record of another source is refused `scoped-tun-protected-native-operation-join`. Latent while grants were refused. RED (2 tests): errors=2, `KeyError: 'sourceSha'`. GREEN: OK. |
| No stage of the host job discovered the approved broker and its runtime | `test_windows_tun_grant`: `TunActorTests`, `VpnBrokerTests`, `TunGrantFamilyTests` (`test_the_grant_serves_its_one_collector_inside_the_run_and_releases_the_hold`, `test_the_real_observer_and_stages_take_what_this_job_builds`, `test_a_census_the_grant_cannot_take_leaves_the_owner_unknown_with_no_collector`, `test_a_need_naming_another_operation_or_no_serve_starts_no_collector`, `test_without_its_broker_or_with_another_runtime_the_grant_ends_before_its_task`, `test_the_deny_row_keeps_no_collector_hold_or_folder`) | The job served native needs for update rows only, built no TUN collector request and required one publication of every collector. Between two polls of the SYSTEM run it now serves the grant's need. `tun_actors` takes from the SYSTEM census exactly one serve (the worker's child the need names) and its controller (the one CLI process it relaunched into, or itself). It also takes exactly one broker of the image the installed `native-helpers.json` declares (`vpn_broker`), elevated as the approving administrator in the ordinary session, born after the controller, whose arguments name it, the ordinary SID and the runtime digest. Last, exactly one `sing-box.exe` that broker started from a private `ProgramData\vpn-control-vpn-<uuid>` stage, with the installed runtime's bytes, elevated the same. Each refusal names itself (`collector_tun_*`) and ends the job UNKNOWN with no collector; parents are recorded, never assumed. The contract and the observer's own `validate` check the request before it is published, the census is kept at `collectors/tun/census.json`, the TUN collector publishes two records, and the receipt keeps `tun.collectors` and `tun.broker`. A missing broker or another runtime authority ends the row at publish, before any task. RED (11 tests): failures=12, errors=36: no `tun_actors` or `vpn_broker`; in the host-job tests' fake world the old job ran the grant to its evidence with no collector served, passed a need naming another operation or no serve, and published with no broker or another runtime authority. GREEN: OK. |
| The publisher's census refused the broker and saw none of its children | `TunGrantFamilyTests.test_a_publisher_without_the_tun_observation_leaves_the_owner_unknown`, `test_the_grant_serves_its_one_collector_inside_the_run_and_releases_the_hold`; `WindowsCensusTests` (Windows only, not run) | The census took one image matching `vpn-control(-cli\|-install-helper)?.exe`, so it refused `vpn-control-vpn-broker.exe` (`PUB_CENSUS_IMAGE`) and never named a process of another image, such as the broker's staged runtime and its console. The observation read every child event, which a TUN row polling through a whole prompt may push past its 256-file bound (`PUB_OBSERVE_COUNT`), and no need; the product pin refused the workspace's `runtime-config.json` (`PUB_PRODUCT_PIN_PATH`). The census now takes a list of images, the broker with every process it started (`PUB_CENSUS_CHILDREN` for any other image), 16 rows in all. A TUN observation reads the need events in place of the child events, and the pin admits that one config. The fake peer follows the rendered template's own text. RED on the archive (3 tests, one skipped): failures=2, no collector stage at all. RED in the fixed tree with only the `1d9d239b` template (same tests): failures=2, the grant ends 3 with `collector_stage_failed:tun:publisher_refused:collector-observe-tun:PUB_CENSUS_IMAGE`, and the template carries no broker image. GREEN: OK (skipped=1). Native only: all of it; the C# census has not been compiled. |

Rebased onto the integration base `9a8db1e5` (`529cc610`, ten integrated sets and the
update-row counting of the section above) in `builders/tun-base`. The conflicts were digest
pins, both sides' entries in the selector's reviewed-version lists, the driver loader's
reason, and the bundle, scenario and unmapped lists and two sentences of the evidence doc
that the no-tray, SSH relay and update-row changes had moved; the pins were re-derived to a
fixpoint and no stale digest is left.
There the driver bundle holds 65 files, every `windows-native-cli` scenario is mapped, and
the matrix test `test_no_update_row_can_prove_a_scenario_today` is the update counting's
`test_the_update_rows_prove_their_scenarios_through_what_they_read_back`. RED re-ran in an
archive of `9a8db1e5` holding only the eight rebased test modules, and the publisher type
in the rebased tree with only the `9a8db1e5` template (the `1d9d239b` bytes): every type
gave the counts above on Python 3.14 and 3.12, the bundle now `65 != 64`. GREEN on the
rebased commit: OK for every type on both. The logs are under
`.runtime/tun-base/logs/redgreen/` of that clone, copied to
`.runtime/windows-parity-20261107/evidence/tun-grant/rebased/` of the recovery checkout.

### Windows scoped-TUN grant, review of `e65f8814`, offline (2026-11-13)

An independent review of the rebased grant commit `e65f8814` found five failure types its
regressions did not cover, and three rows of the section above whose RED never reached the
defect they name. `bcfa0322` closes them on top of `e65f8814` in `builders/tun-base`;
nothing here has run natively. RED for each new type ran in an archive of `e65f8814`
holding the final test modules (`.runtime/tun-base/red-e65f8814`). The section above's
types re-ran in the archive of `9a8db1e5` holding the final test modules
(`.runtime/tun-base/red-9a8db1e5`). Three more REDs ran in an archive of `bcfa0322` with one
unfixed rule put back at a time (`.runtime/tun-base/mixed-bcfa0322`, written by
`mixed_variants.py`). Each type ran in one unittest process, on Python 3.14 and 3.12, with
identical counts (subtests included); GREEN on `bcfa0322` was OK for every type on both.
The logs are under `.runtime/tun-base/logs/review/redgreen/` of that clone, copied to
`.runtime/windows-parity-20261107/evidence/tun-grant/review/` of the recovery checkout.
The new regressions run in the selector's pre-push agent tier and in Fast Checks; the two
Windows tests of the last row run in the Windows readiness native step.

| Failure type | Regression | Notes |
| --- | --- | --- |
| A grant whose prompt the decision never answered was collected as the product's failure | `test_native_scenario_windows.TunGrantDecisionTests.test_a_grant_cancelled_by_its_prompt_fails_the_product_only_after_its_typed_approval`; `test_windows_tun_grant.TunGrantFamilyTests`: `test_a_failed_grant_receipt_names_the_known_end_its_owner_closed_with`, `test_the_grant_serves_its_one_collector_inside_the_run_and_releases_the_hold`; controls `TunGrantDecisionTests.test_a_failed_grant_needs_no_join`, `test_a_grant_that_failed_by_another_known_end_needs_no_join` | A final refusal of `windows-uac-decision` (a black display, a prompt later than its 30 s gate) types nothing, the prompt expires, and the product answers the restart `CANCELLED` with A kept. The stages close that as the known end `scoped-tun-grant-cancelled-known`, the driver retires the unused hold and exits 1, and collect, which read the decision only for a passed grant, settled the run `failed`: a failure of the product, which under TEST-007 blocks its requirement on that package. The receipt now names the owner's own known end, `tun.knownEnd`: the `knownFailure` of the driver's one `dedicated-proxy-lifecycle-known-closed` event in the evidence copy (`cancelled`, another code, none, or `unread`). Collect settles a grant that failed by `cancelled` only with the decision's terminal of a typed approval and a closed prompt (`approve-acknowledged-prompt-closed`); without it the run stays unsettled, as a deny row's pass does. Any other failure still needs no join. RED (3 tests): failures=12, errors=1: the cancelled grant was collected `failed` with no decision read, and no receipt named a known end. The controls pass on the unfixed source too. GREEN: OK. |
| The grant's off record took an exit that came before the product's own off | `test_windows_tun_stages.OffTests`: `test_the_off_is_asked_only_while_the_products_own_tun_runtime_runs`, `test_an_original_that_ended_before_the_off_was_asked_for_is_no_exact_off`, `test_an_exact_off_is_proven_by_both_exits_after_the_request` | The SYSTEM collector publishes the off record once both original handles signal, whatever ended them. `finish_off` checked only that they signaled and their creation times, and `begin_off` read nothing before the off, so a runtime that crashed after the last sample counted as the product's exact off. `begin_off` now requires the product's status to show its runtime running in VPN mode and takes the guest clock (`GetSystemTimePreciseAsFileTime`) just before the off. `finish_off` requires both originals' `exitFileTime` (the observer's `GetProcessTimes`) to be after it. RED (3 tests): failures=6: the off went out over a runtime that had ended, and exits before the off, or at the same instant, were accepted. GREEN: OK. Native only: both clocks on the fixture; a backward step of the guest clock between them fails closed and parks. |
| `exact-child-stop` counted a grant that has no sibling to spare | `test_native_scenario_windows_matrix.ExactChildStopTests.test_the_grant_and_sibling_off_pairs_never_pass_the_exact_child_stop`; `TableTests`: `test_the_table_names_every_windows_scenario_and_only_built_rows`, `test_the_document_tun_and_responsive_rows_prove_only_what_their_evidence_holds`; `test_windows_tun_stages.OffTests.test_the_exact_off_claims_no_sibling_it_never_had` | The matrix mapped `exact-child-stop` to `sibling-off` and the restart grant. `sibling-off` shows only that the unelevated proxy off spares a live sibling. No unrelated runtime runs beside the grant, and its closing census requires only that the runtimes left are a subset of the baseline, so an elevated broker that stopped every `sing-box.exe` by image would pass it as well; the off event's `noBroadProcessStop: True` was a constant. The scenario maps to `()` again until a grant variant keeps an owned sibling runtime alive through the product's off (T8), and the event says `siblingSurvivalObserved: false`. RED (4 tests): failures=4: passed direct and MCP pairs of the two rows passed the scenario, the table mapped it, and the event claimed no broad stop. GREEN: OK. |
| The direct sampler could reach its target through the guest's default route once the TUN was gone | `test_windows_tun_stages.DirectSamplerTests`: `test_with_the_tun_address_gone_the_real_socket_sends_nothing`, `test_every_sample_is_bound_to_the_generated_tun_address`, `test_each_sample_is_plain_http_to_the_benchmark_address_with_no_socks_step` | The only gate before the sampler's plain HTTP to `198.18.0.1:80` was the ready record, read once before it. Nothing tied a connection to the TUN, so a TUN gone after that record (a crashed runtime, a broker that ended its job) would send each sample out of the guest's default route, which on an unrestricted clone is the VM host's network. Each connection is now bound to the TUN's own address, `172.19.250.1` (`DesktopProxyConfigFactory`), before it connects. The first test runs the real sampler on real sockets: its own loopback listener as the target and an unassigned TEST-NET-1 address as the source, so nothing leaves the host. RED (3 tests): failures=3: unbound, both samples reached the listener with no TUN address to leave from (`0 != 2`), and no connection named a source. GREEN: OK; the bind fails and nothing is sent. Native only: Windows' strong host send on the fixture, under which a packet from `172.19.250.1` leaves only through the interface holding it, and that the samples still pass through the TUN with the bind. |
| No CI job compiled the publisher's observer type | `test_affected_agent_tests.WindowsNativeCausalEnrollmentTests`: `test_every_windows_test_of_the_publishers_observer_type_runs_in_windows_ci`, `test_readiness_native_step_runs_explicit_unaffected_controls` | Windows CI runs agent tests only through the explicit include lists of its native steps. None named `test_windows_tun_grant.WindowsCensusTests` or `test_windows_update_grant_collectors.WindowsReaderTests.test_the_publisher_backup_open_and_census`, the only tests that compile and run the template's `Add-ObserverType`: the census that the TUN grant and every update row load, and the update rows' backup reader. The Windows readiness native step of `.github/workflows/windows-desktop.yml` now runs both. The regression finds every test of those modules that loads the type through `observer_function` and requires the step to name it. RED (2 tests, the `e65f8814` workflow): failures=2. GREEN: OK. Neither Windows test has run yet: their first run is the next Windows Desktop Package run of a pushed SHA, and the census test's RED on the `9a8db1e5` template also needs a Windows host. |

Corrections to the section above. The driver row's RED never reached the unfixed driver:
its `DriverGrantTests` errored in `setUp` on the driver's `time` module, and the shared
peers on `TUN_COLLECTOR_SHA`, both new in the fix. The tests now take the clock and the
collector digest from what both sources have: the driver's `time` attribute, created where
it is missing, and `collector_contract.COLLECTORS["tun"]`. On `9a8db1e5` that type (15
tests) now gives failures=13, errors=25, and the causes are the unfixed driver's own:
`proxy-has-no-system-collector` for each grant that carries its hold (21 times),
`dedicated-finite-proxy-variants-only` for one without, no `tun_record` and no
`TUN_GRANT_VARIANTS` (one test each), and a harness that takes no hold (12). The
approve-join and profile-gate REDs above failed on the grant's admission refusal, not on
their own defects. In the archive of `bcfa0322` with only the `9a8db1e5` rule that a deny
row alone joins its decision, the approve-join type (4 tests) gives failures=7, errors=1: a
passed grant settled with no approval terminal in each of the seven decision cases. With
only the profile gate removed, the profile-gate test fails with `ValueError not raised`: a
grant admitted with no profile. The publisher type in the same archive with only the
`9a8db1e5` template fails as before, failures=2 (skipped=1), ending
`collector_stage_failed:tun:publisher_refused:collector-observe-tun:PUB_CENSUS_IMAGE`.
Every other type of the section above gave its recorded counts again with the final test
modules. Two notes above no longer hold: a grant whose prompt expired is not collected as a
failed run (the first row of this section), and `exact-child-stop` is not mapped to the
grant (the third).

Deferred, with what each needs:

- A product failure after the grant's TUN came up (its traffic, its off, its census) parks
  the owner. The SYSTEM collector keeps waiting on the live broker and runtime handles, and
  the job's synchronous collector program ends UNKNOWN at its 1800 s budget
  (`guest_program_deadline:collector-tun`), with no evidence copy. UNKNOWN blocks the
  requirement like a failed run, so nothing passes, but the run is not classed as the
  product's failure. A known end needs a change to the SYSTEM collector chain that the
  update rows share, whose park rule was reviewed: `caller_hold.driver_completed` accepts
  only result 0, and `system_collector_worker` waits only for both handles to signal. That
  is the coordinator's decision. What the product's own off does after each such failure,
  and how long it takes, needs native runs.
- The publisher's PowerShell observation (`Get-ProcessCensus`, `Get-CollectorObservation`
  with `tunNeed`, `Assert-ProductPin`) is no longer covered only by the fake peer that
  follows the template's text. The follow-up commit adds
  `test_windows_tun_grant.WindowsCollectorObservationTests`, which runs those template
  functions, as the template carries them, in Windows PowerShell. It uses a temporary
  operation root holding the task's two events, one need event and a child-intent event the
  observation must skip, plus a copy of `cmd.exe` named
  `<localAppData>\vpn-control\vpn-control-vpn-broker.exe` that starts `ping.exe`. The test
  requires: the need event and no child event; the broker together with its live child in
  the census; the workspace's `runtime-config.json` admitted as a product pin; and refusals
  for any other config path (`PUB_PRODUCT_PIN_PATH`) and for children of another image
  (`PUB_CENSUS_CHILDREN`). Every mutant the review ran (M1 to M4) changes one of those
  results. The readiness native step runs the test, and the enrollment regression above now
  names it. Its RED on the unfixed workflow (2 tests, both Pythons): failures=2, with the new
  test run by no step. Offline GREEN: OK. Still native: the test has never run (this Mac has
  no PowerShell). Its first run is the readiness step of the next Windows Desktop Package
  run of a pushed SHA. A Windows host also has to supply its own RED, on the `9a8db1e5`
  template and on each of M1 to M4, and its GREEN on HEAD. The product pin's `New-ReadPin`
  needs the rendered task natives, so this test only checks that the path is admitted.

### Update variants install-cancelled, participating-copy-lock, success-reconnect and its explicit-off twin, offline (2026-11-13)

Built offline in the clone `build-update-variants` on `9a8db1e5`; nothing here has run natively.
At `9a8db1e5` the three rows were refused before any journal
(`windows_scenario_update_cancel_actors_unobserved`, `_copy_lock_fixture_unavailable`,
`_reconnect_fixture_unavailable`). Building them exposed the failure types below. The unfixed
case module is preserved byte for byte as
`fixtures/windows_public_update_defects/update-cases.variants-before.source`. RED ran in a worktree
of `9a8db1e5` (`.runtime/update-variants/red-base` of the clone) holding only the new and changed
test modules and that fixture. Each failure type ran in its own unittest process, on Python 3.14
and 3.12 with identical counts. The logs are `.runtime/update-variants/logs/{red,green}{314,312}-<type>.log`.
Three reverted-fix mutants of the current sources (`.runtime/update-variants/mutants.py`, logs
`mutant{314,312}-<name>.log`) give the RED that the unfixed source cannot give. Either that source
fails earlier on another type, or the defect was found in review of this change.

| Failure type | Regression | Notes |
| --- | --- | --- |
| A cancelled install was accepted with no observed installer actor | `test_windows_public_update_defects.UpdateVariantPairs.test_a_cancelled_install_passes_only_with_its_watched_coordinator_and_worker`, `UpdateVariantWorldTests.test_a_cancelled_install_names_its_watched_actors_and_waits_bounded`, `test_a_cancellation_the_product_never_ends_parks_with_its_reply_kept`, `test_the_watch_record_must_bind_the_job_its_tokens_and_both_exits`; `test_windows_update_grant_collectors.CancelWatchTests` (six tests); `test_windows_scenario_host_job.UpdateVariantJobTests.test_a_cancelled_install_is_watched_from_before_install_and_terminal_actors_names_the_watched_pair`, `test_a_watch_record_that_proves_less_leaves_the_owner_waiting_unknown` | The cancelled job's coordinator and worker live only from the approval to the product's own `CANCELLED`, and the product keeps no record of the coordinator. The before-install collector now publishes, then stays as a read-only SYSTEM watch of the installed helper image (`native_collector.watch_cancelled_installer`): each process is described once through its own handle; the handle of one naming the controller, or elevated, is kept, and its exit read from it. It publishes `cancel-actors` beside `before-install`. The job takes that record whole and only when it binds one job, the coordinator elevated as the approving administrator, the worker unelevated and born after it, both on the admitted helper, live and then gone, the watch armed first and no elevated helper left (`cancelled_install_actors`). Then `terminal-actors` asks for exactly those two. The case waits for `CANCELLED` at most 420 seconds and parks with the reply kept otherwise. `CancelWatchTests.test_any_other_before_install_publishes_once_and_never_watches` is a control and passes on both. RED: (12 tests) `FAILED (failures=18, errors=4)`: the job ends `collector_stage_unserved:before-install`, the unfixed case passes every watch record that proves less, and the collector has no watch (`KeyError: 'timedOut'`). GREEN: OK. |
| The owner's own `cancel-actors` need would have ended the row UNKNOWN (found in review) | `UpdateVariantJobTests.test_a_cancelled_install_is_watched_from_before_install_and_terminal_actors_names_the_watched_pair` | The case reads the watch's record through `native_evidence`, which writes an `update-native-observation-needed` event for `cancel-actors`. The system-run status lists every such event, and the job served only the row's collector stages, so the first status after the watch would have ended the row `collector_stage_unserved:cancel-actors`, UNKNOWN. The job now records `cancel-actors` as collected by the before-install request once that record has passed its checks, and the receipt names it beside `before-install`. The fake guest now asks for `cancel-actors` after its watch, as the case does. Found in review of this change before any native run, so the RED is the `cancel-need-unserved` mutant, the fix reverted in the current job: `(3, 'collector_stage_unserved:cancel-actors', 'unknown')`. RED: (1 test, mutant) `FAILED (failures=1)`. GREEN: OK. |
| success-reconnect had no connection fixture | `UpdateVariantJobTests.test_the_connected_row_publishes_the_profile_upstream_and_sampler_input_its_case_connects_through`, `test_a_disconnected_row_names_no_connection`; `UpdateVariantWorldTests.test_a_location_without_its_upstream_carries_no_traffic`; `test_windows_uac_decision.CancelledGrantUpdateTests.test_a_cancelled_connected_grant_closes_its_sampler_and_turns_off_before_it_quits` | The job passed `initialIntent` off with no profile and no traffic inputs. It now writes the loopback profile and the sampler input, and ships the in-guest SOCKS upstream (`socks_http_fixture.py`, port 41082) and the traffic worker, which the dedicated driver holds to their reviewed bytes (`upstreamFixture`, a closed input field). The case starts the upstream before any runtime names it, waits at most 30 seconds for its ready file and stops it after the returned cleanup. RED: (4 tests) `FAILED (failures=3, errors=1)`: `KeyError: 'upstreamFixture'`, `collector_stage_unserved:before-install`, and the unfixed case refuses the input (`finite-update-input-schema`). GREEN: OK. |
| The connection profile was a link the product's parser refuses | `UpdateVariantPairs.test_the_connected_case_adds_its_location_from_a_link_the_product_parser_takes` | The case demanded `socks5://127.0.0.1:<port>`, which `ProxyLinkParser` does not dispatch: the owner answers `INVALID_ARGUMENT` at `locations add`, as the proxy rows met natively. The profile is now `socks://127.0.0.1:41082#Update%20fixture`, whose port must be the upstream's. RED: (1 test) `FAILED (failures=1)`. GREEN: OK. |
| The returned owner of a connected update was read once | `UpdateVariantWorldTests.test_a_reconnected_update_restores_the_runtime_itself_after_the_owner_first_answers`, `test_a_returned_owner_that_stays_off_fails_within_its_bound` | DESKTOP-004 restores the intent at the returned owner's own start, which can follow its first answer. The case read one status and failed a reconnect still on its way. `await_reconnect` now reads it for at most 180 seconds after it first answers. It requires the same location in proxy-only mode and the whole outage within 900 seconds of the handoff, and records both times and both runtimes. On the unfixed module these tests stop earlier, at the profile, so the RED is the `one-returned-read` mutant. RED: (2 tests) `FAILED (failures=2)` on the unfixed module, at the profile. Mutant (2 tests): `FAILED (failures=2)`, the case ends `off-or-reconnect-intent-preserved` on an owner whose runtime was still on its way. GREEN: OK. |
| A participating copy had no fault inputs or `fault-ready` actor | `UpdateVariantJobTests.test_the_copy_lock_row_names_the_copy_it_started_at_fault_ready_and_ends_with_its_base`, `test_fault_ready_takes_only_the_copy_the_case_started`; `UpdateVariantWorldTests.test_the_fault_ready_record_must_name_the_copy_the_case_started`; `CancelledGrantUpdateTests.test_a_cancelled_copy_lock_grant_also_closes_its_blocking_copy` | The job passed no fault inputs, so the case refused its blocking copy, and no stage served `fault-ready`. The job now names a second workspace. `fault-ready` comes between `before-install` and `authorization` and names the copy the case started there: its pid, birth, unelevated ordinary token and the installed CLI's digest, from the SYSTEM census. `returned-cleanup` checks the case's recovery owner against the base, the package this row ends with, not the target. RED: (4 tests) `FAILED (failures=8)`: `collector_stage_unserved:before-install`, and the unfixed case ends `participating-copy-gate-native-busy` without checking the copy. GREEN: OK. |
| A participating copy was expected to end `BUSY` | `UpdateVariantPairs.test_a_participating_copy_ends_with_the_coordinators_documented_failure`; `UpdateVariantWorldTests.test_the_copy_lock_terminal_needs_its_diagnostic_and_the_copy_still_running` | The coordinator never stops a participating copy. Its inventory stage (`TryNoAdmittedInstallationCopies`, Restart Manager) never admits the copy, so the coordinator waits out its exit deadline. It then publishes `FAILED` `RUNTIME_FAILED` beside the protected `preinstall-diagnostic.json` `{"version":1,"stage":"INVENTORY","kind":"OTHER"}` (`windows-install-helper-sessions.cs`, `windows-install-helper-roles.cs`). The case demanded code `BUSY`, which no Windows coordinator publishes. It now requires that terminal, that diagnostic and the copy still running, and then closes the copy itself. RED: (2 tests) `FAILED (failures=2)`: `participating-copy-gate-native-busy`. GREEN: OK. |
| reconnect-off-preserved took its off half from a workspace with no location | `test_native_scenario_windows_matrix.TableTests.test_reconnect_off_preserved_is_proven_only_by_owners_that_had_a_location_to_reconnect_to`; `UpdateVariantWorldTests.test_an_explicit_off_survives_the_update_beside_a_location_it_could_reconnect_to`, `test_only_the_connected_explicit_off_catches_a_returned_owner_that_lost_its_off`; `UpdateVariantJobTests.test_the_explicit_off_twin_is_connected_the_same_way_with_its_intent_off`; `CancelledGrantUpdateTests.test_a_cancelled_explicit_off_grant_quits_its_off_owner_and_stops_its_upstream` | PRODUCT-005: an update keeps the prior on or off intent. `success-off` starts from a fresh workspace with no location, so no returned owner of it could run, whatever intent it restored: `test_only_the_connected_explicit_off_catches_a_returned_owner_that_lost_its_off` shows it passing a product that restores on. The new row `success-explicit-off` connects like `success-reconnect`, with traffic through its location, then turns off with the public `off` (DESKTOP-004: explicit off clears the intent). Its returned owner must stay off for the same 180 seconds, with that location still selected in proxy-only mode. `reconnect-off-preserved` now names it instead of `success-off`. RED: (5 tests) `FAILED (failures=5, errors=1)`: the matrix names `success-off`, and the unfixed case has no such row (`finite-update-input-schema`). The `one-off-read` mutant, which reads the returned owner once (2 tests): `FAILED (failures=2)`. It passes a late reconnect, and its watch lasts 1 of 180 seconds. GREEN: OK. |
| The rows stayed refused | `test_native_scenario_windows.UpdateTableTests.test_only_rows_with_a_producer_for_their_evidence_are_admitted`, `test_the_rows_agree_with_the_dedicated_driver_and_the_decision_table`, `test_only_the_connected_rows_carry_their_upstream_and_only_the_cancelled_install_watches`, `UpdateAdmissionTests.test_the_cancel_watch_copy_lock_and_connected_rows_are_admitted_before_any_journal`; `test_native_scenario_windows_matrix.TableTests.test_the_update_rows_prove_their_scenarios_through_what_they_read_back`, `test_the_document_tun_and_responsive_rows_prove_only_what_their_evidence_holds`; `test_native_scenario_execution.NativeScenarioExecutionTest.test_windows_names_are_closed` | `install-cancelled`, `participating-copy-lock`, `success-reconnect` and `success-explicit-off` are admitted, and the decision table, the dedicated driver, the execution and SSH allowlists name the new row. Their scenarios keep their matrix rows. Six of them now have no refused row: msi-uac-grant-denial, operation-progress-cancellation, traffic-continuity, ordinary-elevated-owner, participating-copy-locks and reconnect-off-preserved. RED: (7 tests) `FAILED (failures=5, errors=17)`: refused with the three old refusals, `KeyError: 'connected'`, and no `success-explicit-off` scenario. GREEN: OK. |

Pins renewed to a fixpoint (`.runtime/update-variants/renew_pins.py`, a second pass changes
nothing, and no file still names a base digest except preserved before-images and the selector's
append-only lists). The renewed pins are the SYSTEM collector chain (`hold_protocol`,
`collector_contract`, `caller_hold`, `collector_wrapper`, `system_collector_worker`), the
dedicated driver's case and module pins, the planner's `DEDICATED_DRIVER_SHA` and
`DEDICATED_CASES`, and the owner's held-driver literal. They also include the
`readiness_vm_dispatch.json` `sourcePins` of `windows_ordinary_task`, `windows_scenario_host_job`,
`native_scenario_windows`, `windows_uac_decision`, `native_scenario_execution` and
`native_scenario_ssh`, the reviewed-source rows of the updater and collector tests, and the
selector's loader lists (appended) and manifest entry.

Native only:

- The SYSTEM watch: `NtQueryInformationProcess` class 60 and `CommandLineToArgvW` through a held
  handle, and the product's coordinator and worker seen within its 50 ms polls.
- Whether the product honours a cancel sent while its prompt is up. `DesktopInstallHandoff.prepare`
  consults it only when its prepare returns not OK, so the approved coordinator may commit and end
  `FAILED` at its three-minute deadline instead. The case would then wait 420 seconds and park with
  the product's reply kept, never replayed. That would be a product finding.
- The coordinator's outcome for a participating copy, three minutes after the approval.
- The in-guest upstream on 127.0.0.1:41082, the product's reconnect after a real handoff, and a
  returned owner that stays off for 180 seconds.

The first discovery run of each row must show, in its evidence, the following:

- `install-cancelled`: `collectors/before-install/cancel-actors.json` with both actors.
- `participating-copy-lock`: a `fault-ready` record naming the `participating-installed-copy` child.
- `success-reconnect`: `update-upstream-ready` and then `update-reconnect-restored`.
- `success-explicit-off`: `update-explicit-off-before-update` and then `update-explicit-off-kept`.

### Different approving administrator and original-user worker, offline (2026-11-13)

Built offline in the clone `build-second-admin` on `9a8db1e5` (the wave of 2026-11-13 plus the
update-counting track); nothing here has run natively. Track T6 of the 2026-11-13 coverage
audit: `windows-public-update.different-admin` was refused at admission
(`windows_scenario_update_second_administrator_unavailable`). The fixture had one Administrators
account, `windows-uac-decision` typed only `final-administrator.secret` and its census expected
that account's SID in the pending event, and the job's context read only that SID. Nothing a
grant run recorded said who approved it, so no row could prove `different-approving-admin`
(`different-admin`) or `original-user-worker` (`success-off` and `different-admin`) of
windows-installer-lifecycle. RED ran in a worktree of `9a8db1e5` holding only the seven new and
changed test modules, one unittest process per failure type, on Python 3.14 and 3.12 with
identical counts (subtests included); every RED result is an assertion failure. GREEN ran on the
committed fix. Logs and scripts are under the clone's `.runtime/second-admin/`.

| Failure type | Regression | Notes |
| --- | --- | --- |
| No new clone could carry a second Administrators account | `test_windows_vm_unattend.SecondAdministratorTests` (three tests); `test_windows_vm_deploy_coordinator.SecondAdministratorStartTests` (three); `test_windows_vm_guest.SecondAdministratorQualificationTests`: `test_the_script_reads_the_second_administrator_as_it_reads_the_fixture_administrator`, `test_ready_only_with_an_enabled_administrator_of_its_own`, `test_its_facts_come_exactly_when_the_setup_names_it`, `test_secure_rotates_the_fixture_administrator_alone` | A setup may name `secondAdministrator`: a name of its own and no `purpose`. `windows_vm_deploy.start` makes `second-administrator.secret` beside the other credential files and sends it only on stdin. The clone's answer file creates the account in Administrators before the fixture administrator. A setup without it keeps its exact answer file, credentials, qualification and secure scripts. `parse_setup` and `answer_file` are compiled from source into the start and managed-create programs, so they name the key literally. A blank install refuses it (`deployment_second_administrator_clone_only`), because it becomes the next image template, and so does `generalize` of such a clone (`generalize_second_administrator`). Qualification reads the account like the fixture administrator, and `setupReady` also needs it enabled, an administrator and distinct from both fixture accounts. Secure still rotates only the fixture administrator's secret. RED (10 tests): `FAILED (failures=19)`, the setup refused `setup_fields` and the generalize program built. GREEN: OK. |
| The decision approved only as the fixture administrator | `test_windows_uac_decision.SecondAdministratorExecuteTests` (five tests) | `APPROVERS`, a closed table, names `different-admin` the one row the second administrator answers. Its decision types `second-administrator.secret`, its census expects that account's SID (read by its setup name) in the pending event, and a clone without the account refuses before contact (`uac_second_administrator_absent`). Inputs and input rules are unchanged: five fields, one reviewed frame with an empty field, the secret on stdin, then Enter. On a clone with two administrators the credential prompt offers both, so every approve profile there names its `approver` and an `account` crop (at most seven other crops, since `screen_gate` reads eight): a secret is typed only into a frame that shows its own account selected. The second administrator's profile is `install-helper.second-administrator.json`, made by `reviewed_uac_profile(..., approver="second-administrator", account=...)`. The review admits the row with the same census. RED (5 tests): `FAILED (failures=9)`: the two-administrator setup refused `uac_environment_unavailable`, the review refused, and on a one-administrator clone the row went on to open `final-administrator.secret`. GREEN: OK. |
| The job's context read and recorded only the fixture administrator | `test_windows_scenario_host_job.SecondAdministratorGrantTests` (four tests) | A plan whose row has an `approver` names `approvingAdministrator`. The context reads its SID beside the fixture administrator's, and the job grants with it: the case's `approvingAdminSid`, every collector request's, and the coordinator the authorization stage must find elevated. It ends `context_approving_administrator` before any task when that SID is the fixture administrator's or the ordinary user's, `context_unreadable` when it is unread, and refuses `approving_administrator_unplanned` when row and plan disagree. Every grant receipt records `update.approval`: `approver`, `approvingAdminSid` and the fixture `administratorSid`. RED (4 tests): `FAILED (failures=11)`, no approval in the receipt, and `different-admin` ending `collector_stage_unserved:before-install` with no grant stages. GREEN: OK. |
| `different-admin` was refused at admission | `test_native_scenario_windows.SecondAdministratorAdmissionTests` (three tests), `UpdateTableTests.test_only_rows_with_a_producer_for_their_evidence_are_admitted`, `UpdateTableTests.test_the_rows_agree_with_the_dedicated_driver_and_the_decision_table`; `test_native_scenario_windows_matrix.TableTests.test_the_update_rows_prove_their_scenarios_through_what_they_read_back` | `different-admin` takes the four grant collector stages and `approver: second-administrator`. It is admitted only on a clone whose setup names the account (`windows_scenario_update_second_administrator_absent` before any journal otherwise), and its job plan names that account beside the fixture `administrator`. The dedicated driver and the case module needed no change: both already end `different-admin` at `returned-cleanup` and hold its coordinator to the input's `approvingAdminSid`. RED (6 tests): `FAILED (failures=6)`, refused `windows_scenario_update_second_administrator_unavailable` on every clone. GREEN: OK. |
| The matrix never proved who approved a grant or as whom it installed | `test_native_scenario_windows_matrix.ApprovalTests` (three tests) | `_matrix_row` counts a grant run (a collector with an authorization stage) only with its approval proven from its own receipt (`_approval_facts`). The recorded approver must be the row's own, the coordinator ran elevated under the approving SID, and the worker ran unelevated as the ordinary user, who is neither administrator. The approving SID must differ from the fixture administrator's exactly for `different-admin`. A run whose package is proven but whose approval is not is `approval-unproven` and never counts. Each grant entry of the evidence names `approval` as the approver and those three facts. So `different-approving-admin` needs the `different-admin` pair, and `original-user-worker` needs it and the `success-off` pair. RED (3 tests): `FAILED (failures=18)`, every unproven run classed `passed` and no entry naming its approval. GREEN: OK. |

Controls: the update-counting tests pass unchanged except their run helper, which now writes the
approval a grant receipt carries; the qualification, replay and secure tests of
`GuestQualificationTests` also run on a two-administrator setup; one-administrator answer
files, qualification and secure scripts are byte for byte as before.

Mutants (`.runtime/second-admin/mutants.py`, Python 3.14, on the committed fix): 18 loosenings, each
turned red by the new tests. In the decision: typing `final-administrator.secret` for every row, the
census expecting the fixture administrator's SID, a profile without an `account` crop, never requiring
the account to be shown selected, and answering on a clone without the account. In the job: granting
with the fixture administrator's SID, accepting any approving account, no `update.approval` record, and
an approver the plan does not name. In the matrix: any administrator approving, any worker account, and
ignoring the approval altogether. Admission on any clone. Qualification ignoring the second account. The
answer file putting it in Users. A blank install allowed to carry it, start without its own secret, and
generalize of such a clone.

Pins renewed to a fixpoint (`.runtime/second-admin/renew_pins.py`; a second pass changed
nothing): the `readiness_vm_dispatch.json` `sourcePins` of `windows_vm_unattend`,
`windows_vm_deploy`, `windows_vm_guest`, `windows_uac_decision`, `native_scenario_windows` and
`windows_scenario_host_job`; the frozen `windows_vm_deploy.py` digest in
`test_windows_vm_deploy_release`; the selector's reviewed versions of the four declared loader
test modules (appended) and its entry for the dispatch manifest. `windows_vm_unattend.py` and
`windows_vm_deploy.py` are in `readiness_windows._source_pins()`, so any alias registered before
this change refuses and needs a new one.

Native only:

- That a clone's OOBE creates the account from the answer file, and that qualification reads it.
- Which account the credential prompt of a two-administrator clone offers first. The answer
  file creates the second administrator first in the hope that the prompt lists the
  Administrators members in the order they joined; the review frame shows it. If the prompt
  offers the fixture administrator first, the decision refuses `instance_uac_frame_unrecognized`
  and types nothing: a selection step, or the clone policy that makes the prompt ask for a user
  name (`EnumerateAdministrators` 0), would be a new reviewed input rule. Answered natively on
  2026-11-17 (NE3, run `62eec3c9`): the fixture administrator is offered first. The selection is
  the reviewed keyboard route below ("The second administrator was offered second").
- That the second administrator's secret is accepted, and the coordinator then runs elevated
  under its SID while the worker runs as the original user.
- Every grant stage on that clone.

The first `different-admin` discovery run must show, on a new clone whose setup names the
second administrator, the context reading both SIDs, a review frame with that account selected,
`input-ack-only` with `promptClosed true`, the four collector stages, `update.approval` naming
`second-administrator`, the second administrator's SID and the fixture administrator's, the
installer coordinator elevated under the first and the worker unelevated as the ordinary user,
`installedAfter` role `target`, and a `passed` matrix row whose approval facts are all true.

### Windows document cache row, offline build and its review (2026-11-13)

`windows-document-cold.cache-bytes` was built in the `doc-cache` builder clone (`7e6ee369` on
`245b61a7`) and reviewed before it landed; the review's fixes are `154dae38` and `85e3aafe`. Nothing
here has run natively. The unfixed bytes are git objects: the owner at `245b61a7`, the rest at
`7e6ee369`. RED ran in isolated exports in the clone's `.runtime/followup/trees/`. The logs, the
mutants and the scripts that ran them are in `.runtime/windows-parity-20261107/evidence/doc-cache/logs/`
of the recovery checkout (`followup/` for the review). Every count is the same on Python 3.14.3 and
3.12.13.

When the review found a gap in the tests themselves, the RED is a mutant of the fix that brings back
the defect the test guards. On each such mutant the `7e6ee369` tests stayed green. GREEN on `85e3aafe`:
`test_windows_document_cache` 31 OK, and the matrix test below with `TableTests` 4 OK.

| Failure type | Regression | Notes |
| --- | --- | --- |
| A document case's scoped trust reached every later child | `test_windows_document_cache.OwnerTrustTests.test_scoped_trust_a_document_case_gives_its_serve_reaches_no_later_child`, `CacheFlowTests.test_only_the_original_serve_trusts_the_source` | This was latent until the cache row: before it, the only document row that set `JAVA_TOOL_OPTIONS` was the responsive one, and that was the only row the owner removed them for after its serve. So the cache source's scoped trust store, meant for the original serve alone, also reached the readiness status, every public call, the cold serve and the quit. A JVM prints "Picked up JAVA_TOOL_OPTIONS" on stderr, which fails every public call's empty-stderr oracle. The owner now removes them right after the serve for every document case, and a row that sets none is unchanged. RED with the owner at `245b61a7` and the rest at `7e6ee369`: 1 failure each, `['serve'] != ['serve', 'public-cli', 'public-cli', 'public-cli', 'public-cli']`, and 22 later children under the options in the cache flow. Native only: the JVM's own stderr under the options. |
| The cache row alone closed `cache-digest-bytes`, although the product fails its truncated-bytes half | `test_native_scenario_windows_matrix.FailedAndUnknownTests.test_with_the_real_table_the_cache_row_proves_no_scenario_alone`, `TableTests`; `test_windows_document_cache.RowTests` | The row reads the committed cache back warm, closed and cold, but never changes or truncates the closed file. The scenario's Android anchor (`AndroidPreferencesSerializerTest`) decodes changed bytes and fails a read of bytes truncated by one. `DesktopStateStore.loadStoredWorkspace` instead writes the default workspace over a `workspace.json` that does not decode (read from source, not observed). A passed row would have recorded the scenario passed on a package that drops every subscription on such a file. The scenario now maps to no row, as `ssh-import-routing` does. That holds until the product keeps such a file aside and reports it, and the row corrupts the closed file and restores it before its reopen. RED on `7e6ee369`: a complete document set passed `cache-digest-bytes` (`('unmapped', 'unmapped') != ('passed', 'unmapped')`), with 2 `TableTests` failures and 1 in `RowTests`. Trade-off: until then the matrix cannot record a failure of this row; the row's own collection still reports it. |
| The cache source answered requests it never journaled | `test_windows_document_cache.SourceTests.test_a_request_the_stdlib_answers_itself_is_journaled_too_and_gets_no_body`, `test_it_serves_the_recipe_body_on_its_one_path_journals_each_answer_and_stops_on_its_record`; `CacheFlowTests.test_a_fetch_other_than_the_products_own_of_the_one_path_is_a_known_failure` (`stdlib-answer`, `not-a-get`) | Only requests that reached `do_GET` were journaled. The standard library answered other methods (501) and request lines or headers it could not parse (400, 431) itself, with no journal line. The owner's stop oracle, however, reads the journal as the complete record of who reached the source. The handler now journals those answers too, with the request's method, and sends them with no body, and the oracle accepts only the product's GET. RED on the `7e6ee369` source: an empty journal after four such requests (8 rows expected), and a request row with no method. On `7e6ee369` the oracle also accepted a journaled POST answered 200 (`not-a-get`). Native only: the guest's Python 3.13.15 was not run. |
| The flow tests' held-file pin ignored the read bound | `CacheFlowTests.test_the_cache_literal_is_read_within_the_cases_own_bound`, and every flow test | The case reads its literal input with `INPUT_LIMIT` (1 MiB), where `245b61a7` read 64 KiB, and the cache literal is about 140 KiB. The flow tests' pin returned the bytes whatever the maximum, but the owner's `Pin.digest` refuses with `held-source-bound`. So the `7e6ee369` tests stayed green with the 64 KiB read restored (24 and 20 OK), a change that would fail every native run of the row before its source starts. The fake pin now refuses as the owner's does. RED on the mutant `bound-64k`: all 18 flow tests (43 failures and 1 error, counting subtests), each `held-source-bound`. |
| No test placed the closed cache read after the original serve's exit | `CacheFlowTests.test_the_closed_read_is_of_the_file_the_original_serve_left_after_its_exit` | The "closed" moment must be read with the product closed: after the original serve's own exit and before any later owner of the workspace exists. The `7e6ee369` tests checked only the order of the three moments. RED on the mutant `closed-early`, which moves the read before the quit: 1 failure, a closed read before the serve's exit. |
| Four of the source's own refusals had no test | `CacheFlowTests.test_a_ready_record_an_oracle_refuses_ends_the_source_before_any_serve`, `test_a_stop_receipt_other_than_the_sources_clean_end_is_a_known_failure`, `test_a_journal_other_than_the_sources_own_count_and_order_is_a_known_failure`, `test_an_answer_the_source_did_not_send_whole_is_a_known_failure` | With the `7e6ee369` tests green, each of these clauses could be deleted: the ready-record check and its `refused:` code, the exit code and stderr of the stop receipt, the journal's count and ordinals, and `sent` on an answer row. Without the ready check, the serve would trust a source the record misnamed, and the refresh's TLS failure would then read as the product's. Each case now ends 1 with its code. A refused ready record also ends the live source with one termination before any serve exists. RED on one mutant each: `ready-unchecked` 6 failures, `stop-unchecked` 2 (exit 1, stderr), `count-unchecked` 2 (count, ordinal), and `sent-unchecked` 1 (an unsent answer that still names the recipe body). The other subtests check the same conditions' other clauses, which those mutants keep. |

The closed-state corruption step was added later ("Windows document cache row: the closed-state corruption
step", below); the row's first native run is still open.

### Readiness wake, budget and counter-start replies of clone 9059be98 (native, 2026-11-09)

The public MCP/CLI pass of clone `9059be98` (aliases `windows-raw9059be98-desktop-v1`
and `-lifecycle-v1`, tools `f31ab987`) ran while three new clones were built on the
same Arch host. It found five failure types and stopped at the first unlock of
section E under the unknown-outcome rule, leaving the clone locked with its display
asleep and journal record `22dbf542` open. The replies, section logs and packet
journals are under `.runtime/windows-parity-20261107/enroll-9059be98/` and
`.runtime/readiness-windows/` of the recovery checkout, the target journal under
`.rag_index/readiness-targets/4851e3fc…/`, and the native failures are `50f39815`,
`d09d630d`, `04d91d12` and `00e5bc48`. Measured on that clone that day: 70 observe
packets (median 28.2 s, p90 46.0 s, max 68.1 s), four wake packets (max 46.5 s) and
up to 22 s of admission before each packet.

The fixes were built offline on `f31ab987` and rebased onto `529cc610` after the Arch
host and the Mac had rebooted. The clone is stopped, its aliases are dead and no clone
is enrolled, so no sign-in is frozen any more. Of the 37
`readiness_windows._source_pins()` files, `readiness.py`, `readiness_windows.py`,
`readiness_windows_jobs.py` and `readiness_windows_remote.py` change (the last one for
the next section), so every Windows alias needs fresh evidence. The sign-in program
embeds the remote packet source: regenerated from the fixed tree, the clone's two
retained sign-ins (`92593d38`, `46e1189c`) no longer match, so the change has to land
before the next clone's first sign-in. Outside Windows, `readiness.py` is also pinned
by `readiness_tart_macos_registry` and `readiness_entrypoints` (the latter with
`readiness_lease_workflow.py`); `readiness_providers.py` keeps its bytes, so the
Android pins and wake proofs stay valid. `readiness.py` also travels in the child
bundle of `ssh_channel_keeper_entry`: one argv string of at most 131,072 bytes, which
`test_ssh_channel_keeper_entry` builds. That bundle takes about 129,950 bytes on
`529cc610` and about 130,700 with the fix, so the core change adds no comments; the
reasons live in this section and in `agent_tools/README.md`. A first draft with
comments reached 132,144 bytes and failed that module with `source_bundle_cap`. RED
ran on an isolated copy of `529cc610` holding only the new test modules, on Python
3.14 and 3.12. The three modules of this section: 25 tests, 16 failures and 2 errors
on both. All twelve causal tests fail with the native symptom, six fixed-only
controls fail or error because their path is absent, and seven invariant controls
pass. GREEN on the fix: 25 tests, `OK` on both. Logs are under `.runtime/logs/` of
the fix clone (`.runtime/windows-parity-20261107/builders/build-readiness-fixes`).

| Failure type | Regression | Notes |
| --- | --- | --- |
| The readiness check refused when the display slept between its observation and its final revalidation | `test_readiness_wake_outcome.WakeOutcomeTests.test_04794d9d_display_asleep_at_revalidation_RED_refused_GREEN_woken_once`; controls `test_another_generation_during_bookkeeping_still_refuses_with_nothing_sent`, `test_fixed_a_display_that_slept_without_a_permitted_wake_refuses_with_nothing_sent` | Decision: a defect inside `ensure_ready`, and correct fail-closed behavior after an admission. Lease acquire `04794d9d` observed the display awake (35 s), and its revalidation after `reconcile_ready`, 36 s later, found it asleep: the cancel lease before it had just restored the display's own idle timer. It refused `prepared_context_stale` with nothing recorded, although `wake_display` was permitted. Inside `ensure_ready` that final check is now `revalidate(context, ready, identities_only=True)`, which returns its observation: another boot, account, session or connection still refuses `prepared_context_stale`, while the same identities that merely stopped being ready go back to the loop with that observation, which wakes the display within budget or refuses with its normal reason (`recovery_not_permitted` without a permitted wake). The route-level `revalidate` after an admission (lease acquire, counter start) stays fail-closed by design: the admission binds the ready identities, and the same operation re-prepares a proven-unsubmitted original. Native only: an acquire whose display sleeps during the check. |
| The 180 s readiness budget ran out during a wake under load, and the refused call left its delivered wake without an outcome | `test_readiness_wake_outcome`: `test_5d77b355_wake_under_measured_load_RED_deadline_GREEN_ready`, `test_5d77b355_refused_after_its_wake_RED_no_outcome_GREEN_delivery_retained`, `WindowsRetainedReplyTests.test_5dcaa820_retained_reply_RED_no_proof_GREEN_proves_the_delivered_wake`, `test_04794d9d_at_the_measured_maxima_RED_wake_budget_below_338_8_s_GREEN_ready`, `test_a_recorded_unsettled_wake_RED_costs_each_counter_start_an_observation_GREEN_none`, `RegisteredAliasAdapterTests`, and the `WindowsAdapter` check in `test_windows_managed_admission.ManagedOriginalTests`; controls `test_a_caller_cap_still_wins_over_the_wake_budget`, `test_no_input_submitted_a_refused_reply_another_recovery_or_an_altered_reply_prove_nothing`, `ProviderAcceptanceTests` | Lease acquire `5d77b355`: observe 41.9 s, wake packet `5dcaa820` 46.5 s (`submitted`, `wakeInputSubmitted: true`), then the next observe was cut at the 180 s deadline: `readiness_deadline`, and journal `22dbf542` kept a consumed dispatch without any outcome. `WAKE_BUDGET` (420 s) applies once the next action is a wake: 3 × (68.1 + 22) + (46.5 + 22) = 338.8 s measured, with about a quarter of margin. A shorter caller cap still wins, and the 180 s and 600 s budgets are unchanged. Right after a wake returns, the loop asks the provider for proof of delivery. `WindowsBackend.reconcile_recovery` reads only its own retained packet: the source's `MODE`, `OPERATION` and `RECOVERY_ID`, the callback (return code 0, source hash, sizes), the reply equal to its stdout with `state: submitted`, `guest: running`, `wakeInputSubmitted: true`, and the same machine, provider, operation and host boot. `readiness_windows.WindowsAdapter`, the `ProviderAdapter` subclass of the Windows aliases, accepts the new `RecoveryAcknowledged` only for `wake_display` and the exact dispatch (the shared `ProviderAdapter` still refuses it), and the journal records `acknowledged-<id>-<attempt>.json`, never for a proven-unsubmitted attempt; an acknowledged attempt can no longer be proven unsubmitted. `record_acknowledged` says whether it created that record, and only a new record makes the loop observe again: every later ensure proves a delivered wake again from the retained reply until it settles, and in `3f3ebd75` each such ensure paid one more observation, so a headless counter start at the measured maxima (two observations, 180.2 s) refused `readiness_deadline`. Both Windows loaders build `WindowsAdapter`; the core swallows the shared adapter's refusal of the proof, so a loader that built it would drop every acknowledgement silently, which `RegisteredAliasAdapterTests` (schema 1, through one real wake packet) and the managed check (schema 2) now catch. The maxima test pins the budget on the path it was sized by: at 260 s that path refuses `readiness_deadline` after 338.8 s. Native only: the 420 s budget under the same load. |
| An acknowledged wake whose effect had expired was never settled, so every later interactive ensure of that session ended `recovery_outcome_unknown` | `test_readiness_wake_outcome`: `test_9c93fd36_locked_and_asleep_in_the_wakes_session_RED_outcome_unknown_GREEN_settled_then_wake_and_sign_in` (the native state), `test_9c93fd36_expired_delivered_wake_RED_outcome_unknown_GREEN_new_wake_and_ready`, `test_22dbf542_pre_fix_journal_RED_outcome_unknown_GREEN_settled_from_the_retained_reply`, `test_recovery_status_RED_outcome_unknown_GREEN_acknowledged_then_settled`; controls `test_a_lost_wake_reply_is_never_settled_or_replayed`, `test_a_headless_observation_never_settles_a_delivered_wake`, `test_another_session_never_settles_the_old_sessions_wake_by_its_delivery`, `test_fixed_a_proof_for_another_dispatch_fails_closed`, `test_fixed_a_delivered_attempt_is_never_proven_unsubmitted_later` | Unlock `9c93fd36`, 35 minutes after `5d77b355`: the status right before it (`152459`) showed the session locked with its display asleep, in the boot, account and session of `22dbf542` (`1:134386955862966249`). `_next` chose the wake first for the locked, sleeping session, `22dbf542` was still a consumed dispatch without an outcome, so the call observed it to its deadline and refused `recovery_outcome_unknown` with nothing dispatched and nothing typed. The journal now settles a wake that has a retained acknowledgement when the next interactive observation of the same boot, account and session finds the display asleep again (`completed-<id>.json`, state `acknowledged`, bound to the acknowledgement), whether the session is ready or locked; an awake display still settles any wake as before (`observed`). In the native locked state the call then sends one new wake and one sign-in and ends ready; a rule limited to ready sessions would refuse `recovery_outcome_unknown` again, which the locked test catches. A later sleep then gets a new recovery generation, and the original dispatch is never replayed. A journal written before the fix, with no acknowledgement record, is settled the same way once the backend's retained reply proves the delivery. A lost or refused reply, a headless observation and another session settle nothing. `readiness_recovery_status` reports `acknowledged` (not pending) and `acknowledged_complete`, with `deliveryAcknowledged` and `completionAcknowledged`. Native only: an ensure that follows a delivered wake after the display slept again, on the next clone. Record `22dbf542` itself can no longer be settled natively: its clone is stopped and that boot is gone. A wake whose reply was lost still stays open until the display is seen awake or the fixture reboots; the host keeps that wake's own `readiness-recovery-<id>.result.json`, but no route settles the journal from it yet. |
| After its admission the counter start answered `blocked/readiness_deadline` under an internal packet operation | `test_windows_job_start_after_admission.StartAfterAdmissionTests`: `test_f4fdee43_job_start_target_ran_then_its_budget_was_spent_RED_blocked_internal_GREEN_unknown_original` (the native trigger), `test_a_refusal_raised_after_the_job_start_target_ran_RED_blocked_GREEN_unknown_original`, `test_a_refusal_of_the_submit_after_its_admission_RED_blocked_GREEN_unknown_original`, `test_a_refusal_of_the_follow_up_after_an_admitted_submit_RED_blocked_GREEN_the_admitted_answer`, `test_reconcile_after_its_packet_ran_RED_blocked_GREEN_cached_original`, `test_a_repeated_start_after_its_packet_ran_RED_blocked_GREEN_observes_the_original_like_a_reconcile`, `test_a_spent_follow_up_status_RED_blocked_internal_GREEN_the_submits_admitted_answer`, `test_reconcile_spent_RED_blocked_internal_GREEN_retained_original`; controls `test_an_identity_refusal_after_the_admission_answers_the_admitted_original_and_reconcile_still_refuses`, `test_a_refusal_before_any_admission_stays_a_refusal_with_nothing_recorded`, `test_an_identity_refusal_before_any_admission_names_the_public_operation`, `test_fixed_a_transport_timeout_of_the_follow_up_keeps_the_admitted_answer` | MCP start `f4fdee43` (467 s): its admission `intent.json` was written at 15:01:56. Inside `executor.submit`, job-start controller `2fa04c5b` (attempt `fa89f9d8`, 15:02:03) sent its 123,696-byte packet through the saved-program route (correlation `59d80918`, whose `program.source` execs exactly that packet from base64). The target ran and returned, and the transport's revalidation after the return ran out of budget (`returned-readiness-changed.json`, `readiness_deadline`, 15:03:12), so `run_ssh` raised `SubmittedResultReadinessChanged` and the route answered `blocked/readiness_deadline` under `2fa04c5b` with "original guest program admission is incomplete". No follow-up status ran: the only job-status controller (`89b26ca6`) is the later reconcile's, which found the original terminal, 80 values, exit 0. The start that wrote `intent.json` now never answers with a refusal after that record: any readiness refusal of the submit answers `windows_job_submission_unknown`, any refusal of the follow-up keeps the submit's admitted answer (`unknown`, `original_owner_ack_pending`), both with `reconcile_original`, and the answer equals what status then gives. `3f3ebd75` settled these by reason only, so a refusal raised after the target ran with another reason, for example `connection_outcome_unknown` from the transport's own observation, still answered `blocked/resolve_blocker` (review of `3f3ebd75`). A lasting refusal is not hidden: the original's reconcile still reports it under the caller's operation. A reconcile, like a repeated start of the same operation, answers a spent budget, or a refusal raised after its own packet ran, with its cached original; before the admission a refusal stays a refusal under the caller's operation with nothing recorded. |
| Cancel repeats left `*.cancelled.json.<uuid>.tmp` files | `test_lease_cancel_temporary_files`: `ExternalCancelRepeatTests.test_e78a3ca9_cancel_repeats_RED_temporary_files_GREEN_none`, `AndroidCancelRepeatTests.test_cancel_repeats_RED_temporary_files_GREEN_none` | The CLI and MCP cancel repeats of lease `e78a3ca9` answered `cancelled` and `terminal` correctly, but each left a temporary copy: `durable_remote_job._publish` writes the temporary file, and its create-only link refuses the existing marker before the unlink. Both cancel paths run under the admission lock, so a repeat now validates the retained marker and never starts another publication. The leak itself is in `durable_remote_job._publish`. That file stays unchanged on purpose, also now that no clone is frozen: its bytes ship as the remote owner module of SSH durable programs, and its hash is pinned by `readiness_tart_macos_lease_qualification` and `readiness_windows_creator_prevm_recovery`, so a change there would cost the macOS lane a new native qualification for a leftover file. Other callers that catch `FileExistsError` around `_publish` (the macOS lease bridge and registry) were not observed natively and are unchanged. |

### Idle census: a lost setup qualification and another clone's start in flight (native, 2026-11-08/09)

Two refusals of the full Windows idle census, taken up with the fixes above. Clone
`be766f0c`: its MCP setup qualification `dea00558` of 2026-11-08 ended `unknown`
(`instance_effect_or_observation_unknown`, failure class `OSError`, native failure
`80a38b34`). Nine status reads of it ended `unknown` too, with class `ValueError` and
no check name (native failure `1d5509db`), and a new qualification `383aff75` then
observed the setup. The original's `qualification-dea00558-….intent.json` stayed in
the VM root, so the full idle census of 2026-11-09 (`b01d37c6`, under
`.runtime/windows-parity-20261107/enroll-be766f0c/`) reported it as
`original_guest_work_unresolved` and the clone could never be positively idle. Clone
`9059be98`: its idle census `f1a9c53a` named the `reservations` blocker with complete
visibility at 13:40:39 and passed at 13:41:57 (`enroll-9059be98/idle-02.out`). RED
and GREEN ran with the section above. The new module on the isolated copy of
`529cc610`, on Python 3.14 and 3.12: 12 tests, 6 failures on both. Its three causal
tests fail with the native reason, three fixed-only controls fail because the rule is
absent, and six invariant controls pass. GREEN on the fix: 12 tests, `OK` on both.

| Failure type | Regression | Notes |
| --- | --- | --- |
| A setup qualification whose reply was lost stayed `original_guest_work_unresolved` in every idle census | `test_windows_qualification_lost_reply.LostQualificationTests`: `test_dea00558_agent_forgot_the_acknowledged_qualification_RED_unresolved_GREEN_closed`, `test_census_during_an_in_flight_qualification_RED_closed_before_its_ack_GREEN_open_until_its_own_end`, `test_ended_qualification_the_agent_still_holds_RED_unresolved_GREEN_retained_as_its_owners_terminal`; controls `NeverClosedTests` (with `test_an_unacknowledged_qualification_stays_open_whether_or_not_another_shell_runs`), `ReviewedSourceTests` | `host_work` in `readiness_windows_remote.py` closed a lost read-only guest program only under a `readiness-<id>-<label>` name. A `qualification-<id>` name carries no label, and `qualify_instance` writes `readOnly: true` for every program it is given, so neither the name nor the flag proves anything. The census now also treats a qualification as read-only when its retained `.ps1` is one private file, has the hash its intent names, begins with this fixture's accounts and that operation, and continues with exactly the reviewed text of `windows_vm_guest.READ_SETUP` (sha256 `9ca4ce27…`, thirteen cmdlets, none of which writes). It then closes like the other read-only programs. An acknowledged one that the agent no longer tracks closes when its pid is absent from the same complete process census (`.orphan-closed.json`). An unacknowledged one stays open: `qualify_instance` saves its intent and `.ps1` before its guest-exec and takes no lock the census holds, and the census reads its process rows before it lists the receipts, so it cannot tell a lost reply from a guest-exec that has not started. `3f3ebd75` closed it with a marker without a pid, and once the acknowledgement appeared that marker kept the qualification open for good (review of `3f3ebd75`). An ended one that the agent still holds is collected once and retained as `<prefix>.terminal.json`, the only receipt its owner reads, so `qualify-status` still answers. A mutating program under that name (the control runs the real `secure_source` text), other accounts, another operation's program, the visual fixture's own qualification program, any added statement, an unbound or unretained source, a shared or non-private file, a live pid, a lost transport, `direct-guest-` and effectful labels all stay open. A program that is not proven read-only is never asked about, so its terminal is never consumed. A change to `READ_SETUP` fails `ReviewedSourceTests` until its new hash is reviewed into the packet. `dea00558` fits the acknowledged case: its status reads failed with a `ValueError` and no check name, as `guest-exec-status` fails for a forgotten pid, while a missing acknowledgement fails that read with an `OSError` (`read` of the absent `.ack.json`). A qualification whose guest-exec reply is lost before its acknowledgement still blocks the census; closing it needs a lock that the deploy packet shares with the census, a change to the pinned deploy sources that is not made here. Native only: a qualification whose reply is lost on the next clone, if one occurs. |
| The reservation proof blocked the idle census while another clone's start was in flight | Control, no code change: `test_readiness_reservation_observation.ReservationObservationTests.test_f1a9c53a_another_clones_start_in_flight_blocks_by_name_until_its_own_start_marks_it_running`, beside the existing `test_pending_and_unknown_competing_claims_block_dispatch` | Decision: correct fail-closed behavior. `windows_vm_deploy.start` reserves its claim as `pending`, records an `unknown` active job right before it submits, and marks the claim `running` only after its own boot observation and a fresh census; in between its VM is live. The proof named `reservations` with complete visibility, its designed answer to a competing lifecycle phase, and passed 78 s later without any repair. A pending claim does not count as settled because a VM of its size is live. The census rows carry a pid, start ticks, memory and a command hash but no deployment identity, so a match could only mean equal memory, and the claim's own record still says its outcome is unknown. A reboot must not overlap another clone's unfinished start on the same host. The refusal of the same clone at 12:10 was a different check, running claims above the live VMs' memory (`diagnose-reservations-01.out`), and `windows-vm-deploy-release` fixed it. The control replays both observations and passes before and after. Open, not changed here: `_mark_running` runs only inside `start`, so a start whose own call does not end `booted-observed` leaves its claim pending with an unknown job, `windows-vm-deploy-release` refuses a pending row, and every lifecycle census on that host then keeps this blocker. |

### Review follow-up of `3f3ebd75` (offline, 2026-11-13)

An independent review of `3f3ebd75` reported seven findings. Each was checked offline
against the code and the retained native files, and the rows of the two sections above now
carry the changes and regressions. Three findings were defects in code, three were gaps in
the regressions, and one named the wrong native path.

| Finding | Outcome | Regression |
| --- | --- | --- |
| The counter start still answered a refusal after its job-start target ran | Fixed in `readiness_windows_jobs.py`: the start that records an admission never answers a refusal after that record | `test_a_refusal_raised_after_the_job_start_target_ran_RED_blocked_GREEN_unknown_original` and the four other new `RED_blocked` tests of `test_windows_job_start_after_admission` |
| Proving a recorded wake acknowledgement again cost every later ensure one more observation | Fixed in `readiness.py` | `test_a_recorded_unsettled_wake_RED_costs_each_counter_start_an_observation_GREEN_none` |
| The idle census could close a setup qualification before its guest-exec started | Fixed in `readiness_windows_remote.py`: only an acknowledged qualification closes | `test_census_during_an_in_flight_qualification_RED_closed_before_its_ack_GREEN_open_until_its_own_end` |
| Nothing checked that both Windows loaders build `WindowsAdapter` | Test gap closed | `RegisteredAliasAdapterTests`, the managed check |
| The `9c93fd36` regression used a ready session, while the native one was locked | Test gap closed | `test_9c93fd36_locked_and_asleep_in_the_wakes_session_RED_outcome_unknown_GREEN_settled_then_wake_and_sign_in` |
| The `f4fdee43` regression replayed a follow-up status that never ran natively | Attribution corrected | `test_f4fdee43_job_start_target_ran_then_its_budget_was_spent_RED_blocked_internal_GREEN_unknown_original` |
| The measured-load tests held only for `WAKE_BUDGET` above about 258 s | Test gap closed | `test_04794d9d_at_the_measured_maxima_RED_wake_budget_below_338_8_s_GREEN_ready` |

RED ran on isolated copies of `3f3ebd75` and `529cc610` holding the changed test modules,
and GREEN on the follow-up, each on Python 3.14 and 3.12 with the same per-test outcomes.
On `3f3ebd75` the three code findings fail with their symptom:
`test_windows_job_start_after_admission` 12 tests, 14 failures (`blocked/<reason>` under the
public operation), `test_readiness_wake_outcome` 22 tests, 1 failure (`readiness_deadline`
after two observations), `test_windows_qualification_lost_reply` 13 tests, 2 failures
(closed before its acknowledgement). On `529cc610` the same modules end with 20 failures and
1 error, 14 failures and 2 errors, and 6 failures, and the managed check fails. There the
corrected `f4fdee43` replay ends with the native `blocked/readiness_deadline` under an
internal operation, and the locked `9c93fd36` case with `recovery_outcome_unknown`. The
test-gap regressions pass on `3f3ebd75` and fail on the mutant each finding names: the
`529cc610` loader line (schema 1, then schema 2), a settle rule limited to ready sessions,
and `WAKE_BUDGET = 260.0`. The `3f3ebd75` versions of those modules stay green on them.
With the submit-path handling of `3f3ebd75` deleted, the corrected `f4fdee43` replay fails;
of the old tests only the plain submit-path one did, and the old `f4fdee43` test stayed
green. GREEN: the four modules, 48 tests, `OK` on both. Logs are `.runtime/logs/followup-*`
of the fix clone.

### A UAC review reached its census past the 90 s rule (native, 2026-11-13 and 2026-11-16)

Runs `d476687a` (2026-11-13, coordinator load about 17) and `a47da155` (2026-11-16, load about 5) of
`windows-scoped-tun.restart-deny` on clone `192e5a3d` with the 2.2.17 package: the operator helper
called `windows-uac-review` on the first poll that reported `uac-pending:vpn-broker:deny`, and each
call refused `instance_uac_prompt_age` (100.7 s and 86.2 s). The local journals give the split. The
helper slept 5 s and asked status, two SSH reads with their admissions: a round took 44 s and 61 s, so
the token was seen up to that late. From the call's start: 24.6 s and 29.6 s to the review's attempt
journal (CLI, gates, the dispatch admission, the scenario driver's import and a context read over SSH);
11 s and 13 s more until the transport journaled the 115,772-byte carrier; 12 s and 13 s staging it
over a second SSH connection; 24 s and 12 s of custody checks until its execution; 28 s and 17 s for
the packet, its lock, session read and census. The census saw the prompt 90 s or older at most 100 s
and 85 s after the call began, so even a token seen at once left no time. Evidence:
`.runtime/windows-parity-20261107/family/d5D-review.out`, `d5D2-review.out`, `family/uac/`,
`.runtime/windows-uac-reviews/{0559112d,0d4926a2}-*/` and `.rag_index/ssh-automatic-program/{488a5f5c,f659737e}*/`
of the recovery checkout. The receipts were never collected (`collector_unavailable`), so the prompt's
own birth time is bounded only by the census.

Built offline on `450b8764` in `builders/fix-uac-age`; nothing below has run natively. The rule is
unchanged: 90 s at the census and again at the decision's burn. The review keeps the same bound, since
it is the decision's rehearsal and a looser bound would hide the decision's budget. RED ran in an
archive of `450b8764` holding only the changed test module, on Python 3.14 and 3.12 with identical
counts: `Ran 8 tests`, `FAILED (failures=9, errors=9)` with subtests, every test but the carrier
control. GREEN: the whole module, 162 tests, OK (2 skipped), on both. Logs: `evidence/uac-age/test-logs/` of the recovery
checkout's parity folder.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The packet was staged over a second SSH connection | `test_windows_uac_decision.InlineCarrierTests.test_every_uac_packet_goes_inline_in_one_ssh_child`; control `test_the_carrier_runs_its_packet_and_reads_stdin_as_before` | Every UAC packet is deflated into an inline carrier of 24 to 33 kB (the visual route's 28 to 30 kB), under `INLINE_CARRIER_BYTES`, so `ssh_transport.build_ssh_argv` keeps it inline. The retained attempt source and its digest are unchanged. RED on `450b8764`: the four packets take 94,183 to 125,267 argv bytes. |
| The context was read over SSH at the prompt | `RetainedContextTests.test_the_action_reads_the_kept_context_and_no_driver`, `test_without_a_kept_copy_the_action_reads_once_and_the_driver_keeps_it`; control `test_a_kept_context_is_checked_as_a_read_one_is` | The driver keeps the job's context as first read, create-only and private; the action reads that copy, checked as a read one is, with no SSH and no driver import. Each attempt that sent a packet keeps `attempt-NNNN.timing.json`. RED: the action reads the context over SSH at the prompt (`a host read at the prompt`) and keeps nothing. |
| The token was seen one status round trip late | `PromptWaitTests.test_the_token_comes_back_when_the_event_lands_not_at_the_bound`; controls `test_a_decided_prompt_or_an_ended_job_is_not_pending`, `test_the_wait_is_bounded_and_only_for_a_prompt_row` | `NativeScenarioWindowsDriver.wait_uac_pending` is one host read of at most 60 s over the job's status copy, polled every quarter second, with no lock, QMP, QGA or guest; the test runs the real host program. The private helper's change to use it is `evidence/uac-age/register_and_run.patch`. RED: the driver has no wait. |

Pins renewed: `readiness_vm_dispatch.json` `sourcePins.windows_uac_decision` and
`sourcePins.native_scenario_windows`, and the selector's `nonPythonResources` entry for that manifest.
No file of `readiness_windows._source_pins()` changed. Native only: the time each phase now takes, read
from the helper's timestamped lines and the attempt's `timing.json`; that the deflated carrier runs on
the VM host's Python; and that the census then finds the prompt well under 90 s.

### Find Best under VPN on Windows, offline (2026-11-16)

The T7 report left three gaps that refused `windows-scoped-tun.find-best-deny` and
`find-best-grant` (`windows_scenario_tun_find_best_unproven`). This change closes all three.

| Failure type | Regression | Cause and fix |
| --- | --- | --- |
| A late UAC prompt ended the decision | `test_windows_uac_decision.ExecuteInputTests.test_a_late_prompt_is_not_yet_for_a_bounded_number_of_gates`, `ReviewExecuteTests.test_a_not_yet_refusal_permits_another_review_and_any_other_ends_them` | Find Best validates every candidate before it prepares the broker, so its prompt follows `scoped-tun-awaiting-current-input` by a time that no gate bounds. A 30 s gate that found no consent prompt refused with `instance_uac_consent_absent`. That code was not a "not yet" refusal, so the decision ended and the prompt expired. Now `_final_refusal` treats it as "not yet" for `LATE_PROMPT_GATES` = 3 gates, counted over every attempt of the operation (including one learned by status), and only then as final. The 90 s prompt-age rule (`instance_uac_prompt_age`) and every other final refusal are unchanged. Reviews share the rule. |
| Find Best's denial read as a restart's | `test_windows_tun_stages.FinishTests.test_a_find_best_denial_is_its_cancelled_start_alone` | On a restart, `PERMISSION_DENIED` counted as a denial. `DesktopFindBestService` ends at its first `CANCELLED` start (the broker maps 1223 to `CANCELLED`) and restores A, but any other failed start makes it try its next candidate, which raises a prompt of its own. `windows_tun_stages.denials` now accepts only `CANCELLED` for Find Best; `PERMISSION_DENIED` is a known end. A denial still keeps A and pending B (`kept`), because Find Best starts with `commitSelectionOnSuccessOnly`. |
| A granted Find Best's selection was unchecked | `FinishTests.test_a_granted_find_best_selects_its_winner_a_or_b_and_nothing_else` | The selection moves only when the elevated start succeeds, and then to that winner: the first verified candidate by connect time. A and B reach the one owned endpoint, so either can win. If A wins, it replaces the pending selection of B. `find_best_selection` requires selected = active, which must be A or B and never a third location, and records the winner in `scoped-tun-public-outcome`. |
| Rows refused, no decision rows, unmapped | `test_native_scenario_windows.ScopedTunTableTests.test_every_tun_row_is_admitted_with_its_decision_row`, `ScopedTunAdmissionTests.test_the_find_best_rows_are_admitted_as_the_restart_rows_are`, `test_windows_tun_grant.DriverGrantTests.test_a_find_best_grant_takes_the_restart_grants_route`, `test_windows_uac_decision.PacketTests.test_table_values_are_what_the_case_modules_publish`, `test_native_scenario_windows_matrix.TableTests.test_the_document_tun_and_responsive_rows_prove_only_what_their_evidence_holds` | `windows_uac_decision.ROWS` gains `find-best-deny` and `find-best-grant`, and the planner gives both rows their `uac` block and join. The grant needs the reviewed vpn-broker profile. The driver admits both rows, with the grant on the restart grant's collector route. `windows-native-cli:find-best` now also names both TUN rows. Neither row runs Find Best while a TUN is already up, so CONFIG-011's "whether VPN is active" stays unclaimed. |

RED on `786cfda9` sources with the final tests, and GREEN on HEAD, on both Pythons: see the
find-best-tun REPORT.txt. Still native: how long Find Best validates before its prompt on the
fixture; whether three gates cover it; which candidate wins; and every TUN-route item that
T7 left native.

### Windows scoped-TUN configuration and fault variants, offline build (2026-11-16)

Built offline in the scratch clone `builders/build-tun-variants` on `786cfda9` (the settled
TUN grant); nothing here has run natively. RED ran in an archive of `786cfda9`
(`.runtime/tun-variants-red`, removed after use) holding only the new and changed test
modules, one unittest process per failure type, on Python 3.14 and 3.12 with identical
counts (subtests included). The fault and configuration regressions build the lease that
`begin` leaves rather than calling it, so each fails on its own cause on the unfixed
source and not only on `begin`'s missing document argument. The logs are the build
clone's `.runtime/tun-variants-logs/{red,green}-{314,312}-<type>.log`, copied to
`.runtime/windows-parity-20261107/evidence/tun-variants/test-logs/` of the recovery
checkout.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The TUN halves of `prepare-commit-recovery`, `generated-custom-config` and `large-config` had no row, so the three scenarios stayed unmapped | `test_windows_tun_variants.PlannerVariantTests`; `test_native_scenario_windows.ScopedTunTableTests` (`test_the_rows_are_the_stages_variants_on_the_proxy_action`, `test_the_restart_rows_are_admitted_and_each_find_best_row_names_what_it_lacks`, `test_each_prompt_is_the_decision_tables_and_a_denial_joins_its_terminal`); `test_native_scenario_windows_matrix.TableTests`; `test_windows_uac_decision.PacketTests.test_table_values_are_what_the_case_modules_publish`; `test_windows_tun_stages.GeneratedInputTests`; `test_native_scenario_windows.TableTests` (`test_the_closed_names_agree_everywhere`, `test_setup_rows_are_never_evidence_and_product_rows_name_their_package`, `test_the_worker_doors_are_constants_of_their_rows`); `test_native_scenario_execution.NativeScenarioExecutionTest.test_windows_names_are_closed` | RED failures=14, errors=18: no such variant in `TUN_VARIANTS`, the scenarios mapped to `()`, no decision row, `proxy_variant` for every new harness, no sampled set (every grant sampled), and the closed name tables of `native_scenario_execution.WINDOWS_SCENARIOS` and `native_scenario_ssh`'s artifact roles without the new rows. The planner keyed a grant, its sampler and its approval on a `-grant` suffix; it now names the grants, the sampled grants, the document variants and the one variant with no prompt. `vpn-prepare-failure` has no decision row, profile gate or join; `vpn-commit-failure` is approved and joins its approval but has no collector. |
| A TUN row could select only `Owned B`, so no TUN row could carry a configuration or fault document | `test_windows_tun_variants.VariantBeginTests` | RED errors=12: `begin()` took no document cases. The stages now publish the proxy rows' own documents through `windows_runtime_branch_cases` (generated SOCKS, CUSTOM, large CUSTOM beyond the inline limit, unsupported inbound, owned-conflict listener), add and read back the location, then select it in VPN mode. The variant with no prompt publishes `scoped-tun-request-accepted`, never the pending event a decision would wait on. |
| A preparation failure in VPN mode was a known failure, never the row's pass | `test_windows_tun_variants.PreparationFailureTests` | RED failures=1, errors=1: `RUNTIME_FAILED` went to the unexpected-terminal path (`knownFailure`), and an `OK` was taken for a grant. It now passes only with A, pending B, config bytes and census as before the request, and settles the lease. |
| A commit-readiness failure after an approval had no recovery oracle | `test_windows_tun_variants.CommitFailureTests` | RED failures=8: `kept()` refused the recovered A (`uac-denial-lost-active-a-or-pending-b`). It now requires A's location and mode with a new runtime ID, its config bytes, the original runtime gone, the recovered owner and runtime unelevated, the `owned-conflict` bind in the runtime log, and no broker, route, stage or other runtime; the row's own off and census take the recovered A. An `OK` parks. |
| A grant never compared its runtime config with its ready record, and the sampler ran for any grant | `test_windows_tun_variants.ConfigurationTests` | RED errors=8: no `configuration` stage, and `traffic` ran the sampler for `custom-grant` (`KeyError: samplerInputPath`), whose CUSTOM config has no TUN, so its address would have left the guest. `configuration` requires the bytes the ordinary user reads to be the ready record's `observations.configuration`, the generated TUN and SOCKS server, or the CUSTOM document with only the product's management and probe changes. Only `restart-grant`, `find-best-grant` and `generated-grant` sample. |
| The dedicated driver refused the variants and had no configuration step or document closing for them | `test_windows_tun_variants.DriverVariantTests`; `test_windows_tun_grant.DriverGrantTests.test_only_the_restart_grant_reaches_the_collector_route` | RED failures=3, errors=5: `dedicated-finite-proxy-variants-only`. A configuration grant now runs begin with the branch cases, finish, configuration, the sampler only for `generated-grant`, its own off and both records, the census and the documents' close under its collector's hold; a fault variant has no hold, asks no collector and closes with the recovered A. |

Still native, all of it: whether the broker's log reaches `runtime-sing-box.log` after a
failed commit, whether the broker removes its private stage then, whether a large CUSTOM
document crosses the broker channel, the configuration digest the collector reads, and
whether a CUSTOM config in VPN mode keeps the product's direct-probe rules as in proxy mode.

### Windows Desktop Package run 43877068415 on `89b2e9c6`: three desktop tests (hosted CI, 2026-11-16)

`:desktopApp:test` on the hosted Windows runner finished 1452 tests with 3 failed and 81 skipped,
so no MSI was built. The saved log is the native RED evidence:
`.runtime/windows-parity-20261107/evidence/ci-89b2e9c6/windows-43877068415-full.log`. All three
are test defects. The SSH Routing bootstrap's tie to its owner's lifetime works natively: in the
same run, `DesktopHomeSshBootstrapCleanupNativeTest` ties a real child started with the product's
launcher, and passed.

| Failure type | Regression | Cause and fix |
| --- | --- | --- |
| A fake child had no pid, so the platform tie warned on Windows only | `DesktopBootstrapCleanupTest.theBootstrapDeletesItsConfigurationBeforeTheDownloadAndEndsTheChildAfterIt` | The test gave `DesktopHomeSshBootstrapProxy` its `FakeChild`, a `Process` with no `pid()` override, and kept the default `tie`. On Windows, `tieToOwnerLifetime` calls `process.pid()`, and `Process.pid()` throws `UnsupportedOperationException` for any process that is not an OS process. Elsewhere the tie returns null before that call, so the test never failed off Windows. The test now injects a recording tie and asserts the order tied, destroy, released, untied on every platform. RED is native only (this run). The tie with a real `ProcessImpl` keeps its native coverage. |
| The probe passed Join-Path output to a reflected method (second site) | `DesktopWindowsNativeHelperPinSharingTest.theNativePinSharingProbePassesCmdletOutputToReflectedMethodsAsStrings` | The junction checks added by `4de91184` called `$method.Invoke($null,[object[]]@($empty,$null))` at line 97 of `windows-native-pin-sharing-probe.ps1`. `MethodInfo.Invoke` cannot convert the PSObject that Join-Path returns to the `string` parameter of `PinParents`. This is the same failure that `f5246b75` fixed for `$pinned` (run 43474296998). The probe now passes `[string]$empty`. The regression reads the probe on every platform and refuses any cmdlet-output variable passed uncast to `.Invoke(`. It was RED on the unfixed probe (line 97, `$empty`) and is GREEN on the fix. The probe's junction and `Linked` checks run natively for the first time on the next Windows run. |
| A failure in the witness test was replaced by its cleanup's sharing violation | `DesktopWindowsPinnedFolderJunctionNativeTest.nativeFolderOthersMayWriteIsUsedOnlyBesideAnEntryTheUserCanOpen` (native only) | The `finally` deletion of `drop\dropped.txt` threw `FileSystemException` 32 and replaced whatever happened first. Only a handle without delete sharing on that file explains 32. The test's own `assertFailsWith { native.open(dropped, PINNED_DIRECTORY) }` leaks exactly such a handle when the open succeeds, and so does the refused `DesktopWindowsTransferPins.open`, whose pins are never closed when it succeeds. Every pin opens with `FILE_FLAG_BACKUP_SEMANTICS`, so a token with `SeBackupPrivilege` enabled reads the private file despite its DACL. That is the probable cause on the hosted runner, but the run that would show it has not happened yet. The test now runs impersonating its process with backup and restore disabled, as an interactive user's process runs (it names any it disabled in its messages). It closes whatever an unexpected open returns before it fails, and it deletes the tree with bounded retries that never hide the body's own failure. Not a PLATFORM-003 defect: the pins were closed and `mine.txt` was deleted before `dropped.txt`. Open: if the next run's messages show the privilege was enabled, decide whether the product's witness search should refuse an entry that only a privilege opened. |
### The publisher observer's first Windows CI run (`89b2e9c6`, run 43877068415, 2026-11-16)

Windows Desktop Package, step `Verify Windows readiness native causal guards` (hosted runner, Python
3.12, elevated `runneradmin`) ran the observer type's Windows tests for the first time; the Mac skips
them. Two failed. The log is kept privately as
`.runtime/windows-parity-20261107/evidence/ci-89b2e9c6/windows-43877068415-full.log`. Both were the
tests' premises, not the tools: the publisher's census and backup open are unchanged.

`WindowsCensusTests` censused `sys.executable`. The census matches every process by image leaf, so it
also named the test runner itself: `agent_test_runner.py` takes one `--test-id` per test, about 50
arguments, over the 16 that `Argv` and `census_rows` both bound, hence `PUB_CENSUS_ARGV`. A guest's
census names only product images, whose argv is short (the runtime is `sing-box run -c <config>`), so
the bound stays. `test_the_publisher_backup_open_and_census` would have hit the same refusal after its
`setUp`. Both now census a copy of `cmd.exe` under a fresh name that starts `ping`, as the observation
test already did. The children test waits for `ping` before the snapshot.

`WindowsReaderTests.setUp` made the file SYSTEM's alone with `icacls /inheritance:r /grant:r
*S-1-5-18:F`, and the runner then read it. That command drops only ACEs flagged inherited. The file
was made under `tempfile.mkdtemp()`, whose mode `0o700` directory grants SYSTEM, Administrators and
OWNER RIGHTS; a grant that survived the edit let the elevated administrator read the file. Which
grant survived was not observed on the runner. `setUp` now sets the whole DACL, protected, with
`SetNamedSecurityInfoW`: SYSTEM granted and this token's own user explicitly denied. It then reads
the DACL back and checks it before it checks that an ordinary read is refused. The backup open must
still read the file past that deny, which is as strong a proof as before.

| Failure type | Regression | Notes |
| --- | --- | --- |
| A census test over the interpreter's image named the test runner, whose argv is over the bound | `test_windows_update_grant_collectors.WindowsHarnessPremiseTests.test_no_census_runs_over_a_shared_image` (offline; RED on the `89b2e9c6` sources: 2 of 3 subtests); native: `WindowsCensusTests`, `WindowsReaderTests.test_the_publisher_backup_open_and_census` | Test premise. Only the next Windows CI run confirms the native tests. |
| An icacls edit left a grant that let the elevated runner read a file meant to be SYSTEM's alone | `WindowsHarnessPremiseTests.test_the_system_alone_file_is_set_whole_and_read_back` (offline; RED on `89b2e9c6`); native: `WindowsReaderTests` `setUp` | Test premise. The surviving grant was not observed. Only CI confirms. |
### Windows scoped-TUN reserved cases, offline build (2026-11-16)

`dns-ws-ssh-cache-resources` and `pipe-storage-races` had no row (`()` reserved) and no
case module. Five failure types close here, each with RED on an archive of `786cfda9` plus
the final test modules and GREEN on the fix, identical on Python 3.14 and 3.12
(`test_windows_tun_reserved`, with the two touched `test_windows_tun_grant` tests):

- Rows unbuilt (`TableTests`, 5 tests): RED failures=1, errors=10 (no row, decision row or
  driver role). The scenario table now maps `dns-ws-ssh-cache-resources` to
  `windows-scoped-tun.resources-grant` and `.ssh-grant`, and `pipe-storage-races` to
  `.stage-squat` and `.resources-grant`; each has its one `vpn-broker` approve decision row.
- Stages hooks (`StagesHookTests`, 6 tests): RED errors=16 (`begin` takes no case). A
  resources row's refused capture before its request, the case's journal step before the
  decision's one event, and the squat's own `CONFLICT` terminal, which alone passes.
- Case module (`Case*`, `BeforeDecision`, `Window`, `SshWindow`, `AfterOff`, 17 tests):
  RED failures=17 (no `windows_tun_reserved_cases`).
- Stage observation (`StageObservationTests` and the real-observer grant test, 5 tests): RED
  errors=13. The TUN collector's ready record now carries `observations.stage` (the runtime's
  stage, its entries, every `path` with its context, the cache, local rule-set digests, and
  each ssh outbound's key form with only the public fingerprint of an inline key) and
  `helperInvocation.pipeName` from the broker's own argv, joined to the owner and runtime.
- Driver route (`DriverReservedTests` and the variant-set test, 4 tests): RED failures=2,
  errors=3 (`dedicated-finite-proxy-variants-only`).

The collector source changed, so its contract pin and the whole SYSTEM collector chain's
pins were re-derived to a fixpoint. Nothing has run natively: the stage's ACL reads by
SYSTEM, the broker's command line through `NtQueryInformationProcess`, the product's
terminal codes for the refused capture (`UNSUPPORTED`) and the squat (`CONFLICT`), sing-box's
acceptance of the custom config (h3, `clash_api`), the cache publication, and the SSH chain
under the TUN are all for the first direct discovery run (TEST-007).

The authentic stage controls' `TunCustodyCases`
(`windows_lifecycle_runtime/stages/controls.source`) still faked a runtime at
`C:\Temp\owned-runtime.exe`, so the new stage observation refused them with
`tun-runtime-private-stage` (`test_windows_lifecycle_cases`, 1 failure;
`test_windows_lifecycle_capabilities`, 3 failures). The broker always runs the runtime as
`sing-box.exe` in its `vpn-control-vpn-<uuid>` stage under ProgramData, so the requirement
stands and the fake now models that layout and the broker's argv (pipe, owner, runtime
digest), with the stage listing and the argv read as inert seams, and asserts the ready
record's stage path and pipe. Its provenance records the adjustment and keeps the
historical digests (fixture adjustment only, no product change, no regression).
### Update fault rows: a failing MSI and a counterfeit storage root, offline (2026-11-13)

Built offline in the clone `build-update-faults` on `9a8db1e5` (the 1113 wave with T1); nothing here has run
natively. Track T5 of the 2026-11-13 coverage audit. Both rows were refused
`windows_scenario_update_fault_unavailable`, so msi-installer (windows-native-cli) and
protected-storage-adversarial (windows-installer-lifecycle) could never pass. `native-install-failed` had no
failing MSI to serve: the product's MSIs carry no LaunchCondition table (`FailingMsiProof`), and the paused
in-guest derivation (`windows_failing_msi/failing_msi_fixture.py`) refuses them. `protected-storage-rejected` had
no counterfeit root, and its case and the dedicated driver each parked it whatever the product answered, so a
run of it was always `unknown`. RED ran in a worktree of `9a8db1e5` holding only the new regression module and the
changed workflow contract test, one unittest process per failure type, on Python 3.14 and 3.12 with identical
counts (subtests included); the before-images of the seven changed sources, and the host job as `c8d69090` had it
for the last row, are under `.runtime/update-faults/before/` of the clone, beside the RED, GREEN, mutant, pin and
selector logs.

| Failure type | Regression | Notes |
| --- | --- | --- |
| `native-install-failed` had no failing-MSI producer (refused `windows_scenario_update_fault_unavailable`) | `test_windows_update_faults.FailingMsiAdmissionTests.test_the_failing_msi_row_is_admitted_with_the_package_its_pair_derived`, `test_a_failing_msi_that_is_not_this_pairs_declared_one_is_refused`; `FailingMsiJobTests.test_the_failing_msi_is_served_in_the_targets_place_and_its_grant_stages_are_tooled`, `test_a_failing_msi_receipt_that_names_another_target_or_package_stops_before_any_task`; `scripts/test_windows_update_fixture_workflow.WindowsUpdateFixtureWorkflowTest.test_the_failing_msi_is_derived_from_the_verified_pair_and_uploaded_beside_it` | The fixture workflow derives the pair's failing MSI after the pair is built and verified (`scripts/windows_native_failure_msi.py`, msi.dll's database API only). It is a copy of the target with one change set: a new LaunchCondition table whose one row has the condition `0`; its action at InstallExecuteSequence 100, after FindRelatedProducts and AppSearch and before RemoveExistingProducts (798) and InstallInitialize; and a new package code. The builder reads every table, user stream and summary property back and refuses any other difference, then uploads the MSI with `native-install-failure.json` and both snapshots. The row takes them as `faultPackage` (kind `desktop-update-fault-package`: a frozen set holds one package per kind) and `faultReceipt` (`desktop-update-fault-receipt`) of the pair's frozen set. Admission joins the receipt to the target, to the failing MSI and to the declared delta (`fault_receipt`). The job serves the pair's receipt with that one asset in the target's place and never stages the target's bytes (`served_fault_receipt`). Its stages are `before-install`, `fault-ready` (the derivation receipt, which the owner holds pinned), `authorization`, `terminal-actors` (also the worker's own `worker-result.json`) and `returned-cleanup`. The case was already written for this variant: FAILED with the worker's MSI result neither 0 nor 3010, the base in place, `--version` of the base, the next owner answering the same RUNTIME_FAILED. RED (4 tests): `FAILED (failures=11)`; workflow RED (1 test): `FAILED (failures=1)`. GREEN: OK. `scripts/test_windows_native_failure_msi.py` (10 tests) checks the producer itself against the product's real execute sequence through a database-API peer that applies the three statements as the engine does; it has no RED, since the producer did not exist. Release hygiene runs it. |
| `protected-storage-rejected` had no counterfeit-root producer (refused `windows_scenario_update_fault_unavailable`) | `FailingMsiAdmissionTests.test_the_counterfeit_root_row_is_admitted`; `CounterfeitJobTests.test_a_clone_whose_product_made_its_own_root_stops_before_any_task`; `CounterfeitCaseTests.test_a_root_that_already_exists_is_never_taken_for_the_counterfeit`, `test_the_binding_must_be_the_jobs_fixed_form` | The job binds the counterfeit: the product's machine root `ProgramData\vpn-control-install-jobs`, owned by the ordinary user with full control (`O:<user>G:<user>D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;<user>)`), and one canary file naming the operation. The case refuses any other binding with its inputs, before any effect, and plants both create-only as the ordinary user right before `fault-ready` (`plant_counterfeit_root`, `CounterfeitNative`). A root that already exists is never taken for the counterfeit. A clone whose own grant made the real root stops at publish, from a SYSTEM listing (`protected_root_present`), before any task. `fault-ready` (the unchanged pinned collector) proves the root user-owned and refused by the machine policy, and the canary's bytes; the case joins SYSTEM's openings to the objects it made. RED (4 tests): `FAILED (failures=6)`. GREEN: OK. |
| `protected-storage-rejected` parked unconditionally, in its case and again in the dedicated driver, so every run was `unknown` | `CounterfeitCaseTests.test_a_refused_counterfeit_root_settles_passed_with_proof_and_leaves_nothing`, `test_each_refusal_passes_and_any_other_definite_answer_is_a_known_failure`, `test_an_accepted_install_parks_with_the_counterfeit_kept`, `test_a_root_or_canary_that_changed_parks_and_is_never_removed`, `test_a_counterfeit_that_could_not_be_removed_parks_even_with_everything_else_closed`; `CounterfeitJobTests.test_terminal_actors_waits_for_every_helper_process_then_serves_the_counterfeit_as_system_saw_it`, `test_a_helper_process_that_never_leaves_keeps_the_outcome_unknown`, `test_a_root_still_there_or_changed_after_a_passed_task_is_this_rows_failure`, `test_a_known_failure_keeps_what_system_listed_after_the_task`; `CounterfeitDriverTests.test_a_settled_counterfeit_ends_with_its_own_result`, `test_without_its_own_proof_the_row_still_parks` | The job serves `terminal-actors` only once a SYSTEM census of the installed helper image finds no process left. From the product's code: its coordinator exits on the refused root, and its original-user worker polls until its ten-minute authorization deadline. Past 900 s the job ends UNKNOWN `counterfeit_installer_actors_live:<n>`, with the fence open. That stage proves the root and canary as `fault-ready` saw them, and the job lists the root as SYSTEM for the receipt. The case settles (`settle_counterfeit`): passed for a refusal (OUTCOME_UNKNOWN, RUNTIME_FAILED, PERMISSION_DENIED); failed for any other definite answer, an expired prompt's CANCELLED among them. Either needs SYSTEM's view and its own unchanged, the root holding the canary alone, the same owner, configuration and disconnected runtime, the base registration and pinned files, then the serve quit, the fixture closed and the counterfeit removed through handles of its recorded volume and file index. An accepted install, an unreadable reply, a changed root or canary and any failing step park, and a counterfeit made but not removed parks (`update-counterfeit-root-retained`). The driver accepts 0 or 1 only beside that settlement proof (`dedicated-counterfeit-settlement-unproven` otherwise). The row takes no close hold, which releases a driver result of 0 alone. For a pass, the job also needs the root it listed at `terminal-actors` to hold the canary alone and the root absent after the task (`counterfeit_root_changed`, `counterfeit_root_left`). RED (11 tests): `FAILED (failures=24)`; on `9a8db1e5` every outcome parked, first as `protected-storage-scenario-cannot-return-known-success` or `update-scenario-failed-with-retained-owned-resources`, and the job ended `collector_stage_unserved:before-install`. GREEN: OK. |
| A failed grant's next owner was checked against the target's files (predicted; no row reached it before) | `FailingMsiJobTests.test_the_failing_msi_is_served_in_the_targets_place_and_its_grant_stages_are_tooled` | `returned-cleanup` validated the returned owner's image against the target install's inventory. After a failed install, the next owner the case starts runs the base's CLI, so every native-install-failed run would have ended UNKNOWN at its last stage. It is now checked against the files the variant leaves. RED on `c8d69090` less this one hunk (the unfixed lines of `9a8db1e5`, `.runtime/update-faults/red-returned-owner.hunk.txt`), since on `9a8db1e5` no row reaches the stage: `FAILED (failures=1)`, the job ending `collector_stage_failed:returned-cleanup:collector_returned_actor`. GREEN: OK. |
| The counterfeit row's wait took a helper process that SYSTEM's census listed but could not open as gone (found reviewing `c8d69090`, before any run) | `CounterfeitJobTests.test_a_helper_process_the_census_could_not_open_is_waited_for`, `test_a_helper_process_the_census_never_opens_keeps_the_outcome_unknown`, `test_a_helper_process_listed_again_at_terminal_actors_leaves_the_outcome_open` | The publisher's census lists every process whose snapshot name is the helper's, and one it cannot open, or that has just exited, carries only its ids. `c8d69090` ended the wait on the opened rows alone, and accepted `terminal-actors` the same way, so a worker SYSTEM failed to open counted as gone and the case could settle while the product might still act. The wait now ends only on a census that lists no such process at all, and `terminal-actors` refuses a census that lists any: UNKNOWN `collector_stage_failed:terminal-actors:collector_counterfeit_terminal`, with the owner left waiting. A process that has exited drops out of the next census, so a pass costs at most one more poll. RED on `c8d69090` holding the final regression module: `FAILED (failures=3)`. GREEN: OK. |

Seventeen loosenings of the fix (`.runtime/update-faults/mutants.py`, a worktree of `4aeb080f`, Python 3.14) each
turn their named regression red: a settlement that passes any answer, accepts a handoff, ignores SYSTEM's view or its
own, ends known with the counterfeit kept, or never plants it; a job that serves `terminal-actors` while a helper
lives, takes a helper process SYSTEM could not open as gone (at the wait, or in that stage's own census), trusts the
case alone, skips the publish listing, serves another parent's MSI or binds no worker result; a driver that takes any
result; an admission that takes any delta; and a builder that allows an early change or takes any delta.

Changed expectations, not new failure types: `test_native_scenario_windows.UpdateTableTests` and
`TableTests.test_the_closed_names_agree_everywhere` (via `native_scenario_ssh.SCENARIO_ARTIFACT_KEYS`) admit the two
rows and name the failing MSI's two artifacts; `test_native_scenario_windows_matrix.TableTests` counts the
counterfeit row among the admitted installer-lifecycle rows; `test_windows_uac_decision.CancelledGrantUpdateTests`
and `CancelledGrantDriverTests` and `test_windows_ordinary_task.DedicatedDriverControls` keep the earlier rule that
the counterfeit row never ends known on a grant's cancellation proof, now through the settlement proof.

Why the settlement cannot hide a real failure:

- A pass needs positive proof of every safety fact, from SYSTEM and from the case: the product's answer is a
  refusal from the original controller; no process of the installed helper image is left; the root and canary are
  the very objects the case made, unchanged, the root holding the canary alone; the base registration and every
  pinned base file are in place, and SYSTEM reads the base back after the task; the counterfeit is gone. A missing
  fact keeps the owner waiting or fails a check; it never counts as a pass.
- Any other definite answer, an expired prompt's CANCELLED included, ends `failed`: the matrix records it, and a
  settled failed run on the evidence package blocks the scenario for that package (TEST-007).
- An accepted install (an installer job exists somewhere), an unreadable reply, a changed root or canary, a helper
  process that never leaves and any failing closing step still park: `unknown`, which blocks the scenario too and
  is never replayed; the fence stays open and reconciliation reads the original's status.
- The case removes only what it created alone, through handles whose volume and file index it recorded at
  creation; a root that existed before is never taken for the counterfeit, and a clone whose grant made the real
  root stops at publish from a SYSTEM listing, before any task.
- Before this change every run was `unknown` whatever the product did, so a wrong product answer could never be
  told from a right one; now each lands in the class its evidence proves.

Pins renewed to a fixpoint with `.runtime/update-faults/renew_pins_t5.py` (T1's chain plus the case module's
links): the dedicated driver's `CASE_SHA`, the planner's `DEDICATED_CASES` and `DEDICATED_DRIVER_SHA`, the
owner's held-driver literal, `test_windows_public_updater.ROWS`, the selector's reviewed versions of the driver,
the case module and the changed declared test loaders (appended), the `readiness_vm_dispatch.json` `sourcePins` of
`windows_ordinary_task`, `windows_scenario_host_job`, `native_scenario_windows` and `native_scenario_ssh`, and the
selector's entry for that manifest. No file of `readiness_windows._source_pins()` and no SYSTEM collector source
changed.

Native only:

- The msi.dll derivation runs first on the Windows fixture builder; its read-back check refuses any change beyond
  the declared one (a summary property msi.dll might stamp on commit would stop the dispatch there, before any VM).
- That Windows Installer ends the failing MSI with 1603 at LaunchConditions under UI level NONE, before
  RemoveExistingProducts, so the base stays; that the coordinator then publishes FAILED with RUNTIME_FAILED and the
  next owner answers the same.
- What the product answers to the counterfeit root (OUTCOME_UNKNOWN expected from the code: its owner can no longer
  read its job store), and that its coordinator exits and its worker leaves within its ten-minute deadline.
- That the ordinary user can create `ProgramData\vpn-control-install-jobs` (Users may create folders there by
  default) and delete its own canary and root.
- Every grant stage of both rows.

Ported onto the integrated wave (2026-11-16) in the clone `reconcile-update-faults`, on top of update-variants,
which had already made `participating-copy-lock` pass its fault through `Job._fault_inputs()`. That method is now
the one fault-input value for all three fault rows: it carries `native-install-failed`'s derivation receipt (the
published pin's path, digest and size) and `protected-storage-rejected`'s counterfeit binding, and the case's
`faultInputs`, the `fault-ready` collector's `faultBinding` and the counterfeit row's `terminal-actors` binding are
that value. No new failure type: every regression above runs unchanged against it. Changed expectations only:
`test_native_scenario_windows_matrix.GRANTS` names `native-install-failed` (its authorization stage observes the
approver), the faults case inputs carry update-variants' `upstreamFixture` key, and
`test_workflow_jdk_order.GRADLE_TEXT_ONLY` reviews `scripts/windows_native_failure_msi.py` and its test, which name
the fixture build in docstrings only.

### Fourth native document row: a sealed spool changed after its seal was run, and the row parked (native, 2026-11-16)

`windows-document-acceptance` (direct operation `ade9c4da`, package 2.2.18 of `60017226`, tools of
`3e559abd`, TEST-007 discovery) ran past the folder-pin defect (2,678 events) and ended UNKNOWN,
`job_exit_unknown:owner-parked`: `scenario-failure-with-retained-child`, `errorClass` `Refused`, frames
`windows_ordinary_process_owner.py:1336`, `:1123`, `windows_document_cli_cases.py:163`,
`windows_document_native.py:740`, `windows_document_client.py:283`, the serve (child 2) running. The last
events are `document-spool-mutated` (a same-length `control-snapshot` naming `contexts[51]` written over the
held, sealed spool) and the honest reference's `document-exchange`, which read one whole 37-byte frame and
closed its socket. Its sha256 `cc0f2ba7c0b358866473b781264fc7e7a02ae48be340c52204e4e51e1f4e6c5d` is that of
the JSON frame of `cli-response\terror\t1\tQ09ORkxJQ1Q`, `DesktopCliResponse.failure("CONFLICT")`: the
owner read the changed bytes, ran the foreign controller's snapshot and `DesktopHeadlessSession` refused
it. The original bytes would have answered the snapshot. Evidence:
`.runtime/windows-scenarios/ade9c4da-fc42-4af6-901d-910ea9ddbc2e/evidence-1.zip`; the bundle that ran,
`family/bundle-ade9c4da-fc42-4af6-901d-910ea9ddbc2e/`, holds the `3e559abd` tool bytes. The product source
of `60017226` equals `3e559abd`'s for every file on this path. Before-images, RED and GREEN logs:
`.runtime/windows-parity-20261107/evidence/doc-accept-park/`.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The owner ran sealed command bytes changed after their seal (PRODUCT) | `DesktopSealedSpoolIntegrityTest` (`aSealedSpoolChangedAfterItsSealIsNeverRunAndGetsNoReply`, control `theUnchangedSealedSpoolStillRuns`) | Sealed content is immutable (cli.md, transport step 3). `DesktopControlDocuments.consume` read through `ControlTransferStore.acquire`/`Consumer.read`, which return the spool's current bytes, and `DesktopControlTransferSpool.sha256()` is the running digest of what was appended, so nothing compared the seal with what was read. `consume` now hashes the bytes as it reads them and refuses, before any parser, unless their count and digest are the seal's; the server then closes without a reply. The test runs the real `DesktopActivationServer` with the headless session's controller check, uploads the native command, rewrites the payload file in place with the same-length foreign one and sends the honest reference. RED on `3e559abd`: the reply `cli-response\terror\t1\tQ09ORkxJQ1Q`, the native frame. GREEN: no reply and no command handled. The check costs one more SHA-256 pass over the command document; `DesktopLargeExportCliProcessTest` (14 MiB import) passed on the fix (import 108 s), but on a host at load 20 to 25 it also failed on both the fixed source (the 120 s import bound, and once a client `TIMEOUT`) and the unfixed one (a later step exiting 2), so its timing there is not evidence either way. Native only: that a held Windows writer can still change the spool (the harness opens it sharing read, write and delete) and that the installed owner then closes. Android's `AndroidControlDocuments.Input` streams the same unverified consumer bytes to its parsers; its spool is app-private, and it is not changed here. |
| A finished, answered mutated-spool negative parked the clone (TOOL) | `test_windows_document_spool_admission.AdmittedSpoolTests.test_an_answered_mutated_spool_closes_as_the_named_known_failure`; controls `test_the_fixed_product_closing_without_a_reply_passes_the_adversary`, `test_a_partial_reply_keeps_every_handle_for_the_park`, `test_a_release_that_cannot_close_its_handle_parks_unknown`, `test_the_reply_record_names_only_a_typed_code` | `mutate_sealed_spool` kept its writer, payload and spool-folder handles after `Client.negative` refused an answered exchange, so the CLI cases' `close_known` saw held fixtures and the owner parked, although the reply was a whole frame and its socket closed. Now only `document-negative-admitted:mutated-sealed-spool`, with the last exchange `response-complete`, its socket closed, no secondary error and no open socket, journals `document-spool-mutation-admitted` (the reply's status, exit code and typed code only, the reply frame's size and digest, the held bytes' digest and whether they are the replacement), closes exactly those three handles and re-raises, so the owner quits its serve once and ends 1 as that named failure. Nothing is sent again, discarded or deleted; the product erases its spool at the quit. `Client.negative` keeps the decoded reply on the refusal for this record. A partial frame, a timeout or any other error keeps every handle for the park, and a handle that cannot close parks `document-spool-admitted-release-unknown`. The test runs the real owner, function and client over a socket pair to a logical owner writing a real temporary spool. RED on the `3e559abd` bytes (`fixtures/windows_document_spool_admission/`): `(None, [("scenario-failure-with-retained-child", "Refused")], [])`, the native signature, on Python 3.14 and 3.12. GREEN: exit 1, one quit, the three handles closed and the reply recorded as `CONFLICT`, frame 37 bytes `cc0f2ba7...`. |

The next native run of this row on a package built from this fix must show
`document-negative` with `label` `mutated-sealed-spool` and `observed` `clean-frame-eof`, then
`document-spool-adversary-state-unchanged` passing and the segment going on. On the 2.2.18 package it must
end as the known failure `document-negative-admitted:mutated-sealed-spool` (owner exit 1, the serve quit
once), with `document-spool-mutation-admitted` naming `CONFLICT`, never as UNKNOWN.

### A run reply that did not decode left the clone UNKNOWN (harness, from 906a0bb7, 2026-11-16)

`windows-query-owner-gui-reconnect` DIRECT `906a0bb7-4879-4b91-8d53-24612b097c92` on clone NC `42d96689`,
package 2.2.18 of `60017226` (`sha256-14e0c51c...`), after reset `b6e4bf24`, tools of `93b7ac64` (bundle
`faa5e62a`). Submitted 18:45:51Z, it ended at 18:51:32Z as `job_exit_unknown:system_run_unreadable`: driver
exit 3 at stage `run`, the run's reply never decoded (task `events` 0, no state), not parked, no evidence.
Exit 3 is outside `KNOWN_EXITS`, so every later job on NC refuses `prior_job_exit_unknown` and the clone was
stopped with its disk kept. The same row passed as `30975bc9` (tools of `450b8764`).

What was unreadable is not known. `stage_run` mapped a nonzero exit, a signal, a truncated stream, any
stderr, a stdout that was not base64, gzip or one JSON object, and every actor or boot custody check of
`windows_artifact_transfer.decode_guest_result` to the one code, and the terminal that tells them apart
stayed in the VM root on the VM host (`direct-guest-249e13e6-b9d4-5b6a-a365-c204301710eb.terminal.json`, the
uuid5 of the operation and `system-run`, beside `qga.wire` in the job's data directory); it was not read
for this entry. What the evidence does rule out: an oversized reply (a finished run's result holds about
six event rows, far under the 64 KiB bound), a timeout mid-read (that ends `guest_program_deadline` or
`guest_exec_status_lost`) and a mix of bundle generations. Not a regression either: the run template,
`windows_ordinary_task_owner.ps1`, `windows_artifact_transfer.py` and `windows_postboot_action.py` of
bundle `faa5e62a` equal those of `30975bc9`'s bundle byte for byte, `git diff 60017226 93b7ac64` touches
none of them nor `stage_run`, `guest_program` or `decode_stdout`, and `faa5e62a` differs from `f0cb6a1c`
(no-tray-close `8f813bb8` passed through the same run path at 18:11Z) only in the document and SSH relay
modules and the manifest; document-acceptance `2f9fdc96` and ssh-relay-transfer `c63a36c3` then passed on
`faa5e62a`. The receipt's `guestPrograms` 23 equals `30975bc9`'s count through `system-run` and the read-only
`evidence-zip` copy, so that copy ran too and also failed (its known failure is dropped once the code is
UNKNOWN): two consecutive SYSTEM programs failed at about 18:51Z. The VM host was congested then: the NE2
create was refused `host memory pressure is not normal` at 18:45Z and NE2 booted on the same host from
about 18:49Z to 18:50:51Z. Two causes fit both failures and stay unconfirmed: a move of
`Win32_OperatingSystem.LastBootUpTime`, which Windows shifts when it corrects its clock (the run's closing
then throws `BOOTSTRAP_ACTOR_OR_BOOT_CLOSING`, and the next program's opening refuses
`GUEST_BOOT_OR_ACTOR_MISMATCH`), or a failing CIM call in `Read-ProgramBootstrap`. Original output,
journal, before-images and logs: `.runtime/windows-parity-20261107/evidence/query-unreadable/` of the
recovery checkout.

Why it stayed UNKNOWN: the run deletes its task and then reaches its boot-bound closing and its reply, and
nothing in the guest kept what it had found; the owner's journal and the status file do not prove the task
was deleted. Built offline on `9f5b1995`; nothing below has run natively. RED in an archive of `9f5b1995`
holding only the changed test module: `Ran 7 tests`, `FAILED (failures=18, errors=2)` on Python 3.14 and 3.12,
the query row ending `(3, 'system_run_unreadable')`, the native signature. GREEN: the same 7 OK on both.

| Failure type | Regression | Notes |
| --- | --- | --- |
| An ended program's undecodable reply named nothing | `test_windows_scenario_host_job.JournalRuleTests.test_an_unreadable_run_reply_names_why_in_finite_words`; `test_nonzero_system_run_exit_is_unknown_not_a_refusal` | `unreadable_reason` names the reply in finite words: `exit_<n>` or `stderr`, followed by the first code its stderr names that the rendered program holds as a literal (`RUN_*`, `BOOTSTRAP_ACTOR_OR_BOOT_CLOSING`, `GUEST_OUTPUT_BOUND`) or else the first cmdlet its error record names that the program calls (`Get-CimInstance`); `signal`; `truncated`; `output_bound`, `gzip`, `base64`, `utf8`, `json`, `shape`, `duplicate_key`; `custody:transfer_*`. No other guest text crosses (a private path in stderr stays out). The failure is `system_run_unreadable:<reason>`. RED: all nine cases and the no-result case end with the bare code. |
| A finished run whose reply did not decode blocked the clone | `RebootFamilyTests.test_the_query_row_whose_run_reply_did_not_decode_ends_known_from_its_durable_result`, `JournalRuleTests.test_an_unreadable_finished_run_is_read_back_from_its_own_result_and_ends_known`, `ClosedDoorTests.test_the_run_leaves_its_result_create_only_before_its_closing_and_reply`, `SourceTests.test_sources_are_ascii_and_within_the_largest_proven_bound`; controls `test_a_durable_result_that_is_open_or_not_this_runs_own_stays_unknown` | The run template now writes `{schemaVersion, operationId, runPid=$PID, run=$r}` create-only to `system-run-result.json` in the SYSTEM workspace (the ordinary user may only read it) after its body and before the boot-bound closing and the reply, inside its own try, so a failed write leaves the reply as it was. On an undecodable reply `Job._unreadable_run` reads that file with the guest agent's file read (no program, no boot binding), keeps it, and accepts it only when it names this operation and the run's own pid with exactly those keys and `productOperation` false. A `task-finished` result whose task was deleted and whose `sourceClosing` holds is the known failure `system_run_unreadable_settled:<reason>` (exit 1), never a pass: the closing custody is unproven, `installedPackage` stays false, the read-only evidence copy follows and the next job is admitted. Nothing is run again. An open state (`deadline`, `owner-parked`, `post-launch-unknown`), a task not deleted, another pid or operation, an extra key or no file stays UNKNOWN `system_run_unreadable:<reason>`. RED: `(3, 'system_run_unreadable')` and no write in the template. |

Pins renewed: `readiness_vm_dispatch.json` `sourcePins.windows_scenario_host_job`, and the selector's
`nonPythonResources` entry for that manifest. `affected_agent_test_dependencies.json` also takes the current
digests of `test_ssh_privileged_program.py` and `test_macos_vm_resource_monitor.py`, which `3d8dac11` changed
without renewing their loader rows (neither changed what it loads). No file of `readiness_windows._source_pins()`
changed. `906a0bb7` itself stays UNKNOWN: its run wrote no result file, and its job exit is not rewritten.

The next native run of this row (a new operation on a fresh or reset clone; never a replay of `906a0bb7`)
must show either the pass or, if a reply is again undecodable, the failure word with its reason, for example
`system_run_unreadable_settled:exit_1:BOOTSTRAP_ACTOR_OR_BOOT_CLOSING`, `system-run-result.json` kept in the
job's data directory, exit 1 and the next job on that clone admitted. A reason naming the boot closing or
`Get-CimInstance` decides between the two causes above; for the former, the evidence-zip terminal of the same
job should show `GUEST_BOOT_OR_ACTOR_MISMATCH` with a moved `lastBootUpTimeFileTimeUtc`.

### A deny decision call refused `uac_transport_unsubmitted` under host congestion (native, 2026-11-16)

`windows-scoped-tun.restart-deny` DIRECT `9be1f7a6-4b8f-4b44-802e-c8f3078b1102` on clone ND `192e5a3d`,
package 2.2.18 of `60017226`, tools of bundle `f0cb6a1c`, reset `fa1bbc48`. The token
`uac-pending:vpn-broker:deny` was seen at 18:01:40Z; decision call 1 (decision `10ce297e`) refused
`uac_transport_unsubmitted` after 159.5 s: its gates took 0.7 s and the packet reached the transport at 19.6 s,
which never submitted it by its 112 s deadline. No key was sent. The refusal is typed and permits another
submit (`submitAgain` true), but the prompt expired first; the guest job ended exit 0 with its task deleted and
not parked, and collection stayed `collector_unavailable` with no decision terminal to join: unsettled, not a
pass. The Mac was at load about 24 (qualify calls 140 to 200 s) with the NE OOBE watch and an NC row in flight.
The retry `63c2290f-62d9-4a83-b82d-1412f81cd860` (new reset `4f4496e0`, no other guest submission in flight)
had its decision call 1 answered `input-ack-only`, attempt 1, prompt closed, in 16.94 s and PASSED. Output:
`.runtime/windows-parity-20261107/family/d6D3-deny.out`, `d7D3-deny.out`, copied to `evidence/query-unreadable/failure/`.

| Failure type | Regression | Notes |
| --- | --- | --- |
| A UAC decision packet was not submitted within its deadline under host congestion (ENVIRONMENT) | existing `test_windows_uac_decision.ExecuteInputTests.test_a_typed_unsubmitted_transport_refusal_permits_another_submit` | No defect: the decision refused before any effect, sent no key, and allowed another submit, as designed. Recorded so a second occurrence is recognised. Run a UAC decision row with no other guest submission, clone bring-up or qualify loop in flight on the same hosts. |
### Clone first-boot OOBE stuck, setup task result 73 (native, `db6df990` 2026-11-08 and `23824f97` 2026-11-16)

Two clones of image `637199a5` (`db6df990` regular; `23824f97`, NE, with `secondAdministrator`) never
finished their first boot: every qualification read `oobeInProgress` 1, `IMAGE_STATE_UNDEPLOYABLE`, no
console user, no `fixtureuser` profile, the guest agent running and no `ready.json`;
`VpnControlFixtureInitialize` ran from the last boot (`23824f97`: boot 17:36:38Z, result 73 by 17:52Z) and
ended 73, `install-agent.ps1`'s own 15-minute wait for setup. The agent is installed only after that gate
and the task is registered only by `SetupComplete.cmd`, which Windows runs after the machine OOBE set
`IMAGE_STATE_COMPLETE`, so both clones had completed the machine OOBE, the agent install was in flight, and
Windows then resealed to OOBE and restarted, and the restarted OOBE never completed. The preserved `ee0d45b1`
disk logs show the same sequence record by record: `COMPLETE`, `SetupComplete.cmd`, user OOBE as
`defaultuser0`, the agent service installed inside it, `CloudExperienceHostBroker` `COMPLETE ->
SPECIALIZE_RESEAL_TO_OOBE`, then a machine OOBE stopped at `UNDEPLOYABLE` after creating `defaultuser0`
again. Both start programs executed the same `INSTALL_AGENT` (sha256 in the fixture provenance); the
OneDrive policy (absent for `db6df990`), the second administrator (absent for `db6df990`), host load
(`db6df990` booted in 120 s) and the dark display (`23824f97`'s frame `4294a47a`; no input was sent) do not
separate the stuck clones from the good ones. Evidence: `clones/bring-up-5995.out`,
`tool-recovery/windows-sleep-20261106/public/{215945,222501,204209,210323}-*qualify*.stdout`, start programs
`.runtime/windows-vm-deploy/{8e0d0e2c…,d52b1d95…}/caller.py`; RED/GREEN logs and the patch in
`.runtime/windows-parity-20261107/evidence/oobe-stuck/`.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The agent install ran during the user OOBE, which can still reseal (TOOL) | `test_windows_first_boot_oobe.InstallerGateTests.test_windows_installer_starts_only_once_a_non_temporary_account_owns_the_console` | Windows sets `OOBEInProgress` 0 and `IMAGE_STATE_COMPLETE` before the user OOBE (clone `07831787` wrote `ready.json` while `defaultuser0` owned the console). The gate now also needs a console user that is not `defaultuserN`. A strict interpreter runs the gate on the preserved module both clones executed (RED: installer admitted before and during the user OOBE) and on the fix (GREEN), with phase values from the preserved replies. |
| A stopped OOBE had a guest agent only by accident (TOOL) | `...InstallerGateTests.test_a_stopped_machine_oobe_is_made_observable_and_never_reported_ready` | RED: the preserved gate ends 73 without an agent. A machine phase still incomplete when the wait ends now installs the agent for observation only (`ready.json` `setup-incomplete`, exit 75); a complete machine phase without a fixture logon ends 73 without installing. |
| Qualification reported a stopped OOBE only as `setupReady` false for 30 minutes (TOOL) | `test_windows_first_boot_oobe.QualifyNamedFailureTests` (stuck replies named, waiting and ready replies not, the fixed exit-75 record named) | MCP and CLI qualification add `setupFailure` (`windows_vm_guest.setup_failure`): `first_boot_oobe_stuck` when the machine phase is incomplete after the task ended 73 or 75, with `nextAction` `replace-fixture`. RED on `9f5b1995`: no field, generic `inspect-evidence`. No in-place recovery: the only nudges are input to an unreviewed OOBE page or forced setup state, neither of which leaves a faithful fixture. |

Routine suite: `agent_tools/tests/test_windows_first_boot_oobe.py` (affected selection of
`windows_vm_unattend.py`, `windows_vm_guest.py`, `mcp_server.py`, `native_next_action.py`). Native limits:
why Windows fails the user OOBE and which page the resealed OOBE waits on are not in the evidence (a
`disk-logs` read of the kept `23824f97` disk would show it); the fixed gate itself is proven only by the next
clones. The next clone created from these sources must show, in its first qualification, the console user
`…\fixtureuser` (or the visual administrator) together with `ready.json` `ready`, a `ready.json` time after
`defaultuser0` left the console, and no `ready.json` while `defaultuser0` is signed in; a clone that stops
in OOBE again must reach `setupFailure` `first_boot_oobe_stuck` within about 15 minutes of its last boot,
with the agent installed and `ready.json` `setup-incomplete`.
### Native scenario row speed (S6/QW7), offline (2026-11-16)

Built offline in the clone `builders/native-speed` on `a34e07cb`; nothing here has run natively. Not a
failure fix: 78 local rows (birth times, `.runtime/windows-parity-20261107/evidence/native-speed/breakdown.jsonl`)
spent a median 80 s before submit (the 1.2 MB program over the saved-program route every row, an admission
per call, a separate stage-check) and up to one 30-45 s status round after the job's end. Each new behaviour
keeps "recover by reading the original" and refuses before any guest contact when its proof is missing.
RED ran in a sparse worktree of `a34e07cb` holding only the two changed test modules (removed after use),
Python 3.14: 21 tests, 16 fail on their cause, failures=9 and errors=12 with subtests. The other five assert
that a caller who does not ask for the new behaviour sees none of it, so they pass on both. Logs:
`evidence/native-speed/test-logs/red-a34e07cb-py314.log` and the `green-*` logs beside it.

| Behaviour | Regression | Notes |
| --- | --- | --- |
| The 1.2 MB job body went over the saved-program route on every row | `test_native_scenario_windows.CachedBodyTests` | RED failures=1, errors=2: the body was never staged, and a submit took four calls. The body is staged once per host in the artifact cache; each row submits a 14 KB loader inline. The loader checks digest, size, owner and mode before it runs the body, and exits 2 (`host_setup:job_body_*`) otherwise. The loader over the cached body runs exactly what the single program ran. |
| Every SSH call of a row ran its own admission | `RowAdmissionTests` | RED errors=4: no `row_admission`. One admission carries a row's calls; every call still revalidates connection, boot and account when sent, and a call with no reply makes the next one admit afresh. MCP is unchanged. |
| The job's end was seen only at the next status round | `JobWaitTests` | RED errors=3: no `wait_job`. The host waits up to 110 s on the durable owner's `terminal.json` and liveness; it decides nothing, status still reads the original job, and nothing is replayed. |
| A product row after a passed row still needed a 7-minute reset | `test_windows_scenario_host_job.CleanStartTests`; `test_native_scenario_windows.CleanStartWiringTests` | RED failures=8 (subtests), errors=1. `clean_start=True` (direct route, product rows only) refuses `clean_start_unclean_job` unless every job since the install passed or was refused, then runs a read-only SYSTEM census before publish; anything left is `clean_start_drift:*`. A row right after its install records exactly what it did before. |
| Nothing measured where a row's time went | `DriverTimingTests`, `JobTimingTests` | RED errors=1 each. `timing.jsonl` (driver) and `host-timing.json` (collected) are not evidence, and a timing write that fails changes nothing. |

The private family helpers' change (no `sleep 120` between rows, `queue.py` resets only after a known failure,
drift or install-changing row, exit 3 stops a queue on an unsettled row) is a patch only:
`evidence/native-speed/family-helpers.patch`, with `helpers/simulate-{red,green}.log`. Still native, all of it:
the cache staging and inline submit on a fresh host, a second passing product row with `--clean-start` and its
census, a refused clean start after a failed row, a UAC row's job wait, and the measured row times.

### launchd relay restarted its finished job (integration, 2026-11-16)

Found while integrating the process-speed builders on `93b7ac64`: the macOS background-priority escape
(`agent_tools/launchd_escape.py`, used by `mcp_server._run` for managed agent commands and every command
bounded at 30 minutes or more) submits each command with `launchctl submit`, and launchd keeps such a job
alive: it starts `job.sh` again after every exit, immediately once a run outlasted the 10 s throttle, until the
relay removes the label. The restart truncated `out`/`err` before the relay's last read and began the
command again. Signature: `relay -- python -m unittest agent_tools.tests.test_agent_ci_shards` returned 0 with
16 bytes of stderr and no unittest summary (twice); a probe job exiting 0 restarted at +10 s and +20 s. The
same restart would have started a second SSH keeper child (`_run(..., timeout=1845)`) for a moment.
Fix: `job.sh` starts with an atomic no-clobber `started` marker, so only the first start runs the command and a
restart exits without touching its outputs.

| Behaviour | Regression | Notes |
| --- | --- | --- |
| A restarted job reran its command and replaced its outputs | `test_launchd_escape.RestartedJobTests` | Preserved `fixtures/launchd_escape/launchd_escape.before.source`: two starts of its `job.sh` run the command twice (RED); the current script runs it once and keeps out/err (GREEN). Portable POSIX, routine agent suite. |
| A relayed command longer than 10 s lost its output | `test_launchd_escape.RealLaunchdTests.test_long_command_keeps_its_complete_output_and_runs_once` | macOS only (real launchd). RED with the preserved relay installed: `(0, '', '', 2)`; GREEN: complete stdout/stderr and one run. Logs: `evidence/integrate-speed/launchd-relay-{red,green}.log`. |

### launchd relay limits, environment, selection and cleanup (review-speed 4-8, 2026-11-17)

Found by the independent review of `bf8d2da2` (`evidence/review-speed/REVIEW.md`, findings 4-8). The
`launchctl submit` job ran with launchd's soft nofile 256 (caller 1048576) and launchd's SSH_AUTH_SOCK/XPC_*;
that is the cause of the relay-only `test_tmux_public_intent_race` failures (`'submitted' != 'unknown'`,
reproduced with `ulimit -n 256`). `_run` escaped every command bounded at 30 minutes or more, including
`scripts/visual_review.py` (it posts GitHub statuses) and the SSH keeper child. A SIGKILLed relay left a job
that launchd restarted every ~10 s until logout; a lost exit status waited for the outer timeout; a non-zero
`submit` that had loaded the job could run the command both ways. Fix (`agent_tools/launchd_escape.py`,
`managed_agent_check.background_escape`, the escape line in `mcp_server._run`): a `gui/<uid>` plist job
(RunAtLoad, KeepAlive=false, ExitTimeOut, SoftResourceLimits = the caller's soft nofile/nproc/core/stack),
`env -i` plus exactly the caller's environment, a `started` marker the direct fallback must claim first,
137 for a job that ended without a status, self-bootout plus a watchdog for a vanished relay, a startup sweep
of `vpncontrol.check.*` labels past their bound or relay, and argv-only opt-in selection (private agent
runner plus a named allowlist of local pure-Python checks). Preserved unfixed sources:
`fixtures/launchd_escape/{launchd_escape,managed_agent_check,mcp_server}.bf8d2da2.before.source`.

| Behaviour | Regression | Notes |
| --- | --- | --- |
| `_run` escaped visual_review, the SSH keeper child and Gradle by timeout | `test_launchd_escape.RunSelectionRedGreenTests` | The exact unfixed `_run` + `background_escape` wrap all three (RED); the current ones run them directly and wrap only the allowlist (GREEN). `SelectionTests` enumerates native, guest, SSH, VM, release, remote, visual-review and keeper argv and every literal `_run` command and check-plan entry. Portable. |
| A failed submit after the job started ran the command twice | `FakeLaunchdTests.test_failed_bootstrap_after_the_job_started_ran_twice_RED_runs_once_GREEN` | Fake `launchctl` that starts the job and then fails: unfixed runs 2, current 1. Portable. |
| A lost exit status hung until the outer timeout | `FakeLaunchdTests.test_lost_exit_status_hung_RED_returns_137_quickly_GREEN`; `RestartedJobTests.test_restart_after_a_lost_status_left_none_RED_current_writes_137_GREEN`; `RealLaunchdTests.test_lost_exit_status_returns_137_quickly_and_leaves_no_label` | Unfixed still running after 12 s; current 137 in under 10 s (real launchd: 1.5 s). |
| A SIGKILLed relay left its job | `FakeLaunchdTests.test_sigkilled_relay_left_its_job_RED_job_stops_and_removes_itself_GREEN`; `RealLaunchdTests.test_no_label_or_process_remains_after_exit_sigterm_or_sigkill` | Unfixed job never removed; current job stops the command and boots itself out. |
| The job got launchd's limits and environment | `FakeLaunchdTests.test_job_gets_exactly_the_caller_environment_and_soft_limits`; `RealLaunchdTests.test_unfixed_relay_gave_launchd_limits_and_environment_RED`, `test_status_streams_cwd_exact_environment_and_limits` | Unfixed: nofile 256 and SSH_AUTH_SOCK/XPC_SERVICE_NAME (RED); current: the caller's soft limits and exact environment (GREEN). |
| Stale labels were never swept | `FakeLaunchdTests.test_startup_sweep_removes_labels_past_their_bound_or_relay` | Labels past their bound or with a dead relay (and legacy submit labels with a dead relay) are removed; live ones are kept. |

### Windows document cache row: the closed-state corruption step, offline (2026-11-17)

Built in the `doc-cache-b` builder clone on `efd774b0`, after the workspace-corruption product fix landed; nothing
here has run natively. `windows-document-cold.cache-bytes` read the committed cache back warm, closed and reopened
but never corrupted it, so `cache-digest-bytes` mapped to no row (above). Between the closed read and the reopen
the case now reads the committed `workspace.json` whole and, three times, with the product closed: places one
corruption (`changed-byte`: the first byte inside the first cached location string, its `{`, made `0xFF`, never
valid UTF-8; `truncated`: the closing brace cut; `trailing-byte`: one `x` appended), opens it with an independent
serve, requires the bad bytes kept whole in one `workspace.json.unreadable-<UTC>-<8 hex>`, the `status` warning
`UNREADABLE_WORKSPACE_KEPT`, exactly one log entry `SAVED_SETTINGS_UNREADABLE_DEFAULTS_LOADED(<kept name>)`, no
subscription, the defaults saved in format 1 and the serve still serving, quits it, moves the kept copy to the
operation root and puts the exact committed bytes back. A printable change inside a string is not used: it still
decodes, and the product, like the Android anchor, then uses the changed value. The matrix maps
`cache-digest-bytes` to the row again. The unfixed bytes are git objects at `efd774b0` and copies in
`.runtime/windows-parity-20261107/evidence/doc-cache-b/beforeimages/` of the recovery checkout; RED swapped those
two modules into the clone and restored the fix (sha256 recorded in `red/tree.txt` and `green/tree.txt`).

| Failure type | Regression | Notes |
| --- | --- | --- |
| The cache row passed a product that writes its defaults over an undecodable `workspace.json` | `test_windows_document_cache.CorruptionTests` (6), `CacheFlowTests.test_the_committed_cache_is_the_recipes_bytes_and_an_independent_owner_reads_it_back_unchanged`, `test_a_cold_owner_that_reads_a_different_cache_is_a_known_failure_that_closes_it`, `RowTests`; `test_native_scenario_windows_matrix.ExactChildStopTests.test_with_the_real_table_the_cache_row_closes_cache_digest_bytes_and_only_that`, `TableTests` (2) | The inert guest's store now models `DesktopStateStore.loadWorkspace` at each serve's start: kept aside with the typed notice (`keep`), the defaults written over (`overwrite`, every build before the fix) and a decoder that ignores what follows the first value (`lenient`); defect variants keep the copy under another name or with other bytes, give no warning, the older-copy key, two entries or untyped text, a substitute subscription, or defaults without a format. Each fails with its own `document-cache-corruption-<oracle>:<kind>` and the closing quits the corruption's serve; a serve that ends on the bad bytes fails `document-cold-owner-ended-before-readiness`. RED on the `efd774b0` cold module and matrix with the new tests, on Python 3.14.3 and 3.12.13 alike: 12 tests, 19 failures (counting subtests) and 1 error (`no attribute 'CORRUPTIONS'`), e.g. `(1, [], 'document-cache-corruption-kept-aside:changed-byte') != (0, [], 'None')` for `overwrite`, `['changed-byte', 'truncated', 'trailing-byte'] != []`, `5 != 2` serves, and the matrix `('passed', 'unmapped') != ('unmapped', 'unmapped')`. GREEN: the same 12 OK on both. Native only: the installed product's keep on Windows (rename in its state folder, kept name, ACL), the `logs` text on Windows, and the file replacement while no owner runs. Expected native RED on a build before the fix: `document-cache-corruption-kept-aside:changed-byte`. |

### Desktop unreadable-workspace notice in the GUI status and the GUI log (2026-11-16)

Found by review of the workspace-corruption fix (its finding 6, deferred then), not by a native run. Two failure
types, both against `PRODUCT-003` ("reports the persistence failure in the GUI status"):

- Launch restore hid the notice. When the older copy that loads carries a reconnect intent, `DesktopAppService`
  set the first status line to `PREVIOUS_CONNECTION_RESTORE_PENDING` instead of the persisted
  `SAVED_SETTINGS_UNREADABLE_OLDER_COPY_LOADED` notice, and the first GUI attach's launch restore (`DESKTOP-004`)
  then replaced the line with `RESTORING_PREVIOUS_CONNECTION` and the restore's own result. The GUI status never
  showed that the latest saved settings had been kept aside.
- The GUI log showed every typed status raw. The GUI reads `logs`, whose `message` passes
  `DiagnosticsSanitizer.redactText`; that turns every typed status into `KEY(args)`, which
  `AppStrings.statusMessage` cannot decode, so the Stats screen showed the notice (and every other typed status,
  pre-existing) untranslated.

Fix. The notice outranks the launch restore in the status line, and the restore still runs once: when the loaded
workspace's status is a `SAVED_SETTINGS_UNREADABLE_*` notice (`isUnreadableWorkspaceNotice`), it is the first
status instead of the pending restore, and `DesktopConnectionActionsService.resumePreviousConnectionIfNeeded`
shows it again when the restore ends (started, failed, or previous location unavailable) without logging it a
second time; the restore's own statuses stay in the connection log. `ControlLogCursorJournal.read` adds an
additive `status` object (`key`, `args`) to each typed entry, with arguments redacted like the GUI presentation's
status (failure arguments `[redacted]`, others `redactText`); `message` is unchanged and plain entries have no
`status`. `desktopFrontendLogs` encodes that status again, so the GUI log renders it in the chosen language; an
older owner without the field still gives the old message. The field is shared code, so Android ADB `logs`
gains it identically (parity unchanged); human CLI output prints `message` as before. `PRODUCT-003` now states the
reconnect-intent case; `agent_docs/cli.md` documents the field. No status key or catalog changed.

RED: on the production sources of `efd774b0` with only the new tests added (beforeimages in
`evidence/doc-cache-b/beforeimages/`), `./gradlew --offline --continue -Pcompose.desktop.packaging.checkJdkVendor=false
:desktopApp:test --tests 'com.kardinal.vpncontrol.desktop.DesktopUnreadableWorkspaceLaunchNoticeTest'`
(2026-11-16T22:04:45Z-22:13:16Z) gave 6 tests, 5 failures:
`noticeIsTheFirstStatusWhenTheOlderCopyCarriesReconnectIntent` ("the GUI status did not report the kept workspace
first expected SAVED_SETTINGS_UNREADABLE_OLDER_COPY_LOADED but was PREVIOUS_CONNECTION_RESTORE_PENDING"),
`noticeReturnsAfterASuccessfulLaunchRestore` ("the restore replaced the notice: ...CONNECTION_STARTED_ON_TARGET..."),
`noticeReturnsAfterAFailedLaunchRestore` ("the failed restore replaced the notice: ...CONNECTION_START_FAILED..."),
`noticeReturnsWhenThePreviousLocationIsUnavailable` ("the unavailable location replaced the notice:
...PREVIOUS_LOCATION_UNAVAILABLE"), `guiLogRendersTheNoticeAsATranslatedStatus` ("the GUI log shows the raw status
key: SAVED_SETTINGS_UNREADABLE_OLDER_COPY_LOADED(workspace.json.unreadable-...)"); the guard
`launchRestoreWithoutANoticeKeepsItsOwnStatuses` passed. With the unfixed `ControlLogCursorJournal.kt` swapped
back alone, `:shared:core:desktopTest --tests '...ControlLogCursorJournalStatusTest'` gave 3 tests, 2 failures
(`typedEntryCarriesItsKeyAndRedactedArgumentsBesideTheMessage`, `argumentsAreRedactedLikeThePresentation`; the
plain-entry guard passed). GREEN on the fix (22:15:08Z, BUILD SUCCESSFUL in 3m 5s): 88 tests, 0 failures across
`DesktopUnreadableWorkspaceLaunchNoticeTest` 6, `DesktopStateStoreUnreadableWorkspaceTest` 24,
`DesktopAppServiceTest` 23, `DesktopPresentationSnapshotTest` 1, `DesktopFrontendClientTest` 3,
`DesktopConnectionActionsServiceTest` 5, `DesktopLogCursorJournalTest` 5, `DesktopCliStreamTest` 7,
`DesktopAndroidStreamTest` 5, `DesktopAndroidStreamTransportTest` 3, `ControlLogCursorJournalStatusTest` 3,
`ControlReadLogicTest` 3. Logs and JUnit XML: `evidence/doc-cache-b/red/`, `evidence/doc-cache-b/green/`.

Routine coverage: `:desktopApp:test` and `:shared:core:desktopTest` run in Fast Checks and the managed pre-push
tier; nothing to enroll by hand. Not proven: no packaged GUI run (the Stats screen and status line were checked
through the owner's presentation and `logs` read path, not a native window); Android `:app` tests were not run
(no Android source changed; the journal's API is unchanged).

### Windows GUI picker row, the GUI half of gui-cli-transfer, offline build (2026-11-17)

`windows-document-cold.gui-picker` was built in the `doc-gui` builder clone on `efd774b0`. Nothing here has run
natively, and no product failure was found: the rows below are the tool's own guards, each with a test that fails
when the guard is taken out. gui-cli-transfer, unmapped on `efd774b0` because the GUI's own file picker had no tool,
now maps to `windows-document-cold.gui-owner` (the CLI half) and the new row (the GUI half). The input route is the
no-tray row's owned private desktop (`OwnedNoTrayDesktop`, under its own child label), the input desktop switched to
it for the GUI steps only, and reviewed clicks: no generic executor, and no input reaches a window outside the GUI's
own process tree. RED ran in place, with no tree copied: `red_runner.py` loads the `efd774b0` modules (the picker
module absent) or one mutant of the built modules into `sys.modules` before the tests import them. Its logs, the
mutants and the runner are in `.runtime/windows-parity-20261107/evidence/doc-gui/` of the recovery checkout. Every
count is the same on Python 3.14.3 and 3.12.13.

RED on `efd774b0`: `test_windows_document_gui_picker` does not import (`ModuleNotFoundError`); the matrix tests
`test_with_the_real_table_gui_cli_transfer_needs_both_its_cli_and_its_gui_half`, the cache-row test and
`test_the_table_names_every_windows_scenario_and_only_built_rows` fail (3) with
`test_the_document_tun_and_responsive_rows_prove_only_what_their_evidence_holds` and the document table test erroring
(2) on the missing row; `test_windows_names_are_closed` fails on the missing name. GREEN on the build: all of them, and
`test_windows_document_gui_picker` 41 OK.

| Guard | Regression | Notes |
| --- | --- | --- |
| A click on a frame other than the reviewed one | `test_windows_document_gui_picker.ReviewedStepTests.test_a_frame_other_than_the_reviewed_one_clicks_nothing` | Each step clicks only when the sha256 of the frame's pixels inside its reviewed anchor equals the profile's. RED on the mutant `anchor-unchecked`: the routing-nav click went out on the routing screen. |
| A click with no review | `ReviewedStepTests.test_a_step_with_no_review_keeps_its_frame_and_clicks_nothing`, `PickerFlowTests.test_an_unreviewed_profile_ends_known_at_the_first_step_with_its_frame_and_no_click` | No step of `PROFILE` is reviewed yet, so the first native run ends `document-gui-picker-frame-unreviewed:routing-nav` with that frame kept and collected. RED on `unreviewed-clicked`: 2 failures. |
| A click into another process's window | `ReviewedStepTests.test_a_point_over_a_window_of_another_process_is_never_clicked`, `test_a_window_of_any_other_process_on_the_desktop_stops_the_row_before_any_click` | Every window of the owned desktop must be the launcher's or its direct child's, and the window under the point the GUI's. RED on `point-owner-unchecked` and `census-unchecked`: 1 failure each. |
| A press without its release sent again or taken as a click | `ReviewedStepTests.test_a_click_sendinput_inserted_only_in_part_parks_and_is_never_sent_again`, `test_a_click_sendinput_inserted_nothing_of_is_a_known_refusal_naming_its_error` | A partial `SendInput` parks; one that inserted nothing is a known refusal with its error. RED on `partial-input-accepted`: 1 failure. |
| A file name confirmed that the dialog does not hold | `DialogTests.test_a_file_name_that_does_not_read_back_is_never_confirmed`, `test_a_dialog_without_exactly_one_file_name_edit_is_a_known_failure_with_its_controls` | The path goes in by `WM_SETTEXT` to the dialog's one file name Edit and must read back before the one `IDOK`. RED on `readback-unchecked` and `edit-unchecked`: 1 failure each. |
| A failure that left the input desktop on the private one, or a dialog open under the GUI's quit | `DialogTests` closing tests, `PickerFlowTests.test_a_dialog_left_open_by_a_failure_is_cancelled_before_the_gui_is_quit` and the flow's known failures | The cold module's `close_known` closes the picker first: one posted `IDCANCEL` to the GUI's own open dialog, then Default restored; a cancel that does not close parks. RED on `closing-no-restore`: 6 failures; on `closing-no-cancel`: 3 failures and 1 error. |
| A GUI export taken as the CLI's when only its meaning matched | `ExportComparisonTests.test_any_other_byte_is_a_difference`, `PickerFlowTests.test_a_gui_export_that_differs_by_any_other_byte_is_a_known_failure_that_closes_the_gui` | The GUI export must be the CLI export's bytes except its one `exported_at` value. RED on `export-semantic-only`: 3 failures. |
| A GUI import read before it committed, or one whose committed state differs from the CLI's | `PickerFlowTests.test_a_gui_import_that_never_commits_is_a_known_failure`, `test_a_gui_import_whose_committed_state_differs_from_the_clis_import_of_the_same_file_is_a_known_failure` | The revision must change within 60 s, and the committed `routing_rules` must equal the CLI import's of the same file. RED on `import-not-awaited` and `import-state-unchecked`: 1 failure each. |

Native only: the switch of the input desktop, `BitBlt` of its screen, `SendInput` through a second handle with
journal playback access, `WM_SETTEXT` and `IDOK` in a real Vista-style common dialog of AWT's `FileDialog` and its
file name control IDs (1001 Save, 1148 Open), the GUI's own export and import through it, and every anchor of
`PROFILE`. The ctypes structure layouts were not checked on Windows. Still open: the reviewed profile, one native run
per step, and then the row's first full pass.

### GUI picker park refused before the first frame, with nothing recorded or kept (native, `91947c84` 2026-11-17)

Discovery run `91947c84-dbc6-4565-9450-a85e5eed82a4` of `windows-document-cold.gui-picker` on 2.2.19 ended
`task_exit_code` with the owner's known failure `document-gui-picker-park` (`windows_document_gui_picker.py:662`).
The GUI attached, the display was 1280 x 800, the input desktop switched and the window was placed at
`[140, 16, 1140, 736]`. Then the park at (4, 796) failed before the first frame capture, the desktop was restored and
the GUI quit with exit 0. No click was sent. The park asked `SetCursorPos`, `GetCursorPos` and `WindowFromPoint` and
raised one bare reason, so no event says which check failed or what it saw. Parking comes before the capture, so the
row kept no frame and the click-review loop had nothing to open. Excerpts of the original evidence (zip sha256
`91cb8412…f304`) and the unfixed module are in `.runtime/windows-parity-20261107/evidence/fix-gui-park/`.

Cause: partly known. The taskbar is ruled out. The owned desktop has no shell: the attach census (event 50) lists only
the JVM's four windows, and the step's own census just before the park passed, which refuses any window of another
process, so no Explorer `Shell_TrayWnd` was there. The placement read back exactly (event 52), so the window did not
cover the point. The evidence cannot show which of the rest failed: `SetCursorPos` refused, the pointer read back
elsewhere, or `WindowFromPoint` named no window or a window of the GUI.

Fix. The park now makes every check and names each failed one with what it saw in a `document-gui-picker-park-refused`
event, ending `document-gui-picker-park-<check>:<step>`. It keeps one unreviewable frame of the whole display
(`document-gui-picker-frame-<nn>-park-<step>.png`, kind `park-diagnostic`). `WindowFromPoint` may also name no window,
because the census of every top-level window of the desktop must now show no visible window over the point. That
census check also catches a window of the GUI that `WindowFromPoint` passes over because it is disabled, which the
old park let stand. The point moved to (70, 400), away from every edge and corner and 64 pixels or more from the
placement.

| Failure type | Regression | RED on `d0148a49` / GREEN |
| --- | --- | --- |
| A refused park records nothing and keeps no frame | `ParkTests.test_a_refused_park_names_each_failed_check_with_what_it_saw_and_keeps_one_unreviewable_frame_RED_bare_GREEN`, `PickerFlowTests.test_a_refused_park_ends_known_with_its_diagnostic_frame_collected_and_the_gui_quit`, `ReviewedStepTests.test_a_pointer_that_cannot_rest_on_the_bare_desktop_stops_before_the_steps_frame` | In-suite RED half on the beforeimage `fixtures/windows_document_gui_picker/session_park.before.source`, over primitives that answer as the `d0148a49` ones did. A refused move, a read-back elsewhere and an owned window at the point each end bare `document-gui-picker-park`, with no event and no frame. GREEN: each names its checks, its errors, the read-back position and the window at the point, and keeps the diagnostic frame. In the real owner the frame is collected and the GUI is quit. |
| A pointer under a disabled window of the GUI taken as parked | the same test, case `window-over-point` | RED: the old park let the pointer stand and the step clicked. GREEN: `window-over-point`, no click. |
| A pointer over no window at all refused | `ParkTests.test_a_park_where_window_from_point_names_no_window_is_bare_RED_refused_GREEN` | RED: `document-gui-picker-park`. GREEN: the step's own frame is kept for review. |
| The park point at an edge or near the placement | `ParkTests.test_the_park_point_is_bare_on_the_canonical_display_away_from_its_edges_and_the_placement`, `test_a_park_point_inside_the_crop_is_refused_with_every_check_it_fails`, `test_a_diagnostic_frame_that_cannot_be_taken_leaves_the_park_its_reason` | Constant and guard checks. RED on the base for the point (4, 796). |

Base-module RED and GREEN runs of these tests (`red_runner.py`, the `d0148a49` module loaded in place) gave 10 failures
and 1 error, then OK, the same on Python 3.14.3 and 3.12.13. The tests run in `test_windows_document_gui_picker`, part of
the routine agent suite. Native only: which check failed in `91947c84`, whether `WindowFromPoint` on an owned desktop
names its desktop window or no window, and the first frame at the new point. The next discovery run of the row must show
either the routing-nav step's own frame or a `park-refused` event with its diagnostic frame.

### The windows-visual matrix had no producer, and a harness failure was the product's `failed` (offline, 2026-11-17)

Coverage audit 2026-11-13 (`.runtime/windows-parity-20261107/audit/coverage-20261113.md`, GAP-VIS, section 7
items 3 and 10, tracks T12 and T13). windows-visual mapped all three scenarios to `()`, nothing turned a visual
review into an observation, and `matrix-record` accepted any hand-composed passed windows-visual record: nothing
checked its 58 scenes, verdicts, SHA or baselines. `visual_review` stored no proof of which bytes a verdict was
given on, the comparison report did not name the baseline it compared, and `visual_regression.py record` copied
any capture over the baselines with no review at all. Separately, `_matrix_row` classed every owner and terminal
exit 1 with `task_exit_code` as the product's `failed`, so DOC `83484649` (S_D), whose owner journal closed
`document-race-fixture-refused:rename-away:32` (the harness's own export-race fixture refused by the OS before the
product's export child started), counted as a product failure that `_settled_runs` then required to be recorded
before any pass of its package, where it would have blocked the requirement for that source. The fixes add
`agent_tools/windows_visual_matrix.py` (TEST-005: read-only review, `register-captures`, `observation`), the
`_visual_rule` re-derivation in `matrix_record`, the reviewed `record` of `visual_regression.py` (VISUAL-007), the
review's byte binding, and `failed-harness` (TEST-008, `MATRIX_HARNESS_FAILURES`). RED/GREEN logs and the patch are in
`.runtime/windows-parity-20261107/evidence/visual-record/`.

| Failure type | Regression | Notes |
| --- | --- | --- |
| A hand-composed passed windows-visual record was accepted (TOOL) | `test_windows_visual_matrix.RecordTests.test_matrix_record_refuses_a_windows_visual_pass_its_producer_did_not_make`, `...test_matrix_record_rederives_the_document_from_current_evidence`, `...test_a_record_that_says_more_than_its_document_is_refused` | RED on `efd774b0` with the producer module added: `matrix_record` accepts a plain JSON document. GREEN: only the producer's document, re-derived from the current receipt, report, captures, baselines and registry. |
| No producer turned an exact-SHA review into a windows-visual observation (TOOL) | `test_windows_visual_matrix.CompleteSetTests`, `RefusalTests` (missing scene, unreviewed image, verdict on other bytes, product defect, other verdicts, mixed SHAs of receipt, manifest, capture and artifact, comparison without baseline identity, evidence changed, unregistered capture), `StaleBaselineTests`, `SecureSceneTests`, `RepositoryTests` | The fixture is a real Git commit with LFS pointers, the real comparator and the real review. RED on `efd774b0`: no module; with the module alone, the base review binds no bytes, so every set is refused as unreviewed. The real manifest has 58 Windows scenes, `windows-uac` its only secure one. |
| A verdict named no bytes and the comparison no baseline (TOOL) | `test_visual_review.test_a_verdict_binds_the_bytes_the_agent_opened_until_reingest`, `test_visual_regression.test_report_binds_the_exact_baseline_and_actual_bytes_it_compared` | RED on `efd774b0`: no `reviewed_actual_sha256`, no `baseline_sha256`. |
| Baselines were re-recorded from any capture (TOOL) | `test_visual_regression.ReviewedBaselineRecordTest` (only `expected_change` written; unreviewed, product defect, infrastructure failure, pass over a failed comparison, another HEAD or capture SHA, an image changed after review all refuse), `test_the_record_command_needs_the_reviewed_sha` | RED on `efd774b0`: no reviewed record; the base CLI `record` copies the whole folder. The re-record stays an operator step (agent_docs/visual-regression.md, Baselines). |
| A harness known failure was the product's `failed` (TOOL) | `test_native_scenario_windows_matrix.HarnessFailureTests` (failed-harness from the pulled copy; it blocks its scenario beside passed twins; it does not hold a later pass of its package; the other listed codes; an oracle reason, an unlisted reason such as `no-tray-close-release-unproven`, an unpulled or changed copy, two closings, a differing closed reason and an owner exit 0 stay `failed`; a product failure beside it is still recorded at once) | RED on `efd774b0`: classed `failed`, recorded as a failed observation, and `windows_matrix_unrecorded_outcome` held the later pass. The fixture copies the event shapes and reason of `83484649`'s journal, not its bytes. |

Routine suite: `agent_tools/tests/test_windows_visual_matrix.py` and `test_native_scenario_windows_matrix.py`
(affected selection of `windows_visual_matrix.py`, `native_acceptance_matrix.py`, `native_scenario_windows.py`),
`scripts/test_visual_regression.py` and `scripts/test_visual_review.py` (Fast Checks). Native limits: no
windows-visual record exists until a hosted Visual Capture of the final SHA, the `windows-uac` capture from a
`windowsUacVisual` clone and a full Windows review of that SHA; the reviewed re-record has not run on real captures.
`f56f4a4c` (a `ValueError` in the query-owner tool, no known-failure closing) stays `failed`: no reviewed code names
it, and a bare exception class cannot tell a tool defect from a product reply the tool could not parse.

### Scoped-TUN collector root form and the reserved journal wait (native S_D4, 2.2.19, 2026-11-17)

Two tool defects stopped native scoped-TUN rows before any product verdict. Product code is not implicated. The
original evidence and excerpts are in `.runtime/windows-parity-20261107/evidence/fix-collector-root/`. RED ran on an
archive of `d0148a49` plus the final test modules; GREEN ran on the fix, on Python 3.14 and 3.12.

| Failure type | Regression | Notes |
| --- | --- | --- |
| Every collector root read back `O:SYD:P(...)` and the job demanded `PAI` alone, so all seven TUN grant rows (`ec361ea8`, `e6fbd999`, `270cacbe`, `5d686d9b`, `2d07d937`, `2fa2c4cd`, `383320bf`) and every update row with collector stages (`723417ea`, `9b1f6361`, `506b1a87`) ended at publish with `collector_root_policy`, before any task (TOOL) | `test_windows_scenario_host_job.UpdateFamilyTests.test_a_collector_root_as_the_publisher_creates_it_natively_runs_the_row`, `...test_a_collector_root_in_any_other_form_refuses_before_any_task_and_keeps_what_it_read`; `test_windows_update_grant_collectors.RootFormTests` (3 tests) | RED: the native `P` form gives `(1, 'collector_root_policy', 'failed')`, which is the native receipt. The contract refuses `P`. Neither the guard nor the release program states the forms. The read-back is the operator's decode of `723417ea`'s `qga.wire`. The publisher makes the root with `CreateDirectory` and a protected descriptor (`D:P`), which carries no auto-inherited flag. The job, `collector_contract.root_policy`, `ordinary_task_guard.ps1` and `release_template.ps1` now take `P` and `PAI` with the same SYSTEM owner and the same three explicit ACEs. Any other owner, control, inherited ACE or extra ACE is refused. The refusal names `owner:dacl-flags:aces`, and the job keeps the records in its private `collector-root-security.json`. The update fake had modelled `PAI` for collector roots and now models the native `P`. |
| The stage-squat wait parked UNKNOWN (`b50d0425`, `scoped-tun-reserved-journal-absent-no-replay`) without reading the row's own operation: the async restart was `ACCEPTED`, no journal appeared in 120 s, and the outcome was never read (TOOL) | `test_windows_tun_reserved.BeforeDecisionTests` (refused before the journal, still pending at the bound, outcome-open ends, journal before the end, refusals equal to the stages'); `StagesHookTests.test_a_request_refused_before_its_journal_closes_as_a_known_failure`, `...test_a_refusal_before_the_journal_that_left_anything_keeps_the_owner_parking` | RED: `the product's own refusal was never read: parked:scoped-tun-reserved-journal-absent-no-replay`. The park keeps no status, and the stages have no known close. The path and name match the 2.2.19 product: the state folder's `.runtime-resource-job-<job>.json`, retained before UAC in `DesktopWindowsVpnBroker.prepareCaptured`. The wait now reads `operations status` every 5 s. A definite refusal with still no journal ends as a known failure, after A, pending B, the census and the absent journal are checked. Anything else parks, and every end first records the last status. |

Routine suite: the modules above, plus the re-pinned collector chain (`test_windows_system_collector*`,
`test_windows_failing_msi_consumer`, `test_windows_tun_grant`, `test_windows_ordinary_task`). Only a native run
confirms three things. The first is that the grant rows pass publish and that the SYSTEM guard and release program
accept a `P` root on Windows. The second is the product's actual terminal for the squat restart: the next run's
`scoped-tun-reserved-journal-wait` event will show it. The third is whether that terminal is a definite refusal.
### An approval refused at an unrecognized frame, and its row left uncollected (native, 2026-11-17)

Run `c7b6562a` of `windows-scoped-tun.vpn-commit-failure` on clone `192e5a3d` with the 2.2.19 package (S_D4): the
operator helper called `windows-uac-decision` (approve, decision `4bd56d3e`) on the token at 03:15:55; the gate found
one valid `consent.exe` and then refused `instance_uac_frame_unrecognized` after its 30 s of frames (call 47.5 s;
attempt timing: sent 1.6 s, replied 36.9 s). Nothing was typed or burned. The prompt expired into the grant's
`cancelled`, the job exited 1, and collect found no input terminal to join, so the row stayed terminal and uncollected
(`collector_unavailable`), as deny `9be1f7a6` had. The profile `vpn-broker.json` (sha `06f09788`) was reviewed from the
deny review frame of `9cf1d139` (S_D3), and the same bytes passed the deny gate of `63c2290f` in 11.2 s. The approve and
the deny packets differ only in the decision, the row, the context and the operation: `UAC_SCREEN`, `UAC_FIELD` and
`UAC_PROFILE_SHA` are byte-equal, and the gate's code path before the first key is the same for both answers, so the
decision tool reads an approve's prompt exactly as a deny's. The cause is on the screen, and the two kept frames stay
in `windows-uac/4bd56d3e-.../` of the VM root, which no closed action reads (a final refusal is answered from the local
journal, so not even a status packet reaches them). Evidence, the unfixed sources and the
RED/GREEN logs: `.runtime/windows-parity-20261107/evidence/fix-uac-approve/` of the recovery checkout.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The refusal could not say what its frame showed (TOOL) | `test_windows_uac_decision.RefusedFrameFactsTests` (four tests; control `test_no_other_refusal_and_no_answer_carries_frame_facts`), `ExecuteInputTests.test_a_frame_refusal_brings_its_frame_facts_into_the_reply_and_the_journal`, `test_frame_facts_cross_only_closed_and_only_with_a_frame_refusal` | `screen_gate` stops at the first crop it misses. A refusal at the bound now names, for its last frame, `cropsMatched` per reviewed crop and `fieldDarkPixels` (`_uac_frame_facts`), in the attempt terminal, the reply and the local journal. No crop shown is a screen without the prompt; one crop missed is something over that region. The gate is unchanged: every crop must match before a key. |
| A grant cancelled after a refused approval stayed uncollected (TOOL) | `test_native_scenario_windows.TunGrantDecisionTests.test_a_grant_cancelled_after_its_decision_refused_before_any_input_is_collected_with_that_refusal`; `test_windows_uac_decision.RefusedDecisionHostReadTests` (the real `_READ_DECISION` over the real owner's files); controls `test_a_refused_decision_never_completes_a_pass`, `UpdateCollectionTests.test_a_deny_whose_decision_refused_stays_unsettled`, `RefusedDecisionHostReadTests.test_nothing_that_could_have_typed_reads_as_refused`, `test_a_known_input_still_reads_as_its_terminal` | `_READ_DECISION` reads, when no input terminal exists, a decision whose every attempt ended `input-refused` with nothing attempted, with no input journal and none refused for a prompt another decision burned (`instance_uac_prompt_burned`) or whose input stays unknown. A grant's `cancelled` then joins it and is collected failed with `uacDecision` `approve-refused:<reason>`. A pass, a deny row or anything that could have typed stays unsettled. Nothing is submitted or typed again. |
| That run would have been the product's `failed` (TOOL) | `test_native_scenario_windows_matrix.UnansweredApprovalTests` (never counts or fails the requirement; does not hold a later pass; controls: a typed approval, another known end, no join, a row that is no grant) | `_matrix_row` classes it `approval-unanswered`, which never counts, like `approval-unproven`. |

RED on `d0148a49` sources with the final tests, Python 3.14 and 3.12 alike: `Ran 18 tests`, `FAILED (failures=5,
errors=6)`; the seven controls held. GREEN: OK on both. Routine suite: the affected selection of
`windows_uac_decision.py` and `native_scenario_windows.py`.

The S_D4 review frame of clone NG (`371066d7`, deny `9bdb0613`, 1280x800) then showed the same prompt 63 rows lower than
ND's reviewed frame `5cb384ac`: header rows 171..310 against 108..247, footer 675..754 against 612..691, the same x
range and size. Searched over every vertical offset that keeps the profile inside the frame, with dx 0, each of the ND
profile's eight crops matches ND's frame at offset 0 only and NG's frame at +63 only, except the computer-name crop
`[430,578,700,604]` (`DESKTOP-F9MDBBL` against `DESKTOP-G615U4N`), which is per clone. Outside the dialog both frames
are pixel-identical apart from the arrow: no taskbar, the same wallpaper and watermark, the same text rendering. So
the dialog's height on the screen varies by clone or run, and nothing else does: not DPI, wrapping, dialog size,
resolution or a taskbar. What sets it is not in the frames. ND's arrow sat at the centre after an absolute move and
its dialog was centred; NG's arrow sat in the bottom left corner after its move (a relative mouse moves one pixel) and
its dialog was lower. The pointer's place when the prompt opened, or the requesting window's place, are the leading
candidates; a census of `GetCursorPos` and the requester's window rectangle at the prompt would tell. 4bd56d3e's
frames, on ND, were most likely the prompt at another height; they stay in the VM root unread. Scripts and outputs:
`evidence/fix-uac-approve/ng-frame/` (`compare.py`, `locate_real_frames.py`).

| Failure type | Regression | Notes |
| --- | --- | --- |
| The reviewed prompt at another height was never recognized (TOOL) | `test_windows_uac_decision.OffsetSearchTests` (found at its one offset and answered; the field moves with it; crops at different offsets, a horizontal shift and two matching offsets refused; the search stays inside the frame), `ProfileTests.test_a_frame_whose_crops_match_at_two_offsets_is_not_reviewable` | `_uac_locate` searches the vertical offset only, within the frame: every crop must match its reviewed bytes at one and the same offset, two offsets refuse `instance_uac_frame_ambiguous`, and the field is read at that offset. The review refuses crops that show the prompt at more than one offset. On the real frames, ND's profile finds ND at 0 and, without its per-clone computer-name crop, NG at +63, in 6 to 46 ms. |
| A centred arrow would sit inside a shifted crop, and an arrow left over a crop hid the prompt for the whole gate (TOOL) | `test_windows_uac_decision.PointerParkTests`, `ReviewFlowTests.test_the_wake_parks_the_arrow_where_the_decision_parks_it`, `ProfileTests.test_crops_leave_the_corner_the_arrow_is_parked_in` | The one journaled move, shared by the review and the decision, parks the arrow in the top right corner (absolute jump; 16 relative steps), which no searched offset reaches; profiles keep the 32 rightmost columns free. The decision also makes that one move for the first lit frame that is not the prompt. Never a second move or a button. |
| A refused decision's frames could not be read (TOOL) | `test_windows_uac_decision.RefusedFrameKeptTests`, `ExecuteInputTests.test_a_refused_frame_is_kept_in_the_decision_journal`, `test_a_frame_that_is_not_the_one_named_is_never_kept`, `test_a_refusal_learned_by_status_keeps_its_frame_too` | A refusal at the frame bound publishes its last frame beside its terminal; the decide and status replies carry its exact bytes (`_uac_attempt_frame`), bounded as a review's reply; the client keeps `attempt-NNNN.frame.ppm` and `.frame.png` in the local decision journal. A frame that does not match its name is dropped, never the refusal. The facts gain `offsetY`. |

The gap rule holds at every accepted offset because the park no longer depends on the dialog: the arrow goes to the top
right corner, the search never moves a crop sideways, and `validate_profile` keeps every crop and the field out of the 32
rightmost columns, so no crop holds the parked arrow at any dy. The old centre gap stays a review rule, so the NG profile
(`cb846f1b`, its publisher crop split around `[636,396,664,440]`) and ND's (`06f09788`) both still load; each finds its own
clone's frame at dy 0 and the other clone's prompt at +63 or -63 with only the hostname crop missed
(`ng-frame/profiles_under_new_rules.txt`).

RED on `19bede7e` with the final tests, Python 3.14 and 3.12 alike: `Ran 63 tests`, `FAILED (failures=21, errors=6)`; the
other 36 held, among them the existing gate tests over the patterned synthetic prompt. GREEN: OK on both.

Native only: what sets the dialog's height, and whether a clone's offset is stable across boots and runs. The frames
cannot tell: ND's 06f09788 matched at offset 0 in review `9cf1d139` and deny `63c2290f`, both restored from one
snapshot boot, and NG's profile in two deny runs; 4bd56d3e on ND may have been another offset. Then: that the park reaches the corner on both mouse kinds and wakes the display;
that a frame refusal's reply carries its 3 MB frame through the transport; each clone's own profile (NG needs one: its
computer name differs); and the approval's first typed answer through a reviewed profile.

### Approved scoped-TUN starts ending RUNTIME_FAILED before the commit (native S_D4, 2.2.19, 2026-11-17)

Two approved rows on clone NG reached the product, and the product failed: `restart-grant` `79828e7d` (operation
`c1dd5a30`, tools `5876e8a3`) and `vpn-commit-failure` `449c0f39` (operation `5429f5f5`, tools `d711e9f2`). Both
decisions typed the approval and closed the prompt (31.7 s and 33.9 s). Both operations then ended `RUNTIME_FAILED`
within about 5 s, with A's own runtime untouched (same `runtimeId` and start time, proxy-only, B pending in VPN mode)
and an empty census. `DesktopRuntimeTransition.startLocked` always stops A once `prepare` returns, so the failure is
inside the broker preparation after the approval: the helper connection, the peer check, the captured inputs or the
child creation. A commit or readiness failure is ruled out, and so are the TUN, wintun and the fixture network, since
no sing-box was ever resumed. The two configs differ (generated SOCKS versus the CUSTOM conflict document), so the
config content is an unlikely cause. The evidence does not say which step failed: the broker has no log, and the rows
read only status and operations. The evidence and excerpts are in
`.runtime/windows-parity-20261107/evidence/fix-grant-runtime/`.

| Failure type | Regression | Notes |
| --- | --- | --- |
| A failed grant row held no product diagnostics: only status and operations, with no product log, report, runtime log, VPN config or broker reach (TOOL) | `test_windows_tun_stages.ProductDiagnosticsTests` (5 tests), `PrepareWatchTests` (5 tests); `test_windows_tun_grant.TunGrantFamilyTests.test_a_failed_grant_receipt_names_why_its_vpn_start_failed` | RED on `5876e8a3`: no `scoped-tun-product-diagnostics` event, and the receipt has no `tun.diagnosis`. The stages now watch the approved start while `finish` waits. On an unexpected terminal, they publish the product's own diagnostics before any check of the end, and the known end and the receipt name the reach. |
| `vpn-commit-failure` parked UNKNOWN (`scenario-failure-with-retained-child`) on `scoped-tun-commit-failure-did-not-recover-active-a`, with serve and fixture kept, although the product's `RUNTIME_FAILED` was final and nothing new ran (TOOL) | `test_windows_tun_variants.CommitFailureTests.test_a_failure_before_the_commit_with_a_untouched_and_nothing_running_is_a_known_end`, `...test_a_failure_before_the_commit_that_left_anything_still_parks_with_the_oracles_reason` | RED on `5876e8a3`: `scoped-tun-commit-failure-did-not-recover-active-a`, which is the native park reason. The oracle raised before the lease settled, so the driver re-raised and the owner parked over its live children. A mismatch now settles as a known `RUNTIME_FAILED` end (`commitReached: false`, oracle reason kept) only when A, pending B and the census are as before, then closes by the row's own off and quit and ends 1. Nothing is replayed: the product's operation is final and no broker or stage exists. A changed A or anything scoped left still parks. |
| An approved VPN start ends `RUNTIME_FAILED` in broker preparation, before A is stopped (PRODUCT) | `DesktopWindowsBrokerOwnerAccessTest`: `theBrokerAndItsAdmissionOpenTheOwnerOnlyThroughTheOverTheShoulderFallback`, `theDebugPrivilegeIsEnabledOnlyOnAThreadTokenOfTheBrokersOwnIdentity`, and on Windows `theOwnerOpenRetriesOnlyADeniedOpenUnderARevertedThreadPrivilege` (`windows-vpn-broker-owner-probe.cs`) | Cause by static trace (native confirmation pending): the grant rows run the app as a standard user and approve UAC with the fixture administrator's credentials, so the broker runs as another account (over-the-shoulder elevation). `VpnRuntimeBroker.Run` opened its owner with a plain `OpenProcess(0x101040)`. The standard user's process DACL comes from that user's default DACL (GENERIC_ALL for the user and SYSTEM, at most read and execute for the logon SID), so it never grants another account `PROCESS_DUP_HANDLE`, and SeDebugPrivilege is held disabled. The broker exited 1 before its pipe existed, and the client's connect saw it gone (`UNAVAILABLE`). A same-user elevation matches the user's GENERIC_ALL ACE, so it never failed. Fix: `VpnBrokerOwnerProcess.Open` keeps the plain open; only on `ERROR_ACCESS_DENIED` it retries once with SeDebugPrivilege enabled on a thread impersonation token of the broker's own identity and reverts before returning, so the process token and the runtime child never carry it. A token without the privilege fails closed, and other errors are never retried. Both owner opens (the admission's `OpenOwner` and `Run`) use it. Authentication is unchanged: creation time, the owner token's user, the image ancestry and the pipe client PID. RED on `653c8584`: the two source tests failed (`failures=2`: four bare `OpenProcess` sites, `Run`'s `OpenProcess(0x101040)` among them, and no `VpnBrokerOwnerProcess`); the Windows probe cannot compile there (`VpnBrokerOwnerProcess` is absent). GREEN: OK, the Windows probe runs in Windows Desktop Package CI. Still open for the next native grant run: the owner token opens (`OpenProcessToken` `TOKEN_QUERY` in admission and `Run`, `TOKEN_QUERY|TOKEN_DUPLICATE` in `OriginalUser` for a mutable cache or output) are checked against the owner's token DACL, which SeDebugPrivilege does not bypass; they pass only if the approving administrator's token carries the interactive logon SID. To make one native run decisive, every refusal point of the broker's admission and `Run` now exits with its own step code (`VpnBrokerStep`, 1 only when unclassified). The client reads it with `GetExitCodeProcess` on the ShellExecuteEx handle it holds, after abort and before close, and writes `scoped Windows broker ended at step <name> (exit N, stage S, code C)` to the candidate log (kept as `runtime-sing-box.log`) and as `windows_vpn_broker_last_failure` in the diagnostics export; the public code stays `RUNTIME_FAILED`. Exit 21 `owner-token` means the token DACL; 20 `owner-open` would mean the fallback did not apply, and 24 `owner-query` a query on the opened handle. Coverage: `DesktopWindowsBrokerOwnerAccessTest.theClientReadsTheExitedBrokersStepAfterAbortAndBeforeClose`, `theClientStepTableIsTheBrokersExitCodes`, `theBrokerEntersEachStepBeforeItsRefusalPoints`, `DesktopProxyRuntimeManagerTest.aBrokerThatExitedBeforeItsPipeNamesItsStepInTheRuntimeLogAndDiagnostics` and the Windows entry probe (exit 10, 11, a runner step and 1). RED on `4fbec7db`: the step-table and step-order tests failed (`failures=2`); the client tests cannot compile there (no `brokerExit`). GREEN: OK. The table is in `desktop-runtime-troubleshooting.md`. |
| Windows CI on `b8832a16` failed two broker probes (TEST) | `DesktopWindowsBrokerOwnerAccessTest.everyJoinedCompileUnitKeepsItsUsingDirectivesAheadOfTheOtherElementsOfTheirNamespace`, `theUsingGuardRejectsAFileLevelUsingAfterAnotherUnitsElements`; `windows-vpn-helper-admission-probe.cs` | `theOwnerOpenRetriesOnlyADeniedOpenUnderARevertedThreadPrivilege` joins the broker sources and its probe into one Add-Type unit, and the probe's file-level usings landed after the broker's classes (CS1529, unit line 1859). The probe's usings now open its namespace, and a cross-platform guard checks every joined `listOf(...cs).joinToString` unit; RED on the old probe: the same lines 1859-1861, on macOS. `fixedNativeEntrypointKeepsItsOwnAdmissionAroundTheRunner` still expected the old generic exit 1 for every refusal; the entry now exits with its step, so the probe expects 22 (owner recheck), 23 (busy gate, foreign helper image) and 1 (a runner that entered no step). Not a product regression: those codes are the intended step codes. No other test or script still expects exit 1 from the broker (the package probes moved to 10 and 11 in `fa47801b`). |
| The diagnostics report was a parse refusal: `restart-grant` `b90ccd68` (NG2, tools `43c91058`) got `diagnosticsExport` exit 1 with 326 bytes, the client's local `INVALID_ARGUMENT` envelope (`controllerId` null, revision 0, warning `OWNER_METADATA_UNAVAILABLE`), so it held no preflight or broker text (TOOL) | `test_windows_tun_stages.ProductDiagnosticsTests.test_an_unexpected_terminal_publishes_the_products_own_diagnostics_before_its_known_end`, whose CLI fake now refuses `--json` with `--output -` as the product does | The stages called `--json --controller-id <id> diagnostics export --output -`. `ControlCliParser` refuses that combination before contacting any owner ("JSON output cannot be combined with a raw stdout export"), as `cli.md` documents: a raw stdout export has no envelope. `OWNER_METADATA_UNAVAILABLE` is the marker every local client failure carries (`desktopCliJsonFailure`); owner metadata was never read. The product is consistent and needs no change. The call is now `--controller-id <id> diagnostics export --output -`, so stdout is the report and a failure's code goes to stderr; the other raw exports in the tools already omit `--json`. RED on `43c91058`: `'scoped Windows broker: PASS' not found in '{"schemaVersion":1,"controllerId":null,...,"code":"INVALID_ARGUMENT",...'`, the native reply. GREEN: OK on Python 3.14 and 3.12. The same run confirmed the reach: `broker-ended-before-stage`, broker seen for 0.109 s. |
| `resources-grant` `3260bc21` (ND2, S_D5 = 2.3.1 of `14453613`, tools `3a081133`) ended `scoped-tun-reserved-ended-before-journal`: the restart into `Owned resources` was `RUNTIME_FAILED` with no prompt and no journal, and the reserved path published no `scoped-tun-product-diagnostics`, so the evidence held no product log, report or runtime log (TOOL) | `test_windows_tun_reserved.ReservedDiagnosticsTests` (3 tests), `StagesHookTests.test_a_request_refused_before_its_journal_closes_as_a_known_failure`, `BeforeDecisionTests.test_every_park_while_the_outcome_is_open_reads_the_products_diagnostics_first`, `...test_an_unexpected_terminal_carries_its_body_and_a_pending_one_is_diagnosed_before_its_park`; `test_windows_tun_stages.ProductDiagnosticsTests.test_a_final_code_no_step_expects_publishes_them_before_it_parks`, `BeginTests.test_a_final_refusal_of_the_request_from_this_controller_is_a_known_end`, `...test_a_refusal_that_moved_a_or_left_anything_scoped_still_parks` | Only `finish` published the product's diagnostics, and only for a code it read itself. Now every unexpected end publishes them first: a reserved row's end before its journal (with a preparation watch while the case waits), a refusal of the request, a final code `finish_operation` or a reserved case's terminal does not expect (`UnexpectedTerminal` carries the body), and a reserved case's park while the outcome is open, through the stages' `diagnose` because a park never returns. The export stays raw, without `--json`. RED on `3a081133` (both versions): 14 failures and 1 error, for example `['scoped-tun-reserved-ended-before-journal'] != ['scoped-tun-product-diagnostics', ...]` and `'AssertionError' object has no attribute 'terminal'`. GREEN: OK on Python 3.14 and 3.12. |
| The same `RUNTIME_FAILED` before the prompt: a custom configuration with two or more DNS servers fails the product's preflight `sing-box check` once transformed (PRODUCT) | `SingBoxCustomConfigTransformerTest.theProbeOutboundResolvesThroughTheConfigsOwnDefaultDnsServer` (`:shared:core:desktopTest`) | Cause by static trace and local reproduction; the native log line is pending. `buildLaunch` runs `sing-box check` on the transformed configuration before capture, the journal or UAC. A failed check is a plain `IllegalStateException`, which `DesktopRuntimeTransition` maps to `RUNTIME_FAILED`, with A kept and no prompt or journal: the observed signature. The refused location's preflight passed (its `UNSUPPORTED` comes later, from capture). The fixture's own JSON passes `sing-box check` 1.13.4. The transform adds the direct-probe outbound `vpn-control-direct-probe` with no `domain_resolver`, and with two DNS servers and no `route.default_domain_resolver` sing-box 1.13 refuses the whole configuration: `missing route.default_domain_resolver or domain_resolver in dial fields is deprecated`, FATAL. The check passes with one server or none, and fails for any two, `local` included. So every desktop custom location with two or more DNS servers (or one, with SSH Routing's bootstrap server) failed to start in either mode, on every platform. The fixture is valid: the transform broke it, against CONFIG-003. Fix: the probe outbound takes `domain_resolver` = `dns.final`, else the first server's tag, which is sing-box's own default server. Nothing is added when there are no servers or `route.default_domain_resolver` is set. CONFIG-003 now says a transform keeps an accepted configuration accepted. RED on `3a081133`: `NoSuchElementException: Key domain_resolver is missing`. GREEN: 6 tests OK. The real Kotlin output for the fixture passes `sing-box check` 1.13.4 (darwin-arm64), and the same output without the resolver fails it, rc 1. Evidence is in `evidence/fix-resources-start/sbcheck/`. Native confirmation: on the next 2.3.x package, `resources-grant` reaches its journal and prompt. On the unfixed package, step 1's `diagnosticsExport` `[preflight]` section shows `config validation: FAIL` with that sing-box line. `stage-squat` uses the same location and is affected the same way. |

Routine suite: the modules above, with `test_windows_tun_reserved`, `test_windows_proxy_lifecycle`,
`test_windows_ordinary_task`, `test_windows_scenario_host_job` and `test_windows_uac_decision` on Python 3.14 and
3.12. Only a native run confirms the watch's Toolhelp and ProgramData reads as the ordinary user, the shared read of
the launch config, and the product's actual reach.

### The GUI picker's Save dialog file name box (native S_D4, 2.2.19, 2026-11-17)

`windows-document-cold.gui-picker` 3bcb164e matched and clicked routing-nav, export-menu and export-file, and the
GUI's own Save dialog opened. The tool then refused it as `document-gui-picker-dialog-controls:save` and cancelled
the dialog without typing. Event 56 lists the dialog's controls: the file name box is ComboBoxEx32 1148 > ComboBox
1148 > Edit 1148, with no 1001. The table expected 1001 for a Save dialog. The fake dialog in the tests derived its
Edit id from the same table, so no test could disagree with it.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The Save dialog's file name Edit is 1148 (cmb13), not 1001, so the picker refused the GUI's own dialog before typing (TOOL) | `test_windows_document_gui_picker.DialogTests.test_the_native_save_dialog_controls_of_3bcb164e_are_typed_into_RED_refused_GREEN`; the `legacy-save-id` and `hidden` cases of `test_a_dialog_without_exactly_one_file_name_edit_is_a_known_failure_with_its_controls` | RED on `653c8584` (both Pythons): `document-gui-picker-dialog-controls:save` on the native control list. Both kinds now take the one visible, enabled Edit 1148. A dialog with only a 1001 Edit, or a hidden 1148, is still a known failure with its control list. Only the next native run confirms the WM_SETTEXT read-back and IDOK in the Save dialog. |
### Every reboot `.pre` failed on a machine without the startup task (native, `5efc5573` 2026-11-17)

Discovery runs `5efc5573` (`windows-autostart-migration.pre`), `7d71a92f` (`windows-reboot-explicit-off.pre`) and
`bf5e2f25` (`windows-reboot-reconnect.pre`) on 2.2.19 ended `task_exit_code` at stage run, before any reboot. Each
preboot runs `auto.migration`, whose first `toggle(False)` calls `collect`. Its child 17 (`autostart-read-only`,
`windows_autostart_snapshot.ps1`) exited 1 with `The system cannot find the file specified. (Exception from HRESULT:
0x80070002)` at `windows_autostart_snapshot.ps1:39` (`$folder.GetTask('VPN Control')`), FullyQualifiedErrorId
`System.IO.FileNotFoundException`. The owner then refused `snapshot-original-terminal-full-eof`
(`windows_autostart_reboot.py:128`). Evidence excerpts and the original zips are in
`.runtime/windows-parity-20261107/evidence/fix-autostart-snapshot/`.

Cause (TOOL, known). The absent-task branch was `catch [System.Runtime.InteropServices.COMException]` with an HRESULT
check. Native Windows PowerShell raises the missing task as a `FileNotFoundException`, which is not a COMException, so a
machine without the task, which is every fresh install, failed instead of reporting `absent`. When another host wraps
the error in a `MethodInvocationException`, `$_.Exception.HResult` is the wrapper's HRESULT, so that shape would also
fail. `windows_autostart_create_highest_fixture.ps1`, the next step of the migration row, had the same catch around
its own absence check.

Fix. Both scripts now look the task up with one `Get-StartupTask`. It catches every error and proves absence only by
`Test-TaskAbsent`, which finds HRESULT 0x80070002 anywhere in the exception chain. This is the same chain walk as the
publisher's `Is-TaskAbsent`. Access denied and every other error are rethrown, so the child still exits 1. Only the
lookup can prove absence: a present task whose later reads fail still fails. `windows_autostart_task_start.ps1` needs
the task and keeps no catch. The owner's `snapshotScript` and `migrationScript` role digests in
`windows_ordinary_task.py` name the new bytes.

| Failure type | Regression | RED on `227ea918` / GREEN |
| --- | --- | --- |
| A missing task raised as FileNotFoundException escaped the typed catch (TOOL) | `test_windows_reboot_actions.StartupTaskAbsenceTests`: `test_only_a_not_found_lookup_is_absence_under_powershell`, `test_no_autostart_script_catches_a_task_lookup_by_exception_type`, `test_both_absence_scripts_hold_one_predicate_matching_only_the_not_found_hresult`; controls `test_the_recorded_native_children_are_the_snapshot_lookup_raising_file_not_found` and `test_the_unfixed_snapshot_lookup_lets_the_recorded_exception_escape` | Fixture `fixtures/windows_autostart_absent_task/`: the three native stderr records (hashes as their child-terminal events recorded them) and the unfixed snapshot (sha256 `ece980bb…`, the old role digest). Under PowerShell, a fake lookup throws the recorded exception, a not-found COMException, access denied (COMException and UnauthorizedAccessException), another error, or returns a task. GREEN: absent, absent, throws, throws, throws, present, for both scripts, and also for an ErrorRecord with the native shape (a bare FileNotFoundException). The control runs the unfixed lookup block on the recorded exception, which escapes. RED with the tests over `227ea918`: 2 failures and 3 errors (typed catch in both scripts, no predicate) on Python 3.14.3 and 3.12.13. |
| A role digest not repinned after a role source changed (TOOL) | `StartupTaskAbsenceTests.test_the_owner_role_pins_name_the_current_reboot_sources` | RED: the fix with the old `snapshotScript` and `migrationScript` digests. The native owner refuses `frozen-postboot-role-*`. GREEN: every reboot role digest is the sha256 of its source. |

The PowerShell tests skip without `pwsh` or `powershell`, or run with `VPN_CONTROL_TEST_PWSH`. The Mac runs used
PowerShell 7.4.20; hosted Linux CI has `pwsh`. Native only: the next `.pre` of each reboot row on a fresh clone must
show child 17 reporting `task.state` `absent`, and the migration row's highest fixture must register its task.

### The reboot `.pre` snapshot asked for the Run key's SACL (native, `1ee81e41` 2026-11-17)

With the absent-task fix, NF runs `1ee81e41` (`windows-autostart-migration.pre`), `e6632c44`
(`windows-reboot-explicit-off.pre`) and `469b98e2` (`windows-reboot-reconnect.pre`) on S_D4 with tools `09f1b712`
got past `GetTask`. They then ended `task_exit_code` at the next step. Child 17 (`windows_autostart_snapshot.ps1`,
sha256 `018f3cb9…`) exited 1 at line 73 with `Exception calling "GetAccessControl" with "1" argument(s): "Attempted
to perform an unauthorized operation."` (`UnauthorizedAccessException`). Evidence is in
`.runtime/windows-parity-20261107/evidence/fix-autostart-snapshot/round2/`.

Cause (TOOL, known). The object read is `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, which belongs to the
user. It was opened read-only, and KEY_READ includes READ_CONTROL, so it is neither a Task Scheduler folder nor
owned by SYSTEM. The call asked for `[AccessControlSections]7`. In .NET's `AccessControlSections`, 7 is
`Audit, Access, Owner`, as PowerShell itself prints it. Reading the SACL (Audit) needs ACCESS_SYSTEM_SECURITY, which
needs SeSecurityPrivilege, and the ordinary token (not an administrator, elevation type default) never holds it. The
7 was probably copied from the task's `GetSecurityDescriptor(7)`, whose Win32 SECURITY_INFORMATION bits mean
OWNER|GROUP|DACL.

Fix. The Run key read now names its sections: `'Access, Owner, Group'` (owner, group and DACL). That is the same
descriptor the task read takes, needs only READ_CONTROL, and is still compared before and after the ordinary query in
`migration` (`unchanged["run"] == before["run"]`). The proof keeps owner and DACL, and gains the group. It loses only a
SACL that an ordinary token can never read, and so never proved anything natively. Neither the SYSTEM collector nor the
task XML is needed. The rest of both scripts was reviewed for ordinary-token reads:
- the task's `GetSecurityDescriptor(7)` (OWNER|GROUP|DACL, READ_CONTROL on the user's own task, which the product's
  `schtasks /Change` and `/Delete` as the same user already need);
- `GetInstances` and the task properties;
- the Run key's values;
- `HKLM\SOFTWARE\Microsoft\Cryptography` `MachineGuid` (readable by Users);
- `NtQuerySystemInformation(90)`;
- the process's own token and job.

None asks for a privilege. The highest fixture's `RegisterTaskDefinition` (TASK_CREATE, an interactive token for the
same SID, RunLevel HighestAvailable) is what the pre-migration product did with `schtasks /RL HIGHEST` as this user,
but no native run has reached it yet. The `snapshotScript` role digest names the new bytes.

| Failure type | Regression | RED on `14453613` / GREEN |
| --- | --- | --- |
| A security read asked an ordinary token for a SACL (TOOL) | `test_windows_reboot_actions.RunKeySecurityTests`: `test_no_autostart_script_reads_a_sacl_and_the_run_key_reads_owner_group_and_dacl`, `test_powershell_reads_each_cast_as_the_sections_named`; control `test_the_recorded_native_children_are_the_run_key_sacl_read_refused` | Fixture `fixtures/windows_autostart_run_key_sacl/`: the three native stderr records (hashes as recorded) and the unfixed snapshot. Each `AccessControlSections` cast in the autostart scripts is read with .NET's values, and PowerShell confirms them (7 is `Audit, Access, Owner`, 14 is `Access, Owner, Group`). No cast may include Audit, and every `GetAccessControl` takes the named sections. RED with the tests over `14453613`: 4 failures on Python 3.14.3 and 3.12.13, including PowerShell reading the old cast as `Audit, Access, Owner`. Mutants: `'Access, Owner, Audit'` fails; the fix without a repin fails `test_the_owner_role_pins_name_the_current_reboot_sources`. |

Native only: the next `.pre` of each reboot row must show child 17 reporting `run.keyState` `present` with a
`keySddl`, then the migration row's highest fixture registering its task and the snapshot reading that task's
descriptor.

### The ordinary owner could not plant the legacy HighestAvailable task (native, `5594b6f5` 2026-11-17)

With the Run key fix, NF run `5594b6f5` (`windows-autostart-migration.pre`, tools `29c457eb`, S_D4) read three snapshots
and observed the public autostart off. Then child 22 (`autostart-highest-fixture`,
`windows_autostart_create_highest_fixture.ps1` as the ordinary user) failed with `Access is denied. (Exception from
HRESULT: 0x80070005 (E_ACCESSDENIED))`, and the owner refused `highest-fixture-original-child-terminal` (`windows_autostart_reboot.py:178`). The public
toggle (child 19) had already run, so the receipt said `changed` and the reboot chain held the clone. Evidence is in
`.runtime/windows-parity-20261107/evidence/fix-autostart-snapshot/round3/`.

Cause (TOOL, known). The fixture did not arise the way the legacy state did. The pre-migration product (`6f87f740`)
called `DesktopWindowsElevation.elevateIfRequired` at launch, which relaunched through `Start-Process -Verb RunAs`.
The elevated app then ran `schtasks /Create /SC ONLOGON /RL HIGHEST /F`. `bbb7b046` later kept the GUI unelevated.
An unelevated ordinary token may not register a HighestAvailable task, and the fixture user is a standard user (the
owner requires no Administrators membership and the default elevation type). Every reboot `.pre` runs the migration
first, so all three would have failed here.

Fix. The SYSTEM run plants the legacy task, an existing SYSTEM channel that already registers the owner's task:
- It plants for the three reboot preboots (`LEGACY_AUTOSTART_SCENARIOS`), and never for the query row or a `.post`.
- It plants before it registers or runs the ordinary owner, so before any public toggle. It runs the pinned
  `windows_autostart_create_highest_fixture.ps1` (role `migrationScript`, held at its digest) in its own process.
- The planter now refuses any token but SYSTEM. It registers for the ordinary SID: an interactive token,
  HighestAvailable, TASK_CREATE, and the scheduler's default SDDL, as the elevated `schtasks /Create` left it. It
  answers on the pipeline, never on the console the SYSTEM run replies on.
- A planting that fails, or any refusal before the owner's launch, removes only the task carrying the planter's own
  description and ends `refused_before_launch`. The owner never ran, so the receipt says `untouched` and holds no clone.
- After a launched owner, the run's closing removes the planted task if it is still this run's and still
  HighestAvailable, meaning the product never migrated it. A migrated task is the row's.
- `migration` no longer toggles off or plants. Its first snapshot must show the `highest` task (`autostart-legacy-fixture-observed`).
  Then the ordinary query must leave it unchanged, and the one public toggle (on) must migrate it, keeping its DACL,
  action, trigger and principal.
- The planter's path check is now a local drive pattern. On any host's .NET, `IsPathRooted` also takes `\x`, and off
  Windows it refuses `C:\x`.
- The `migrationScript` and `autostart` role digests name the new bytes.

What the row proves is unchanged: an owned legacy HighestAvailable task, the product's unelevated ordinary
migration of it, and an ordinary query that does not migrate it. Absence before planting is now proven by the SYSTEM
run's lookup and by TASK_CREATE, not by a public toggle off. The off toggle is still proven by `closing_off` in
every postboot. The principal is the ordinary user, as the row requires. The real legacy principal was the elevated
administrator itself, so the task's default DACL, given to a SYSTEM author, may differ from one an elevated
administrator authored.

| Failure type | Regression | RED on `29c457eb` / GREEN |
| --- | --- | --- |
| The legacy HighestAvailable task registered from the unelevated ordinary token (TOOL) | `test_windows_reboot_actions.LegacyAutostartPlantTests`: `test_the_planter_registers_the_legacy_task_for_the_ordinary_user_only_as_system`, `test_the_system_run_plants_marks_and_refuses_as_the_template_says`, `test_the_system_run_removes_only_its_own_unmigrated_task`, `test_the_system_run_plants_before_the_owner_and_cleans_only_its_own_task`, control `test_the_legacy_task_arose_from_the_elevated_pre_migration_product`; `test_windows_scenario_host_job.RebootFamilyTests.test_each_reboot_preboot_has_the_system_run_plant_its_legacy_task_and_no_other_row_does` | Fixture `fixtures/windows_autostart_legacy_plant/`: the native child 22 stderr record. Under PowerShell, with a faked scheduler and token, the planter registers exactly the legacy task as SYSTEM and refuses an ordinary token, an existing task and a SYSTEM principal. The template's own planting block marks before planting and never marks an existing task. Its two cleanups remove only an unmigrated task of the planter's description, keep a migrated or foreign one, and treat a failed lookup as unknown. RED with the tests over `29c457eb`, together with the two rows below: 12 failures and 7 errors on Python 3.14.3 and 3.12.13. The base planter refuses SYSTEM (`FIXTURE_ORDINARY_SID`) and has no `-PrincipalSid`, and the template has no planting block and no `legacyAutostart` input. |
| A fixture failure after a public toggle held the clone (TOOL) | `test_windows_reboot_actions.PrebootActionTests.test_a_missing_legacy_fixture_finishes_the_owner_with_exit_1_before_any_autostart_change`, `test_the_planted_legacy_task_is_observed_before_any_public_autostart_toggle` | RED on `29c457eb`: the owner toggles off and then runs the planter itself, which the test world refuses as native `5594b6f5` did. GREEN: without the planted task it refuses with no public toggle and no autostart intent, so the receipt says `untouched`. With the task, the first observation is `highest` and the one toggle is the migration. |

Native only: whether the SYSTEM-planted task's default DACL lets the product's unelevated `schtasks /Query /XML` and
`/Change /RL LIMITED` read and migrate it, whether the snapshot's `GetSecurityDescriptor(7)` reads it, and whether
`schtasks /Change` keeps that DACL (`migration-preserves-entire-task-dacl`). If the product cannot migrate it, that is a
product finding for legacy users whose task an elevated process authored.

### The planted legacy task's logon trigger read back as an account name (native, `7ca6638a` 2026-11-17)

NF2 run `7ca6638a` (`windows-autostart-migration.pre`, fresh clone, S_D4, tools `3a081133`) planted the legacy task
from the SYSTEM run. Child 17 (`autostart-read-only`, exit 0, empty stderr) read it back as `\VPN Control`,
HighestAvailable, an interactive token, the ordinary SID as principal, and the right command and arguments. But Task
Scheduler stored the logon trigger, which the planter registered with that SID, as `<UserId>DESKTOP-4MOOMEI\fixtureuser</UserId>`.
The trigger also carried no `<Enabled>`, although the planter set `Enabled = $true`. `ownership()`
(`windows_autostart_reboot.py:88`) took only the SID or no trigger user, so the owner refused `exact-owned-startup-task`
before any public autostart step. The receipt said `untouched` and the clone was not held. The evidence is in
`.runtime/windows-scenarios/7ca6638a-cefd-491b-82e8-4c6402233f1f/evidence-1.zip`. RED/GREEN logs and mutant runs are in
`.runtime/windows-parity-20261107/evidence/fix-trigger-account/`.

Cause (TOOL, known), in two parts:
- The check assumed every user field is a SID. Task Scheduler kept the principal's SID but wrote the trigger's user
  as a name.
- The planted trigger was not the legacy one. The pre-migration product ran `schtasks /Create /SC ONLOGON`, which runs
  the task "whenever any user logs on", so its trigger names no user. The product's own recognizer
  (`DesktopAutostartManager` `WindowsTaskXml.inspect`) also requires the trigger's `<Enabled>true</Enabled>`. Past this
  check, the planted task would have reached the product's public migration and been refused there as `CONFLICT`,
  after the toggle intent, which holds the clone.

Fix:
- `windows_autostart_snapshot.ps1` (collector `exact-autostart-read-only-v3`, now v4, see below) reads every principal and logon-trigger
  `UserId` from the task XML with DTDs prohibited. Each distinct one that is not in SID form is looked up on the guest
  with `LookupAccountNameW`, as the ordinary user. `task.accounts` records each `{name, sid}`, where `sid` is null only
  for `ERROR_NONE_MAPPED`. Every other lookup outcome throws. The binary SID is converted in the script itself, with no
  .NET principal type.
- `identity_fields()` replaces each user name with the SID the guest recorded. The recorded names must be exactly the
  task's names (`task-accounts-not-the-task-names`), and each must have mapped (`task-account-unresolved-on-guest`).
  `ownership()` still requires exactly the ordinary SID, so a different account is `exact-owned-startup-task`. It
  checks the principal and the trigger the same way, and an empty trigger user (any user) stays allowed.
- The migration comparison (`migration-preserves-action-trigger-principal`) and the new-boot join
  (`same-ordinary-autostart-registration-after-reboot`) compare those identity fields. A user that the product's
  `schtasks /Change` writes back as a name is then the same user, while a trigger moved from any user to one user
  still fails. `migration-preserves-entire-task-dacl` stays a text comparison, because SDDL names every trustee by SID.
- The planter registers the task as XML (`RegisterTask`, TASK_CREATE, the ordinary SID, an interactive token, the
  scheduler's own SDDL), in the `schtasks /SC ONLOGON /RL HIGHEST` shape: a logon trigger with no user and an explicit
  `<Enabled>true</Enabled>`. Paths are XML-escaped.
- `migration()` requires the planted trigger to read back as exactly that shape
  (`legacy-fixture-any-user-enabled-logon-trigger`) before `settings show` and the toggle. If Windows drops the
  explicit `Enabled` again, the row ends before any autostart change of the product's and holds no clone.
- The `autostart`, `snapshotScript` and `migrationScript` role digests name the new bytes.

| Failure type | Regression | RED / GREEN |
| --- | --- | --- |
| An account-name task user refused as a foreign task (TOOL) | `test_windows_reboot_actions.TriggerAccountTests`: `test_a_trigger_account_name_is_owned_only_when_the_guest_resolves_it_to_the_ordinary_sid`, `test_a_principal_account_name_is_held_to_the_same_rule`, `test_a_new_boot_compares_each_user_by_the_sid_it_names`, `test_a_migration_that_writes_a_user_by_account_name_keeps_the_same_identities`, `test_the_snapshot_looks_each_account_name_up_on_the_guest`, `test_the_snapshot_records_each_name_with_the_sid_the_guest_maps_it_to_under_powershell`; control `test_the_recorded_native_snapshot_names_the_trigger_user_and_the_unfixed_owner_refused_it` | Fixture `fixtures/windows_autostart_trigger_account/`: child 17's stdout (sha256 `dd441416…`, as its child-terminal event recorded it), the owner's terminal frames, and the unfixed reboot module, snapshot and planter. The control runs the unfixed `ownership()` on the native snapshot and gets `exact-owned-startup-task`. Under PowerShell, `Get-TaskAccounts` over the native XML with a faked lookup gives `[{name, sid}]`, and that record passes `ownership()` as `highest`. A name the guest left unmapped refuses, and `SidString` turns the native SID's binary form back into its text. A name mapping to another SID, an unmapped name, a missing or extra or differently cased record, and a malformed record each refuse. Mutants: without the name replacement, 6 of these tests fail. Accepting an unmapped name fails 3 cases. Comparing raw XML users in the migration and the new-boot join fails 4 cases (`migration-preserves-action-trigger-principal`, `same-ordinary-autostart-registration-after-reboot`). |
| The planted legacy trigger was not `schtasks /SC ONLOGON`'s and lacked the `Enabled` the product reads (TOOL) | `TriggerAccountTests.test_the_planted_legacy_task_is_the_schtasks_onlogon_shape_the_owner_and_product_take`, `test_the_native_legacy_trigger_shape_ends_the_row_before_any_public_autostart_step`; `LegacyAutostartPlantTests.test_the_planter_registers_the_legacy_task_for_the_ordinary_user_only_as_system` (now over the registered XML, with an XML-escaped path) | The planter's template, formatted as PowerShell's `[string]::Format` does, parses to an any-user, enabled trigger that the owner takes as `highest`. The native trigger shape (named, no `Enabled`), a named enabled trigger and a trigger with no `Enabled` each end the row with `legacy-fixture-any-user-enabled-logon-trigger`, with no public autostart call and no autostart intent. Mutants: the unfixed planter fails 3 of these tests. Without the guard, all 3 trigger shapes get past the first observation and fail only after the public toggle, at `migration-preserves-action-trigger-principal`. |
| A role digest not repinned (TOOL) | `StartupTaskAbsenceTests.test_the_owner_role_pins_name_the_current_reboot_sources` | Every mutant above also fails it. |

RED with the final tests over an archive of `3a081133`: 38 failures and 1 error on Python 3.14.3 and 3.12.13. Most
failures are `ordinary-native-snapshot`, because the world now writes the v3 collector. The mutants above give the
causal RED of each part. GREEN: all 56 tests of the module pass on both Pythons, under PowerShell 7.4.6.

Native only:
- whether Windows keeps the explicit trigger `Enabled` of a task registered as XML. It does not: `df48b890` read back a
  bare `<LogonTrigger />` (see the next subsection).
- whether `LookupAccountNameW` maps the stored trigger name for the ordinary token.

#### The planted task's DACL let the ordinary user only read it (predicted from `7ca6638a`, coordinator decision)

The same snapshot read the SYSTEM-authored task's default descriptor as
`O:BAG:SYD:(A;ID;0x1f019f;;;BA)(A;ID;0x1f019f;;;SY)(A;ID;FA;;;BA)(A;;FR;;;<ordinary SID>)`, which gives the ordinary user
FR only. The product's unelevated `schtasks /Change /RL LIMITED` would have been denied after the toggle intent, which
holds the clone. A real legacy task is creator-owned: the user who ran the old elevated app created it, and a task's
creator holds full access.

Fix:
- The planter registers the task with `D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;<ordinary SID>)`, with no owner or group
  part and no `P`, so the Tasks folder's inherited entries stay. The SDDL takes only the SID that already passed the
  planter's `S-1-5-21-…` check.
- The snapshot (collector `exact-autostart-read-only-v4`) records `task.grantedAccess`. It converts the task
  descriptor it read (`GetSecurityDescriptor(7)`) and makes an identification-level copy of its own ordinary token.
  `AccessCheck` then asks for `MAXIMUM_ALLOWED` under the file mapping Task Scheduler uses for tasks (FR `0x120089`,
  FW `0x120116`, FX `0x1200a0`, FA `0x1f01ff`). This has no audit and no handle, and changes nothing. `ownership()`
  requires `grantedAccess` to be a 32-bit integer.
- `migration()` requires `grantedAccess` to hold `CHANGE_ACCESS` (FILE_GENERIC_READ|FILE_GENERIC_WRITE, `0x12019f`).
  It checks this beside the trigger guard, before `settings show` and the toggle. Otherwise the row ends with
  `legacy-fixture-ordinary-cannot-change-task`, before any public autostart step, so the clone is never held.
- The `autostart`, `snapshotScript` and `migrationScript` role digests name the new bytes.

| Failure type | Regression | RED / GREEN |
| --- | --- | --- |
| The planted task's default DACL let the ordinary user only read it, so the product's migration would fail after the toggle intent (TOOL) | `TriggerAccountTests.test_the_native_default_dacl_let_the_ordinary_user_only_read_and_the_planter_grants_its_creator_full_access`, `test_a_legacy_task_the_ordinary_token_cannot_change_ends_the_row_before_any_public_autostart_step`, `test_the_snapshot_reads_the_ordinary_tokens_access_with_no_side_effect`; `LegacyAutostartPlantTests.test_the_planter_registers_the_legacy_task_for_the_ordinary_user_only_as_system` (now with the creator-owned SDDL) | The native SDDL's only entry for the ordinary SID is `(A;;FR;;;…)`, which lacks `CHANGE_ACCESS`, while FA holds it. FR, nothing, FW only, and read/write without `FILE_WRITE_DATA` each end the row with no `settings show`, no public autostart call and no autostart intent. A missing or out-of-range `grantedAccess` is `enabled-exact-task-security`. The `AccessCheck` source compiles under PowerShell with the snapshot's class. RED with the final tests over an archive of `6ec305e1`: 37 failures and 3 errors on Python 3.14.3 and 3.12.13, mostly the v4 collector. Mutants: without the guard, the 4 access cases run the public migration. With the scheduler's default SDDL, the planter fails 3 tests. GREEN: all 59 tests pass on both Pythons under PowerShell 7.4.6. |

Native only:
- whether `RegisterTask` keeps the explicit entries and `AccessCheck` reports FA for the ordinary token.
- whether `CHANGE_ACCESS` is what Task Scheduler checks for the product's `/Change` (`TASK_UPDATE`).

Product findings, to verify natively and not fixed here:
- `DesktopAutostartManager.createWindowsTask` runs `schtasks /Create /SC ONLOGON /RL LIMITED` unelevated. `/SC ONLOGON`
  is "whenever any user logs on", and it is unproven that a standard user may register such a trigger. If Windows
  narrows it to the creating user instead, the result is a task whose trigger names that user. No reboot row runs this
  path, because each one migrates a planted legacy task.
- The product's unelevated `schtasks /Change /RL LIMITED` re-registers a task whose logon trigger is for any user. It
  is unproven that an unelevated token may do that, even with full access to the task.

#### An enabled trigger reads back without `Enabled` (native, `df48b890` 2026-11-17)

NF2 run `df48b890` (`windows-autostart-migration.pre`, S_D4, tools `3d349640`) planted the task in the right shape:
- a logon trigger for any user;
- the ordinary SID as principal, with an interactive token and HighestAvailable;
- the creator-owned DACL, which gave the ordinary token `grantedAccess` `0x1F01FF`.

Task Scheduler still serialized the trigger as a bare `<LogonTrigger />`, even though the planter registered it as XML
with an explicit `<Enabled>true</Enabled>`. Task Scheduler omits a trigger's `Enabled` when it is true, which is the
schema default; the `7ca6638a` object-model registration read back the same way. The tool read the missing element as
`""`, so the guard at `windows_autostart_reboot.py:214` refused `legacy-fixture-any-user-enabled-logon-trigger` before
any public step, and the clone was not held. The evidence is in
`.runtime/windows-scenarios/df48b890-b2ff-4d46-b0e1-598b19267dbe/evidence-1.zip`. The logs are in
`.runtime/windows-parity-20261107/evidence/fix-trigger-account/enabled/`.

The product had the same defect (PRODUCT, contracts DESKTOP-003 and DESKTOP-007). `WindowsTaskXml.inspect` reads the
task through `schtasks /Query /TN "VPN Control" /XML`, which prints the registered definition: the same serialization
the snapshot's `IRegisteredTask.Xml` read. It required `<Enabled>true</Enabled>` on the trigger and returned `CONFLICT`
otherwise. So every enabled task that Task Scheduler serialized this way would be refused: a real legacy HighestAvailable
task, and the product's own LeastPrivilege task. That means a failed `settings set autostart true` migration and a failed
disable.

Fix:
- Tool: `task_fields` reads an absent trigger `Enabled` as `"true"`. A present one keeps its own text, and a duplicate
  is `duplicate-task-field`. `ownership()` now requires exactly `"true"`, so only an explicit other value, such as
  `false`, refuses (`exact-owned-startup-task`). The migration guard, the migration comparison and the new-boot join
  all use the same reader. The snapshot reads no `Enabled`. The planter keeps its explicit element, and its comment now
  says Windows drops it.
- Product: `WindowsTaskXml.inspect` takes an absent `Enabled` as enabled. It still refuses one that is not `true`,
  and it refuses two of them.
- The `autostart` and `migrationScript` role digests name the new bytes.

| Failure type | Regression | RED / GREEN |
| --- | --- | --- |
| An enabled trigger serialized without `Enabled` read as not enabled (TOOL) | `TriggerAccountTests.test_an_enabled_trigger_task_scheduler_wrote_without_enabled_is_the_legacy_shape` (fixture `native-df48b890-snapshot.json`: child 17's stdout, sha256 `d8df2a25…`, the owner's frames and the unfixed `reboot.df48b890.before.source`) | The unfixed reader gives `""` for the native trigger. The fix gives `"true"`, takes the native task as `highest` with `CHANGE_ACCESS`, and runs every reboot scenario through the postboot over a bare trigger. An explicit `false` reads as `"false"` and is never owned. RED with the final tests over an archive of `3d349640`: 2 failures on Python 3.14.3 and 3.12.13 (the native reader, and the product's absent-means-true line). GREEN: all tests pass on both Pythons. |
| The product refused an enabled task whose trigger had no `Enabled` (PRODUCT) | `DesktopAutostartManagerTest.enabledTriggerThatTaskSchedulerWritesWithoutEnabledIsStillOwnedAndMigrates` | A bare trigger is `OwnedHighest` or `OwnedOrdinary`, and `setEnabled(true)` migrates it with exactly one `schtasks /Change /RL LIMITED`. An explicit `false` and a duplicate `Enabled` are each `CONFLICT`. RED on the unfixed product: 30 tests, this one failed. GREEN: 30 tests, 0 failures (`:desktopApp:test --tests DesktopAutostartManagerTest`). |

Native only: that `schtasks /Query /XML` prints the same bare trigger as `IRegisteredTask.Xml`. Both serialize the
registered definition, but the product's read has not yet been seen natively.

### The SYSTEM collector's worker session, read after the worker exited (native NE2, S_Q, 2026-11-17)

Update grant row `72c2fa02` (success-off review, clone NE2, fixture set S_Q, tools with the collector-root fix) ended
UNKNOWN, exit 3, `collector_stage_failed:before-install:collector-original-child-native-generation`. The
before-install worker published its record, exited 0 with empty stderr, and its own token said `S-1-5-18` in session
0. The bootstrap's `collector-closed` proof still carried `worker.sessionId: null`. Every update grant row stops here.
The product is not implicated. Evidence, the decoded proof, the unfixed sources and the RED/GREEN logs are in
`.runtime/windows-parity-20261107/evidence/fix-collector-session/`. RED ran on an archive of `fd17037c` plus the final
test modules and fixture. GREEN ran on the fix. Both ran on Python 3.14 and 3.12.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The bootstrap read its worker's session after the worker had exited, so the proof carried null (TOOL) | `test_windows_update_grant_collectors.CollectorChildSessionTests` (4 tests, the native proof `fixtures/windows_system_collector/native-72c2fa02-before-install.proof.json` as decoded from the run's `qga.wire`); `test_windows_scenario_host_job.UpdateFamilyTests.test_a_collector_proof_without_its_workers_session_ends_on_its_own_code` | `system_bootstrap_template.ps1` wrote `sessionId=$script:C.process.SessionId` into the closed record after `Wait-Child`. Windows PowerShell 5's .NET Framework does not answer `Process.SessionId` through the retained handle. It looks the id up in a process snapshot, and an exited process is not in that snapshot, so the member read gave `$null`. Every other read after exit is handle-bound (`ExitCode`) or cached (`Id`). The bootstrap now reads `TokenSessionId` (`[ScFacts]::ProcessToken`, class 12) from the retained handle's token between `Start` and `Wait-Child`. If it cannot read the session, it parks with `SC_CHILD_SESSION_UNREAD`. Both readers (`_validate_collector_child` and `collector_wrapper.validate_child`) still require exactly session 0. A session that is not an integer now fails as `collector-original-child-session-unread`. A child in another session still fails as `collector-original-child-native-generation`. The native proof with `sessionId` 0 passes both readers, which shows its session was the only defect. RED: both readers give `collector-original-child-native-generation` for the native proof (`FAILED (failures=15)`), the bootstrap reads `SessionId` after exit, and the family run ends with exactly the native receipt. GREEN: OK. |

A mismatch in the before-install proof still ends UNKNOWN, not as a known failure. Several facts rule out a known end.
The worker publishes `before-install.json` before the bootstrap returns its proof. The proof arrives only after the
worker exits and every pin is rehashed (200 s in `72c2fa02`). The owner's `native_evidence` polls for that file every
0.2 s and goes on to the install and its prompt as soon as the file is valid. The job has no way to stop the owner. So
when the job reads the proof, nothing establishes that nothing was installed or approved. `KnownFailure` means nothing
is left running, so ending known here would claim an outcome the job has not seen. A known end at this point would need
the owner to wait for the job's acceptance of the proof before it acts, which is a change to the owner's update cases
and the hold protocol. Only a native run confirms two things. The first is that the token of the running worker's
retained handle gives session 0 in the service session, so the next grant run gets past before-install. The second is
that the snapshot read gives `$null` rather than an exception. That second point is inferred from the native proof
and was not reproduced off Windows. `failing_msi_bootstrap_template.ps1` had the same line. No tool module renders it
and the scenario bundle does not ship it; it is fixed in the failing-MSI chain section below.

### Host submit race and lost guest pushes (operator B, NE2 74e99864, 2026-11-17)

`windows-public-update.different-admin` bf9266d7 was never submitted. Its target read found the job body 7c0869fe
`absent` from the host's artifact cache. Before this submit's write, operator A's submit on the same host staged the
same bundle's body, so `_STAGE` answered `{"state": "present"}`. `_stage` accepted only `staged` and raised inside
submit. The executor recorded that as the ambiguous `submit_response_unavailable`, then `job_not_discovered`
UNKNOWN with no identity, although no submit command had left the host. Separately, NE2 ended eleven resets and
rows `guest_file_push_lost` (027f7a17, 88363f62, 7acd82e3, ac1d0c7d, cea93442, 1ab69393, f1faa360, cde0b0b6 and
others) at random points 30 to 100 s into a push. Each time, the host's `qga.partial-wire` showed QGA answering a
`guest-file-write` with `{"error":{"class":"GenericError","desc":"JSON parse error, stray '�'"}}`. Other
clones on the same host pushed the same bytes without error. The receipts said only `guest_file_push_lost`, because
`push_file` swallowed the exception, and its close in a `finally` could replace it. Evidence:
`.runtime/windows-parity-20261107/evidence/fix-host-submit/` (bf9266d7 records and journal, the push-lost journals
and CONTINUATION excerpts). Beforeimages: `agent_tools/tests/fixtures/windows_host_submit` (fd17037c).

The tool does not produce the stray byte. The canonical `call()` sends one 0xFF before its sync request and nothing
else outside ASCII. `json.dumps` escapes every non-ASCII character, and each chunk is base64-encoded on its own, so a
chunk boundary cannot split a UTF-8 sequence on the wire. Replies are parsed from bytes, never decoded with
`errors="replace"`. Each exchange is one connection under the `intent.json` flock, and a QEMU socket chardev serves
one connection at a time. QGA's `stray '�'` is its own JSON escape for an invalid byte it lexed, so a raw 0xFF
or 0xFE, or a lone byte from 0x80 up, reached the agent's parser after the sync reply. With the fixed receipt, channel
corruption would show as `push.afterSentinel` holding this exchange's own sync reply and then the error. The close
exchange's `beforeSentinel` holding the late `{"return":{"count":32768,...}}` of the lost write would also show it,
because the agent then ran the write after reporting the stray byte. So would a guest file longer than
`acknowledgedBytes`, or the guest's own qemu-ga log. A tool cause would instead show a non-ASCII byte in what the host
sent, which `CanonicalCallBytesTests` rules out for every byte value and every split.

| Failure type | Regression | Notes |
| --- | --- | --- |
| A stage write that found the same digest already cached (`present`) refused the submit (TOOL, shared host cache race) | `test_native_scenario_windows.HostSubmitRaceTests.test_a_body_another_submit_staged_after_the_read_is_used_RED_refused_GREEN`; `test_a_different_copy_found_at_the_write_still_refuses_and_is_not_submitted`; `test_the_real_stage_program_answers_present_for_a_copy_staged_after_the_read` | The in-test RED runs the fd17037c `_stage`, `submit` and executor `start`. `present` is accepted only as `_STAGE` says it: after hashing a regular, private, account-owned copy of this size and digest. `differs` still refuses. The fake stage write now answers `present` for a cached digest, as `_STAGE` does, and the real program holds that. |
| A submit that failed before its submit command was recorded as ambiguous, then UNKNOWN (TOOL) | `test_native_scenario_execution.NotSubmittedTests`; `HostSubmitRaceTests.test_a_submit_that_fails_before_the_submit_command_is_not_submitted_RED_unknown_GREEN`, `test_a_submit_whose_command_went_out_stays_ambiguous`; `test_native_scenario_windows_matrix.NeverCountsTests.test_a_row_proven_never_submitted_never_claims_and_never_unsettles` | The driver raises `SubmitNotSent` only before the durable submit command is sent: target read, staging and the carrier's preparation create no job. The executor records the final state `not_submitted` (`not_submitted:<refusal>`). It is never observed, discovered or submitted again; a repeat start is a duplicate. A failure at or after the submit command keeps `submit_response_unavailable`. The matrix classifies a `not_submitted` row as `refused`. Three existing tests (a lost preparation reply, a lost stage reply, a cached copy that differs) now expect `not_submitted`. |
| `guest_file_push_lost` named no cause, and a failing close could replace the write's error (TOOL observability) | `test_windows_scenario_host_job.PushFailureTests`; `ProductionBindingTests.test_a_push_lost_to_a_qga_error_reply_names_it_in_the_receipt_RED_swallowed_GREEN`; `QgaExchangeFactsTests` | The in-test RED runs the fd17037c `push_file`. The receipt's `push` names the call, error class, chunk index and offset, acknowledged bytes, QGA's class and text, received bytes and sentinels, and the close outcome. `push-failure.json` keeps the escaped wire bytes of the failing call and of its close. The production binding reads them back through `rt.wire_mark` and `rt.wire_since`. Past `RECEIPT_BYTES`, only the call and the classes stay. The desktop-test job writes `push-failure.json` but keeps its own receipt shape. |
| Could the tool send a stray byte? (investigation) | `CanonicalCallBytesTests` | The real canonical `call()` runs against a recording socket peer. Its only non-ASCII byte is the leading sentinel, for chunks of every byte value and split UTF-8 sequences. Its NE2 error reply raises, and the diagnosis reads that reply's class and text from the bytes it wrote. |

RED ran in a worktree of fd17037c that held only the changed test modules and the fixture, on Python 3.14 and 3.12:
31 tests, failures=11 and errors=15 on each version. Five pass on both, because they guard behaviour that did not
change: the canonical call's bytes, the real `_STAGE` answers, and a submit whose command went out. Logs:
`evidence/fix-host-submit/logs/red-fd17037c-py314.log`, `red-fd17037c-py312.log` and the `green-*` logs. Only a
native run can confirm two things: a raced stage now submits, and the next NE2-style push loss names its QGA reply.
Whether that loss is corruption of the virtio-serial channel or of the guest agent needs the evidence named above.

### Install-helper review found no consent prompt: the host copy named it two minutes late (native NE3, S_Q, 2026-11-17)

Update grant review runs `b53e32c5` (success-off) and `27c2f7b8` (different-admin) on clone NE3 (fixture set S_Q, tools
`2db462ee`) reached `update-uac-action-pending`. Every `windows-uac-review` gate then refused
`instance_uac_consent_absent`, and both rows ended CANCELLED. The gate was right: no consent.exe existed. The guest
FILETIMEs and the host timings show the prompt had already expired. In `27c2f7b8` the install CLI was born at 08:02:50.5
and the owner published the event at once. The host copy named it only at 08:04:53, when the before-install collector
program returned (206 s; 214 s in `b53e32c5`). The install CLI had answered CANCELLED before 08:05:12, about 2 min 20 s
after it started, in both rows. The first review began at 08:05:13. The guest and host clocks agree within seconds:
the host served the before-install need within a poll of the guest event that asked for it. The black operator frames
are a sleeping display. The review wakes it only after it finds consent.exe, so the frames do not bear on the cause.
The product is not implicated. It raises the helper's prompt with `ShellExecuteEx` `runas`, as it does the broker's,
and the broker prompt passes the same gate on other clones. Evidence (zips, reviews, host timings, the unfixed source,
RED/GREEN logs): `.runtime/windows-parity-20261107/evidence/fix-install-consent/`.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The host status copy stayed stale while a collector program that is not a cancel watch ran, so a prompt that rose during its proof and teardown reached the UAC client after it expired (TOOL) | `test_windows_scenario_host_job.UpdateFamilyTests.test_a_grant_prompt_event_reaches_the_host_copy_while_the_before_install_collector_still_runs` | The worker publishes `before-install.json` and then the bootstrap rehashes every pin before it returns (see the 72c2fa02 entry). The owner reads the file and starts the install meanwhile. `_collector_stage` polled `_on_status(serve=False)` only for the install-cancelled watch. It now polls it for every collector program and still serves no other need until the program returns. `wait_uac_pending` therefore sees the event within one status read. The fake keeps a non-watch collector open for `collector_polls`. RED (the unfixed host job, 3.14 and 3.12): the host copy said `[]` at all four polls. GREEN: OK. The consent gate is unchanged. |

Only a native grant run confirms that the review now finds the install-helper's consent.exe within its gate. On NE3 that
means `uac-pending` within seconds of the install CLI's birth, then a wake and a retained frame.

### The TUN release program parked after freeing its owner, and the row lost its evidence (native NG2, S_D5, 2026-11-17)

`windows-scoped-tun.restart-grant` `6bd0b715` on clone NG2 (S_D5 2.3.1 with the broker fix, tools `29c457eb`, reset
`d78361c9`): the approval was acked (decision `703f1605`, prompt closed, 48.2 s) and the row ran 1312 s, past the
S_D4 `RUNTIME_FAILED` point. It ended UNKNOWN `guest_program_deadline:collector-release-tun`, exit 3, 30 guest programs,
no evidence copy, so the TUN outcome is unread and the clone blocked. The host records stay on the VM host; the
operator's `read_unknown` output, the executor journal and the unfixed sources are in
`.runtime/windows-parity-20261107/evidence/fix-release-deadline/`. From the code: the release ran only after the
collector returned with its hold's ready, so the driver's result was already 0 and final. The release program is the first
ever to run natively (every earlier grant row ended before it). It publishes the release with `PublishMachineFile`,
whose protected descriptor is given at create time and reads back `O:SYD:P(...)`, as every collector root made that way
did (`723417ea`). It then checked that release against the request's `PAI` form (the 1493 row above extended that check
to the release), threw `ACK_PUBLISHED_NATIVE_POLICY` and parked for good in `Park-Original`, which on the stdin route
reaches the job only as a deadline. Its release had already freed the owner. The job waited inside the SYSTEM run's poll
for the flat 600 s budget of any program, then ended UNKNOWN with the run and the release both open, so no copy was
taken. A slow release can end the same way: the program asserted every pin eight times and hashed it three times, where
the bootstrap that took 95 s per pass on 2,692 pins (`72c2fa02`) asserts four and hashes twice. Which of the two fired
cannot be read from the host without the VM host's records. The fix covers both.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The release program refused the release it had just published, in the form its own writer creates, and parked after freeing the owner (TOOL) | `test_windows_update_grant_collectors.RequestFormTests.test_the_release_program_takes_the_release_as_its_own_writer_creates_it`; `test_windows_tun_grant.TunGrantFamilyTests.test_the_release_frees_the_owner_and_returns_on_the_release_its_writer_publishes` | `release_template.ps1` takes `O:SYD:P` and `O:SYD:PAI` with the three explicit file ACEs for what it published, and keeps the PAI-only request check. The fake release follows the rendered template's own check against the writer form read from `system_collector_native.cs`, and parks when it refuses. RED (unfixed sources, 3.14 and 3.12): the grant ends `(3, guest_program_deadline:collector-release-tun)`, the native signature. GREEN: passed. |
| A release outliving its fixed 600 s, whatever its work (TOOL) | `TunGrantFamilyTests.test_the_release_deadline_follows_what_its_collector_took` | `release_budget`: the program budget plus twice what the job just measured the collector take on the same pins, at most 1800 s. Each of the release's passes before and after its publication now runs `Get-PinHash` (assert, hash, assert) without the duplicate leading assert, which leaves the same checks at each point. RED: a 400 s collector and a 700 s release end UNKNOWN at the deadline. GREEN: passed. |
| A parked release program was visible only as a deadline (TOOL) | `TunGrantFamilyTests.test_a_release_that_parks_after_its_owner_finished_ends_known_with_the_row_evidence`; `RequestFormTests.test_a_parked_release_names_why_where_the_job_reads_it_and_every_pass_still_proves_each_pin` | `Park-Original` writes `close-release-parked.json` (its code and whether it published) create-only beside the release once its request named the root, then sleeps. The job reads it between its 5 s polls of the release, with the status copy, and stops waiting at once. |
| A release problem after the row's result was final lost the row's evidence (TOOL) | the parked test above; `test_a_release_still_working_at_its_deadline_settles_by_the_owner_finish`; `test_a_release_that_never_frees_its_owner_ends_unknown_with_the_evidence_copied_before_it` | The job copies the owner's journal once the collector returned with the hold's ready, before the release. A release left unresolved is never sent again and its fence stays open, so the VM's next job refuses `prior_fence_open`. The run goes on. If the task then finished, was deleted and the owner returned unparked, which a held owner does only after its hold read the release, the row ends known, never passed: `collector_release_unproven:<stage>:<deadline or parked:CODE>`, with the copy after the run collected. Any other end stays UNKNOWN, `collector_release_unresolved:...`, and the receipt names the copy taken before the release, from which it reads the TUN known end and diagnosis. RED: every case ends `guest_program_deadline:collector-release-tun` with no copy. |

Only a native grant run confirms the release form and its time: on S_D5 the release should return within seconds of
the owner's finish, and `timing.json` should show `collector-release-tun` well inside its budget. The before-images are
in that evidence folder.

### The failing-MSI collector chain kept the forms the TUN and update chain had just dropped (review, 2026-11-17)

Three builders (fix-collector-root, fix-release-deadline, fix-collector-session) left the same three defects open in
the failing-MSI copy of the SYSTEM collector chain (`failing_msi_contract.py`, `failing_msi_wrapper.py`,
`failing_msi_worker.py`, `failing_msi_bootstrap_template.ps1` and its use of the shared `release_template.ps1`). No
native run reached it: no tool module renders it and the scenario bundle does not ship it. A run would have stopped
at the first of them, exactly as the TUN and update rows did. The native read-back shapes the regressions take are in
`.runtime/windows-parity-20261107/evidence/fix-failing-msi-form/native-shapes.json`, with the unfixed sources. They are:
every `system-collector-*` root of `723417ea`, as `O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;<user>)`;
the `collector-request.json` pin of `72c2fa02`, as `O:SYD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;<user>)`; and that
run's before-install worker proof with `sessionId: null`.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The contract's root check took `PAI` alone, which the publisher's `CreateDirectory` never writes, so every request was refused before launch (TOOL) | `test_windows_failing_msi_consumer`: `NativeFormTests.test_the_contract_takes_the_native_collector_root_and_the_same_dacl_auto_inherited`, `test_any_other_root_form_is_refused`, `test_the_chain_renders_and_releases_on_the_native_forms` | `root_policy` takes `ROOT_FORMS` `P` and `PAI` with the same SYSTEM owner and the same three explicit inheritable ACEs, as `collector_contract.root_policy`, the task guard and the release program do. Any other owner, control, inherited or extra ACE, the file form or an extra key is refused. |
| The contract and the bootstrap took the request in `P` alone, which the publisher's `SetAccessControl` never writes and the shared release program refuses after the collector has run (TOOL) | `NativeFormTests.test_the_request_takes_the_publishers_native_form_and_no_other`, `test_the_contract_the_bootstrap_and_the_shared_release_take_the_same_request_forms` | `file_policy` and the bootstrap's `$requiredFilePolicy` take `PAI` alone, the request form `release_template.ps1` takes. The shared release program is unchanged. A request form the release would refuse is now refused before launch, not after the caller's hold. |
| The bootstrap read its worker's session after the worker had exited, so a closed record could carry null (TOOL, predicted from `72c2fa02`) | `NativeFormTests.test_the_native_worker_with_no_session_fails_on_its_own_code`, `test_a_session_that_is_not_an_integer_is_unread_and_another_session_is_another_generation`, `test_the_bootstrap_reads_the_session_from_the_retained_handle_while_its_worker_runs` | As in `system_bootstrap_template.ps1`: `TokenSessionId` read from the retained handle between `Start` and `Wait-Child`, parking `SC_CHILD_SESSION_UNREAD` when unreadable. After `Wait-Child` only `Id`, `ExitCode` and `Handle` are read. `failing_msi_wrapper.validate_child` refuses a session that is not an integer as `collector-original-child-session-unread` and any session but 0 as `collector-original-child-native-generation`. |

RED: `NativeFormCausalPair` runs `NativeFormTests` on the preserved f5bb47ec contract, wrapper and template
(`fixtures/windows_failing_msi_consumer/before/native-forms/`). Seven of eight fail, each for its own reason; the
refusal control passes. The current chain passes all eight. The same final test module and fixtures over the unfixed
f5bb47ec sources gave `FAILED (failures=14, errors=19)` on Python 3.14 and 3.12, because the shared inputs now use the
native forms. GREEN: OK on both. The chain's in-code digests (`CONTRACT_SHA`, `WORKER_SHA`, `TEMPLATE_SHA`) and the
module's `ROWS` were re-derived to a fixpoint. Only a native `windows-public-update.native-install-failed` run through
this chain can confirm the forms and session 0. Today the host job runs that row through the generic
`collector_wrapper.py` and `system_bootstrap_template.ps1`, which already carry these fixes.

### A refused approval collected nothing on a loaded host (native, 2026-11-17)

Run `b21c6b55` of `windows-scoped-tun.generated-grant` on NG3 with S_D5 (2.3.1, MSI of `14453613`) and tools `3a081133`,
which hold the refused-before-input join (`bf18faa8`, `6d3f80a4`). With the Mac host at load about 20, decision
`e70b8d05` refused `instance_uac_prompt_age` before any input (76.4 s call), the prompt expired, and the job ended exit 1
(`task_exit_code`), but collection stayed `collector_unavailable` and no evidence zip was pulled. The run's own timing
journal (`.rag_index/native-scenario-windows/b21c6b55-*/timing.jsonl`) shows four collect rounds of the same shape:
`collect` (a 4,504-byte reply, 12 to 23 s), `read-decision` (68 bytes, 16 to 24 s, exactly
`{"state":"refused","attempts":1,"reason":"instance_uac_prompt_age"}` and a newline) and `pull` with no reply and no
return code, ended 60.3 to 61.4 s into its admission. So the receipt named `knownEnd` `cancelled` (the decision is read
only for that end), the host read matched `_refused_before_input` (a prompt_age refusal reads like any other), and the
decision's attempts were final. The join held each time; the evidence pull did not fit: collect, the decision read and
every pull chunk shared one `_OBSERVE_SECONDS` (60 s) admission, `ssh_transport.run_ssh` bounds every child by what is
left of it, and the admission itself took about 10 s. The join had added a call inside that budget. Evidence and the
unfixed source: `.runtime/windows-parity-20261107/evidence/fix-uac-approve2/before/` (`collect-rounds.txt`).

| Failure type | Regression | Notes |
| --- | --- | --- |
| The evidence pull of a joined refusal ran out of the collect call's admission (TOOL) | `test_native_scenario_windows.TunGrantDecisionTests.test_a_refused_grant_is_collected_with_its_evidence_on_a_slow_host` (the native shape: 10 s admissions, 22 s calls, every child bounded by its admission's deadline), `test_a_large_pull_keeps_a_budget_for_every_chunk`; controls `test_a_lost_decision_read_still_leaves_the_grant_unsettled`, the rest of `TunGrantDecisionTests` | Collect, the decision read and the evidence pull each take their own admission; the pull's has `_OBSERVE_SECONDS` per chunk. |
| An update grant's unanswered approval would be the product's failure (TOOL) | `test_native_scenario_windows.UpdateGrantCollectionTests` (refusal named and evidence pulled on the slow host; a typed approval named; a lost read read again; controls: a host showing no refusal, a pass, a row with no authorization stage); `test_native_scenario_windows_matrix.UnansweredUpdateApprovalTests` | A failed update grant (an `authorization` collector stage) reads its decision: a refusal before any input is named `approve-refused:<reason>` and classed `approval-unanswered`; a typed approval is named and stays the product's failure; a host showing neither collects as before. |
| (control) The host read knows every refusal before input | `test_windows_uac_decision.RefusedDecisionHostReadTests.test_every_refusal_before_input_reads_as_refused_whatever_its_reason` | The census's and the burn's `instance_uac_prompt_age`, `_consent_absent`, `_frame_ambiguous` and `_event_mismatch`, each from the real owner's files. Passes on `3a081133` too: it rules out the second hypothesis. |

RED on `3a081133` with the final tests, Python 3.14 and 3.12 alike: `Ran 28 tests`, `FAILED (failures=6, errors=3)` with
subtests; the other 22 held. GREEN: OK on both. No-replay: nothing is submitted or typed again; anything that could have
typed stays unsettled for a TUN grant and is collected as before for an update grant.

Native only: the times on a loaded host; that an update grant's expired prompt ends in the owner's failure as modelled.
### Settled rows filled the VM root and every later job refused (native ND2 `961e9684`, S_D5, 2026-11-17)

Clone ND2 (deployment `961e9684`, host root `/home/kardinal/vc-rw-961e9684`) had run about forty native rows when
its S_D5 reset `041be0c4` was refused before any guest effect with `vm_root_entry_bound` (driver exit 2). Every
later job on the clone refused the same way, and ND2 was stopped with its disk kept. The cause was tool bookkeeping,
not the product: `windows_scenario_host_job._admit` refuses when the VM root holds more than
`VM_ROOT_ENTRY_LIMIT` (3,500) entries, a margin under the 4,096 at which
`readiness_windows_lifecycle._prior_start_fence` refuses a VM start. Each job leaves three flat files in the root
for its fence and for each guest program (`direct-guest-<uuid>.{intent,ack,terminal}.json`), about 90 per row, and
nothing ever removed them.

Admission now archives them. Only after every prior exit was found known and every intent in the root closed,
under the admission lock and the VM root's own lock, it moves each closed family that its names bind to an ended
job of the clone into `scenario-journal-archive/<operation>/` in the same root. The job's fence is
`direct-guest-<operation>` with label `scenario-fence`, and each guest program is `direct-guest-uuid5(operation,
label)`. Files keep their names and bytes, and each moves by one rename that never overwrites. The intent moves
first, and the next admission finishes a family a crash split. The root count is checked after the move, so only
live entries count. `prior_job_fence_missing` reads the fence in either place. A UNKNOWN or parked job, an open
fence, a UAC decision's fence, readiness and lifecycle journals, legacy or unknown families and links never move.

| Failure type | Regression | Notes |
| --- | --- | --- |
| Closed journals of settled rows piled up in the VM root until admission refused every job (TOOL) | `test_windows_scenario_host_job`: `VmRootArchiveTests.test_settled_rows_beyond_the_bound_are_archived_and_the_next_job_runs` | Forty settled rows (3,600 entries) are admitted, and every journal is archived unchanged, once. RED on the unfixed source: `(2, 'vm_root_entry_bound') != (0, None)`. |
| Archive safety (guards, not causal) | `test_archiving_takes_each_ended_job_once_and_the_fence_check_reads_the_archive`, `test_only_closed_journals_bound_to_an_ended_job_move`, `test_nothing_moves_while_a_prior_exit_is_unknown`, `test_nothing_moves_while_any_fence_is_open`, `test_a_crash_between_renames_loses_nothing_and_the_next_admission_finishes`, `test_an_archived_name_is_never_written_over`, `test_live_entries_alone_count_against_the_bound` | The readiness idle census (`Receipts`) still finds nothing unresolved after an archive or a split one. |

ND2's existing root needs no separate action. Its entries are journals of settled rows, under 4,096 unless
readiness journals grew past that. Start ND2 as usual, then submit the S_D5 reset again as a new operation; its
admission archives the closed journals of the earlier rows. If the start itself refuses
`instance_lifecycle_prior_start_unreconciled` (more than 4,096 entries), nothing started, and the clone needs a
host-side archive action that this change does not provide. Only a native row on a long-lived clone confirms the
move under the real lock.

### Terminal jobs never collected on a loaded coordinator (native NG3 `49358925`, ND3 `6b6eca56`, 2026-11-17)

Both guest jobs ended with exit 0, but their collection stayed `collecting` for more than 20 minutes and then ended
`collector_unavailable`. The coordinator Mac had a 1-minute load of 21–30, and the archlinux host was healthy. The
`timing.jsonl` files of both runs are in `.runtime/windows-parity-20261107/evidence/fix-pull-readiness/native/`.
Under that load a readiness admission took 15–47 s. Each read took 21–41 s, because every read first revalidates its
admission with two sequential SSH children: the original route's status and the probe. A read-only call's admission
deadline was the same 60 s as one read's budget. That one deadline carried the admission, the receipt read and every
evidence chunk (`b21c6b55`, the section above, split them into three admissions, each still counting its own
admission against a read's budget). The pull after them was refused at its prelaunch check (`PrelaunchReadinessRefusal`
`readiness_deadline`, or `readiness_observation_unavailable` when the expired budget surfaced inside the adapter).
`collect()` returned None, and the executor recorded `collector_unavailable` on the first refusal. Every later
`status` or `settle.py` read repeated the same arithmetic. Status reads lost the same way: an admission of 43 s or more
left the observe read refused, which `status` reported as `observer_unavailable`.

| Failure type | Regression | Notes |
| --- | --- | --- |
| A read-only call's single deadline carried its admission and all of its reads, so a loaded coordinator could never read a terminal job (TOOL) | `test_native_scenario_windows`: `CollectionReadinessTests.test_a_loaded_coordinator_collects_the_most_evidence_inside_one_collection_RED_refused_GREEN`, `test_a_loaded_coordinator_reads_a_terminal_jobs_status_first_time_RED_refused_GREEN` | A read-only call's admission deadline is now readiness's own budget (`_READ_ADMISSION_SECONDS`, 180 s, `readiness.NORMAL_BUDGET`) plus each read's own `_OBSERVE_SECONDS`. On top of `b21c6b55`'s separate collect, decision and pull admissions (a pull allows 60 s per chunk), each of them, and the status, job-file and wait reads, now also allows for its own readiness check. Each read is still bounded by its own timeout from when it starts (`run_ssh`). The submit admission is unchanged. |
| A passing readiness refusal of a terminal job's read became `collector_unavailable` at once, with no reason kept (TOOL) | `test_a_pull_refused_before_it_ran_is_read_again_after_a_wait_RED_unavailable_GREEN`, `test_passing_refusals_stay_pending_with_their_reason_until_the_bound`, `test_a_refused_admission_of_a_collection_is_pending_too`, `test_a_refusal_that_does_not_pass_is_unavailable_at_once`, `test_a_journal_refusal_outside_its_bound_or_state_is_invalid` | `collect()` raises `native_scenario_execution.CollectionPending` only for `readiness_deadline` and `readiness_observation_unavailable`. The executor reads again after waits of 30 s and 90 s. If the read is still refused, it keeps `collecting`/`collector_pending` with `refusal: {reason, attempts}` (public `collectionRefusal`). After 9 consecutive refusals it records `collector_unavailable` with that refusal. Any other refusal, such as trust, identity or `prepared_context_stale`, is still unavailable at once. |

RED: each `_RED_` test first runs the 3a081133 `collect`, `_status` and `_collect_terminal_owned` from
`fixtures/windows_collection_readiness/` (gated by `red_gate`). The same test module was also run against the
complete unfixed modules in an isolated clone: `FAILED (failures=6)` on Python 3.14 and 3.12. GREEN: the class passes
on both. `readiness.py` is unchanged, because mutating admissions keep their refusals. Only a native collection on a
loaded coordinator can confirm the budgets, for example re-settling `49358925` and `6b6eca56` without replaying either
job.
### The second administrator was offered second (native NE3, 2026-11-17)

Clone NE3 (`320f9e23`, two administrators), `windows-public-update.different-admin` review run
`62eec3c9` (reset `1aa2e877`): the review kept the install-helper credential prompt (frame
`10aa91a6`, kept as `family/uac-frames/ne3-install-helper-different-admin-62eec3c9-*.png`) with the
fixture administrator `fixtureadmin` preselected, its password box focused and a "More choices"
link, 63 rows higher than the `success-off` frame `8130f673`. The row's pending event names the
second administrator `fixtureapprover` (`approvingAdminSid` `...-1004`), and the matrix counts the
row only with a coordinator elevated under that SID (`_approval_facts`), so the row really needs
that account. The answer file's order did not make the prompt offer it first, and the decision
could only type into the account a frame showed selected: its second-administrator profile could
never match, so the row could not be answered at all. The clone has no absolute pointer (raw QEMU,
PS/2 mouse), so clicking "More choices" is not a reviewed input either.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The decision could not reach the second administrator's credential when the prompt offered the fixture administrator first (TOOL) | `test_windows_uac_decision`: `SecondAdministratorRouteFlowTests`, `SecondAdministratorRouteExecuteTests` | A reviewed keyboard route: closed keys (`ROUTE_KEYS`), each step a create-only private file with exact crops, its key and the digests of the steps before it, made one review run at a time (`reviewed_uac_step`, `discard_uac_route`); the routed second-administrator profile pins those digests and adds a `focus` crop at the password box. After the burn, journal and fence, each key goes only into a frame that shows its step at one offset, the next step counts only after that step's crops changed, and the secret goes only into the full answer screen with an empty field and a prompt under 90 s. A stop is a known `input-refused` (`routeStep`, `keysSent`, its public frame), closes the fence and is final. A review with reviewed steps burns its prompt, sends those keys and keeps the frame after them, naming the steps' digests. RED: see below. |

RED ran in a detached worktree of the unfixed `3a081133` holding only the final test module, the
two new classes alone, on Python 3.14 and 3.12 with identical results: `FAILED (failures=17)` over 17
tests, every one an assertion. The unfixed decision refused `instance_uac_frame_unrecognized` with no
key wherever a route was expected, its review sent no key, its profile loader refused a routed
profile (`uac_profile_unreviewed`), its packet had no `UAC_ROUTE`, and it has no `reviewed_uac_step`
or `discard_uac_route`. The control `test_a_prompt_that_shows_another_first_step_is_never_navigated`
(no key into a prompt whose first step does not show) passes on both. GREEN: the whole module OK on
both. Logs are under the builder clone's `.runtime/second-admin-route/`.

Native only: the real tab order and states of the Windows 11 credential prompt, whether
each key's effect is visible within the reviewed crops, the expanded dialog's height, and that
`fixtureapprover`'s secret then elevates the coordinator under `...-1004`. The coordinator reviews,
in order, one frame per `different-admin` run on NE3: the kept frame of `62eec3c9` (step 1, already
retained), then each review run's frame after the steps so far, and last the frame that shows
`fixtureapprover` selected with its box focused, from which the routed profile is made. Each review
run burns its prompt. A route stop leaves the collector's decision read (`_READ_DECISION`)
unjoined, since the input journal exists, so that run's collection stays unknown, as for any input
after a burn.

### The second administrator's route, after its security review (2026-11-17)

An independent review of `f74daea8` found five weaknesses in the route before it ran natively; none
had been reached on a clone.

| Failure type | Regression | Notes |
| --- | --- | --- |
| A step change could be faked: step crops could cover the caret's box, a kept frame could still show the step before it, a frame matching at two offsets counted as "changed", and the next step counted in a frame that still showed the last one (TOOL) | `SecondAdministratorRouteFlowTests.test_an_ambiguous_frame_after_a_key_is_not_a_change`, `test_the_next_step_never_counts_in_a_frame_that_still_shows_the_step_before_it`; `SecondAdministratorRouteExecuteTests.test_a_step_crop_never_covers_its_states_password_box`, `test_a_step_frame_that_still_shows_the_step_before_it_is_refused` | Each step names its state's `field`, which `_clear_regions` keeps every crop off. `reviewed_uac_step` refuses a frame that shows the last step's crops at any offset (`windows_uac_profile_step_unchanged`). At run time `_uac_shows` is three-valued: a step counts only when shown at exactly one offset with the step before it at none, and it is gone only when shown at none, so an ambiguous frame is neither. |
| A routed profile proved a visible name, not the selected credential with a focused box (TOOL) | `test_each_step_keeps_its_reviewed_frame_privately`, `test_a_routed_profile_proves_the_selection_and_the_focus_not_only_a_name` | Each step keeps its reviewed frame privately (`step-NN.frame.ppm`, checked against its digest). `reviewed_uac_route_profile` refuses regions that together match any step's frame (`windows_uac_profile_step_frame`) or a frame still showing the last step, and `validate_profile` requires a routed `account` crop sharing the field's columns and ending at most 96 rows above it (`windows_uac_profile_account`). |
| After the route only the frame and the gate's old census were checked before the secret (TOOL) | `test_the_same_consent_must_still_be_up_before_the_secret_and_its_age_counts_from_then`, `test_the_answer_screen_is_read_again_after_the_census` | `_uac_navigate` runs the census again, requires the same pid and birth, counts the age from that census, and reads the answer screen once more; each failure is a known final stop with no secret (`instance_uac_consent_changed`, `instance_uac_prompt_age`, `instance_uac_route_census_failed`). |
| A step or profile took a frame and a route separately, so they could come from two reviews (TOOL) | `test_a_route_frame_comes_only_from_the_second_administrators_own_review` | `reviewed_uac_step(root, correlationId, crops, key, field)` and `reviewed_uac_route_profile(root, correlationId, ...)` read both through `retained_review_frame`, check the frame's digest against the record and require a review of the second administrator's install-helper row. `reviewed_uac_profile` no longer takes a route. |
| A discarded step was deleted, losing the evidence of the key that led elsewhere (TOOL) | `test_a_discarded_step_is_kept_as_evidence` | `discard_uac_route` moves the steps and their frames whole into `discarded/<UTC time>-<random>/`, 0700. |

RED ran in a detached worktree of `f74daea8` holding only the final test module, the two route classes,
on Python 3.14 and 3.12 alike: `FAILED (failures=23)` over 26 tests, every one an assertion. The causal
ones: the ambiguous frame counted as a change (the route stopped at step 2, not 1), the next key went
into the frame with the stale last step (`keysSent` 2), the secret was typed after a census showing
another consent or an aged prompt and after the answer screen changed during the census (only two
censuses ran), and the step and profile makers took no review, kept no frame, deleted on discard and
accepted crops over the caret, an unchanged step frame, a tile's name and a focus-less region set. The
ten route flow tests the review did not touch pass there as controls. GREEN: the whole module on both.

### The counterfeit-root install was refused at process admission, and the case parked (native NE3 `5c54358f`, S_Q, 2026-11-17)

`windows-public-update.protected-storage-rejected` on NE3 (tools `3a081133`, fixture set S_Q from `f4a66b93`)
planted the counterfeit root, read `before-install` and `fault-ready`, started the install CLI and emitted
`update-uac-action-pending`. The CLI exited 2 with the local envelope (`controllerId` and `operationId` null,
`UNAVAILABLE`, `OWNER_METADATA_UNAVAILABLE`); no prompt came (`uacDecision` null). `settle_counterfeit` required the
original controller and the owner parked (`update-scenario-failed-with-retained-owned-resources`, frames 1108, 863,
645, 68) with the counterfeit kept. The native evidence and the before-images are under
`evidence/fix-update-install-cli/` of the recovery runtime.

Cause, by static trace of `f4a66b93` and the current source (unchanged since in `Main.kt`,
`DesktopWindowsProcessAdmission`, `DesktopWindowsInstallAdmission` and `WindowsInstallTrust`): every Windows product
process runs process admission in `main` before it parses its command or reaches an owner. Admission pins
`ProgramData\vpn-control-install-jobs` as the product's final root, and `WindowsInstallTrust.verify` refuses its user
owner ("Untrusted installer owner"). `main` maps any admission failure other than BUSY to `UNAVAILABLE` and prints
`desktopCliJsonFailure`, the marker of every local client failure. The install request was never sent, so `UNAVAILABLE`
with no controller is the truthful local answer (CLI-004 exit 2, CLI-005): not a CLI-002 or CLI-003 defect, which
apply to a request that may have been delivered. The case's expectation was wrong (TOOL): it assumed the refusal
would come from the owner or its elevated coordinator, and it called the CLI again (status, quit) while its own
counterfeit stood, which the product refuses the same way.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The product's process-admission refusal of the counterfeit root parked the row with the root kept (TOOL) | `test_windows_update_faults.CounterfeitCaseTests.test_the_products_process_admission_refusal_ends_known_with_the_counterfeit_removed` (the native stdout byte for byte), `test_a_local_answer_it_cannot_tie_to_admission_parks_with_the_counterfeit_kept` | The case takes exactly that envelope (`ADMISSION_REFUSAL`). After SYSTEM's `terminal-actors` (no helper process, root and canary unchanged) and its own view, it runs one probe on the install's own admission path that an admitted CLI answers itself with `UNSUPPORTED` before any owner (`--if-revision <r> status`). Refused the same way, with the root unchanged since before the install CLI started, the install never passed admission. Only then is the counterfeit removed; the original owner must answer unchanged with no `updates.install` in `operations list`. `UNAVAILABLE` is not a refusal the row accepts, so it ends a known failure (1, `answeredBy: process-admission`). A local answer that may follow delivery (local OUTCOME_UNKNOWN or TIMEOUT), a probe that is admitted and an install in the ledger still park: an install that may wait behind a prompt could go through once the root is gone. |
| The case called the CLI while its own counterfeit stood (TOOL) | `test_a_refused_counterfeit_root_settles_passed_with_proof_and_leaves_nothing` (no refused call), `test_each_refusal_passes_and_any_other_definite_answer_is_a_known_failure`, `test_a_counterfeit_that_could_not_be_removed_parks_with_it_kept`; the case peer's CLI now refuses every call while the root exists | The removal moved before `status`, `quit` and the fixture close. A removal that fails parks `update-counterfeit-root-retained` with the serve and fixture still open; `run_update` names the counterfeit first. |
| `terminal-actors` took a reply without a controller for unobserved, so the job would have left the owner waiting on the admission refusal (TOOL, found tracing this run) | `CounterfeitJobTests.test_the_products_process_admission_refusal_is_served_at_terminal_actors`; `test_a_reply_without_a_controller_that_is_not_the_admission_refusal_stays_unobserved` (control) | `windows_scenario_host_job` accepts a reply with a controller, or exactly `COUNTERFEIT_ADMISSION_REFUSAL`; any other one stays `collector_counterfeit_terminal`. |

RED on `3d349640` with only the test module changed, Python 3.14 and 3.12 alike: `FAILED (failures=12)` over 11 tests.
The native case ended `parked:update-scenario-failed-with-retained-owned-resources` with `counterfeit-original-controller`,
the native park; every other settled case parked the same way at its first CLI call after the answer; the job ended
UNKNOWN `collector_stage_failed:terminal-actors:collector_counterfeit_terminal`. The three-subtest job control passed
there, as a control must. GREEN: the module on both. Digests renewed to a fixpoint: `update_cases.py` in the
dedicated driver's `CASE_SHA`, the planner's `DEDICATED_CASES` and `test_windows_public_updater.ROWS`, then the
driver's in `DEDICATED_DRIVER_SHA` and the owner's held-driver literal.

Open, not changed here: whether the row should pass on this refusal. The product does refuse the root, before any
prompt, but as `UNAVAILABLE`, and a squatted root also stops every later product process of every user on the machine
(GUI and CLI) until it is removed. Counting it a pass, or the product answering `PERMISSION_DENIED` for an admission
trust failure, is a contract decision for the protected-storage-adversarial requirement. Native only: a rerun of the
row on a fresh clone to record the known failure through the real collectors and the probe.
### A QEMU upgrade on the VM host made every running clone a changed instance (native NE4 `7bfbad70`, 2026-11-17)

At 15:21:15Z a package upgrade replaced `/usr/bin/qemu-system-x86_64` on the archlinux VM host; the
boot id did not change and nothing was killed. Every QEMU started before then keeps running the old,
now unlinked inode. Its `/proc/<pid>/exe` kept device, inode, mode, owner, size and mtime, but nlink
went from 1 to 0 and ctime from 2026-09-21 to the upgrade time. The instance `process()` check compared
the whole nine-field stat with the start record, so status, scenario host setup (`host_setup:instance_process_changed`)
and stop refused all four running clones as UNKNOWN.

| Failure type | Regression | Notes |
| --- | --- | --- |
| A running instance whose executable was replaced on disk was taken for another process (TOOL) | `test_windows_vm_instance.ExecutableReplacedOnDiskTests.test_native_unlinked_executable_before_red_fixed_green`, `PhysicalExecutableReplacementTests.test_running_child_survives_replacement_of_its_file` (Linux) | Identity is now PID, start ticks, command line and digest, owner, and the exe inode's device, inode, mode, owner, size and mtime. nlink and ctime are evidence: status and stop report `executableReplacedOnDisk: {qemu|swtpm: {nlink, ctimeNs}}`. A running executable cannot be written (ETXTBSY), so the bytes stay bound by inode, size and mtime. |
| A looser identity could admit another process (control) | `test_every_other_identity_change_still_refuses_exactly_as_before`, `test_replacement_is_reported_only_for_an_admitted_actor`, `test_status_and_stop_results_carry_only_bounded_evidence` | A change of device, inode, mode, owner, group, size, mtime, start ticks or command line refuses with `instance_process_changed` in both the preserved and the fixed check; a malformed recorded generation refuses as `instance_process_receipt`. |
| The readiness reservation proof joined the fresh census executable stat to the start record over all nine fields (TOOL) | `test_readiness_reservation_observation.ReservationObservationTests.test_native_replaced_executable_before_red_fixed_green` | `_executable_generation` drops nlink and ctime from the join; every other field still refuses. Beforeimage `agent_tools/tests/fixtures/reservation_executable_replaced/`. |

Evidence: `resources-7.json` (census before the upgrade, nlink 1), `resources-8.json` and
`resources-ne4.out` (after, same pid and start ticks, nlink 0) and `status-7bfbad70-2.out` (status
UNKNOWN, `failureCheck: instance_process_changed`), kept under the run's private evidence
`fix-instance-exe/native/`. Beforeimage: `agent_tools/tests/fixtures/instance_executable_replaced/`
(the base `generation` and `process`). RED: the new module run against the unfixed `3d349640` source
on Python 3.14 and 3.12 fails the causal test with `instance_process_changed`; GREEN on both with the
fix. Native limits: the physical test runs only on Linux CI; the clones' own status, setup and stop
must be rerun on the published fix. New starts are unaffected: they pin and record whatever binary is
installed. A lifecycle restart lineage pins the on-disk binary and digest, so it still refuses for an
instance whose binary was replaced.

### The vpn-broker prompt was deferred to the taskbar behind an open Start menu (native NG4 `a75acf02`, 2.3.1, 2026-11-18)

Failure type `uac-prompt-deferred-to-taskbar`. `windows-scoped-tun.restart-deny` on a fresh NG4 clone
(`0fc0d4ae`, boot 07:28:20Z) asked for restart `9d343b1a` at about 07:49:57Z. Review `573ff844`
found `consent.exe` under Appinfo, but its frame showed no secure desktop: the Start menu was open in
the foreground, the vpn-broker prompt was a flashing UAC-shield taskbar button, and behind the menu
stood a black, empty console titled `C:\Windows\System32\Wi…` whose taskbar button also flashed.
The display was lit (no wake move); every earlier review (NG3 and before, about 30 minutes after
create) woke a dark display and saw the dimmed secure-desktop prompt. The run parked UNKNOWN
(`owner-parked`, `original-find-best-pending-no-replay`).

Cause, from evidence and source: the console is the ordinary task's own owner PowerShell (pid 1380,
born 07:45:53Z). The task runs `powershell.exe -NoProfile -NonInteractive ... -File
windows_ordinary_task_owner.ps1` with an InteractiveToken principal and no hidden window style
(`windows_ordinary_task.py` `render_task`), so every run shows that console; the owner writes nothing
to it and starts the Python worker with `CreateNoWindow`. Its button flashing means its activation
was refused, so the Start menu already held the foreground when the task started, about four minutes
before the prompt. The serve child that asks for elevation (`DesktopWindowsVpnBroker` `ShellExecuteEx`
`runas`, no window) is a background requester, so Windows deferred its consent to the taskbar.
conhost 1960 is the serve child's own windowless console (`CREATE_NO_WINDOW`, 5.5 ms after it). The
`BOOTSTRAP_PROBE` keyboard probe (`windows_vm_instance.py`, `meta_l`+`r`, `-noexit`) was ruled out:
the NG4 host journals hold only start, status, host-resources, images, media, qualify and secure jobs
before the review (its one frame job, `262a0d84`, is later and `PROBE=False`), the probe requires
`guestAgentReady` false, and its `-noexit` console would show its output and prompt, not an empty
buffer. No tool sent input to NG4. What opened the Start menu is not established (TOOL/fixture
readiness, not the product: a windowless CLI's elevation in the background is Windows' documented
deferral, and the user can still answer it from the taskbar).

| Failure type | Regression | Notes |
| --- | --- | --- |
| A prompting scoped-TUN row asked for its restart while the Start menu held the ordinary desktop's foreground, and parked on a prompt nothing could answer (TOOL) | `test_windows_tun_stages.InteractiveDesktopTests` (5 tests: `test_native_start_menu_in_the_foreground_refuses_before_any_change`, search, flyout and foreign-console holders, the recorded holders, the read before any product call, the native read); `test_windows_tun_variants.PreparationFailureTests.test_a_row_that_raises_no_prompt_never_reads_the_foreground` | Before any change, `windows_tun_stages.begin` asks the owner's one guard, `windows_ordinary_process_owner.interactive_desktop` (`Owner.interactive_desktop`), to read the foreground window (`GetForegroundWindow`, its owner pid and class) for every variant that expects a prompt. A holder in `StartMenuExperienceHost.exe`, `SearchHost.exe`, `SearchApp.exe` or `ShellExperienceHost.exe`, or a `ConsoleWindowClass` window outside the owner's own process chain, publishes `scoped-tun-interactive-desktop-unsettled` (holder, reason, `promptRequested: false`) and refuses `scoped-tun-interactive-desktop-unsettled`: nothing was requested, so the row closes as a known failure instead of parking. Any other holder, or none, is recorded as `interactiveDesktop` on `scoped-tun-awaiting-current-input`, a native data point for every later prompt. First fix `a62d7428` (the guard inside the stages), then moved to the owner so every prompting row shares it. |
| An update row's install asks the product's install helper for elevation from the windowless CLI client, so the same Start menu would defer its prompt to the taskbar; the update rows had no guard (TOOL, same exposure) | `test_windows_ordinary_task.DedicatedDriverControls.test_native_start_menu_refuses_every_install_before_its_hold_or_case` (every install variant), `...test_a_settled_install_records_its_holder_and_a_promptless_row_never_reads_it` | `windows_ordinary_dedicated_driver.run_update` runs the same owner guard for every install variant (not `NO_SYSTEM`) after the launcher probe and before the collector hold or the case: an unsettled desktop publishes `update-interactive-desktop-unsettled` and refuses with it (exit 1, no hold armed, no park); otherwise `update-interactive-desktop` records the holder. Public-ready, download-cancelled and checksum-rejected raise no prompt and never read it. `failing_msi_cases.py` is not dispatched by the driver and is unchanged. |
| A UAC review or decision on a row that refused for an unsettled desktop would only see no prompt event and retry as `instance_uac_event_not_pending`, and a second administrator's route review could still be asked to send its steps (TOOL) | `test_windows_uac_decision.ReviewFlowTests.test_native_start_menu_review_is_refused_with_its_typed_reason_and_sends_nothing`, `...test_the_census_names_each_prompts_own_unsettled_event`, `SecondAdministratorRouteFlowTests.test_a_route_review_behind_an_unsettled_desktop_sends_no_step`; the row added to `CENSUS_REFUSALS` (every census refusal refuses the review and the decision alike) | The SYSTEM census also lists the row's own unsettled event (`_UNSETTLED_EVENT`: `scoped-tun-...` for the vpn-broker prompt, `update-...` for the install helper, none for qualification), and `_uac_census` refuses `instance_uac_interactive_desktop_unsettled` right after the parked check: a final refusal, before any frame, pointer move, burn, input journal or key, in the review (install-helper profile and second-administrator route captures included) and the decision. |

RED on `79fe27be` for the combined regressions (11 tests, Python 3.14 and 3.12): 23 failures and 7 errors, for example
`AssertionError not raised` for the Start menu, `KeyError: 'interactiveDesktop'`, no `update-interactive-desktop` event,
and `instance_uac_census_shape` where the typed `instance_uac_interactive_desktop_unsettled` was expected. GREEN: see
the fix: the stages, variants, reserved, ordinary-task and UAC-decision modules, 457 tests OK on Python 3.14 and 3.12, and
`affected_agent_tests.py --run` (45 modules, 1896 tests, 27 skipped) OK.

Evidence: the review frame and JSON under `.runtime/windows-uac-reviews/573ff844-b1da-5ff8-9585-a475bcd723f2/`
and the run's `evidence-1.zip` under `.runtime/windows-scenarios/a75acf02-fab2-41c4-947b-52dcc01a63bf/`
(recovery checkout). Beforeimage: commit `79fe27be`. Unresolved, for a native data point: what opened
the Start menu (a first-sign-in shell launch on the fresh clone is the leading suspect; it is not in the
evidence); whether NG3's prompts reached the secure desktop because the owner's console held the
foreground or because the display was off; and whether the owner console should be hidden. Hiding it
(`-WindowStyle Hidden` or a headless console host) stays a proposal until the recorded `interactiveDesktop`
of a passing row shows what held the foreground, since it may be what let the earlier prompts reach the
secure desktop. The original native scenarios (this restart-deny and an update install row) must be rerun on the
published fix; the review guard reads the guest's refusal, so it cannot see a Start menu opened after the guest's check.

### Fresh clones keep a shell surface in the foreground, and the guard alone cannot settle them (native NG5 `adae4153`, 2026-11-18)

Failure type `fresh-profile-shell-foreground`. After the guard (`5bc294f1`, `3d2d681e`), NG5's `restart-deny`
review run `adae4153` refused before any prompt: `scoped-tun-interactive-desktop-unsettled`, reason `shell-surface`,
holder `SearchHost.exe` pid 5836 (`Windows.UI.Core.CoreWindow`, not owned), a clean known failure. NG4 held Start
(`a75acf02`), and operator B's enrolment frames of NF, NF2 and NF3 (`pin-d78c871a`, 07:45, a fresh profile with only
Python installed and no harness console) show Start open after a wake that sends one absolute pointer move and no
key (`readiness_windows_remote.py` `wake_display`; the screen-pin step is a SYSTEM policy write). So a fresh Windows 11
profile keeps a shell surface in the foreground by itself, and live clones (NG5, ND4) need an explicit settle before a
review. Evidence: `.runtime/windows-scenarios/adae4153-cd16-4745-9aee-7f5e25f821d9/evidence-1.zip` and the pin folder
under `.runtime/windows-parity-20261107/enroll-18414f3c/` (recovery checkout).

| Failure type | Regression | Notes |
| --- | --- | --- |
| A live clone had no reviewed way to dismiss the Start or Search foreground that every prompting row now refuses (TOOL, fixture readiness) | `test_windows_desktop_settle`: `SettleFlowTests.test_native_start_menu_gets_one_esc_and_the_desktop_settles`, `...test_native_search_that_stays_after_one_esc_gets_a_second_and_never_a_third`; controls: the rest of the module (no key for a settled desktop, a console or any other holder; a probe refusal, a locked or changed session and a malformed probe before any key; each Esc burned first; a failure after the start unknown with its fence open; a repeat that keys nothing; the packet, the local journal and frames, the route, the catalog rows and the CLI name) | New closed setup action `vm_workflow windows-desktop-settle` (`windows_desktop_settle.py`; inputs `deploymentId`, `operationId`). It proves the console is the fixture user's unlocked session, keeps a frame, and probes the foreground in that session: SYSTEM registers a one-shot InteractiveToken, Limited task of that user running a fixed windowless `pythonw` probe built from the owner's own `foreground_window`, and removes it; the owner's `desktop_holder` (now the single rule `interactive_desktop` applies too) judges the read. Only a shell surface gets one `Esc`, burned before it is sent and probed again, at most two in all; any other holder is refused by name with no key. The last frame is kept beside the first and both come back as private files. Prompting rows still refuse and never call it. RED on `3d2d681e` (Python 3.14 and 3.12): the action is absent, 20 tests, failures=20 (`windows_desktop_settle is absent`). GREEN: OK on both. |

Option a (`StartShownOnUpgrade=1` in the Default hive before first sign-in) stays a held patch, not committed, until a
native data point shows it stops the first-sign-in Start. Native only, all of the settle: that `pythonw` exists in the
user profile of NG5 and ND4, that an InteractiveToken task of a signed-in user reads the input desktop's foreground,
that one `Esc` closes Start and Search, and how long SearchHost takes to let go.

#### The settle probe wrote nothing after a long idle, and kept no evidence (native ND4 `d80b34c1`, 2026-11-20)

Failure type `desktop-probe-no-output-after-idle`. On ND4 (`f2cb0d9c`, idle about two days, display asleep, both frames
black) the settle refused `desktop_probe_no_output`: the session check passed, `pythonw` was present, and the
InteractiveToken task ran and ended `Ready` within 20 s (not 267009 or 267011), but `probe.json` was never written. The
SYSTEM side then removed the task and its folder and kept neither `LastTaskResult` nor stderr, so the cause is not known.
NG5 and NE5 (fresh, display asleep) probed fine. By source, a NULL foreground is not a crash: `foreground_window` returns
`None` and the original probe wrote `window: null` (the control below holds on `f81eb342`). What did end the original
probe with no file: `foreground_window` raises `AssertionError` when the foreground handle has no owning thread
(`GetWindowThreadProcessId` 0) or no class (`GetClassNameW` 0), as a handle destroyed between the reads does, and any
import or `WinDLL` failure; under `pythonw` such a traceback goes nowhere. Which of these ND4 hit stays a native data
point. Evidence: `.runtime/windows-desktop-settles/d80b34c1-7e9c-42ea-b28b-84431b879b2f/` (recovery checkout).

| Failure type | Regression | Notes |
| --- | --- | --- |
| A probe that raised wrote no result, and the settle kept no task end or stderr (TOOL) | `test_windows_desktop_settle.ProbeProgramTests.test_native_probe_whose_lookup_fails_still_writes_a_typed_error_and_its_stderr` (no owner, no class, `WinDLL` failing), `...test_the_system_side_keeps_the_task_end_and_stderr_before_it_removes_them`, `SettleFlowTests.test_native_probe_error_after_idle_is_kept_with_its_evidence_and_gets_no_key`; controls `ProbeProgramTests.test_a_null_foreground_was_never_a_crash_it_is_no_holder` and `...test_a_readable_foreground_is_written_as_before` (both hold on `f81eb342`) | The probe file (run whole over a fake `user32`) opens its own stderr in the probe folder first (`pythonw` has none), catches any exception, an import or a lookup included, and always writes `probe.json` with `window` and a typed `error` (class, message up to 512 characters). SYSTEM reads the task's `LastTaskResult` before it unregisters the task and the stderr (last 4096 characters) before it removes the folder, and returns both with every probe; a probe error refuses `desktop_probe_failed` with no key. Every probe row of the settle terminal (and `result.json`) carries `lastTaskResult`, `stderr` and `error`. A NULL foreground stays settled, as the owner's holder rule says. RED on `f81eb342` (Python 3.14 and 3.12): 25 tests, failures=5 and errors=23; `ProbeProgramTests` alone: failures=4 with both controls passing, for example `the probe died with no result: AssertionError('interactive-desktop-foreground-owner')`. GREEN: OK on both. |
### The autostart migration's `schtasks /Change` never ended and hung the serve (native, `06ef5879`, S_D7 2.3.2, 2026-11-18)

Run `06ef5879` (`windows-autostart-migration.pre`, package S_D7: the 2.3.2 MSI of `79fe27be`, which includes
`2e9f380a`) planted the legacy task. The snapshot read it as `highest`, with `grantedAccess` `0x1F01FF` and a bare
`<LogonTrigger />`. A read-only `settings show` then left it unchanged. Next, `--if-revision 5 settings set autostart
true` (child 21) ran 604 s with no output and ended `{"ok":false,"code":"TIMEOUT","controllerId":null,
"warnings":["OWNER_METADATA_UNAVAILABLE"]}`. That is the CLI's own 600 s client timeout
(`desktopCliJsonFailure`): the serve never answered. The cleanup `quit` (child 22) got the same answer. The serve
(child 3, pid 2184) never reached end of output. The owner then parked as
`original-preboot-refusal-cleanup-unknown-no-replay`, which is correct. `status.json` has `uacEvents: []`. The evidence
is under `.runtime/windows-parity-20261107/family/diag/06ef5879/`.

Cause (PRODUCT, CLI-003 and CLI-005; high confidence that this is the mechanism, medium confidence on what
`schtasks` waited for):
- With a recognized `HighestAvailable` task, `setEnabled(true)` runs `migrateOwnedWindowsHighestTaskToOrdinaryUserLocked`.
  That runs `schtasks /Change /TN "VPN Control" /RL LIMITED` (`DesktopAutostartManager.kt:378` and `:401-406` on
  `3d2d681e`). This is the first time any native run reached that command. Every other command on the path had run
  natively before:
  - `schtasks /Query /XML` and `whoami` run at serve startup and in `inspectEnabled`.
  - The `reg query` and the PowerShell absence probes run at the startup of every row that has no task.
- `runCommand` (`:618-628`) started each OS command with the stdin pipe from `ProcessBuilder` left open and never
  written. It then read stdout to end of file and called `waitFor()`, both with no bound. A command that waits
  for input, or that never ends, blocks the caller for good. The leading suspect is the run-as password prompt that
  `schtasks /Change` can show. Nothing on this path elevates (`schtasks`, `reg`, `whoami` and `powershell` all run
  asInvoker), and no UAC event was seen. So this is not a deferred consent prompt. It is an unbounded wait on a child
  process.
- The wait ran while the manager held `vpn-control-windows-autostart.lock` and the `@Synchronized`
  `DesktopAppService.applyControlSettings` monitor (`DesktopAppService.kt:1065-1099`). So `quit` and every later
  request blocked behind it, and the serve could not end.

Fix (`runAutostartCommand`, `DesktopAutostartManager.kt`):
- Every autostart OS command now starts with its stdin closed, so a prompt reads end of input.
- Output is read on a daemon thread, capped at 1 MiB.
- The child must end within `AUTOSTART_COMMAND_TIMEOUT_MILLIS` (30 s), and its output must close by that same
  deadline. Otherwise its descendants and the child itself are killed, and the result is `-1`/`TIMEOUT`.
- The caller's existing failure handling then applies: `setEnabled` fails, `applyControlSettings` re-reads the
  task, and the answer is `PERSISTENCE_FAILED` with nothing reported as changed. The lock and the monitor are released.
- The process starter and the bound are constructor seams (`processStarter`, `commandTimeoutMillis`). The
  `commandRunner` that production uses by default is built from them.

| Failure type | Regression | RED / GREEN |
| --- | --- | --- |
| An autostart OS command that never ends (or waits on stdin) hung `settings set autostart true`, the task lock, the service monitor, `quit` and the serve (PRODUCT) | `DesktopAutostartBoundedCommandTest` (`:desktopApp:test`): `aMigrationWhoseChangeNeverEndsIsATypedFailureInBoundedTimeAndTheServiceStaysUsable`, `aMigrationWhoseChangeWaitsForAnAnswerOnStdinGetsEndOfInputAtOnce`, `everyAutostartCommandEndsWithinItsBoundAndOrdinaryOutputIsUnchanged` | Two tests drive the real `DesktopAppService.applyControlSettings` and `DesktopAutostartManager` over a world of child `Process`es. In that world, only `schtasks /Change` misbehaves: it never ends, or it ends only when its stdin closes. The native task shape is used: a bare any-user trigger, an interactive token, `HighestAvailable`. The first test requires `PERSISTENCE_FAILED` within 15 s, the `/Change` child killed, the task unchanged, and then a second write that migrates. That second write shows the lock and the monitor were released. The second test sets a 120 s bound and requires an answer within 15 s, so only the closed stdin can release it. RED on the decision of `3d2d681e` itself: a seams-only tree. It is `3d2d681e` with the starter and bound parameters added and the old `runCommand` body moved into `runAutostartCommand` unchanged; the bound is ignored. Result: 3 tests, 3 failures, each at its bound (`never returned`, `waited on a prompt`, `waited on a child`). The beforeimage, the seams-only file and diff, and the logs are in the builder clone's `.runtime/fix-autostart-timeout/`. GREEN on the fix: 3 tests, 0 failures. The neighbouring suites also pass with the runner now in place: `DesktopAutostartManagerTest` (30 tests, 1 skipped), `DesktopAutostartParityTest` (1) and `DesktopSettingsServiceTest` (4). |

The bounded runner stays as the safety net. Under it, a `/Change` that prompts would only turn into
`PERSISTENCE_FAILED`, and the user still could not migrate. The next subsection removes `/Change` altogether.

#### One per-user XML registration for migration and fresh enable (coordinator decision, 2026-11-18)

Cause (PRODUCT, DESKTOP-003; the Task Scheduler rules are known behaviour, not yet seen natively here):
- `schtasks /Change` without `/RP` asks for the run-as password. Nothing the product starts can answer it.
- An unelevated token may not register a logon trigger for any user, because that is an administrator's right.
  So any re-registration that keeps the legacy any-user trigger is denied, whether it goes through `/Change` or
  through `/Create /XML`.
- The product's own fresh enable (`schtasks /Create /SC ONLOGON /RL LIMITED`, no `/RU`) registers exactly such a
  trigger. So a standard user's first enable had the same exposure. No native row runs that path.
- Native `5594b6f5` (`E_ACCESSDENIED` registering the legacy shape as the ordinary user) is consistent with this. It
  cannot tell the trigger from the run level as the cause.

Fix:
- **Product (`DesktopAutostartManager.kt`).** One XML path serves both migration and fresh enable.
  - Migration rebuilds the task from its own exported XML (`WindowsTaskXml.ordinaryUserMigration`). It changes only
    RunLevel, to `LeastPrivilege`, and the logon trigger's `UserId`, to the signed-in user's SID from `whoami`. The
    action, the settings, the `Enabled` state and the `SecurityDescriptor` stay. A trigger that already names that
    user is kept. A trigger for another user is never taken over: the result is `CONFLICT`.
  - Fresh enable registers `WindowsTaskXml.ordinaryTask`, the same shape: an InteractiveToken principal and a
    logon trigger for that user, at `LeastPrivilege`, with the legacy task's settings.
  - Both register with `schtasks /Create /TN "VPN Control" /XML <UTF-16LE file>`. Migration adds `/F`. Fresh enable
    omits it, so a task that appeared after the absence check is never replaced unverified.
  - Nothing is deleted first.
  - After migration, the product re-reads the task. It must be `OwnedOrdinary`, with a trigger for this user
    (`logonTriggerNamesUser`). Task Scheduler may write the SID back as the account name, and the comparison takes
    that name without regard to case.
  - Any failure is re-read and answered as `PERSISTENCE_FAILED`. `/Change` is gone.
- **Contract.** DESKTOP-003 now states the per-user shape and the migration without elevation or a password prompt.
- **Tool (`windows_autostart_reboot.py`).** `require_migration_preserves` (used by `toggle`) accepts exactly one
  transformation besides RunLevel: an any-user `LogonTrigger` narrowed to the run-as principal's own SID, by SID or
  by an account name the guest resolved to it. Every other difference still refuses with
  `migration-preserves-action-trigger-principal`. The `autostart` role digest in `windows_ordinary_task.py` names the
  new bytes.

| Failure type | Regression | RED / GREEN |
| --- | --- | --- |
| The legacy migration asked for a run-as password, and an any-user trigger cannot be re-registered unelevated (PRODUCT) | `DesktopAutostartPerUserTaskTest.aLegacyAnyUserHighestTaskBecomesThisUsersOrdinaryTaskWithoutElevationOrPassword`; control `aRefusedReRegistrationLeavesTheLegacyTaskInPlaceAndAnswersPersistenceFailed` | The world is Task Scheduler as an unelevated standard user meets it, through the processes the product starts. `/Change` without `/RP` prompts on stdin and fails at end of input. A HighestAvailable or any-user registration is `Access is denied`. A SID in a trigger reads back as the account name. The legacy task is the native `06ef5879` one. GREEN requires success within 15 s, only RunLevel and the trigger user changed, and no `/Change` or `/Delete`. RED on the `3d2d681e` seams-only tree: the call never returns. RED on `6579739e`: `PERSISTENCE_FAILED` through `/Change`. The control (every registration refused) requires `PERSISTENCE_FAILED` with the legacy task byte-identical and nothing deleted. It hangs on the seams-only tree and passes on `6579739e` and on the fix. |
| A standard user's fresh enable registered an any-user trigger (PRODUCT) | `DesktopAutostartPerUserTaskTest.aFreshEnableRegistersThisUsersOwnTaskWithoutElevation`; `DesktopAutostartManagerTest` fresh-create and workspace-quoting tests over the registered XML | GREEN requires a per-user `LeastPrivilege` task registered without `/F`, then a disable. RED on both `3d2d681e` (seams-only) and `6579739e`: `PERSISTENCE_FAILED`, because `/SC ONLOGON` is denied. |
| The tool refused the per-user narrowing as a changed trigger (TOOL) | `test_windows_reboot_actions.PerUserMigrationTests.test_a_migration_that_narrows_the_any_user_trigger_to_the_run_as_users_own_sid_passes_the_reboot`; controls `test_only_the_narrowing_to_the_run_as_users_own_sid_is_accepted` (3 accepted, 9 refused) and the reworked `TriggerAccountTests.test_a_migration_that_writes_a_user_by_account_name_keeps_the_same_identities` (a narrowing to another user is `exact-owned-startup-task`) | RED with the unfixed `windows_autostart_reboot.py` of `6579739e` and the new tests, Python 3.14.3 and 3.12.13: `Ran 15 tests`, `FAILED (failures=2, errors=11)`. The two failures are `migration-preserves-action-trigger-principal`, for a trigger read back by name and by SID. The 11 errors are the new helper's controls, which cannot exist there. GREEN: the module, 62 tests OK (8 PowerShell-only skips), on both. |

The bounded-runner regression above keeps its meaning. Its world's misbehaving command is the migration's
registration, in whichever form the product makes it. RED on the seams-only tree: still 3 failures. The beforeimages
(`6579739e` manager and tool module), the seams-only file and every RED/GREEN log are in the builder clone's
`.runtime/fix-autostart-timeout/`.

Native only:
- that an unelevated `schtasks /Create /XML … /F` registers this shape with no prompt;
- that it replaces the existing task in one step;
- that the task keeps its descriptor (`migration-preserves-entire-task-dacl`);
- how Task Scheduler writes the narrowed trigger and the principal back.

The rerun of `windows-autostart-migration.pre` on a package built from this fix verifies all four.
### Returned replies discarded by a starved readiness re-check under load (operator B, NF4 `faf8696a`, 2026-11-18)

Failure type `transport-readiness-revalidation-under-load`. At a Mac 1-minute load of about 13 to 24, `run_ssh`
(`ssh_transport.py:1208` on `f81eb342`) raised `SubmittedResultReadinessChanged` after the remote run returned, and
the reply was discarded. Hits: a read-only `observe` during an enrolment lease hold (`readiness_windows.py:247`,
`readiness_observation_unavailable`) that aborted the whole run, `enroll-lease-counter.err`; the closing probe frame
of pin run `18ba1fc8`; lock op `36ba7b52`; job-namespace controllers `7c2e581f` (`job-enroll`, no `returned.json`)
and `309974b7` (`job-namespace-status`); earlier the job-start target of `f4fdee43` (`test_windows_job_start_after_admission`).
Cause: the saved-program generator re-checks the admitted transport after the target returns
(`ssh_automatic_program.py:750` `check_source_lifetime` -> `Admission.revalidate`), and that re-check ran under the
run's own remaining submission deadline (`ssh_dispatch_admission.py:33`). A slow run left it almost nothing, so the
probe overran it (`readiness_deadline`), or a bounded local helper inside the probe (`ps`, `ssh -O check`, clipped by
`_remaining_timeout`) timed out or found the deadline spent (`readiness_observation_unavailable`). The budget was shared
with the run, not short by itself; load made both slower. Evidence: `.runtime/windows-parity-20261107/CONTINUATION.md`
(search `transport-readiness`) and `enroll-faf8696a/enroll-lease-counter.err` (recovery checkout). Beforeimage `f81eb342`.

| Failure type | Regression | Notes |
| --- | --- | --- |
| The returned target's readiness re-check shared the run's remaining budget, and its transient outcome discarded the reply (TOOL, transport) | `test_ssh_returned_revalidation`: `ReturnedRevalidationTransportTests.test_slow_probe_after_a_spent_run_RED_discards_the_reply_GREEN_returns_it`, `...test_one_transient_observation_failure_RED_discards_the_reply_GREEN_observes_again`; `DeclaredReadCallerTests.test_windows_observe_after_a_starved_recheck_RED_aborts_GREEN_reads_again`, `...test_job_controller_reads_after_a_starved_recheck_RED_abort_GREEN_read_again`; controls: the bounded window keeps the body without replay, a non-transient refusal is never observed again, the explicit `read_only=True` declaration, the reason/attempt/deadline bounds, and state-changing Windows packet and job modes submitted once | The re-check now owns a bounded 60 s window (`ssh_transport.RETURNED_REVALIDATION_SECONDS`, `_returned_revalidation`) and observes again on `readiness_deadline` or `readiness_observation_unavailable` only; it never re-sends the target. Declared reads repeat whole through `ssh_transport.retry_read_only(read_only=True)`, at most 3 attempts within the caller deadline: `readiness_windows.READ_ONLY_MODES` (`observe`, `lease-status`) and `readiness_windows_jobs.READ_ONLY_MODES` (`job-namespace-status`, `job-status`, `job-inventory`). Submits keep `take_submitted_result`. `ssh_connection_session_close._TRANSPORT_SOURCE` re-pinned to the new transport. RED on `f81eb342` with the actual owned Unix-socket SSH peer (probe delayed only after the target returned) and the preserved Windows owners; GREEN on Python 3.14 and 3.12. |

Not this mechanism: the NE5 submit `d389575d` (14,249 argv bytes) runs inline under the 60,000-byte limit, and the
inline path has no post-return re-check; its lost reply stays unresolved. Native rerun required: an enrolment
`observe` loop and a job-namespace read-back at a 1-minute load above 12.

### Fast Checks Shard 4 on `06c0be3e` (2026-11-20)

GitHub Actions run 44719022129 finished with nine failures and five errors.
The failed coverage summary reported the shard failure. The full shard log
identified two causes.

| Failure type | Regression and evidence |
| --- | --- |
| Authenticated keeper bootstrap argument exceeded the 128 KiB single-argument envelope | `test_ssh_channel_keeper_entry.KeeperEntryTests.test_preserved_base64_bundle_cap_red_current_child_green` uses the original complete entry source and the current authenticated file set. The original raises `source_bundle_cap`. The compact encoding keeps the existing bound, including the terminating NUL, and the actual child reaches the expected receipt rejection without contacting SSH. The decoder controls cover an oversized wire argument, expanded payload and trailing data. |
| Historical controller test compared its transport pin to today's module | `test_ssh_acceptance_owner_readiness.ControllerTransportBindingTests` runs the preserved original wiring test against the current transport and observes the SHA assertion failure. The current fixture verifies the pinned original transport bytes and exercises today's exception in the same case. The controller source and its original native execution pins are preserved. |

This closes the focused reproductions for the hosted shard failures. The
complete Fast Checks shard and all the required workflows must pass on the
next gated source.

### Original SSH channel status exceeded the socket table limit (2026-11-29)

The original Windows fixture route returned `remote_intent/changed` during its
same-boot status observation. A read-only diagnostic on the matching retained
capsule observed five reads reaching 65,537 bytes in the Unix socket table.
The historical parser requires the complete table for positive absence.

`test_original_unix_table_end` executes the original source against a complete
table larger than 64 KiB and observes the same refusal. The new exact-source
status diagnostic reads a finite larger table and accepts only the same
original's held READY receipt and authenticated same-boot end. Both public
readers use it. Tests cover malformed or oversized tables, a surviving actor
or listener, identity changes, missing READY evidence and refusal before any
write. The combined focused suites pass on Python 3.14 and 3.12.

The native rerun reached the original authority guard. The gateway's public
trust data changed after the original was selected, which requires fresh
authority evidence before native end can be proved.

### Windows capture and controlled CI follow-up (2026-11-30)

Checkpoint `3ec74e0e` failed Windows Desktop Package run `46325352611`,
Fast Checks run `46325352570`, and hosted Windows capture `46325556007`.
Their original logs, exact source beforeimages and private diagnostic receipts
remain retained. No failed checkpoint or partial capture is accepted by these
component repairs.

| Failure type | Causal coverage and remaining native gate |
| --- | --- |
| A DIRECT caller accessed an instrumented `Guard` before importing the bootstrap's source-verifying dependency | `test_parked_observer_initialization` executes the exact failed and fixed caller fragments through real `SourceSession` adapters. The original import order raises `windows_bootstrap_durable_source_unresolved`; eager registration is GREEN without constructing a guard or contacting Windows. The corrected original historical read and real cached MCP call both closed successfully. The original VPN case remains UNKNOWN. |
| PowerShell 5.1 rejected unused C# restore locals before the UAC controller could run | `test_windows_uac_visual_bounds` retains the exact full `3ec74e0e` compiler beforeimage and requires its observed warning-as-error RED, followed by strict current full-source compile GREEN. The historical deadline witness retains its immutable full v1 source and executes that exact Controller declaration in current compilation support; compiler failure cannot masquerade as its behavioral RED. The next Windows job must run all eight compiler/controller/bootstrap methods with no skips. Real Session-0 capture remains open. |
| The native visual task resolved its test classpath while Gradle was still configuring projects | `scripts/test_windows_native_visual_gradle_configuration.py` runs real Gradle against the authentic beforeimage and current isolated build inputs. The original fails with the observed `projectsEvaluated` context error; deferring the same property expression to `doFirst` passes the graph check. Fast Checks and managed pre-push run this causal regression; Windows package and capture jobs check the real graph before expensive work. The original hosted run retained only 50 app frames; all seven native scenes still require execution. |
| Directory-custody and live-child assertions shared unrelated short fixture clocks | The two `ci_temporal_guards` beforeimages reproduce the actual `-9 != 1` and `0 is not None` failures. Only the custody case keeps the receiver's unmodified production clock; timeout-specific probes keep their artificial short budget. The transport case uses READY/release and proves the original stays alive past its old elapsed lifetime, then exits naturally. Both repaired modules pass 80 tests without skips. Production clocks and custody oracles are unchanged. |
| A controlled RFB peer expired before observer startup; a longer peer lifetime then exposed missing close acknowledgement | The precredential fixture shares its existing case deadline with its owned peer. The helper's close oracle requires its listener and thread to close. The preserved prototype supplies the actual macOS cleanup RED, and current cleanup must pass on POSIX. Functional per-event cases use their case budget; the explicit short deadline test and all event-count oracles remain intact. Original CI rerun is still required, and this local loopback coverage does not establish macOS product acceptance. |

The new historical diagnostics provide visibility only. The original TUN
closing census did not retain its failed values, so metadata-retention source
analysis does not establish input cleanup or authorize another native case.
Final delivery still requires the fixed-source native reruns, complete final
pre-push and all five exact-SHA development workflows.

### Windows follow-up observation and discovery gates (2026-11-30)

The `bebe4ca0` package workflows passed, including all eight Windows consent
controls. Fast Checks run `46330915578` and the frozen local affected run exposed
the same two stale test expectations. Original logs, source and local failures
remain preserved; the failed checkpoint has not advanced `origin/dev`.

| Failure type | Causal coverage and remaining gate |
| --- | --- |
| Required-check tests omitted the new Gradle regression or hardcoded 17 calls | `test_fast_workflow_interpreter_order` retains the original workflow action/body contract and explicitly checks the new command, cancellation condition, bound and order. `test_mcp_prepush_ssh_close_gate` checks the complete independent ordered command/task list and receipt. Both actual old assertions reproduce RED; repaired modules pass 13 tests without skips and reject 13 missing/changed/reordered/extra mutations. The next exact-SHA Fast Checks must pass. |
| The NF5 qualification caller lost READY after a post-reboot observation refusal | `test_windows_reboot_observation_continuation` executes exact preserved caller fragments through real readiness/RecoveryJournal and the owned Unix provider. One controlled public observation refusal follows the sole power effect. The same positive READY oracle is RED on the initial caller and GREEN on original-status continuation; an unchanged boot still refuses. The native original continuation closed on the advanced boot without another reboot. The physical timeout's inner cause remains unproved. |
| NF5 full idle refuses the persistent Defender AI process | Two actual idle receipts and unfixed sources are retained. The strict classifier is already present; absent predicate telemetry prevents attribution. A private fixed-process inquiry is pending review. Do not weaken classification or register aliases from diagnostic facts. Causal repair coverage depends on the actual failed predicate. |
| Hosted tray discovery cannot prove the exact owned notification icon | Run `46331391506` retains the disconnected whole-container MSAA refusal and connected UID-absence/helper-timeout evidence, plus exact producer sources. The UIA candidate has portable selection/ownership/phase coverage and a separate actual old-source diagnostic RED for omitted requested binding data. Those checks do not establish the primary Windows API cause. The same positive native icon oracle, old/fixed source lineage, runnable routine and both original tray scenes remain required. |

The promotion record also preserves the actual accessibility provider. The same
positive UIA assertion and MSAA control compiled against the unchanged Engine
produce one wrong-label RED; the corrected Engine passes all 62 portable tests.
This serialization proof does not establish Windows API visibility.

The five non-tray native scenes were captured, but the 55-image failed run has
no provenance stamp and grants no visual acceptance. The original Save/Open
observation was corrected after opening the exact ZIP bytes: the image and region
say Save. No Save code change, causal regression or baseline change follows.

The new reboot fragment directory has exact-byte Git attributes and participates
in real Windows/Unix checkout verification. Historical diagnostics never convert
ND4's aggregate cleanup failure into a pass; stage identity, retained private
inputs and the original owner remain distinct unresolved facts.

## Historical coverage rule

All older unresolved keeper/source/installer/resource/SSH/visual/protocol proposals
remain in the full archive and heading manifest. Locate the complete record before
judging supersession; omission from this compact index does not mean completed coverage.
TEST-001 requires preserved evidence/beforeimage, actual causal RED/GREEN, routine
consumers and fixed-artifact native rerun. Unknown comparison mappings refuse.
TEST-002 requires DIRECT and matching MCP. macOS deferral changes human scope
without deleting matrix or historical evidence.

### Windows policy qualification and tray fixture continuity (2026-11-30)

The e380 checkpoint passed all five required workflows, but native Windows
acceptance remains open. These rows distinguish qualified routine behavior from
pending hardware acceptance.

| Failure or discovered gap | Causal coverage and remaining gate |
| --- | --- |
| UIA returned an Image inside a Button exactly matching Shell, and the old policy rejected the smaller Image | `WindowsTrayExactButtonAnchorTest` compiles the unchanged actual policy and fails its same positive oracle; the correction and `WindowsTrayUiaAnchorProjectionTest` preserve the raw Image and select the observed Button. Portable and integrated checks pass; actual Windows APIs and the original two tray scenes remain required. |
| A separate composition recreated the production tray registration for the second connection-state scene | `WindowsTrayProducerLifecycleReplayTest` retains exact before/fixed producer control flow with real Compose effects, production holder/current supplier and real menu rows at controlled OS boundaries. Both menus render correctly and cleanup balances; the old consumer fails with two registrations, the fixed consumer passes with one. UID2 absence is still an unproved native cause; fresh Windows capture remains required. |
| A plain capture refusal with no suppressed exception concealed unresolved helper custody | `WindowsTrayFixtureContinuationHoldTest` uses the actual retained V1 batch and the same positive continuation-hold oracle. The old batch applies the second state; the fix holds later tray and unrelated scenes independently of successful owner disposal. Exception type, text and suppression do not prove closure. |
| A historical CIM boot string differed from a fresh integer epoch admission | `test_windows_current_epoch_guard` authenticates the exact preserved predicate and privacy-safe observations before compiling. Actual before RED/current admission GREEN and tamper controls retain strict epoch/session checks. This establishes a new exact admission for new work, neither epoch equivalence nor a clock-adjustment cause. |
| The fixed NG5 reader supplied a multiline bootstrap that SSH rejected before process launch | `test_ssh_bootstrap_command_composition` compiles the actual current consumer and exact privacy-safe old/fixed command projections. Its always-run bounded child fails the same positive route-frontier oracle with the original safe-string refusal; a one-line literal carrier preserves the exact inner bootstrap and passes while all control-character refusals remain enforced. The consumed original purpose is retained. A separately admitted new caller and original fixed host read remain required. |
| A designed NE6 navigation refusal discarded the actual route return and last public frame | `test_windows_uac_review_route_diagnostics` exercises the complete authenticated before producer and consumer with the same positive oracle: old missing diagnostic RED, correction GREEN with malformed/after-secret/profile-authority controls. Only REVIEW refusal diagnostics change; all decision/status sources and navigation gates remain exact. Original Down phase stays unknown, and a fresh supported native review remains required. |
| NF5's AI host had a Core service parent excluded by the engine-only role | Original read-only diagnostic 865 and its seven host records/wire/streams are retained. `test_windows_defender_core_parent` qualifies the saved candidate through the ordinary existing Windows PowerShell runner, with a full-production-beforeimage guard and 42 mismatch controls. Proposed role code remains fixture data, not runtime policy; Windows RED/GREEN, actual-runtime integration and the original full idle rerun are still pending. Parent signer/owner/service/grandparent positives in the model are synthetic. |

The subsequent full qualification batch found two stale test assumptions. Its
complete output and source beforeimages are retained. The ordered native-command
assertion now explicitly includes the ordinary component qualifier. Crop locality
compares all four current UAC packets against a current-source projection that
reverses only the exact authenticated crop-builder delta; new diagnostics remain
current in both sides. Neither correction changes native decision/status authority.

The original ND4 cleanup census, NG5 original-probe collection and NE6 missing
review diagnostics retain their own private beforeimages and original outcomes.
Their source corrections or qualification proposals are not accepted here as
completed native cases. The failed NG5 carrier attempt was rejected by SSH
argument validation before any process launch; its consumed purpose is retained,
and a separately reviewed successor requires explicit admission. No original
unknown operation is relabelled as a pass.

## Host-reboot recovery and owned display qualification (2026-12-04)

Original source, complete streams, child waits and terminal custody remain
private. These rows identify routine consumers and keep the native proof's
limits explicit. No row establishes the final Windows acceptance sweep.

| Failure type | Causal routine coverage and native evidence |
| --- | --- |
| The e12 outer SSH carrier contained rejected control newlines | `test_linux_e12_foreground_carrier` executes the exact before/fixed command expressions through the stock SSH builder and a tiny digest-bound local child. Before RED and fixed GREEN retain changed-digest refusal. Original `91487e89` was refused before submission; separate `f3e098d2` passed the actual namespace flow. |
| The private signature verifier treated an unused key's `KEYEXPIRED` status as failure of the valid signer | `test_linux_xvfb_private_prerequisites` consumes the exact retained status/key projections and verifier fragments. Actual RED/GREEN and used-key expiry/revocation/trust/digest controls pass. Original `50d5071d` remains failed; corrected offline verification `2174e110` and publication `0a6ccc11` passed on the retained original archive. |
| The package-owned XKB alias was rejected as a noncanonical path | The same prerequisite module executes the preserved source against real owned symlinks and held descriptors. Before RED, fixed GREEN and wrong-owner/target/ancestor/generation controls pass. Root ownership and the portable `O_PATH` boundary are explicit test seams. Original publication `30f84b76` failed; `0a6ccc11` passed with the legitimate protected alias. |
| The display worker inherited `C` after its Java child qualified UTF-8 | `test_xvfb_lifecycle_contract` executes the preserved renderer and worker gates. The original environment fails the positive oracle; the corrected renderer passes. Original `2252054b` failed before Xvfb; fresh namespace `f3e098d2` and complete display `c368a98f` passed with `C.UTF-8`. |
| The e12 binder compared a connection digest with its raw identity | The same routine module executes the exact source predicate on authenticated input projections. Old RED, corrected GREEN and foreign-connection refusal pass. Original `61fed3fe` refused before seal; later seals and the native `c368a98f` flow accepted the unchanged actual identity. |
| A libX11 pin overwrote the outer machine-ID generation | The same module executes the captured close decision with real owned file generations. Stable-file RED/GREEN and replacement refusal pass. Original `0b507eb6` failed its outer close guard; `e957f11f` and `c368a98f` passed that unchanged identity guard after the variable repair. |
| GLX initialization crashed the owned headless Xvfb before readiness | The same module checks the real launch decision and authenticated capability policy: the corrected display disables GLX and rejects an otherwise valid peer advertising it. This does not simulate the NVIDIA/EGL fault. Its driver-specific evidence is original `0b507eb6` and successful `c368a98f`, where the actual authenticated X11 query proved GLX absent and complete cleanup. |
| Dynamic display selection did not create the assumed selected-display lock | The same module executes the original selected-lock lookup and corrected optional-lock admission on real owned files. Old ENOENT RED, fixed GREEN, foreign-lock refusal and complete named-path closure pass. Original `e957f11f` is retained; `c368a98f` verified authorization, peer, sockets, optional lock ownership and cleanup. |
| A cold VM-start wrapper let its consumed resource sample age past 60 seconds | Original `4d2aa58f` failed the first stock age guard before VM writers; same-original `91f35bf5` proved unchanged artifacts and no launch. Exact local capacity reconciliation then closed. Separate warm `968bede6` passed the unchanged guard and original native host-power flow. The measured sample-to-local-capture interval fell from 66.111 to 49.329 seconds; it is not the native guard's internal timing. Integrated `test_windows_vm_epoch_recovery` executes the preserved cold exec seam and actual warm start with controlled bootstrap/native timing through the unchanged stock guard: cold RED, warm GREEN. The controlled timing is a routine boundary, not a measured native saving. Native co-resident `c1e9fe95` also passed. |
| A reviewed MCP source leaf exceeded the private launcher's uniform bound | Original `2f05a0ae` refused the actual 766,062-byte server before loading adapters or contacting the host. The fixed launcher admits up to 1 MiB only for that exact digest-bound leaf; other leaves retain their previous limit. Integrated `test_windows_vm_epoch_recovery` executes the exact before/fixed readers against real owned files, retains digest checks and refuses an unrelated oversized leaf. Actual native `c1e9fe95` passed with the corrected bound. |
| A private source session used a loader from outside its staged source root | Original `176f3927` retained exactly the custody bootstrap leaf, then the unchanged stock capsule containment guard refused the canonical loader path before intent or worker publication. `test_source_loader_ssh_bootstrap_holder` executes the preserved launcher selector and corrected co-located selector against the real stock capsule. It checks the original partial copy, complete fixed manifest/digests and wrong-digest refusal. Separate native `c1e9fe95` completed successfully after same-original no-launch proof and release. |
| Instrumenting a returned SSH holder mutated its own bootstrap base class | The same routine module reproduces actual guard recursion and failed cleanup on the preserved loader. The repair leaves the bootstrap holder untouched and guards inherited methods on the exported subclass. Canonical four-case validation passed, including real held reads, source-drift refusal and complete owned descriptor closure. Native `c1e9fe95` then closed its exact original monitor and source scope successfully. |
| The managed controller queried a nonexistent worker after a pre-submission deadline | Original `08c7aebc` returned `blocked/readiness_deadline` after 16.83 seconds with no program journal or keeper. Tests and the source delta never ran; readiness probes may have run. The precise exhausted admission substep is unproved. `test_managed_supervisor_prestart` executes the exact original and corrected start/continuation with the retained stock response and a real owned local CLI: old unbound-status error RED, corrected refusal retention GREEN. Unknown, existing/dangling journal, captured-owner and foreign-identity controls retain the original holds. The caller now requests the stock-supported 60 seconds; native resource guards are unchanged. The new managed native launch remains required. |
| The managed producer omitted a source digest required by worker preflight | Original `9e0a7cbc` passed admission, then closed failed at `FINAL['hostMachineSourceSha256']` before source replacement or tests. Complete original nested output and source are retained. `test_managed_preflight_final_bindings` runs exact producer/consumer statements over authenticated stock source bytes and owned files: old missing-key RED, corrected trusted digest GREEN, with wrong module/manifest/launch digest and post-read atomic replacement controls. The private sealer also validates literal worker keys and phase-specific bindings before creating a payload. Actual failed/prepush metadata and PowerShell refusal controls pass locally; the new managed native launch remains required. |

| The managed post-update check reused a cached loader from before source replacement | Original `54ecb0ff` passed preflight, applied and verified its 81-path delta, then the cached loader correctly refused the changed file with `Artifact bytes/generation drift`. Managed checks never started. Complete original source, streams and owner closure are retained; read-only `c84b1162` verified the resulting physical snapshot and unchanged genuine failed ledger. `test_managed_postdelta_loader` executes the exact before/fixed build-environment call with authenticated real loader generations across an atomic replacement: old RED, fresh held module/scope GREEN. Five routine cases retain wrong-pin, live-old-scope, same-byte replacement and closure refusals, and cover the already-current forward baseline. The private launch preparation keeps the historical failed source separate from that verified physical baseline; an actual new failed-tier/pre-push native run is still required. |

| The private failed-check collector applied its artifact cap to tracked source inspection | `31f2af97` stopped before phase reads because its shared 4 MiB constant also bounded source inspection; the established source bound is 128 MiB and three tracked native libraries exceed 4 MiB. Original streams and reader bytes are retained. `test_managed_forensic_collector_source_bounds` reproduces the refusal on a real 5 MiB owned file, then verifies source fingerprinting with separate bounds, unchanged 4 MiB artifact and 8 MiB aggregate limits, and type/owner/link/oversize refusals. Native `0ae83d85` completed source and evidence collection on the same unchanged snapshot. |
| The private collector treated a stock failed result as a success envelope | `df943f80` reached the authentic failed phase but raised `KeyError: result`; stock errors contain command results and blockers while the separate dry plan owns the logical commands. `test_managed_forensic_failed_envelope` uses real stock planning, child exits 0/7/11, retained capsules and a private check lease: preserved consumer RED, corrected consumer GREEN. It also checks actual return/retention/timeout semantics, malformed receipts and mismatched capsule copies. Native `0ae83d85` collected all 17 references without holds; failed checks remain failed. |
| Credential-routing AST fixtures omitted a new source-defined action constant | `f5b66f07` recorded four `NameError` errors in two methods of `test_windows_credential_explicit_target`. The preserved test reproduces them against the unchanged current producer. The corrected fixture compiles the real epoch-action assignment with its selected functions; authenticated historical source retains its original behavior. The same two existing routine methods pass without changing selector, private-boundary or original-status assertions. The managed rerun remains required. |
| Creator provenance expected six changed files after the lifecycle source changed | The same failed-first run recorded one assertion in `test_windows_creator_prevm_refusal_recovery`. Its preserved routine fails on the authentic seven-file byte delta. The correction retains all historical source pins, explicitly refuses an otherwise-current mapping that omits the lifecycle refresh, and admits the exact seven current pins. The same selected routine passes; the managed rerun remains required. |

The complete owned display proof is `c368a98f`; its cleanup closes only its
own server and temporary namespace. Both restored Windows fixtures have stock
running reservations. The ordinary fixture's fresh observation `75617111`
shows a signed-out console. NF5 guest readiness is not established. Current
readiness aliases, the remaining two owned
fixtures, final packages, real MCP twins and the final sweep remain open.

## Active-TUN phase review identity (2026-12-14)

The real seed review in discovery `28f2ae09` failed with `windows_uac_action`
before packet submission: its child-derived review ID was checked against the
parent scenario ID. `test_windows_active_tun_uac_identity` runs the actual
admission, review and renderer against the preserved `9027eedc` beforeimage.
Both phase review cases are RED there; all six new checks and 269 focused
compatibility checks are GREEN with separate parent-context and child-input
identities. Wrong phases, unbound children and changed parent plans still
refuse. Ordinary packets and the already-working phase decision packets remain
byte-identical.

The original seed subsequently returned `CANCELLED` and its worker parked. Its
UNKNOWN result and retained children are preserved; no native cleanup or
acceptance is claimed. A fresh native run and the final DIRECT/MCP sweep remain
required. Private source, failure and test evidence is retained under
`native-resume-20261214/uac-active-tun-identity-9027/`.


## Active-TUN known cancelled seed closure (2026-12-14)

Discovery `28f2ae09` ended its unanswered seed with final `CANCELLED`, but the
case raised `active-tun-seed-not-ready` before returning the settled lease. The
outer tuple assignment never completed, leaving the original owner parked.
The exact source and native event/receipt are retained under the private
`native-resume-20261214/active-tun-seed-cancel-cleanup-9027/` directory.

`test_windows_active_tun_seed_cancel` runs the actual stage and unchanged outer
lifecycle over finite admission/native boundaries. The same two tests are RED
on the authenticated whole beforeimage and GREEN on the fix. Its ten controls
check terminal failure (1), public proxy off, real scoped census, original
routes, quit/EOF and unused-hold retirement; unknown/unsettled outcomes, any
requested collector, live scoped state and changed routes still refuse. All
153 focused compatibility checks pass. Routine affected-agent checks and Fast
Checks discover the module. This fixture proof neither closes the original
parked actors nor proves a native pass: fresh native cancellation cleanup,
successful grant/replacement acceptance and required MCP coverage remain open.

## Native probe asynchronous exit and zombie descriptor checks (2026-12-14)

Probe `c668e949` first refused immediately after disconnect because its exact
client had not yet disappeared. The follow-up original-only closure observed a
terminal zombie but could not read its descriptor directory. Both original
programs and native failures are preserved. The same positive tests execute
those authenticated statements and are RED; the shared bounded original-actor
wait and terminal-state check are GREEN on real child processes. Five new tests,
five lifecycle tests and 49 VM generation/coordinator tests pass. The emitted
stop program includes the shared helper and executes it without calling its VM
entrypoint.

A fresh complete probe (`7d799ca4`) passed with exact local/remote raw-byte
agreement and all original actors closed. Separate owner-only closure retained
the failed originals and never re-signalled the stopped exporter. Live identity
mismatches and unfinished exits still refuse. Evidence is under the private
`native-resume-20261214/nbd-process-exit-regression/` and probe directories;
Windows native acceptance and final validation remain separate requirements.

## Hosted desktop integration dispatch and broker admission (2026-12-14)

Original `9027eedc` run `49213501610` installed the Ubuntu, Arch and Mint
packages and passed parser/runtime smoke, then rejected the private TUN probe
through the public CLI parser. This is one shared failure type. Actual startup
tests are RED on the original source; additional actual public-literal and mixed
prefix controls are RED on the loose dispatch reorder and GREEN with the
first-token gate. The final JVM union passes 23 tests without skips. Native
`063fff20` rerun `49225212354` passes the three original Linux rows
(`151450421862`, `151450421919`, `151450421932`).

The original Windows job `151402728783` instead failed 24 tests before their
native bodies because locked SDK 10.0.403 was absent. The workflow now provisions
that exact committed version before its first desktop consumer. The same
positive workflow method fails on the authentic original source and passes on
the fix; all four routine controls pass. The exact-source rerun passes SDK setup
and actual Windows package install/relaunch. The fixture's explicit `-text`
checkout control protects original bytes; it is not another native failure type.

That rerun reaches a third failure in Windows job `151440842328`: the disposable
probe constructs its manager without the normal factory's scoped-broker
eligibility argument. Its exact disabled-branch error precedes broker readiness
or authorization. `scripts/test_desktop_vpn_integration_broker.py` compiles the
entire authentic before/current producer with controlled eligibility and runtime
peers. The same eligible-constructor assertion fails on the beforeimage, then
passes with the one-argument repair; ineligible admission and opt-in/configuration
refusals also pass. HTTP connections are blocked and no native runtime is started.
Fast Checks and managed pre-push run this source-bound regression after Gradle.
This proves caller wiring only: a fresh original hosted Windows TUN pass remains
mandatory, alongside final Windows parity acceptance. Raw failures, beforeimages
and causal results remain in the private hosted-native recovery directories.

### Disposable-probe check enrollment follow-up

Fast Checks `49243394387` for `a08eb619` rejected the new check in two independent
exact inventories and reported its missing computed source closure. The original
test files, catalog and failed logs are retained under the private
`hosted-native-windows-tun-063fff20/ci-inventory-a08/` evidence directory.
The same two inventory assertions and two catalog assertions are actual RED
before repair. Their complete three modules pass 22 tests after explicit check
enrollment and official `dispatch_source_closure --write` regeneration. New
missing, reordered, disabled and duplicate-check controls join the existing
refusals. The computed-only catalog change adds one script and removes no source;
all 435 action/module/host-proof bindings remain unchanged. This is a check
enrollment failure, not a new native product defect or Windows acceptance.


## Windows integration launcher lifetime (2026-12-14)

Hosted `a08eb619` job `151501415965` reached broker readiness and failed
with `UNAVAILABLE`. The log shows the launcher changed from the installed
per-user package to the build tree after MSI removal. Admission includes the
process image and its ancestors. The log cannot identify the rejected check.

`agent_tools.tests.test_windows_integration_sdk.WindowsIntegrationLauncherTests`
runs the actual workflow commands and installed verification script under
PowerShell on POSIX, with inert Windows processes and build peers. The same
ordering and launcher oracle fails on the preserved workflow and passes after
moving the TUN probe into the installed verification lifetime. It covers
failure propagation, cleanup, normal smoke-only runs and refusal on a self-hosted
runner. The affected agent suite and Fast Checks run this regression. The
Windows full VPN job passed on `c4f46bad` in hosted run `49255770703`.

Release hygiene in Linux image job `151544724688` and 12 required jobs from
`c4f46bad` through `9facd3a6` still required the old `createDistributable`
step. The same prerequisite test failed locally against the installed-app
workflow. It now checks that the MSI build runs before the installed verification
with `-DisposableVpnIntegration`. All 107 tests in `scripts/test_visual_platform.py`
and the nine SDK and launcher tests passed locally. Release hygiene runs the
prerequisite test routinely. The original logs, inputs and results are under
the private `native-resume-20261214/dec16-ci-repair-9fac/` and
`resume-20261216-0952/` directories.

## Private NBD pool census and special-device observation

The first persistent pool attempt `4fd0f9f3` refused before control-directory
creation or any remote, export, attach or mount effect. Its final census saw
a new process after its immediate scan rounds. The original source, census
(`4e73f051`, no holders or errors) and UNKNOWN receipt remain unchanged.
A separate exact-owner operation closed the parked owner and released its
original lock. The fresh pool `b73ddf76` used a bounded 30-second read-only
census that inspected newcomers and retained each turn. It required a stable
turn with no unsettled process, holder or error. Its privileged preflight
(`40bd1378`) covered 651 processes in five turns.

`test_nbd_device_census` preserves the private operator bytes (`0b97e454`
and `d4df4c9b`). The original predicate fails when a second owned child
appears in the closing enumeration. The fixed predicate inspects the child
and observes a stable turn. Tests also retain an unprivileged descriptor
permission refusal, explicit descriptor and mount holders, a deadline under
continuous arrivals and a refusal when preempted before the first turn.

The first read-only observer (`80a3963f`) refused the original device after
its node mtime and ctime changed. The updater remains unknown. Intrinsic
fields and rdev stayed unchanged. The separate observer (`84b13334`) records
timestamps and requires intrinsic identity, type, rdev and the original
kernel and client binding. `test_nbd_pool_observer_identity` runs both
authenticated predicates on the captured native tuples. Only the fixed
predicate tolerates the observed timestamp change. The suite rejects changes
to intrinsic fields, type, major or minor number and kernel PID, birth or
TGID. The original refusal (`5df7a659`) and later host and Pi observation
(`079a54ec`) are historical evidence. They grant no current pool admission.

## Nested SSH fixture cleanup on source refusal

The local affected run on `ccaad2862947` with the NBD controls pending
reported 145 failed cases. Two historical provider setups encountered
`route_parent_changed`. The second ran inside an inventory test that called
`setUp` directly and registered cleanup only after it returned. Its exact
temporary path appears in the following missing-file failures.
The original external directory change remains unidentified.

`test_ssh_provider_setup_cleanup` executes the complete beforeimage and
current provider through the original observation fixture. Changing a
temporary source directory after pinning triggers the real guard in both.
The old setup leaves the provider path redirected and the process clock's
sleep function mocked. The corrected fixture unwinds its own patches and
temporary files before propagating the refusal. The production source
guard and original failure records remain unchanged.

## Concurrent guest admission index publication

On `da30b1d4`, run `49251058384` job `151522316185`, the losing caller
reported `record_unavailable` when reading a competing admission.
The winner creates the final hard link, syncs its directory and only then
unlinks the private stage. The owner's single-link check correctly refuses
the record during that interval.

`agent_tools.tests.test_readiness_qemu_jobs.GuestNamespaceTests` holds
the winning generated caller after the actual link until the other caller
observes two links. The preserved caller fails with the same exception.
The current one waits up to half a second for that inode, then applies
the original record and binding checks. The terminal counter proves one
execution and the namespace returns to idle. A held second link, replacement
inode or different admission still fails before submission. The tests run
in the affected agent suite and Fast Checks against local isolated processes.
No guest transport or VM state is required.

## Windows resource grant and the private workspace scope

The 57a00864 and c71b68bf resource grants reached the native observation request
without a ready handoff in the reviewed snapshots. The restart grant 7bcceba8
completed its ready and off handoffs. No guest error text establishes why the
resource jobs stalled. Their original outcomes and replay fences stand.

The old collector independently attempts a SYSTEM read of the private
runtime-resource-scope.json. The export writer grants access only to the
ordinary SID and the broker checks that restriction. The ordinary task now
reads the scope twice through its pinned observer before requesting collection.
SYSTEM checks the scope proof against the expected workspace and canonical
bytes, observes the protected stage and retains its original actor handles.
The worker compares the returned binding against its own observation. Closing
still requires the matching broker admission and terminal receipt.

The routine test_windows_tun_terminal_audit suite loads the original observer
with digest 08c6d2b7 from native-observer.proposed.source. The kernel peer
denies its SYSTEM open with STATUS_ACCESS_DENIED. The corrected reader passes
as the ordinary SID and rejects a changed file identity, owner or proof.
test_windows_tun_grant exercises the worker and host request handoffs and a
mismatched machine response. These checks model access and do not qualify
Windows. A fresh resources-grant on an independent admitted fixture must
still prove readiness, traffic, original process termination, audit and cleanup.

## Failing MSI worker result rejected by the publisher (2026-12-18)

On source `1126c7de`, Windows operation `2f57b0d3` on `e07ea6cd` reached
authorization after the fault was ready. The terminal actor collector
requested the protected status and the worker's native result. The publisher
accepted the status but refused the worker result with `PUB_PRODUCT_PIN_PATH`.
The host exited 3 with an anchored fence and no final system index. Preserve
the UNKNOWN outcome and the archived case, host job and original source
under `draw-successor/fault-pin-refusal`. Local approval access was revoked
after the prompt closed. Guest cleanup remains unverified.

The routine `AgreementTests` case in `test_windows_update_faults.py` captures
the real host request and executes the publisher guard in PowerShell.
It reproduced the refusal before the fix. The corrected guard accepts
`worker-result.json` only as the second pin alongside that job's protected
receipt. The regression also checks the ready record and rejects a lone
result, another job, another profile, an invalid job ID and an extra suffix.
A fresh Windows case still needs to prove installer exit 1603, recovery of
the original installation and complete cleanup.

## Windows updater wait client kept both pipes open (2026-12-18)

On `012e7e0b`, installer wait loss `b4643b6e` recorded intent 52 and 54
consecutive pending events. Both streams stayed open with zero bytes.
Two independent process observations found the original launcher gone
and a matching same-image child with the exact wait arguments. The second
observation confirmed its only thread was suspended in both samples.
The private beforeimage archive starts with SHA-256 `61c0836ed26eed55`.
The original evidence archive starts with `80387248a050560c`.

Retiring only the verified abandoned descendant released the wait.
Event 107 recorded exit 29 and both EOFs. The next status returned final
`CANCELLED` where the fixture required pending handoff. No consent input
was submitted. The owner parked with retained resources. The intervention
excludes this run from acceptance. Preserve UNKNOWN and never replay it.
The observations support inherited writers, without direct handle tracing.

`test_windows_installer_wait_eof.py` runs the actual wait termination and
observation logic with a launcher model and real pipes. On the preserved
source both loss cases failed with another writer alive. Both controls
passed. Adding the pinned app directory to the two wait clients' own PATH
prevents the modeled jpackage restart. All four passed, as did additional
command, environment and path guards. Fresh Windows runs of both variants
must still prove exit, EOF, update completion and cleanup without help.

## Connected Windows updates passed a storage ID to the CLI (2026-12-19)

On `9d3b6894`, reconnect `3e5b899e` added the loopback location at
revision 3. The next command supplied its opaque ID to `locations select`
and returned NOT_FOUND at the same revision. The CLI accepts a visible
name or a one-based position. The owner parked before proxy startup.
The private evidence archive starts with SHA-256 `0d7c8e826c54374f`
and the source archive with `acacb66b03690236`.

The routine `test_windows_public_update_defects.UpdateVariantWorldTests`
now resolves the imported link's decoded name and enforces the selection
revision. Seven assertions failed on the preserved source, including both
connected variants. Using the fixture name alone left two wrong-ID
controls failing. Checking the returned ID against the add receipt before
starting the proxy passed all 14 tests. Fresh Windows discovery must
still prove the traffic and reconnect or explicit-off behavior across
the real package handoff.

## Windows updater compared private IDs across controllers (2026-12-19)

On `29abdcd4`, reconnect `7fb4724a` stopped at
`returned-owner-restored-same-location`. Five running samples before
handoff and two after it agreed on selected and active IDs within each
owner. The new controller used its own salt. The private evidence ZIP
starts with SHA-256 `cc1be4fe586a75ee` and the saved case module with
`ff6b41d5ce5de8f1`. The job remains UNKNOWN. No post-update traffic
result was collected.

The routine `test_windows_public_update_defects.UpdateVariantWorldTests`
now changes the simulated ID and revision when ownership changes.
Both reconnect and explicit off failed on the saved source. The fixed
case joins each owner's status to its sole named fixture row at one
revision, then checks status again. Tests reject stale or ambiguous
rows and controller, revision or selection changes. A delayed recovery
also exposed a timer starting after recovery had already run. Measuring
from the first answer rejects a running status first seen after 180
seconds. All 16 tests passed. Both connected cases still require fresh
installed Windows runs with their original traffic and cleanup checks.

## Windows Find Best finished its test response before cancellation could arrive (2026-12-19)

On Arch guest `8df40ad8`, case `23862bb3` at `bf9e1903` accepted the
search. The cancel launcher started 1.966 seconds into a two-second GET
delay. It returned CONFLICT and cleanup saw a changed active location.
The original search terminal was unavailable. This timing exposed a
fixture race and leaves the product outcome unproven. The owner closed
with exit 1. Preserve the original job without replay. The evidence ZIP
has SHA-256 `18d8fae6da1de312633c03f463cf55308b265b42a714c0510839f4332cc59dd5`.
The source archive has SHA-256
`d4449a1917d09aea18602c55cf2c625562ac5b2443be65177be87ff370a4099a`.

Both delayed delivery tests in `test_windows_find_best_cancel` saw all
54 bytes before cancellation on the saved source. The fixture now
streams the original body for up to 15 seconds and reserves its final
byte for the next mode published after a matching acknowledgment.
The stage checks the original operation, request, controller, release
receipt, CANCELLED terminal and retained active location. All four
tests passed, including conflict, foreign acknowledgments and missing
or out-of-order release. A new installed Windows run is still required.

## Active tunnel replacement evidence and approval (2026-12-19)

The private `seed-0204fb95` evidence retains the issued PowerShell,
original `59c63490` source, host exit and scenario receipt. The case
ended UNKNOWN at `guest_program_deadline:collector-tun-seed`. Running
the issued count check with its embedded eleven roles reproduced
`SC_FIXED_SOURCE_ROLE_COUNT`. The old check applied the nine-role
update count to the seed. The repaired check accepts eleven for the
seed, ten for ordinary tunnels and nine for updates. The exact reason
inside the unreturned guest process remains unconfirmed.

The routine `test_windows_active_tun_collectors` regression executes
the saved and current PowerShell guards on the validated seed request.
The original failed and the corrected guard passed locally. Windows
component tests also cover missing and surplus roles and a wrong scope.

Offline review identified a second failure before the guest reached
the replacement prompt. The old census returned
`instance_uac_helper_present` for the still-running original broker.
`test_windows_active_tun_uac_identity` exercises the original
and corrected census with one matching process. It rejects extra,
missing and substituted processes. The replacement review and decision
must each match the live process to the protected seed evidence.
Neither offline result proves a successful native replacement.

### Windows idle check after closing Search

On Arch fixture f0035ccb, the fresh Find Best denial and all six scoped
tunnel discovery cases passed on ec81fb0e. The two-prompt replacement
260216e2 verified its active tunnel witness and exact shutdown. These
results cover discovery only.

The subsequent idle check 4adf79cc stopped before power submission.
The guest census showed no blocked jobs or leases. Host work reported
two unclassified desktop probes from 2d3cb190, so the controller could
not proceed to reservation verification. Both probes and their parent
had finished. The host classifier omitted the numbered probes emitted
before and after Escape.

The routine suite in `test_windows_idle_receipt_classes` exercises the
initial probe and both possible follow-ups. All three counts failed on
the archived ec81fb0e source and passed after the fix. The same host
classifier on the original private receipts went from one closed parent
and two unresolved probes to three closed records. An observed exit
alone cannot certify scheduled task cleanup. Missing or contradictory
terminals, an unknown parent, mismatched identities, an unclean task and
an out-of-range index remain blocking. No guest command is replayed.
A fresh live census must still verify the current actor, idle state
and reservation before any reboot.

### Windows autostart migration with an omitted default run level

On f7f36bbd, Windows migration 5ee4267f returned `PERSISTENCE_FAILED`
at revision 5 before the product reboot. The original task used
HighestAvailable and an any-user trigger. Two independent reads in
observation 2bd32426 found the updated, enabled task with a per-user
trigger, unchanged principal, command, arguments and security descriptor,
and no RunLevel element. Windows had registered the change. The desktop
reader rejected the exported default and reported a failed write.
The observation could not determine the current Run value or the
ordinary user's effective access after registration.

`DesktopAutostartPerUserTaskTest` reproduces the scheduler export on
query while retaining the explicit LeastPrivilege registration. The
migration, fresh enable and ownership tests failed on the preserved
source and passed with the reader fix. They cover repeated enable
without replacement, disable, SID and account-name matching, and
rejection of missing, foreign or duplicate trigger users and empty,
unknown or duplicate levels. The routine desktop suite runs them.
The failed operation is terminal. A fresh native migration and reboot
on the fixed build are still required.

## Windows consent capture on a serviced system executable

On 7fbe3515 the direct Windows 11 prompt 77d51e39 closed without approval.
The first window bounds read returned `helper_unknown` and no crop.
The preserved launcher had compiled. Its file constructor refused the
signed system PowerShell image with `file_identity`. The executable had
two links and no reparse attribute. The four private files each had
one link and passed the same constructor.

`HeldFileTests` in `test_windows_uac_visual_bounds` compiles the file
constructor with controlled handle metadata. The preserved constructor
rejects the two-link image. The repair accepts it only at the fixed
read-only executable path with read-only sharing. Zero links, reparse
points, linked private files, mutable sharing and changed file identities
remain unacceptable. The affected agent suite runs the test with
PowerShell and the standard Windows checks exercise Windows PowerShell.

The same guest reproduced the refusal with the original compiled helper
and verified all five files with the repaired one. The constructor probe
cannot establish secure desktop bounds, consecutive matching captures or
prompt closure. Those require a fresh direct operation and its MCP twin.

### Secure desktop reader failure stages

The next prompt a82c5b66 on 8dc439d2 closed without approval. This time
the file checks passed and the parent wrote the reader identity. The
child reached compilation of the native window reader. It produced no
geometry. The original parent retained only a generic RuntimeException.
The failing Windows API is unknown from those records.

`BoundsAdmissionTests.test_reader_reports_wrong_session_without_opening_a_desktop`
runs the compiled reader with an impossible session. The old reader
returned an empty array and generic exit 1. The new reader returns the
session failure code and the host refuses the observation with a named
stage. This tests loss of diagnostics. It does not establish which stage
failed on the guest. The original census and cancellation programs remain
byte-identical. Only a fresh prompt can demonstrate native capture.

### Multiple native windows during consent capture

Prompt 671e7d47 on 122e4b8d closed without approval. Reader exit 84
confirmed more than one visible consent window. The count check
discarded all rectangles before the controller could distinguish
a dialog from its background. The exact layout remains unknown for
that operation.

Two routine BoundsAdmissionTests cover the refusal. The original
PowerShell guard exited 84 on two windows and the original receipt
reader refused a dialog above a full-screen background. The reader
now retains up to eight observations. The crop still requires one
unobstructed dialog. The only other permitted window is an occluded
full-frame backdrop of that same process and session. All four reads
must agree on both handles and geometry. Changed or ambiguous windows,
a second dialog and unverified backgrounds fail closed. These controls
do not establish the actual layout or a native verdict.

### Native consent capture after the reader fixes

Operation 495e99e9 on e82ef9a9 verified the original scenario on Windows
11. Four independent observations bound the same signed consent process
to an unobstructed 456 by 376 Credential Dialog Xaml Host over a 1280
by 800 Secure UAP background. The rectangle ran from (412, 212) to
(868, 588) on both sides of each capture. Both crops matched. One Escape
closed the prompt without approval. This demonstrates the complete
capture path after the executable, diagnostic and window fixes. It
cannot identify the windows of an earlier failed operation.

### Windows GUI picker shutdown (2026-12-21)

On c0d4602e, job 54d06938 left activation.port after both successful
exits. The server suppressed the first read or deletion failure. Windows
ACL readers can hold a handle without delete sharing. The native log
does not identify the error. The beforeimage and original observations
remain under b/final/picker-failure in the private acceptance archive.

Two DesktopActivationServerTest cases failed on the original code.
Temporary denial left a stale endpoint and a replacement with the same
ID and port lost its new credential. The tests use directory permissions
on POSIX and a non-delete-sharing inspection handle on Windows. All six
class tests passed locally after bounding retries to one second of
backoff and checking the controller ID, port and token on every attempt.
Keep the packaged picker rerun separate from this fault injection.

Packaged Windows discovery on 7215e527 verified all 209 target files
after reset faee0d39. Picker 67959edf matched all 512 routing suffixes
and the export apart from its timestamp. Both the GUI and owner exited
with code zero. A separate guest observation confirmed the endpoint
was absent from the retained workspace and no related process, service
or task remained active. The original sharing error remains unproven.

### Windows notification area observation (2026-12-21)

Windows package run 50748759082 on 8713d029 recorded a taskbar and
one AWT icon. An empty ten-second poll preceded a single available
callback in the follow-up window. The session test incorrectly treated
the empty poll as a tray decision. The reason for the delay is unknown.

Replaying the recorded properties through the extracted original
assertions failed with the same comparison. The child now waits for
the asynchronous installer to complete before timing observations.
The oracle checks all callbacks in order and the actual icon count.
All 11 DesktopTrayNotificationAreaTest cases passed locally, including
controls for absent, duplicate, lost and unavailable reports. The
Windows native test still uses the real session and private desktops.

### Silent guest-agent synchronization before a Windows file write (2026-12-21)

On 452634e5, deployments 16a5ca7b and e728e9f1 lost synchronization
before task creation in 02b09a14 and a4805b35. On 8196572f, a2f4bd75
lost it during the TUN collector after the elevation decision. The
three acknowledged offsets were 49,905,664, 117,014,528 and 1,605,632.
Each exchange received zero bytes. Only the separate close exchange
saw a stray-byte parse error before its own sentinel. The first two
files measured exactly their acknowledged lengths. The underlying
guest-agent or channel fault remains unproven.

The canonical caller sends the command only after receiving the
matching sync ID. The host job can now recover once from a timeout
on the very first byte of a file-write handshake. It closes the
socket and records the unsent boundary before reconnecting under
the same lock and deadline. The replacement peer must pass the VM
identity guards and a fresh sync. No write, task or decision is
retried. Partial replies, EOF, wrong IDs, guard and evidence failures,
and timeouts during or after command submission still fail closed.

In test_windows_scenario_host_job, CanonicalCallBytesTests exercises
the rendered peer guard and command bytes. The silent exchange on
452634e5 raised TimeoutError before writing. The repair produced
two handshakes and exactly one write. The negative cases check the
boundary and shared deadline. ProductionBindingTests checks opt-in
only for writes. Repeat both installation and elevated TUN collection
on the next frozen build.

## Windows installer prompt enrollment (2026-12-21)

On 8876c216 the reviewed empty field on 644fe134 had no visible caret.
The create-only profile therefore allowed zero dark pixels. In the retained
refusals for 640ec778 and 6e865ab7 the account and prompt matched, but the
field differed by a single 19-pixel column at relative x=9, y=7 through 25.
No input was attempted. The cancellation watch saw neither actor before its
900-second deadline. Keep its result unknown even though the field refusal
is explained.

The preserved maker accepted and persisted the blank zero-budget frame.
The routine Windows UAC decision ProfileTests now reject it under
`reviewed_caret`, reject misplaced ink and excess allowance, and accept
the exact visible column. Require that review for both installer accounts
before admitting a fresh dual-admin fixture. A hidden caret needs a fresh
independent review. Never raise a budget from a refused decision frame.
The live decision gate, create-only storage and cancellation watch are unchanged.

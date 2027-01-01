# Linux terminal interface and v2.4.0

**Completed 2026-12-31.** [v2.4.0](https://github.com/Karapsin/vpn_control/releases/tag/v2.4.0)
shipped at `a9fc80db` after 420 direct and 420 MCP Linux outcomes, 286 scene
reviews and [exhaustive integration](https://github.com/Karapsin/vpn_control/actions/runs/52868978032).
The v2.4.0 checkpoints below describe earlier candidates. Their pending
release steps and campaign permissions do not carry forward. Keep historical
failure and recovery records intact. Start new projects with the
[readiness checklist](project-readiness.md).

## Historical development checkpoints

The approved plan starts at `bca4fc4e` on dev. This change spans the Linux
launcher, desktop controller clients, GUI actions, shared translations,
terminal tests, package acceptance and the version-specific visual review.
The coordinator owns product integration, verification, release and this
ledger. Terminal layout, terminal IO and GUI parity are separate work areas.
Use disposable fixtures for installer, autostart and runtime tests. Preserve
the operator’s VPN and the prior records below.

Startup confirmed a clean synchronized v2.3.19 tree. The development build has
five tabs, revision-bound forms, a browser, diagnostics, operation progress and
cancellation, separate update commands and confirmed shutdown. The Linux
registry has 51 operations. All have CLI probes. The terminal runs 49 including
external window controls, and Compose probes the 47 common actions. Starting a
service and the fixture transport probe are infrastructure. The three clients
agree on actual cold reads for mode and validation, location QR, routing QR and
QUIC settings. See `DesktopGuiParityTest`, `DesktopCliParityTest` and
`TuiParityTest`. Private logs and unfixed sources stay in `.runtime/tui-240/`.

The early layout failures were wrapped controls and an offscreen caret.
The new layout tests failed on the preserved sources and passed on the fixes.
The routing tests prove QUIC fallback is enforced by the shared route builder.
The operation tests cover stale completion feedback and cancelled file export.
The GUI capture tests caught an inconsistent active mode label and a clipped
Status action. The terminal single-source test caught a merged-source choice
the owner normalized away. Each failed before its fix and passed afterward.
The terminal harness checks shell restoration despite recorder metadata and
compares export content independently of timestamps.

The input suite reproduced modal click-through, a lost confirmed action,
edits during a save, disabled controls swallowing Help, wrong focus on Help,
refresh without a subscription, and the wrong destination on Exit during a
discard prompt. The terminal suite covers split mouse sequences, control
characters during incomplete paste, suspension and restoring cooked input.
Cell measurement, grapheme deletion and RTL fixture alignment all have
before/after tests. Development previews covered 24 GUI and 70 terminal scenes.
The three input methods passed 27 PTY and 27 private xterm cases. Strict
localization passed for 66 catalogs. Shared model, core, UI and Android passed
1,112 tests. Release hygiene passed after classifying the prebuilt Arch fixture
and validating the actual hosted scene lists.

The first development candidate `a8ec2ceb` built for Android and Linux.
The macOS and Windows test failures exposed temporary directory aliases
and a non-UUID visual owner. Focused before/after tests cover both.
Fast Checks exposed the updated shared route builder pin, tray exit guard
and missing native Windows baselines. Baseline recording and a green
five-workflow development gate are still required.

The published v2.3.19 DEB, RPM and Arch bundle match the manifest and
checksums. During discovery all three upgrades and all three fresh installs
passed 27 PTY and 27 xterm cases each, with 396 shell restorations in total.
The DEB also passed multi-client, proxy/VPN restart, subscription and SSH
disconnect cases. Six SSH detach cases collected 38 traffic probes. Six
independent routing cases proved traffic reached the isolated SSH peer.
Native failures led to regressions for the migration
journal name collision, installer quiescence, terminal recorder cleanup,
controller exit and login registration inspection. The SSH draft revision,
active-source exports, read failures, cancellation, progress and contextual
help have separate before/after coverage. QR edits in all three clients
agree after reopening the workspace. Selection tests cover identical
links across sources, different ports on a shared server, refreshed
credentials and changes to a saved selection during an active connection.

On the Ubuntu update fixture, six download, cancellation and dismissal
passes succeeded. The protected keyboard install succeeded and restored
the terminal but the original-user watcher launched Java in the C locale.
Java rejected the Cyrillic workspace. A manual UTF-8 start of the target
recovered the exact original operation. The JVM regression failed for
headless and graphical returns on the old script. Both pass with UTF-8
set just before execution. A fresh guest recovered the original operation
automatically after the authorized install.

The second development candidate `7c1e09be` passed Android, Linux and
macOS packaging. Windows portable tests reached the job timeout. Fast
Checks still requires the Windows scene inventory. Full Windows review
needs a disposable secure desktop and enough temporary disk space.
Linux review identified empty export, source selector, rule count, cancel
and completed result defects. Focused tests failed on those screens and
passed with the fixes.

The Ubuntu, Fedora and Arch update fixtures each passed six cancellation
cases and one authorized keyboard installation. Each replacement owner
reported the original operation. On Arch the first mouse recheck used
the previous row after dismissal. A two-frame regression and the fresh
native pass prove the fix. A late xterm release also contaminated shell
input after GUI detach. Real PTY regressions cover shell and authorization
handoff. Repeat the live xterm case on the next package.

Five independent client runs now compare runtime start, selection,
reverting pending changes, conflicts, restart, cancellation and stop.
Other before/after tests cover benchmark retries, unnamed subscriptions,
stale location details, skipped routing assignments, all retained logs,
invalid counts, recovered install receipts and a changed package during
confirmation. The owner checks the prepared asset under its update lock.

Recent tests cover non-finite refresh intervals, minute controls,
remembered intervals, system language selection and invalid SSH ports
on disabled routes. The CLI test reaches the pinned controller. The
older disabled-route workspace reopens without a write. The rehearsed
Android capture at `7c1e09be` passed automation and inspection of all 75
scenes. The terminal installation preview exposed a pending status read
and a misleading completion message. New routine tests cover both.
All 70 terminal scenes now pass geometry, including the manual retry
buttons for a failed probe and the six custom interval controls.

The third candidate `58619505` passed Android, Linux and macOS packaging.
Its DEB passed all 54 input cases with 84 shell restorations, plus
autostart, subscription, multi-client traffic and both SSH suites.
GUI detach in xterm now leaves shell input clean. The Arch mixed and
mouse installs and the Fedora mouse install passed. Each had six
cancellation checks and a single protected job. The original controller
and its replacement agreed on the operation. The independent audit of
six successful development upgrades across the last two builds found
48 distinct controller identities. Mouse-only navigation used zero keys.

Reviewers opened all 141 Linux scenes, including the 70 terminal scenes.
Two defects affected five images. The editor named only the rename
action, and one button repeated the domain count. Compose and terminal
tests failed on the old forms and passed after the updates to both clients
and all 66 catalogs. Windows capture failed on an invalid preview owner.
A Windows-mode test reproduces this and passes with the shared UUID.

The Windows portable job reached the 65-minute limit. Its log did not
identify the method. Locally, test setup repeatedly inspected the same
receipts while filling the journal.
A test counted 32,895 probes on the old setup and passed with bounded
preparation. All 19 cleanup tests passed with the full admission checks.
Timing probes now identify the active portable test on interruption.

A Linux VM preflight counted three unavailable block volumes against
tmpfs. The original refused a 20 GiB bootstrap on the actual 27 GiB
destination. The fix identified that mount and kept every existing
reservation. The same read-only comparison still refused Windows. All
25 storage tests passed. See the [failure record](parity-failure-regressions.md).

At `64568b21` all 141 Linux scenes were inspected. The 46 unchanged
scenes matched exactly. The next comparison needs the 70 new terminal
baselines and 25 reviewed desktop changes. All 69 hosted Windows scenes
were inspected, including the seven native regions and their frames.
The secure desktop is still required before recording any Windows image.

The extended input suite passed all 54 cases in an isolated Linux session,
with 1,614 actions, 84 shell restorations and no navigation keys in either
mouse pass. The new cases save the same diagnostics bytes by operation
ID in the terminal and CLI, import a document on the second directory
page and remove the 101st rule. An independent native window test toggled
Force TCP fallback in Compose and restored it from xterm. The CLI
confirmed both revisions and the window displayed both values. Repeat
the expanded suite on packaged guests.

All four package workflows passed at `64568b21`. Fast Checks still
requires the Windows baselines. Regression tests reproduced two additional
client differences. In the combined Update dialog, Close and Esc cancelled
the shared transfer even at Ready. Both now close the dialog locally.
The explicit Cancel action still cancels a transfer. During restart, CLI
statistics reported a retired proxy as running until its replacement
started. A paused restart now checks actual liveness, elapsed time and
pending changes through both the CLI and the presentation snapshot.

At `5a50fd24`, all 141 Linux scenes matched their baselines exactly.
Manual review found a misleading subscription action. The button for one
source said Refresh Active even when that source was inactive. The
terminal and desktop accessibility labels now identify the correct scope.
See the [regression record](parity-failure-regressions.md) for the UI tests
and the two terminal scenarios that still expected a touch instruction.
All 12 affected runs then passed on PTY and xterm. The updated client
passed 1,722 desktop tests with 136 skips, and 1,115 Android and shared
tests. Strict catalog checks covered all 66 languages.

At `a75dfafd` all four packages passed CI. The Linux review accepted 139
unchanged scenes and two localized action changes. The signal shutdown
failure reproduced in a PTY and passed after the reader lock change.
Direct discovery exercised keyboard, mixed and mouse installations on
all three package families across development builds. Each installation
had its own disposable boot and six cancellation and dismissal cases.
The current acceptance inventory names 140 outcomes per input method.

At `e0391e1e` the public packages and test-only updater pairs have distinct
inputs. The independently reviewed discovery runs cover nine protected
installs and relaunches, 54 cancellation or dismissal cases and 63 shell
restorations. Source changes during export, hidden activation, blocked
fields and long values now have causal tests. The Linux and Android
workflows passed. Windows and macOS release hygiene exposed Unix account,
private archive and temporary path assumptions in the test fixtures.
The [failure index](parity-failure-regressions.md) records the fixes.

At `6694eaf0` the extended keyboard, mixed and mouse sessions passed on
PTY and xterm. Review matched 1,614 actions, 84 shell restorations, 72
closed owners and 582 CLI replies. Each backend exercised 286 clicks
without navigation keys in its mouse pass. A separate six-case run
confirmed the long URL can be inspected without editing it. The desktop
suite passed 1,732 tests with 136 skips. Strict localization passed for
all 66 catalogs. All four package workflows passed. The Linux preview
matched all 141 reviewed scenes. Fast Checks still requires the 12 new
Windows baselines and completion of the full secure desktop review.

Direct rehearsals of the installed driver on the earlier discovery build
returned 87 Ubuntu outcomes and seven Arch updater outcomes. The first
Arch probe reset during cloud-init. Its original evidence is retained.
The [before/after tests](parity-failure-regressions.md) cover readiness
and held-session reporting. A fresh Arch guest completed all 13 actions
and restored the terminal after installation and relaunch.

The [installed terminal sweep](tools/parity-worker-recipes.md#installed-linux-terminal-acceptance)
binds the installed packages and the same-source update pair to 15 cases.
Each route needs 420 outcomes. Dispatch closure tests require every
terminal driver. Partial claims, altered originals and duplicate starts
block acceptance. Discovery packages remain separate.

At `edb2152d` the six Ubuntu SSH settings tests passed on PTY and
xterm, including cancel and confirm with each input method. Both
Windows consent captures matched the baseline and closed without
elevation. The 70 Windows development reviews yielded 45 unchanged
scenes and 25 approved baselines, including 12 additions. The disposable
Windows VM and its reservation are closed. The four package workflows
passed. Fast Checks exposed the missing baselines and a test fixture
that depended on the local umask. Both failed tests now pass locally.

The first Ubuntu T01 worker stopped with an unknown result. The
[failure index](parity-failure-regressions.md) records its closure and
the diagnostic and storage regressions. Run all 15 frozen cases directly
and then through MCP on identical inputs at the new candidate. Exact
CI, exhaustive integration, release visual review and stable publication
remain outstanding. Only the v2.4.0 macOS visual review is excepted.

All five workflows passed on `dde03d0c` and the managed gate moved dev
to that commit. Fresh Ubuntu T01 completed the package and autostart
checks. A mixed PTY subscription refresh then failed. Its unknown worker
result blocks the rest of that frozen campaign. The fixture exited,
the guest powered off and the reservation was released with no replay.
The [failure index](parity-failure-regressions.md) records the delayed
repaint regression. The corrected driver passed 54 local package scenarios
with 84 shell restorations. Repeat all 15 direct and 15 MCP procedures on
freshly verified inputs before integration, visual review and publication.


All five workflows passed at `c6494353` and dev reached that commit.
The first 12 direct guests passed 399 workflows with 603 terminal
restorations. The next guest completed the mouse-only update and
powered off. The host failed to certify the final observation.
Independent verification closed its reservation. The unknown result
blocks the rest of that campaign. See the [failure index](parity-failure-regressions.md)
for the diagnostic and bounded observation tests. Start all 15 direct
and 15 MCP guests on fresh verified inputs, then complete integration,
release visual review and publication. Keep the macOS package gate.

All five workflows passed at `027c8933` and dev reached that commit.
Ubuntu T01 completed 54 fresh DEB cases and six autostart cases.
The host declined the next operation after a protected process changed
during observation. The terminal result remains unknown. The traffic
fixture, guest and lease closed independently. The [failure index](parity-failure-regressions.md)
covers this refusal and a separate SSH result publication race. Run
the full direct and MCP campaign again on fresh verified inputs before
integration, visual review and publication.

All five workflows passed at `16adad58` and dev reached that commit.
Ubuntu T01 passed 54 package and six autostart cases. Both subscription
commands completed, then the GUI keyboard pass timed out opening Actions.
The [failure index](parity-failure-regressions.md) records the reproduced
focus race, test isolation and original guest disposition. The fixed
driver passed 27 packaged xterm cases and restored all 42 shells.
Fresh Ubuntu GUI coexistence, live traffic, the remaining direct and
MCP procedures, integration, release visual review and publication
still need a new verified build.

All five workflows passed at `7cc12d70` and dev reached that commit.
Ubuntu T01 completed 54 fresh package cases, six autostart cases and
the live exercises, including all three GUI coexistence paths. The
host rejected the live archive after a refused SOCKS UDP request.
The [failure index](parity-failure-regressions.md) records the original
evidence and the regression. The guest closed and released its lease.
Start fresh direct and MCP passes on the corrected build. Integration,
release visual review and publication remain pending.

At `1990ad2a` all five workflows passed and dev advanced. The macOS
package passed native DMG smoke. The Ubuntu guest could not fetch its
prerequisites. No application exercise started. The other guests share
the unavailable package route and the reserved test capacity.
The [failure index](parity-failure-regressions.md) records the first
boot and the tests for an opt-in guest package proxy. Retain the
original boot until independently reconciled. Run all 15 direct and
15 MCP procedures on fresh guests before the release checks.

At `76bf7add` all five workflows passed. Fresh Ubuntu and Fedora
completed 141 direct workflows and restored all 225 terminal sessions.
Arch reached the login prompt but waited for clock synchronization
before package setup. Preserve the original boot and its separate
closure evidence. The [regression index](parity-failure-regressions.md)
covers the KVM guest clock fix. Repeat all 15 direct and 15 MCP cases
on the new source before merging for release.

# Android GUI/CLI parity ledger

## Android admission on 2026-12-24

The starting checkout and origin/dev matched
`d1c20de797f8b046807cab7d0a10043d01035dbc` (2.3.14). The startup matrix
reported seven open Android requirements. The shared document requirement
needs separate Android evidence. The [execution brief](parity-solo-plan.md)
describes the current boundaries. Preserve all Linux and Windows records below.

The coordinator owns integration, local toolchains, emulator admission, the
inventory, visual review, documentation and delivery. Product owns Android
GUI callbacks and application actions. Runtime owns VPN, refresh, probes and
traffic. Installer owns historical custody, process identity and update
recovery. This work spans Android, shared decisions and catalogs as needed,
native tooling, tests and reviewed baselines. Keep private evidence under
`.runtime/android-parity-1224/` in the corresponding owner directory.
The [55 procedures](android-acceptance.md) run on both API levels, first
directly and then again using MCP. Discovery uses independent runtime,
product, storage and installer guests. The API 29 guests report a 48 MiB
growth limit from two ordinary application UIDs. A separate Pixel 6/API 35
deployment handles visual checks. The unreadable-settings screen adds one
Compose scene, bringing the Android inventory to 75. Track original evidence,
identities, failures and stage counts under the private coordinator ledger.
Discovery results cannot close a matrix row.

Keep the original installer `0dd55704`, cleanup
`7310f227`, both leases and all related evidence untouched. Do not reuse
those identities or infer terminal results from elapsed time.

## Android discovery on 2026-12-24

All 55 procedures passed in discovery on both API levels, including three
signed versions in the installer sequence, the 56,000-domain cold read,
independent VPN ingress and the full scheduled refresh interval. Both
ordinary test applications measured a 48 MiB maximum on API 29. The
[regression ledger](android-parity-regressions.md) and private per-role
indexes retain the original failures and the tests that reproduced them.
Recheck every case directly and through MCP on separate deployments of
the published source. Keep the 17 Android document clauses limited in the
shared matrix. The visual receipt requires the final Git LFS pointers.

## Previous Linux GUI/CLI parity ledger

## Linux admission on 2026-12-22

The coordinator owns the [inventory](linux-acceptance.md), guest admission and delivery.
Starting dev and origin/dev matched `330931e03db5564fba32881ed03afa4748b89e80`
(2.3.13). Matrix status reported all four Linux rows open. Preserve Windows
records below and all previous guest closures. No release or host installation.

Private discovery evidence under `.runtime/` belongs to this campaign.
`linux-hASTerKK` holds preparation, launch and cleanup records,
`linux-stage-suite` the direct desktop run and `linux-stage-packages` the
package build. The Arch pin investigation uses `linux-arch-pin`. Record each
guest's reservation before boot. Never replay jobs from this checkpoint.

### Discovery checkpoint

Ubuntu, Fedora and Arch image preparation completed. The exact image and
overlay records are in each private role directory. No guest boot, port
forward, installation or runtime change was admitted. The host capacity
check declined 12,917 MiB used swap against its 1,024 MiB ceiling
(`capacity.json`). All 64 behavioral cases await admitted fixtures.
The hosted Linux discovery capture for the starting SHA is run `51029583839`.
The [recovery map](linux-recovery.md) retains open historical outcomes.
The Arch cloud image had disappeared from its official mirror. See
`linux-arch-pin` for the original 404, source, failing pin check, repaired
check and successful download. Release hygiene includes this check.

### Package and desktop checks on 330931e0

- Discovery package versions 2.3.12 and 2.3.13 used the same source.
  Run 1 (`00e67208-89d7-4ae2-ba53-f45306e672cb`) stopped on the Arch
  JDK launcher diagnostic. The existing launcher guard caught the failure
  despite exit zero. Run 2 (`b0ecc7c7-8544-44de-866d-9e0d6ac8873e`) used
  checksum-verified Temurin. Both package families built. The original
  verifier refused the 1,419,317-byte snapshot of 6,246 tracked files.
  The RPM derivation consumer had the same 1 MiB limit. Both now accept
  source inventories up to 4 MiB. Plans and receipts retain the old limit.
  `linux-stage-packages/{before,red.log,green.log,focused.log}` preserves
  the failing source, two causal assertions and the 30-test rerun.
  Run 2 exited unsuccessfully on the original verifier. Independent checks
  on the fixed verifier accepted the same eight package files and six
  metadata files in `run2/checksums.log`. No installed evidence follows.
- The direct Arch desktop run found 31 failures from JVM environment
  diagnostics in child stderr and absent Xvfb. CPU affinity and a private
  authenticated X11 display allowed all 40 tests in the six affected
  classes to pass, then the complete run passed 1,434 of 1,570 in 244 s.
  Three skipped missing-runtime cases passed separately. The other 133
  skips were Windows (111), macOS (18), JUnit controls (2) and two guest
  PTY authorization cases still required. See `linux-stage-suite/` and
  subdirectories `focused`, `full` and `absent` for terminal logs, timing,
  XML and cleanup. This is discovery only.

### Linux verification and cleanup

All six disconnected launcher smokes passed on the extracted base and target
DEB, RPM and Arch packages. The two installed-package manifests place the
launcher under `/opt/vpn-control/bin`. Their bundled executable extracted to
the private state directory without capabilities. Check both network
capabilities before real VPN testing. Keep the initial negative observation
separate from any authorized guest provisioning.

The package builder update changed the reviewed producer digest. The first
4,999-test selection in `linux-hASTerKK/affected.log` identified 56 failing
tests across 11 modules. The pre-change pin chain is in `pin-before`.
Renew only current producer, helper, adapter, recovery and collection hashes.
Two regressions also needed the original authenticated dependency family
to exercise the old transport and saved intent readers. Their old sources
and assertions remain unchanged. See `pin-recheck.log`, `recheck2.log`,
`recheck3.log` and `shards/` for failed-first results and the complete
eight-group rerun (4,844 passed, 155 skipped).

Initial visual review covered all 59 scenes in ten batches. Fifteen
comparisons passed. Forty-two existing references predated the compact probe
labels, updated profile and readiness text, fixed palette and related layout
changes. Both location editor references were missing. The 44 individually
reviewed changes passed comparison on the original capture with unchanged
thresholds. See `visual-verify.json`, `recorded-dev.json` and
`visual-tree/build/visual-after/linux/report.json` for the initial comparison,
approved list and local recheck. This does not attest a later SHA.

All three unbooted guest workspaces were retired. Preserve launch records,
source snapshots, package pairs, hashes and logs. Fresh deployment identities
and capacity admission are required for further work. The coordinator removed
only the verified disposable Linux disks, seed data, keys and unpacked copies
in `cleanup-complete.json` plus the separately authorized closed Windows
archives in `windows-retired.json`. Their manifests remain historical.
Unknown operations are still excluded from replay.

The baseline candidate is `97de29c25e4c3a375f871bbd9e1a91d0fee1364a`.
Fresh hosted review uses run `51041831010`.

### Published package build and RPM extraction

Hosted capture 51041831010 passed 59 individual Linux verdicts at
`97de29c25e4c3a375f871bbd9e1a91d0fee1364a`. At the next tooling candidate
`133e1e8e92d0695351b7f031eca7e849410115ae`, fresh build
`fefc241b-1588-459b-b9a0-9d9f9fd3871d` passed the entire Linux builder and
all 26 archive checks. Keep `.runtime/linux-stage-packages/run3/` for
`request.json`, `checksums.log`, `verify.log`, `smoke-receipt.json` and
`rpm-recovery/`. The six extracted launcher checks passed, including the
target RPM after recovering its unpack step. These are disconnected checks.

The original target RPM consumer exited successfully at the cpio trailer
while 9,216 padding bytes remained unread. The producer hit SIGPIPE.
The extraction block in `scripts/test_linux_desktop_package.sh` reproduced
exit 141. Draining the stream after successful extraction preserves producer
and consumer errors. The preserved source, RED and GREEN logs and both
real RPM comparisons are in `rpm-recovery/`. All 161 payload paths matched
per RPM. Release hygiene runs `scripts/test_package_linux_rpm.py`.

### Four-guest Linux discovery

The development gate passed all five workflows for
`adbeaea4b2919e8d7f0eeca06bff735ea994b449`. The fresh Linux capture passed
59/59 and the managed local pre-push tier passed 27 checks on this source.
The new installation pair uses 2.3.12 and 2.3.13 from that same source,
correlation `f90126a8-f967-402e-8ac9-d6731c7f77d8`. All 26 archive checks
passed. Private evidence lives under `.runtime/linux-kvm-KCglaO2s/`.

| Guest | Deployment | Evidence and custody |
| --- | --- | --- |
| Ubuntu desktop | `164ae63a-d2df-489d-85e1-2c09f1030abf` | `ubuntu-work/` for commands, documents, GUI, suite and I01. `a/evidence.tgz` and `arch-work/ssh-work` for C19–C20. O02–O03 precede reboots on this seat. |
| Ubuntu update | `8f2a45ab-f873-44a3-82b7-6a5bb5fe9734` | `u/schedule-original.tgz` for the runtime and four scheduled refresh cases. C15 and I02–I04 are in `fedora-work/`. Returned to coordinator for refresh and TUN rechecks. |
| Fedora | `9d04cb8e-7faa-42a3-8788-1b6da05fe006` | `fedora-work/` for I05–I12 and O17. Original flows settled. |
| Arch | `577653f0-86c2-4a75-86ea-5788e26a267d` | `arch-work/discovery.json` for I13–I15, O07 and O13. Guest exited cleanly, reservation released and disposable media removed. |

The coordinator owns integration, source qualification, evidence, deployment
and retirement. Desktop presentation, installer, native tray and refresh
repairs, their tests, and the corresponding direct guest drivers are one
intentional Linux parity change. Preserve the available originals in
`refresh/`, `tray/`, `zombie/`, `tun-exit/` and each worker archive.
Reject `rehearsal1/` entirely. Its nested patch application omitted tracked
changes. The new comparison rejected those bytes and matched all 365 intended
inputs in `rehearsal2/` (`compare/`). The latter DEB and RPM are for defect
rechecks only. Never use them as updater pairs.

The corrected builds passed C02, C06, C10, both SSH flows and O04–O06.
The three tray cases kept 507/507 probes. C19 used a different final key,
the GUI confirmation and a server authorizing only that key. Fedora O17
completed on the same runtime and ports. The desktop suite ran 1,582
tests with 136 skips and no failures. All three absent-runtime follow-ups
and the two Ubuntu terminal authorization cases passed. I03 installed the
target, but a pending DNS helper held the old TUN across the handoff.
Two isolated stop checks in `u/tun-delayed.tgz` and `u/tun-resolved.tgz`
record the short-grace timeout and corrected shutdown. The fourth rehearsal
waited 25.8 seconds for the inherited TUN descriptor and reconnected.

### Paired update and driver rechecks

Keep the same private campaign directory. The desktop handback is
`ubuntu-work/handback.md`. All 25 desktop batch IDs have direct engineering
samples in `ubuntu-work/batch/`. The original missing O05 registration
remains unexplained. The ten runtime and service cases passed. All four
scheduled cases passed again in 315–320 seconds each. See
`runtime-proof/ten-passed.tgz` and `runtime-proof/2/passed.tgz`. Reboot
observations for O12, O14, O16 and O15 are in `arch-work/owner-work/`.
Include the first-run failures when interpreting the new observations.

The `pair-rehearsal/full/` source snapshot contains the 19 update inputs
and the tested product repairs. The DEB and RPM versions share executable
fingerprint `fb448f6ef2292c3a0157641c20dfbf4019b296697d4e6341e80d9f2879ae6818`.
They are discovery builds with local changes based on `adbeaea4b291`.
I03 job `7650d447-26ad-42f6-8def-d8a96fab48df` passed with delayed
authorization. The same DNS helper held the original TUN after reparenting,
then the installed update restored the VPN on a new interface. See
`paired-check/6e70238d-3c7e-4ca9-92d3-35b165d9d91e/` and `deb1-rechecked`.
I05 job `143a012c-1001-487e-b5ed-42bdf5e81a0e` completed while the
original owner was a zombie. The later readiness check failed before
Openbox set its active window. The job is final. Preserve
`paired-check/fd616994-89e9-4191-aa44-d3cd3cee8baa/` and `paired-check/original/`.
The updated window observer passed I05 on `pair-rehearsal/check3/`.
See `paired-check/rpm2.log` and `paired-check/lost1.log` for the installed
RPM and I10 recovery from a real observer disconnect.

### Discovery closure and source qualification

All 64 procedures have passing direct discovery observations across the
engineering builds. S01 and S02 also ran. The
[regression ledger](parity-failure-regressions.md) retains the failures.
The final DEB and RPM rechecks use `discovery4/verified.json`, base and
target executable fingerprint
`53afeb4d55efaeb5c289225f05b5c431f4704c9e4520eae8c4379ba2a52bacc4`.
These unpublished builds cannot enter the matrix. Keep `paired-check/`
with the original transport streams, request, phase results and retirement
receipts for each observation.

| Case | Correlation | Observation |
| --- | --- | --- |
| O05 | `c66dbd7f-83a7-42e5-84fa-73cd26310340` | Seven accepted callbacks, real activation and watcher loss, 80 successful probes. The original miss remains unexplained. |
| I03 | `f5dca6c8-f4a2-4e11-8afe-9f8512d3b9dc` | Connected update with a delayed resolver and restored TUN traffic. |
| O12 | `c7023f3a-34e2-4673-9d60-2feaae53eb9f` | Legacy migration and visible startup across a real Ubuntu reboot. Both boots and the same volume verified. |
| O17 | `a58ead40-c5b1-45c6-90dc-7620269ee175` | All 1,910 presentation responses agreed during Find Best. After closing the GUI, the scheduled refresh kept the same runtime and all 69 probes passed. |

All four discovery guests are retired. The remaining three powered down
after verifying 25 final installer outcomes and absence of VPN processes
and tunnels. Each role retains `retired.json` and the original observations.
Do not restart those deployments. Use fresh reservations and capacities.
Keep `runner-recheck/` and `adapter/` for payload, publication, admission
and request-origin controls. The coordinator owns source delivery, the
frozen sweep and registration. Source-gated Linux dispatch, the four
native matrix verifiers and their regressions belong to this same change.

The [inventory](linux-acceptance.md) tracks current discovery. Both frozen
passes remain open. A later source needs new build and visual evidence.
Keep the pre-freeze JDK and boot-order checks under `integration/`.
The first readiness checks must wait for the graphical seat after reboot,
even when sshd is already reachable. Preserve the full source trees,
installation pairs, timing records and suite classpaths for both routes.
The coordinator verified five completed discovery builds and retired
their temporary SDK and Gradle copies in `integration/closed-build-cleanup/`.

### Expanded Linux discovery

The first 64 discovery observations cover the engineering builds above.
Keep the checkout and package hashes for every later scenario change
separate. The private `integration/expanded/` directory contains the
initial source manifest, beforeimages, paired tests and isolated GUI runs.
See `gui/handoff.md` and `runtime/handoff.md` there for individual driver
changes. The new scheduled assertions and the controller fix are under
`scheduled-native/` and `scheduler/`. The verified `discovery5/` pair
includes the revised scheduler and 51 native inputs. Isolated displays use
a private loopback network and give no installed acceptance credit.

The discovery6 pair adds the GTK startup and preview fixes. Its target
DEB hash is `7abd1df45c884c5a1e8679e3c1e0f2cb11871b563c80541249598974aeeb3a5e`.
The isolated launcher ran C02–C11, C16, C17, D09, D12, O01 and the GUI
portions of C19 and C20. Keep the failed local DNS runs. Arch lacked
the Python DNS and HTTP/2 libraries installed by the Ubuntu seat script.
The retry with verified private copies passed. No host packages changed.
The subsequent SSH picker focus check and regression are the only
changes in the discovery7 build snapshot. Keep each source manifest
and package receipt with the corresponding raw recordings.

Installed rechecks of the expanded controls, timer and login order remain
due. The coordinator owns exact source verification, new reservations,
live transport, installer sequencing, shutdown and evidence registration.
Require both sources of proof for each controller transition and use the
original operation to reconcile any interrupted observation. The new
preparation and retirement helpers live in `future/`. Neither the public
installer nor the reservation service may reuse a retired deployment.

### Follow-up routing verification

Use the engineering packages in `discovery7/` through `discovery10/`
under the same private campaign. All are based on `adbeaea4b291` with
separate source manifests. The routing tests in `integration/expanded/`
cover load and save ordering, literal values, close, transfer, refresh and
large result attachment. The [failure ledger](parity-failure-regressions.md#linux-routing-documents-and-fast-edits)
links the original application failures and paired tests.

The discovery8 target DEB is
`3ad6dcc2ffb1c527d37c5b596e176e16856ced2a6866c7a55e2488ae7a052f05`.
The first routing changes ran 1,603 desktop tests with 136 classified skips
and no failures in `merged/try2/`. The separate missing-runtime group passed all three
tests. Keep the failed attach, early close and stale editor runs with their
images. The first discovery9 preparation rejected an unlisted revision of
the preview regression. The source matched the approved test digest.
The original preparation records remain in `discovery9/first-prepare/`.

The discovery9 target DEB is
`02f34d0d9b40a78f6f2423cdc46bf43131dd1a922595b0df862ef6d1761ddc7f`.
Its original D12 sequence passed. The check for a CLI edit arriving while the
editor was open exposed a further stale view. `routing-live/initial-27.json`
indexes the early routing work, including the expected negative controls.
The coordinator verified all 27 sessions after removing their disposable
scratch data. The two verified SDK and Gradle copies are also retired.

The discovery10 target DEB is
`abbb7f5ece9691273637247a69d909ea2351ce7ced5e9ed3df31a19030697cc8`.
The operator verified the six package archives, both snapshots and all
51 guest files. All 18 isolated launcher checks in
`routing-live/latest-18.json` passed. The GUI and CLI exports each matched
their 50,000 expected entries. The desktop suite in `merged/try3/` counted
1,488 passed and 136 classified skips. The additional missing-runtime group
passed all three tests. `routing-live/closed-ten/` records removal of the
verified launcher scratch data. The package inputs and evidence remain
available for independent review.

Keep the Ubuntu installation, active traffic and reboot checks separate.
A new managed candidate still requires fresh frozen direct and MCP passes,
all 59 Linux visual verdicts and matrix review.

### Second-launch discovery

The tray Exit readback, both mixed-version controls and the original
observer errors are retained under `integration/expanded/tray-exit/`
and `upgrade-pair/`. The current GUI attached to the earlier owner.
The reverse direction remains unsupported. See the
[launcher regressions](parity-failure-regressions.md#tray-exit-mixed-versions-and-repeated-linux-launches).

The discovery11 target DEB is
`767c864d20e70b6b404a8c2176c003652b8ac2c2235065421e4da3522a66fb44`.
The duplicate launcher reported the missing endpoint and conflicting
owner accurately, but still missed a show during tray startup.
`activation/try4/` recorded 1,493 passes and 136 classified skips plus
three separate missing-runtime passes. The engineering packages did
not enter the frozen matrix.

Discovery12 passed seven launcher checks in `activation12/verified.json`,
including a show before owner publication, hidden tray startup, a later
show and both refusals. The verified target DEB is
`3d8e332ed9a7a1c82db2d4726f23ca5f136b100e3ab4e4ab7517cecf728a8f50`.
Both source copies, 51 guest inputs and six packages matched. The
`readiness/try5/` suite recorded 1,497 passes, 136 classified skips
and three separate missing-runtime passes. The original failures,
source snapshots and private results remain available. The three
activation runs have separate scratch cleanup receipts under
`activation/closed/`, `activation11/closed/` and `activation12/closed/`.

The expanded installed checks, clean candidate, independent frozen
direct and MCP passes, exact Linux visual review and matrix records
remain due. No host VPN changes were made.

### Linux verification after the first combined CI run

The 219-path candidate `4b0d385e6d1c` passed all 27 managed checks.
The desktop suite recorded 1,497 passes and 136 classified skips.
Fast Checks and Linux packaging passed. The
[portability regressions](parity-failure-regressions.md#linux-checks-on-other-build-hosts)
explain the failed package checks on other hosts. Keep the failed
candidate separate from the successor's evidence.

The discovery13 package pair verified 6,336 source entries, 51 guest
inputs and six archives. Its local build copies were retired after
verification. No guest started with those packages. Hosted capture
`51166680465` passed all 59 automated comparisons. It grants no visual
credit on another commit. Use the successor for the 36 installed Ubuntu
rechecks, both complete frozen routes and the individual visual review.

### Ubuntu verification after development delivery

The managed gate advanced `origin/dev` to `2ba906929ec8` after 27 local
checks and five required workflows passed. All 59 Linux scenes received
individual passing verdicts on that commit. Its package build
`0fc9202c` was superseded before registration.

The 36 expanded Ubuntu procedures passed across six discovery14 guests.
The [screenshot](parity-failure-regressions.md#installed-ubuntu-screenshot-checks-2026-12-23)
and [SSH entry](parity-failure-regressions.md#installed-ubuntu-ssh-port-entry)
corrections affected only the tests. Three original failures remain
uncredited. Their media, streams and beforeimages are retained. All six
guests exited and released RAM. The refused launch on port 24511 never
started. See `.runtime/linux-kvm-KCglaO2s/integration/delivery/ubuntu-recheck/`.

The Ubuntu candidate `0af43eb44ad2` passed all 19 local checks and
59 individual visual reviews. It stayed off `origin/dev` after a [follow timeout
test](parity-failure-regressions.md#mcp-follow-deadline-during-the-linux-ci-gate-2026-12-23)
failed in Fast Checks. macOS also lacked runner capacity. The corrected
test and peer, this ledger and the regression record belong to the
Linux delivery gate. No application or native procedure changed.

### First frozen Linux run on 2026-12-23

Commit `47ae6c8dbe1d` reached `origin/dev` with 26 local checks, all five
required workflows and 59 individual Linux visual verdicts. Build
`5402b5d0-b3f9-4b40-a761-50cd6cb41f44` qualified for direct execution.
The [interrupted run](parity-failure-regressions.md#first-frozen-linux-run-2026-12-23)
finished every independent case. It cannot qualify a Linux requirement.

| Direct result | Count | Evidence |
| --- | ---: | --- |
| Passed | 58 | 48 Ubuntu, nine Fedora and one host suite. All 12 document procedures passed. |
| Failed | 1 | I13 rejected the installed Arch runtime path. |
| Unknown | 3 | O08 frontend close, C05 and C12 source checks. |
| Blocked | 4 | I15, I14, O07 and O13 depend on I13. |

The desktop suite passed 1,497 tests with 136 classified skips. S02
separately passed both installed terminal checks. No MCP case ran on
this build. Preserve the 62 completed phases and their original handles.
The last supplemental Ubuntu deployment completed the three reboot
cases O14, O16 and O15 in that order.

Private evidence lives in `.runtime/linux-kvm-iGzaA4Fb/` and under
`.runtime/linux-kvm-KCglaO2s/integration/delivery/` in the full commit
directory. See `late/coordinator/interrupted.json` for eight launcher
exits, eight released reservations and 29 disposable files removed
from the four fully passing roles. The four held roles retain their media.
Never reuse their identities or resubmit an unknown operation.

The successor combines two installed test corrections, read-only source
diagnostics, current tool hashes and their routine tests. Use separate
discovery packages to check the Ubuntu and Arch cases before freezing
another build. Require fresh direct and MCP passes of all 66 procedures,
59 visual verdicts, the four Linux rows and a limited document record.
Keep Android's heap-specific document check outside the Linux record.

### Second frozen Linux run on 2026-12-23

Commit `f7b9b5d93347` reached `origin/dev` after all 27 local checks,
five required workflows and 59 individual Linux visual verdicts. The
separate engineering build `e7e0c2fb-0927-4e8b-b94a-b250a0e8c4e4`
passed 12 rechecks. The direct build `ed4ab143-b6af-4d3f-9501-1719ecce327b`
then passed all four cases that failed or ended unknown on the first build.
Two different cases interrupted this pass.

| Direct result | Count | Evidence |
| --- | ---: | --- |
| Passed | 62 | 50 Ubuntu, nine Fedora, two Arch and one host suite. All 20 command and 12 document procedures passed. |
| Unknown | 2 | Ubuntu O04 remained visible. Arch I14 missed its first recovery read. |
| Blocked | 2 | O07 and O13 require the successful I14 installation and recovery proof. |

The 62 confirmed cases include 66 phases. A separate Ubuntu deployment
completed 26 independent cases after O04, including four actual reboots.
Both protected DEB jobs succeeded. No MCP case ran on this build.
The [regression record](parity-failure-regressions.md#second-frozen-linux-run-2026-12-23)
explains the two unknowns. Leave both claims intact and never replay them.

See `.runtime/linux-kvm-gspM6EpN/` and the full commit directory under
`.runtime/linux-kvm-KCglaO2s/integration/delivery/`. Its
`late21/coordinator/interrupted.json` and `archived-rows.json` bind the
original handles, receipts and deployment identities. All five guests
exited and released RAM reservations. The three successful deployments
retired 22 disposable files. The other two retain their original media.

Recheck the corrected drivers on a separate engineering build, then use
fresh packages and identities for both complete 66-case routes. Require
the exact candidate's 59 visual reviews and four Linux matrix rows.
Keep the shared document record limited to the 16 applicable clauses.

### Ubuntu native indicator on 2026-12-23

Source `26397fa79a65828864cd1ff9df3f7e70b63dc33e` passed all 19 local
checks, five required workflows and 59 Linux visual reviews. Its
engineering build `c7ec2638-1f34-42cf-9d88-c7acba670468` used DEB,
RPM and Arch test packages for 2.3.13 and 2.3.14. These observations
carry no frozen acceptance credit.

| Deployment | Result |
| --- | --- |
| Ubuntu `67dcb429` | I01 and O04 passed. O05 has no terminal receipt. Its original stage and media are held. |
| Arch `406964cc` | I13, I15, I14, O07 and both O13 reboot phases passed. |
| Supplemental Ubuntu `a09ca293` | Fresh I01 followed by O06, O03 and O08–O11 passed. |

See `.runtime/linux-kvm-7vi2d4x4/` and the full commit directory
under `.runtime/linux-kvm-KCglaO2s/integration/delivery/`.
`late22/coordinator/history.json` links the original and supplemental
handles. Keep the original O05 unknown and never repeat its request.
All three guests exited. The two successful deployments retired their
disposable media. The original Ubuntu guest released only its RAM
reservation after verified shutdown.

The [tray regression record](parity-failure-regressions.md#linux-appindicator-registration-2026-12-23)
describes the Linux observer repair and the six new desktop tests.
Use fresh engineering packages to recheck the tray, service, timed
refreshes and Arch install chain. Require a new visual review, both
complete 66-case routes and a separate Linux document record on the
new delivery. The prior candidates remain historical.

### Third frozen Linux run on 2026-12-23

Source `02d6213220e2148e7bef82d1790aea6b70c94941` passed all 19
managed checks, five required workflows and 59 Linux visual reviews.
Both engineering guests completed the 14 procedures including O05.
The separate frozen build `c6c705f1-dd1e-4489-8252-7121e21a4d6c`
used campaign `linux-kvm-ShieSLJv`. Its direct route recorded 64
passes, one failure and one unknown across 66 procedures. C15 is
disputed despite its recorded pass. No MCP result or matrix credit
carries forward.

| Guest | Preserved outcome |
| --- | --- |
| Ubuntu `27d7d411` | O15 failed after reboot. Guest-only VPN Off, owner exit, fixture exit and shutdown were verified. |
| Fedora `d5f4b6b1` | I06 unknown. The owner recorded cancellation. Preserve the original claim and media. |
| Fedora `66b36564` | A separate base setup allowed all six unstarted I07–I12 cases to finish. |
| Ubuntu `3f8912c6` | All 20 cases finished, including the disputed C15 GUI dismissal. |
| Arch `14cb5d21` | Installation, rollback, replacement, XEmbed and both O13 phases passed. |

The source directory under `.runtime/linux-kvm-KCglaO2s/integration/delivery/`
contains `late24/coordinator/history.json` with every direct handle.
The two original affected guests retain media. The three other guests
and the unused 24544 admission retired their disposable files. All RAM
reservations were released. Prior held deployments remain closed.
Never retry an unknown action or reuse a retired identity.

The [regression record](parity-failure-regressions.md#linux-update-completion-and-reboot-observation-2026-12-23)
covers the GUI deadline and both installed update and reboot drivers.
Qualify these changes together with their desktop, agent and release
hygiene checks. Recheck the affected Ubuntu and Fedora sequences on
new engineering packages, then freeze a separate build for both
66-case routes, all four Linux requirements, the limited document
record and a new 59-scene review of the delivered source.

### Linux engineering recheck on 2026-12-23

Source `86f2916fac97e8bec1a269e39a375c329a94ac3d` passed 27 managed
checks, five required workflows and 59 visual reviews. Engineering
build `7ce6e80e-dd10-47db-bbf6-ddab5edd1210` passed all 15 phases
of the 11 rechecks in `linux-kvm-kCl9pWma`. Ubuntu covered I01,
O12, O14, O16, C15, I04, I03 and O15. Fedora covered I05, I06 and
I12. Both reservations and the reviewed disposable media were
released. Earlier unknowns remain closed.

Review of the I03 screenshots revealed a blank version on the first
dialog frame. The [regression record](parity-failure-regressions.md#linux-update-dialog-before-the-first-reply-2026-12-23)
links this to the frontend projection. Recheck the updated desktop
on installed packages, then verify a fresh frozen build in all 66
direct and 66 MCP procedures. This engineering build has no formal
acceptance credit.

### Fourth frozen Linux run on 2026-12-24

Commit `0bbfd104feb5125c51726f91294272eb50a6a11f` passed 19 managed
checks, five required workflows, 59 Linux visual reviews and 11 engineering
procedures. The separate frozen run `linux-kvm-YRA9bg7L` verified 64
direct procedures across 69 phases. O17 and C19 remain unknown.
Each had its own replacement guest for the remaining independent cases.
Neither request was repeated. No MCP pass started on this build.

The private delivery record `late29/coordinator/interrupted.json` binds
all 66 direct claims. All guest processes exited and RAM reservations
were released. Four guests retired their disposable media. The original
Fedora and Ubuntu companion disks remain held along with the 12 older
deployments. The Fedora power request lost its reply. Its original
launcher and serial log independently establish shutdown.

The service audit found a gap in C15. The fixture tested the server
with Java but never invoked the installed update transport probe. Check
both client and server evidence before the first update check on each
new run. Keep the previous C15 result limited to its original assertions.

The [three regressions](parity-failure-regressions.md#fourth-frozen-linux-run-2026-12-24)
cover the Fedora close request, Ubuntu font coverage and the Git source
check. Recheck all three on the new source in a 14-case engineering run,
then verify a separate package build on all 66 direct and 66 MCP procedures.
Require all four Linux records, the limited document record and a fresh
59-scene review on that same commit.

### Linux engineering recheck on 2026-12-24

On `b62c6bc1364010d36e5b7af65781c17959364d68` all five required
workflows and 59 visual reviews passed. In `linux-kvm-8Mk9pfFg`,
13 of 14 engineering cases passed, including D12, C19 and O17.
The Ubuntu [C15 fixture check](parity-failure-regressions.md#ubuntu-c15-served-manifest-2026-12-24)
stopped before the installed probe. Preserve its unknown outcome,
original handles and disk. An independent Ubuntu installation allowed
I04, I03 and O15 to finish. All three guests shut down and released
their RAM. Only the two uninterrupted guests retired their media.

Repeat the 14 engineering cases on a fresh build. Verify the installed
probe against the exact DEB response. Keep engineering results separate
from the 66 direct and 66 MCP procedures on a new frozen build.

### Fifth frozen Linux run on 2026-12-24

On `5100f5782255219bedf6d32660e0c774ccb86012` all five workflows,
59 visual verdicts and 14 engineering procedures passed. C15 verified
the served DEB manifest and the installed probe. The separate frozen
build `11bcc8ab-13fd-4274-a0eb-11e6eeef66f1` completed 64 direct
procedures and 69 phases successfully. Two outcomes remain unknown.
S02 lacked final remote source verification. C19 lost the first picker
focus sample. See [failure evidence and regression coverage](parity-failure-regressions.md#ubuntu-c19-picker-focus-2026-12-24).

Two fresh Ubuntu deployments completed every remaining independent
case. The six direct guests shut down and released their RAM. Keep the
two interrupted guests' media, all original receipts and both unknowns.
The other four guests retired their media. No MCP pass started on this
build and no result transfers to the next build.

On the successor, include C04 and C09 in the 16 engineering checks to
exercise all four picker users. Then use a separate frozen package set
for 66 direct and 66 real MCP procedures. Check all four Linux records,
the 16 Linux document clauses and 59 visual verdicts on that commit.

### Linux engineering review on 2026-12-24

On `14b47596f11a87462f2577a34e82bbe46d25d708`, all five workflows and
59 Linux visual verdicts passed. Build `e6e722ac-89fa-43cd-873d-796a7c70fcfc`
passed the original 16 engineering procedures across 20 phases, including
all four picker users. Both guests retired. Review of the Ubuntu C04
frame exposed [a missing explanation for read-only locations](parity-failure-regressions.md#ubuntu-c04-subscription-location-deletion-2026-12-24).
The change covers desktop feedback, its regression and the installed
GUI check. No frozen pass started on this build.

Recheck all 16 procedures on fresh packages and review the C04 dialog.
On the same verified commit, review the 59 scenes and use a separate
frozen build for 66 direct and 66 real MCP procedures. Reconcile all
four Linux records and 16 applicable document clauses. Preserve the
earlier unknown outcomes and their evidence.

### Linux location feedback on 2026-12-24

On `07dc14d269907dfe916ac062b5a75643356a0fe1`, all five workflows and
59 Linux visual checks passed. Before packaging, two loopback desktops
exposed [four more C04 feedback errors](parity-failure-regressions.md#linux-c04-location-errors-2026-12-24).
The repair spans the shared duplicate decision, desktop controller,
localized feedback, regression tests and the installed C04 driver.
The private `late39/C04/coordinator` directory retains the originals,
paired failures and passing tests, isolated GUI run and Ubuntu OCR
comparisons. No guest or frozen run used this revision.

Review the 59 scenes and repeat the 16 engineering cases on the new
commit. Use separate frozen packages for both 66-case routes. Check
the 16 document clauses and all four Linux records. Keep the previous
unknown outcomes closed to replay.

## Previous Windows ledger

## Windows connected updater handoff on Arch (2026-12-19)

On `3aac60ff`, guest `2075cea6` qualified both 209-file installations.
Denial `a662218b` returned CANCELLED and preserved 2.3.10. The fresh
reconnect `24f0c287` passed proxy traffic before the update. One approved
install prompt closed. The original client returned exit 2,
OUTCOME_UNKNOWN and handoffReady=false. The host job exited 3 with
a retained owner. Its temporary credential view was revoked and the
original credential retained. Keep the job UNKNOWN and never replay it.
There is no post-update traffic verdict.

The independent observer found the original commit and a protected
RUNTIME_FAILED receipt in both samples. The coordinator now handles a
reproduced commit publication race. The native error remains unproven.
Use a fresh guest and package pair for connected updates.

## Windows updater discovery on Arch (2026-12-19)

On `29abdcd4`, guest `02c5cb23` passed the 209-file target and base
checks. Denial `39629991` returned CANCELLED and preserved the base.
Reconnect `7fb4724a` passed selection, traffic before installation and
installer consent. The returned owner ran in proxy-only mode. Comparing
the previous owner's location ID with its replacement's ID parked the
case before the second traffic check. The host job exited 3 and the
temporary credential view was revoked. Keep the original UNKNOWN and
its evidence. Use a fresh guest and verified package pair for reconnect
and explicit off. Neither case has a passing native verdict here.

On `9d3b6894`, guest `d6052613` passed denial and both wait-client
interruptions. Denial retained the 209-file base. Both interrupted waits
exited with code 29 and the original operations installed the 209-file
target. The server and tasks closed in each case.

Reconnect `3e5b899e` stopped at location selection before connection
or elevation. The original host job exited 3 with its owner parked.
Temporary credential access was revoked. The guest was retired after
archival. Preserve the UNKNOWN outcome and never replay the job.

## Windows updater discovery on Arch (2026-12-18)

Guest `b9546491` ran the same-source 2.3.10 and 2.3.11 packages on
`f31d51c2`. UAC denial, native MSI failure, participating copy lock and
cancellation before authorization passed. Each case retained the verified
209-file baseline and closed its original task. Copy lock reproduced the
early EXCLUSIVE_ADMISSION refusal with the live participating copy,
then completed next-owner recovery and cleanup. Cancellation preceded
approval at events 53 and 54 and finished CANCELLED. The disconnected
success case remains unknown. Keep its original evidence and never
restart that operation. These are discovery results only.

## Windows desktop suite discovery (2026-12-18)

All five required workflows passed on `a2e5ae6d`, now on dev.
Arch retirement of `9b6a8ecf` supersedes the earlier guest hold. Both
samples identified the abandoned copy-lock worker and its two CLI
descendants. The worker had a nonwaiting thread. Only the test's
loopback listeners remained on those processes. Neither sample showed
a tunnel, active installer or unrelated user work. After verified stop
and RAM release, `retire-9b/archive-next` verified 1,411 files and
51 journals before retiring the two disk names and their storage claim.
Keep the archive and unknown `d5d625ec` outcome. Never replay it.

Guest `94260194` remains excluded from further updater work. Independent
desktop job `5145418b` stopped during archive upload before task launch.
Job `e1f2dbcf` on `7ce8763e` returned 292 XML files with 1,476 passes,
84 skips and one failure during token SID conversion. The work root and
six archives were removed. Keep both original jobs and the guest profile
inventory in the private discovery records.

The shared Windows SID reader now converts the ID while retaining its
token information buffer. Repeat the full native suite directly, then
through MCP on the same source. The consent and copy-lock runs still
need a fresh updater fixture.

## Windows consent review before copy lock (2026-12-18)

All five workflows passed on `b055cfc3`. The authorized retirement of
`6cbce811` verified 1,190 archived files and 43 journal copies before
releasing its disk claim. Keep `retire-6c/archive` and the original
unknown copy-lock outcome.

On Arch guest `94260194`, login, display wake, ordinary-user and Python
setup passed. Both MSI audits matched all 209 files. Denial operation
`3368131d` retained a dim desktop without a dialog. No input was sent.
Windows exited successfully and removed the task, but collection remains
`terminal_collection_unverified` without a denial acknowledgement.
Preserve the original operation. Do not reset or replay it.

Six of fourteen updater discovery cases have passed. Verify the
[review timing fix](parity-failure-regressions.md#windows-consent-review-before-the-dialog-appears-2026-12-18)
on a fresh guest before repeating copy lock with the listener correction.

## Windows copy lock after collector repair (2026-12-17)

All five workflows passed on `ba9e7dab`. After the approved retirement
of `a5ed84f6`, the new Arch guest `6cbce811` passed installation,
denial and the 209-file reset. The original retirement archive preserves
the unresolved outcome. The new copy-lock operation `9f730cb1` passed
authorization, including all 2,692 file checks. The expected inventory
failure, unchanged baseline and new controller's status were verified.
Listener verification then refused the native table. The owner parked
with exit 3. The temporary credential view was removed after host exit.

The subsequent retirement preserved the original evidence. Do not replay the operation.
Six of fourteen updater discovery cases have passed across fixtures.
The [listener regression](parity-failure-regressions.md#windows-updater-listener-capacity-2026-12-17)
still needs fresh native proof on an admitted fixture, including cleanup.

## Windows copy lock and cancellation readback (2026-12-17)

All five workflows passed on `757b2ea4`. On Arch guest `9b6a8ecf` both
MSI roles passed 209-file readback. Direct denial `33f1f8a2` and
cancellation `b2cc3c8e` passed. The latter observed stable consent,
one decision, both actor lifetimes and matching protected and public
`CANCELLED` results. All 209 baseline files matched and cleanup passed.
Retain `consent-successor/update-other/runs/install-cancelled/verify.json`.

A new baseline reset passed before participating copy lock `d5d625ec`.
The authorization collector timed out with host exit 3. Its historical
SYSTEM notice records `ProcessAbsent`. Preserve the guest and original
unknown operation. Do not replay, reset or repeat the diagnostic.
See the [collector regression](parity-failure-regressions.md#windows-collector-pin-traversal-2026-12-17).
Six of fourteen updater discovery cases have passed across fixtures.
Recheck capacity before provisioning a fresh guest. Final acceptance remains open.

## Windows cancellation prompt and Arch capacity (2026-12-17)

All five workflows passed on `ce63d30f`. Both MSI roles on `47aa4c9c`
passed the 209-file readback. Direct denial `c0e59d07` passed with
a matching decision, both collectors and the original baseline intact.
A new baseline reset passed before cancellation `8d57fcb7`. The owner
parked and host exit 3 remains unknown. Preserve this VM, host task and
original evidence. Do not replay, reset or issue another decision.
The temporary credential view was removed after the original host exit
and source closure. See the [timing regression](parity-failure-regressions.md#windows-consent-before-cancellation-2026-12-17).

Two archived inventories matched the original running identity of
`71bdb32b`. A changed host boot, fresh privileged census and exact
reservation match allowed release of only its 8 GiB RAM claim. Keep
its detached storage claim and original unknown outcome. A separate
pre-creation proof and fresh census established that `78b42c12` had
no writer, instance or disk. Only its unused storage plan was retired.
No file was deleted. The original start stays fenced. The records are
under `start-audit/closure-71b` and `start-audit/storage-owner-78b`.
All five running reservations matched the observed 24 GiB. Check live
capacity again before any new deployment. Discovery and final Windows
acceptance remain open.

## Windows updater qualification on Arch (2026-12-17)

All five required workflows passed for the cancellation fix at `ad25d71a`.
The earlier start of `78b42c12` remains unknown and must never be replayed.
The original pre-creation refusal and a fresh host census established
absence. The reservation owner released only its 8 GiB of RAM. Keep the
storage claim and all other reservations. The private proof is under
`start-audit/ram-closure/authorized-once`.

Fresh guest `47aa4c9c` passed wake, ordinary login, desktop registration
and both setup checks. Hosted run `50043960821` produced a test pair
from `ad25d71a`. Both MSI inventories matched all 209 paths and hashes
in their images. The frozen set includes the 2.3.9 baseline, 2.3.10
target, fixture receipt, fault MSI and fault receipt. See
[paired reset coverage](parity-failure-regressions.md#testing-the-fixed-updater-on-the-older-side-of-a-pair-2026-12-17).
Installation, reset, fresh update discovery, direct and MCP acceptance
and reboot qualification remain open. Preserve the parked operations.

## Windows installer cancellation on Arch (2026-12-17)

All five required workflows passed for the observer fix `60aff236`.
From a clean controller on that SHA, deployment `c6e0cfa0` completed
the independent 2.3.10 install and 2.3.9 reset with 209 exact paths and
hashes each. Direct discovery `b20555c6` passed UAC denial with a verified
input acknowledgement, prompt closure, CANCELLED, no install and both
collector observations. The historical unknown denials remain unknown.

The next reset passed. The separate `install-cancelled` attempt
`8b6cd6a4` timed out and parked the owner. Preserve this guest, task
and source records. No replay or reset. See the
[cancellation regressions](parity-failure-regressions.md#windows-cancellation-during-installer-authorization-2026-12-17).
The temporary administrator view was removed after the original host
exit and closed decision. Original credential custody is unchanged.

Stopped `c206c1ec` has a verified 710-file archive under
`requalify/cancellation-failure/fresh-plan/cold-archive/evidence`.
The storage owner retired the original disk claim after a fresh census.
The other claims are unchanged. All four live guests have unresolved
operations. Current admission for a new 4 GiB guest requires 68 GiB
against 60.23 GiB physical. Keep the original reservations and use
independent capacity proof before a fresh deployment. Discovery,
final direct and MCP acceptance and reboot qualification remain open.

## Arch update discovery follow-up (2026-12-17)

The original `a845522e` denial remains unknown. The VM stopped with positive
absence and its RAM was released. The complete 1,619-file archive was
verified before retiring the disk reservation. The separate `385533a9` start
was refused before VM submission. Its unused disk claim was retired under
both ledger locks after confirming no RAM reservation or writer existed.

On `c206c1ec` both installed trees matched 209 paths and hashes. The new
denial `c23e3550` matched all four identity regions. The review included the caret
column in the empty-field rectangle. The decision refused 18 dark pixels
in that column and issued no key. The guest's zero exit could also mean
timeout. Collection returned `terminal_collection_unverified`. Keep the
original unknown and do not replay it. All five host jobs and 47 guest
commands ended. The VM stopped with positive absence and RAM was released.
The private `accept-c206c1ec/refusal/field.py` comparison reproduced the
refusal with the original rectangle. Excluding the initial caret column
passed both retained frames and refused twelve single dark pixel controls.
Review each new frame independently, cover the first typed character and
keep the zero dark pixel limit. This is an operator selection error.

On `c6e0cfa0`, secure setup, wake, login, ordinary qualification and Python
installation passed. Operation `5edd6321` closed with a failed MSI transfer
before installation. See the listener observation entry in
`parity-failure-regressions.md`. Preserve its files and use a new operation
for requalification. The private evidence directories are siblings under
`mount-accounting`. The earlier `78b42c12` pending and `71bdb32b` running
reservations still block reboot qualification. Preserve both authorities.
No new acceptance or release is claimed.

## Windows update discovery on Arch (2026-12-17)

All five workflows passed on `4045e49cb164` and the managed gate advanced
`origin/dev`. The prepush snapshot taken on `480e9566` with eight changed
paths matched the delivered tree, modes and gitlink. All 27 checks passed
(5,197 agent tests including 42 skips, 2,476 Gradle tests including 136
skips). The published retirement owner closed only the unused `7aa7077d`
reservation. The other claims were unchanged.

Deployment `a845522e` booted on Arch. Registration covers ordinary locked
login and wake. Setup qualification and Python passed. The 2.3.10 target
from hosted run `49915040683` and the original 2.3.9 baseline from
`e48131e3` matched all 209 installed paths and digests each. The following
direct discovery rows passed, each with a verified baseline reset.

| Windows update case | Correlation | Verified result |
| --- | --- | --- |
| protected-storage-rejected | `1ffa5fc4-253c-4492-86c7-84c8019abb2d` | Three admission probes, no approval, system unchanged, counterfeit root removed, empty helper census and terminal-actors collection complete. This reruns the original collector timeout. |
| public-ready | `5f025c1d-f2ea-4604-9993-164734ebe91f` | Exact target ready, server and ordinary owner closed. |
| download-cancelled | `b30e44fa-0557-46cf-bdb8-cab218a04e75` | Partial transfer cancelled, same operation returned to available. |
| checksum-rejected | `14762a4e-0e76-4e87-a58c-5f1df23af734` | Full corrupted transfer rejected, configuration unchanged. |

**Preserve this guest.** The next reset passed, but the first settled
foreground was on a sleeping display. A supported wake and a distinct
desktop observation confirmed the lit ordinary desktop. A local preparation
script stopped before dispatch on a missing function binding. The remainder
verified the already registered input and completed preparation for that
same correlation. Only one denial start was submitted.

The `uac-denied` operation `105c528c-8e7c-474b-9769-c9dc0b9823cb`
retained a genuine unanswered installer prompt. The reviewed focus crop
touched an edge. Stock `CropOnEdge` refused it before profile creation or
decision submission. The guest returned zero and deleted the scheduled
task. A timeout produces the same cancellation as denial. Without the
matching decision acknowledgement, collection correctly returned
`terminal_collection_unverified`. Keep this operation unsettled. Never
answer the expired prompt, replay the attempt, reset over it or count its
raw receipt as a pass. Use a separately admitted fixture and validate all
reviewed regions offline against the new frame before the one-shot answer.

Private evidence under `mount-accounting/fresh-2310` includes
`setup-next/storage/row/verified.json`, the three
`update-continuation/runs/*/case/verified.json` audits, the retained
`update-denial/awake/custody` archives and `discovery-map.json`.
The read-only eligibility check at the discovery SHA returned 59 direct
rows. Final freeze, direct evidence, MCP twins and admission dry runs
remain open. The 16 Windows document clauses still require eight native
procedures for limited shared coverage.

Hosted visual run `49910802197` authenticated 57 scenes. Review found nine
exact matches and 48 expected changes. Of these, 46 exceeded automated
thresholds. The private review is in `visual-prebaseline-4045e49cb164`.
No baseline was changed. A trusted UAC capture and all final visual
verdicts remain open, along with the other update cases, reboot
qualification and pairs, and the native desktop test suite.

## Arch fixture capacity and CI (2026-12-17)

All four packages passed on `480e9566`. Fast Checks failed the hosted
duration limit. The refreshed table projects 14.61 minutes per group
including the new retirement tests. See the [failure index](parity-failure-regressions.md#arch-pressure-refusal-and-hosted-timing-2026-12-17).

The next Arch guest `7aa7077d` was refused before submission. Keep the
original attempt closed to replay. Verify retirement and available capacity
before admitting a different deployment on an idle host. Neither retirement
nor the timing refresh supplies Windows acceptance evidence.

## Arch Windows discovery (2026-12-16)

On deployment `a5ed84f6`, the published `e48131e3` controller verified
restart denial and approval, resource retention, occupied staging and
exact child stop on the 2.3.9 discovery package from `5f577957`.
The resources run `829069b9` passed both eight-sample traffic checks,
the reserved window, terminal audit and OFF. In `d1774abd` the same sibling
served eight samples after OFF. Both closed without leftover brokers or
routes. The direct results establish discovery coverage only.

Hosted update run `49875273256` supplied the current target. Both the
2.3.9 target and the original 2.3.8 baseline passed all 209 installed
path and digest checks. The first update case ended UNKNOWN. See the
[collector shutdown regression](parity-failure-regressions.md#windows-protected-storage-collector-shutdown-2026-12-16).
Leave this guest untouched. On a fresh guest verify protected storage
before installer grants, then continue the update, reboot, desktop test,
visual and final direct and MCP evidence work.

## Concurrent guest job publication (2026-12-14)

Fast Checks on `da30b1d4` exposed a losing reader before the winner
removed its temporary hard link. The [failure index](parity-failure-regressions.md#concurrent-guest-admission-index-publication)
records the reproducer and refusal controls. The bounded wait only observes
the competing admission inode. No existing job or receipt is rewritten.

## Windows fixture preparation and storage isolation (2026-12-14)

Discovery exposed three operator failures. The [failure index](parity-failure-regressions.md#private-windows-fixture-preparation-and-storage)
records their causal tests and evidence limits. The first clone completed secure
setup through its distinct continuation. The original unknown result remains
unchanged. A second fixture attempt stopped at host memory admission before
guest submission. Keep both the original storage claims and attempt journals.

After the session service stopped, the old storage pool returned I/O errors.
Its writers, mounts and evidence remain quarantined. A separate pool passed
the original-owner checks in a dedicated system service. The genuine 2.3.7
baseline and 2.3.8 test candidate also passed local artifact verification from
their original sources. Setup and storage checks confer no product acceptance.
The Windows native sweep, visual review, managed checks and delivery remain open.

## Hosted Windows TUN launcher (2026-12-14)

Run `49243647118` on `a08eb619` passed Linux and Android traffic. Windows
installed and relaunched the MSI, removed it and then ran the TUN probe from
the build tree. Broker readiness failed with `UNAVAILABLE`. Full Windows
traffic now runs from the installed launcher after both smoke runs and before
MSI cleanup, only on the disposable hosted runner. The original log and
beforeimages remain under the private `native-resume-20261214/` directories
`hosted-native-windows-tun-063fff20/` and `ci-resume-da30-1227/`.
The exact failed native admission predicate remains unknown. In hosted run
`49255770703` on `c4f46bad`, Windows passed the installed TUN probe and Android
passed full VPN. Linux image job `151544724688` stopped in release hygiene
because the platform prerequisite test still required the removed build-tree
step. The updated test checks MSI packaging before the installed-app probe.
The Linux traffic rerun and full Windows acceptance remain open.

## Original clone context in secure recovery (2026-12-14)

The first native resolution from `5bf94c2f` refused locally before dispatch:
the original cloned VM carried an `image` context, but the recovery producer
accepted only the older blank-context shape. The original resolution identity
and refusal remain in `secure-resource-recovery-71bdb32b/clone-context-refusal/`.
No remote resolution or credential operation was submitted by that call.

Recovery now validates and preserves the original optional image or restricted
network context, retaining their mutual exclusion. The same two producer
oracles fail on the preserved source, then execute the fixed generated callers
up to the controlled native-entry boundary with the exact original context.
Invalid image, network and extra-context inputs still refuse. The original
native continuation remains open until its own result is collected.

## Secure recovery after host resource refusal (2026-12-14)

Fresh fixture `71bdb32b` booted and passed setup qualification. Its first secure
operation `5b773755` stopped in the resource phase before the principal change,
guest qualification or credential work. The original source and closed native
reply are preserved under `native-resume-20261214/secure-resource-recovery-71bdb32b/`.
Later read-only resource observations passed; the original resource cause is
unconfirmed. Neither that observation nor the new recovery path erases the
original failure or authorizes replay of its secure call.

The secure recovery workflow now recognizes this exact authenticated pre-effect
refusal. Its separate resolution requires the original running actors and no
remote secure or qualification effect records, then fences one new continuation.
The two causal oracles fail on the preserved recovery source and pass on the
fix; adjacent secure, lifecycle and bounded-exit checks pass 25 tests. The
original native secure scenario still requires its resolved continuation and
closed credential result before this fixture is secured.

## Historical deployment pin after wait extraction (2026-12-14)

Exact-SHA Fast Checks for `ce472d5942ad` found one stale historical producer
assertion in `test_windows_vm_deploy_release`; all four package workflows passed.
The shared wait extraction adds one embedded helper to the remote producer, so
the test now authenticates that complete reviewed producer and reverses only
that addition before checking the unchanged historical hash. Other producer
bytes and the reservation, resource and enrollment pins remain protected.

The original assertion reproduced RED locally; the complete release module
passes 18 tests, including refusals for unrelated changes and a changed helper.
Original CI logs and both local outcomes are retained under the private
`native-resume-20261214/nbd-release-pin-regression/` and
`hosted-native-linux-failure-9027/nbd-ci-ce472d5942ad/` directories. This test-only
correction does not establish new native acceptance.

## Native storage probe process exit (2026-12-14)

The first private NBD probe completed its file/socket and QCOW2 checks, unmounted,
and disconnected its device, then refused an immediately still-present client
process. Its auxiliary closure then encountered `EACCES` reading a terminal
zombie's descriptor directory. Both failures and complete beforeimages remain
under `native-resume-20261214/pi-nbd-storage-plan-9027/`.

The existing original-process identity check and bounded wait are now shared
with the emitted VM stop program. `test_nbd_probe_process_exit` reproduces both
failures on the preserved statements using real delayed-exit and nondumpable
zombie children. All five new controls and 54 adjacent VM controls pass, without
sending a signal from the wait helper. Live mismatches and deadlines still
refuse.

Fresh probe `7d799ca4` passed the same 64 MiB storage scenario with file locks,
Unix peer credentials, QCOW2 write/flush/read, exact full-file readback and closed
original actors. The old failed probe receipt remains UNKNOWN; separately
recorded original-only auxiliary closure settled its processes. These receipts
do not establish a VM deployment, storage-pool admission or Windows acceptance.


## Active-TUN cancelled seed closure (2026-12-14)

The same discovery `28f2ae09` exposed a separate closing gap after the unanswered
seed ended with a known final `CANCELLED`: the active-TUN case required a ready
TUN before returning its lease. The outer driver consequently lost the settled
lease and parked instead of closing the known failed case. The fix returns
only that exact cancelled outcome with no native-ready record or requested
collector. The existing driver then stops its proxy, performs its scoped
census and exact route check, quits, waits for original child EOF, and retires
only the unused hold. Its terminal result remains failure (1), never an
active-TUN pass. Unknown outcomes and collector holds keep their existing rules.

`test_windows_active_tun_seed_cancel` executes both the actual stage flow and
outer lifecycle. The same two tests fail on the preserved `9027eedc` source;
ten focused controls and 153 compatibility checks pass with the fix. Native
originals, source beforeimages and proof logs are retained privately under
`native-resume-20261214/active-tun-seed-cancel-cleanup-9027/`. This does not
unpark, replay or clean the original ca25 actors: their unknown receipt and
retained state remain intact. A new native cancelled-seed cleanup proof and a
successful complete active-TUN row, followed by the required MCP coverage and
final sweep, remain open.

## Active-TUN UAC phase identities (2026-12-14)

Discovery `28f2ae09-6293-4197-a5e1-a309ab7c8846` reached its seed prompt, but
reviewing child `e50b02b7-59a4-5f6e-aec4-d078aecd88c1` failed locally with
`windows_uac_action` before sending a review packet or credential. Admission
kept the child's review/decision IDs but replaced its correlation with the
parent needed by the native context. The renderer then checked those child IDs
against the parent. The fix retains both identities, revalidates the complete
phase binding and parent-plan digest, and keeps the native context/event tied
to the parent. Ordinary packets and both phase decision packets remain
byte-identical; the observed defect was in review, not the existing decision
path.

`test_windows_active_tun_uac_identity` reproduces both phase review failures on
the preserved source and passes all six checks with the fix, including forged
phase/parent refusals. All 269 focused compatibility checks pass. Original
evidence is under the private `native-resume-20261214/uac-active-tun-identity-9027/`
directory. The unanswered seed later ended `CANCELLED`, and its original worker
parked with retained children. It remains UNKNOWN: no cleanup, replay or native
acceptance is inferred from the local regression. Native reruns, MCP route
coverage and the complete final sweep remain required.

## Native Windows test transport (2026-12-14)

The recovered changes through `baedcf00` (2.3.8) are on `origin/dev` with all
five required exact-SHA workflows green. The full ordinary-user Windows desktop
run `5ba29c42-c5f5-4145-96e0-1ff6c5737dff` nevertheless completed with nine
failures among 1,544 tests and 84 skips: five inline PowerShell launch sites in
four test classes returned exit zero without their required output markers.
Original XML, source beforeimages and cleanup evidence remain in the private
`native-resume-20261214/native-desktop-failures-baed/` directory.

Fresh diagnostics on the same owned ca25 fixture retained the original JDK,
ordinary SID, PowerShell image and script bytes. The original receipt script
failed silently through both inline and encoded invocation, with either line
ending, but passed through a script file. A plain multiline command passed;
a single-line GZIP command remained silent. This establishes a working file
transport without identifying the internal Windows cause. The new test-only
helper changes those five launch sites while preserving their scripts,
timeouts and assertions. Five portable transport/cleanup tests pass. Both the
fixed DIRECT desktop run and its real MCP twin on `9027eedc` passed 1,549 tests
with zero failures/errors and 84 skips, with their original sources and cleanup
audited. These results do not cover later source changes or the final sweep.

The independent diagnostic audit is in
`discriminator-review/stage3-collected-audit.json` under that private directory.
The 59 product rows, remaining setup/document checks, complete 58-scene visual
gate, fresh restricted-template proof, final full managed pre-push and final
exact-SHA development gate remain open. Diagnostic completion is not product
acceptance. The host and gateway VPNs and the four original VM disks remain
outside the owned fixture work.

## Historical gate test isolation (2026-12-14)

The broader `3bfcec74` run exposed a second test-isolation gap: the preserved
gate loaded by the static-import regression has its own footprint reader, so
mocking only the current gate still let the retained CI cache change its
expected result. The test now supplies the same empty fixture table to both
gate instances and clears the image-closure cache when switching inputs.
Production dependency tracking is unchanged. The actual retained cache
reproduces both original failures; a whole-beforeimage regression and the
complete ten-test module pass with the corrected fixture. Original evidence
remains under the private `red-gate-3bf-repeat/` directory.

## Original continuation reply and phase evidence (2026-12-14)

The corrected observer passed against original login `1253dc16`: its native
read-only barrier verified the original owner and phase records without a VM
request. A single credential-only continuation subsequently returned UNKNOWN.
Read-only status exposed a separate decoder defect: the canonical generated
program adds `errorClass: ValueError` to a blocked reply, while the continuation
decoder accepted only the four-field envelope. The decoder now accepts exactly
that optional diagnostic class and projects it away. Captured native bytes
reproduce the before failure and corrected result; unknown fields, classes,
reasons, identities and replay claims still refuse. Generated credential and
status programs remain byte-identical.

The returned transport stage and fresh original barriers also proved that this
continuation's credential phase was never admitted. Its earlier display
dismissal remains an actual effect. Neither the diagnostic reply nor the phase
absence proof authorizes replay. The retained local continuation claim still
needs supported history resolution before another normal login can proceed;
it must not be deleted or altered. Original replies, producer beforeimages and
phase evidence remain in `continuation-reply-failure-1253/` and
`mcp-login-screen-failure-1253/` under the private native-resume directory.

## Owned Windows login recovery (2026-12-14)

The fresh ordinary fixture passed setup, Python installation, display wake and
direct protected login. Its later MCP login correctly refused an unrecognized
password-field raster before typing: only the two bottom focus-border rows had
changed color. Six original field frames support a newly reviewed profile with
the same exact crop rectangles. The original profile and all three refused
owners remain intact. Routine tests reproduce the original profile failure and
the updated profile success, and still reject altered account, password,
focus-border and unreviewed-color pixels. This is a profile-data correction,
not permission to tolerate mismatched pixels.

The supported original-owner continuation then exposed a separate generator
defect. Its read-only observer used `pathlib` imported only inside an uncalled
function, so the native process raised `NameError` before any VM request.
The observer now imports it in its own scope and includes the existing
`recovered_role` helper used by its copied reader. Real inert process, descriptor
and Unix-socket tests run the complete generated observer: preserved-source RED,
current barrier GREEN, with credential, live-owner and foreign-source refusals.
Original native replies, full producer beforeimages and profile pixels remain
under `.runtime/recovery-20261213/native-resume-20261214/` in
`mcp-login-screen-failure-1253/` and `login-observer-import-failure/`.

The 410-module pass on `998e8f7a` completed 4,996 tests with one known test-harness
failure, no errors and 42 skips; its worker and descendants closed. That failure
is repaired by `6431c03d`, whose exact-SHA CI is tracked separately. The new
observer still requires native original-operation verification and fresh
source-bound readiness qualification. Product, visual, documentation, full
desktop-test and final managed pre-push acceptance remain open.

## Native continuation after ca3357edf19e (2026-12-14)

The recovered changes and subsequent fixes reached `origin/dev` at
`ca3357edf19e3cb3fcf4cd7c2bf5980ce91e4b44` through the managed gate. All five
required workflows passed for that exact SHA. Its complete managed pre-push
passed 27/27 checks; the final affected run passed 11,804 tests with 232 skips.
These engineering results do not close Windows product acceptance.

The newly owned template `faad58ac-834d-44ae-b830-0f194ab7b7e1` passed setup
qualification, restarted into the built-in Administrator's interactive session,
and completed guest-initiated generalization and shutdown. Original operation
`ba79d0bc-4afd-46e4-8166-cb6c475fa94a` first returned UNKNOWN/OSError; its
retained acknowledgement was subsequently collected through status only.
Both original VM actors are positively absent. The original failure, source
beforeimages and wire records remain under
`.runtime/recovery-20261213/generalize-deadline-ba79d0bc/` and the owned VM root.

The actual collector and guest RPC reproduce a deadline defect: polling backoff
crosses the collection deadline, and the next RPC raises before it connects.
The native wire timing is consistent with this mechanism; its sanitized original
exception does not retain a traceback proving the precise throw site. The fix
checks the deadline before polling and returns pending with the original
acknowledgement. A causal regression requires authentic-before RED, current
pending/status-only GREEN, one execution submission and closed socket resources.
A separate control preserves in-flight transport timeout propagation.

Stopped-disk inspection first refused `instance_disk_logs_nbd`: the running
kernel's `7.3.4-arch1-2` modules were missing after a package upgrade. The exact
signed Arch package restored only those modules and their generated indexes;
the installed newer kernel, boot files and package database stayed unchanged.
The subsequent read-only disk inspection passed the template evidence gate and
closed its NBD device and mount. Image `1ef9ce9b-762b-4935-b7ec-03e4aaae91b7`
was captured with manifest SHA-256
`4b1c1d196677a43938d6a7f2c86dd40ac8a17dd222986a3ddd194d9d9e155d6c`.

Normal status then exposed a second defect: it recognized stopped actors only
after a host-stop intent, so a genuinely generalized fixture could not release
its own memory reservation. The original refusal and actor/generalization
records are preserved under `.runtime/recovery-20261213/generalized-status-faads/`.
The read-only correction verifies the original generalization, successful guest
terminal, both original actor identities and fresh absence before reporting
stopped. It neither creates a stop intent nor changes reservation-release rules.
The unchanged release consumer and real owned-process regressions cover this
path; native fixed-source status and reservation release remain required.

Closed validation trees were byte-verified into the private archive
`/var/tmp/vpn-control-recovery-archive-b42c7c80-4d15-47f5-b112-ca4c1bc6bd5a/`
before their originals were removed to recover space. Its manifest, restore
instructions and cleanup journal retain all evidence. Current locators are in
`.runtime/recovery-20261213/CURRENT-RECOVERY.json`. All four historical disks and
the unknown historical update operation remain untouched. Windows product,
document, native desktop-test and final UAC visual gates remain open. An audit
also identified missing native coverage for Find Best with an already-active
TUN: the existing 58 product rows begin their Find Best flows in proxy mode.
That additional case, a fresh fixed-source template generalization, and complete
managed pre-push on final contents are explicit remaining obligations. No release
is authorized.

## Active TUN Find Best case (2026-12-14)

The new `windows-scoped-tun.find-best-active-tun` row closes a coverage gap;
it does not relabel the earlier proxy-start Find Best rows. The inventory now
contains 59 product rows, three setup rows and one component qualification row.
Native DIRECT and real MCP executions of the added row remain required.

The case compares two supported SOCKS candidates through owned host-loopback
listeners reached over the clone's existing user network. A fixed CUSTOM seed
contains a real TUN and a narrow host `/32` route, so the private-LAN exclusion
in generated VPN configs cannot make the witness trivially direct. The ordinary
worker must receive the seed sink token from B's endpoint; the product's direct
probe must independently reach B. The off/on winner, actual interface/routes,
two original elevated generations, seed retirement after replacement acceptance,
final explicit OFF, exact route restoration and all owned listener closure are
required. Failure of the native mapping or witness is a failure, not permission
to substitute localhost or change VM/host networking.

Two explicit phase identities keep the seed and replacement UAC decisions
separate. A seed input still unresolved cannot authorize the second phase. The
seed collector publishes retirement, never an OFF claim; the final collector
retains the original OFF and caller-hold guards. Closed failed runs preserve
and collect their host ledger and only the UAC phases actually reached; UNKNOWN
input or actor outcomes remain unsettled.

The work is developed in an independent 998-based checkout. Readiness and VM
instance producer hashes stay at their 998 values; case/collector/ordinary-driver
pins are refreshed together. Existing create-only UAC profiles can remain valid
only while their deployment, account, geometry and exact crop/route hashes still
match. No profile overwrite or clone/source equivalence is inferred.

The new loopback fixture's first private prototype left its wrapped server TLS
socket open. Its exact uncommitted beforeimage is retained; the same real-socket
closure oracle produces RED there and GREEN after explicit close. This is new
fixture-development evidence, not recovered historical or Windows native proof.

## Current Arch recovery checkpoint (2026-12-13)

The transferred checkout is `dev` at `06a4c14060b199ec5d52509f395b4ae62ef16c9e`.
At recovery, the live `origin/dev` was its parent `7e54eb45a4e8`; the 64
modified tracked files and 98 untracked files were preserved. Continue this
checkout. The older checkout and transfer archives are evidence, not an overlay
or an instruction to restore again.

The surviving Arch validation root is
`/home/kardinal/.vpn-control-linux-validation-cef44de5-c71e-44bc-b928-2215e73eb692`.
Its `cache/managed-prepush-015905f3-4b14-447c-941a-870465d4f51a/` contains the
original terminal, result, failure ledger and all command streams. The ledger
SHA-256 is `f342e145b18f350fa596c1607477abf632b943d2e69eac376421f059b65e4d5c`;
the retained worktree's `.rag_index/managed_check_failures.json` is byte-identical.
All 27 receipt hashes and all 54 stream size/hash pairs match the retained
result. The source fingerprint is
`ab8cbf3a84831ac669c4e40c29ed1e2501dea552287db4a577db02f4e2b9dfb1`.

This run completed 27 of 27 commands: 22 passed and ordinals 1, 6, 7, 9 and 11
failed. Gradle passed. Both the worker and its outer owner closed with exit 1,
both EOFs and closed stdin. It supersedes the older `b4b6b084` and two-module
failed-first summaries below; it is not a passing pre-push receipt. The genuine
failed-first selection is release hygiene and eight modules:
`test_android_reset_explicit_target`, `test_tool_action_policy`,
`test_windows_vm_lifecycle`, `test_native_engineering_mcp_route`,
`test_windows_fresh_readonly_harness`, `test_pure_gates_before_readiness`,
`test_lease_provider_policy` and `test_windows_vm_deploy_release`.

The six reviewed patches and the separate release-test dependency entry are
integrated. Before editing, the original seven affected modules reproduced 27
failures and 17 errors in 77 tests. The corrected ten-module run passed 191 tests
without failures, errors or skips, including all eight recorded failing modules,
the collector and affected-test selector. Exact beforeimages, patch copies,
results and hashes are in `.runtime/recovery-20261213/patches/`.

The independent public epoch-start defect is repaired with an exact singleton
exemption in the historical setup policy. The actual public route reproduced
the historical refusal with zero downstream calls before the fix. Nine new
regression cases passed, and the combined policy/recovery suite passed 25 tests
without skips. Evidence is in `.runtime/recovery-20261213/epoch/`. The new test
and its authenticated beforeimage are enrolled in ordinary affected selection;
computed native source closures still match. This grants no native acceptance.
The forensic collector's `target`/`targetBoot` mismatch separately has an actual
RED/GREEN pair. Its reconciliation cannot change the original validation exit 1
or authorize replay.

Read-only host inventory found all four intended disks, UEFI variables, TPM
directories and original intents: ordinary `vc-vp-f9895386`, update
`vc-rw-580311c7`, reboot `vc-rw-41fda4d9` and UAC `vc-vu-3edca302`, under
`/home/kardinal/`. Their intents name host boot `9d86a1fc`; the current host
boot differs. No QEMU or swtpm process was observed; a running host sing-box was
left untouched. This establishes neither a clean shutdown nor permission to
restart. The expected coordinator deployment/credential journals were not
found in either the preserved older checkout or the validation worktree, and
the `CURRENT-HANDOFF-v105.private.json` locator remains unavailable. Continue
read-only provenance recovery before admitting any fixture; disk existence and
process absence cannot replace the required original records.

Next: preserve the authenticated ledger and unfixed sources, finish the reviewed
repairs, refresh source/tool/namespace/timer qualification, and run the genuine
failed-first selection before full managed pre-push. The historical ledger
contains a Mac interpreter path. Its retained namespace renderer binds the
physical Linux worktree at that path; requalify this descriptor-bound recipe
instead of rewriting or blindly executing historical commands. Keep the
original ledger bytes. All Windows native, real MCP, 58 visual,
16 document-clause and exact-SHA development delivery gates remain open.

Fresh private namespace qualification `ffe25f78` passed the retained UID/GID
mapping and privilege-drop checks, read-only system/SDK/Node mounts and normal
parent/child timers. The 25 parent waits of 20 ms totalled 0.50146 s with a
20.074 ms maximum; the fresh child totalled 0.50148 s. The preserved Xvfb
binary still matches its old publication, but nine linked library hashes have
changed, so the old display qualification was not reused.

Fresh display `7ce8dfe6` exposed a separate private collector error: its final
JSON serialization received an abstract Unix peer path as bytes. The original
worker, stderr and terminal are retained. `test_recovered_namespace_display_receipt`
executes the exact retained result expression: the original produced the actual
TypeError, and the corrected producer passed five tests, including text-path
and invalid-UTF-8 controls. Separate display `d51ca0cd` then passed with current
libraries: unauthorized access refused, authorized access succeeded, the peer
was the owned UID/GID-1000 server, GLX was absent, and the server, cookie files,
socket and lock closed. These are Linux runner prerequisites, not final product
acceptance. Full managed validation still awaits the final frozen source.

## Continuation after source checkpoint bcc3a2f8

The reviewed recovery work was published only to `ci/bcc3a2f81162` at
`bcc3a2f811623efe6a70641eb3d333b1e5aa5d16`; this did not advance `dev` or
complete Windows acceptance. Fresh managed failed-first execution passed all
five original commands on source fingerprint `992d45b004de`. The complete
managed pre-push for those bytes runs in an independent snapshot, preserving
both the original worker and failure ledger. Its receipts remain under
`.runtime/recovery-20261213/namespace/`.

Exact-SHA CI exposed a separate forensic test-fixture permission defect:
under umask 022 its `.rag_index` was 0755 while the real reader requires 0700.
The fixture now creates that directory explicitly. The original failing test
method reproduced RED on the exact checkpoint beforeimage under 022, then
passed unchanged with the corrected setup under both 022 and 077. The nine
focused tests passed. The production reader and UID checks were not changed.
Original job logs and proof are retained under
`.runtime/recovery-20261213/ci/bcc3a2f811623efe6a70641eb3d333b1e5aa5d16/`.

A freshly authenticated and selected Pi-to-Arch route permitted the unchanged
original tmux scenario to pass DIRECT and through actual stdio MCP. Both
20-heartbeat runs closed their local owners and remote actors; no kernel Unix
endpoint remains. Inert socket names remain as retained evidence. The paired
proof is `.runtime/recovery-20261213/tmux-native/paired-proof.json`.

Read-only Windows preflight and installer-media checks passed DIRECT and MCP
in a separately pinned clean context. No new Windows deployment has started:
the privileged resource census and creation await the actual host sudo
credential. All four old disks remain untouched. The office MacBook's known
repositories and bounded backup search yielded no coordinator records; it has
no local Time Machine snapshots. Original update host-cache custody was found
on Arch: `bce7d762-f5e9-4648-a60a-57f8888889a6` is the protected-storage-rejected
case on package 2.2.15, recorded UNKNOWN with exit 3 at
`guest_program_deadline:collector-terminal-actors`. Preserve that result and do
not replay it. Its partial bundle has no complete manifest; no full bundle
verification or pass is inferred. Collected originals and limits are under
`.runtime/recovery-20261213/fresh-windows/original-update-bce7d762/`.

The targeted Windows visual session names the same checkpoint. Its hosted
57-scene capture excludes UAC; all 58 genuine captures and verdicts remain
required for the full Windows visual record. Current private execution state
and evidence locators are in `.runtime/recovery-20261213/CURRENT-RECOVERY.json`.

## CI receiver-fixture correction after checkpoint 96ba5a88

All four package workflows passed for `96ba5a88cad9d87b93b73940840a731812445646`.
Fast Checks failed only its seventh agent shard and the dependent coverage gate.
The complete phase/parser test inherited a 0.2-second diagnostic clock, which
could kill its harmless child before completion. The fixture now preserves the
actual receiver clock for completion cases. Deliberate timeout cases arm their
short clock after a private marker proves the buffered or flushed progress
under test; the outer three-second watchdog and production sources are unchanged.
The two successor comparisons retain their explicitly requested legacy clock.

The exact failed test source is retained in `fixtures/receiver_completion_clock/`.
A real 0.3-second startup pause reproduces the original phase-completion failure
and lost flushed progress, then both unchanged behavioral oracles pass with the
corrected fixture. The two complete modules pass 63 tests. The routine causal
control and beforeimage are enrolled in affected selection. Original CI logs,
source hashes and isolated proofs are under
`.runtime/recovery-20261213/ci/96ba5a88cad9d87b93b73940840a731812445646/phase-parser-timeout/`.
This test-only correction is prepared in an independent clone while the active
recovery validation retains its immutable source. Exact-SHA delivery and all
remaining Windows acceptance gates stay open.

## Local fixture and namespace follow-up

The isolated selected pass after the receiver correction completed all 153
modules: 3,013 tests, one failure and 143 skips, with no errors, leaked children
or remaining fixture root. Its original report is retained under
`.runtime/recovery-20261213/ci/96ba5a88cad9d87b93b73940840a731812445646/prevm-authorization/`.
The creator local-facts test saw an unrelated host process-census change, so the
production proof guard correctly returned `proof_mismatch` before the intended
local-journal refusal. A separate positive closure had the same interference.
Algorithm fixtures now use the existing controlled actor census by default;
the six dedicated real-`/proc` cases explicitly retain the real census. A routine
replays both original assertions with an owned non-dumpable child appearing
after proof creation. The original source fails and the corrected fixtures
reach their precise intended guards and closure, retaining all effect checks.
Production proof, time, process and resource guards are unchanged.

The independent managed validation also exposed a private runner mount error:
three base Android SDK roles pointed at empty `69d2` staging placeholders.
The original `/opt/android-sdk` leaves match the retained `0159` inode identities.
Only the future private runner selects those existing platform, build-tools
and license roots; NDK and CMake keep their separate published source. The
nine-case routine preserves the original Gradle refusal and proves all three
wrong-path failures, existing metadata and license-file checks, and acceptance
of the vendor file's leading blank line without changing its bytes. No SDK
installation or license acceptance was performed. The newest failed ledger,
including Gradle, must seed the next failed-first run; the older `0159` ledger
cannot replace it. Original Gradle execution and final managed validation
remain required, followed by exact-SHA development CI.

## Portable snapshot Git object custody

The corrected SDK runner passed the genuine failed-first Gradle commands.
Its next full pre-push attempt refused during Git selection before any check
command: the snapshot inherited a Git alternate pointing at the source clone's
external object store, which was absent inside the isolated namespace. This
zero-command refusal is preserved and is not a validation pass.

The future private snapshot clone uses `--dissociate` and verifies that no
alternate remains and that its exact HEAD, base ref and merge-base are valid
before launch. `test_recovered_snapshot_object_custody` runs real Git in owned
temporary repositories: the exact old clone flags fail when only the owned
upstream object store is hidden; the corrected clone still resolves its
history and leaves the source clone unchanged. The routine also refuses a
remaining external alternate or a changed snapshot HEAD. Final managed
validation must restart on the new frozen source and retain the latest failed
ledger. Original evidence is in
`.runtime/recovery-20261213/snapshot-alternates-failure/`.

The local source-whitespace check also rejected original trailing spaces in the
two authenticated Gradle log fixtures. The evidence bytes remain unchanged.
The existing finite historical-byte table now allows only those exact two
path/hash pairs; the old checker fails the new oracle, while the corrected
checker accepts exact logs and still rejects changed bytes or an unlisted copy.
This was found locally; no CI result is inferred from that observation.

## Owned fixture listener closure

Checkpoint `dcc27d33` passed all four package workflows. Its fifth agent shard
exposed a privileged-carrier fixture failure: after one case closed, the old
listener thread accepted the next fixture's socket through a reused descriptor
and tried its deleted sudo shim. Twenty sequential original cases reproduced
19 failures; an accepted-socket trace binds the old fixture object to the new
socket address. The fix makes accept interruptible and joins the listener
before its private directory can be removed. The same 20 original cases pass.

The ADB fixture independently had the same unjoined listener lifetime. Its
actual blocked-accept closure oracle fails on the preserved source and passes
with the bounded accept and join. This does not establish the cause of the
separate old root SSH UNKNOWN cohort. Both fixtures retain their actual command,
protocol and source checks; no production transport or native effect changed.
Routine beforeimage controls rescue only their own old socket after recording
RED and prove no old thread remains. The privileged controls also exercise idle
serving and two successive original E2BIG cases. Evidence is retained under
`.runtime/recovery-20261213/ci/dcc27d3383faa50b944e2105c99944d2c1e6cc2e/privileged-carrier/`
and `.runtime/recovery-20261213/validation-monitor/ssh-root-diagnostic/`.
The next candidate still requires complete final validation and exact-SHA CI.

## Automatic transport descriptor ownership

The original 96ba root worker's separate SSH UNKNOWN cohort is now traced to
local descriptor exhaustion: its original 747-test prefix reproduced three
failures with errno 24 at soft limit 1024. A direct original gateway ready
routine retained ten inner automatic fallback plans and 80 descriptors. The
automatic receiver/execution builder owns these plans; closing the outer
PlannedArgv alone leaves them live.

The correction tracks each inner allocation before validation and disposes
all owned local snapshots on exit, including prelaunch refusal. Cleanup
attempts every owner while retaining the primary error and existing UNKNOWN
journal behavior. Six routine methods preserve actual zero-FD RED/GREEN,
collection lifetime, allocation failures and cleanup-error precedence. The
full beforeimage is identical at 96ba and be8995. No child, source, resource
limit or replay guard is relaxed. The complete original 747-test prefix and
final exact-SHA checks remain required before calling this cohort resolved.
Evidence remains with `validation-monitor/ssh-root-diagnostic/`; current
isolated proof and checks are in the privileged-carrier clone's recovery root.

## Previous recovery checkpoint (2026-12-04; superseded)

The approved application changes and earlier MCP repairs are integrated. The
Arch host reboot exposed an additional tooling gap: an existing Windows disk
cannot use the clean-shutdown restart path without a genuine clean-stop proof.
A separate ended-host-epoch recovery procedure now has direct native proof for
ordinary fixture `f9895386` and co-resident NF5 `41fda4d9`. The public recovery
MCP code is integrated. Current readiness enrollment, native acceptance, and
restoration of the other two owned fixtures remain open.

The new host boot was admitted without interrupting the host or gateway VPN.
The original Linux worktree and genuine failed ledger survived unchanged. Full
Node/npm, PowerShell, SDK metadata and Xvfb byte checks passed. The fresh
`f3e098d2` namespace check passed its read-only mounts, private temporary roots,
machine identity, unprivileged worker, normal parent/child timers, and JDK UTF-8
controls. The separately owned Xvfb lifecycle `c368a98f` passed authorization
refusal, authenticated peer identity, disabled GLX, no TCP, and complete owned
server/socket/lock/temporary-file cleanup. No host package was installed.

The first existing-disk start, `4d2aa58f`, closed failed at the original
60-second resource-age guard before any VM writer. Its terminal, source,
streams and unchanged native state were preserved. Same-original readback
`91f35bf5` and the closed source established no launch; only that exact local
capacity reservation was then reconciled. The separately identified warm
start `968bede6` reused the held stock source context and passed the unchanged
resource guard. It proved the exact QEMU and TPM actors, writable overlay and
firmware variables, read-only backing, QMP identity, and aggregate storage
claim. Its original owner closed and the stock running reservation was recorded.
This did not replay the failed original or claim a clean guest shutdown.

Fresh guest observation `75617111` verified the same ordinary SID and a new
Windows boot. The console is signed out, with no competing session. It is not
an ordinary-desktop READY receipt and requested no sign-in or product action.
The retained NE6 operation `bce7d762` remains on its own observation path.

The NF5 recovery exposed two local source-custody failures. Original
`176f3927` copied only the bootstrap custody file before its cross-root loader
path was refused, before the stock intent or worker could be created. Its
status monitor separately exposed recursion while instrumenting the bootstrap
holder's base class. Complete original streams and source are preserved. Fresh
readback `4df56d93` verified pristine NF5 state and the exact live ordinary
co-resident; only the original pending reservation was released. Separate
`c1e9fe95` then passed with a co-located pinned loader and repaired custody,
complete streams, actual child wait and source closure. It verified both live
VMs' aggregate capacity and writable disk/UEFI accounting. NF5's exact stock
running reservation is recorded; its guest readiness is not yet established.

Historical setup receipts prove the original ordinary SIDs, but neither of
these two deployments has a canonical readiness alias. NF5's retained setup
explicitly says it was not enrolled. Current enrollment must use genuine setup
provenance and fresh guest observation; no previous alias is inferred.

The latest full managed pre-push, `b4b6b084`, closed failed after all 27 planned
commands. Seventeen passed and ten failed. All eight agent groups closed,
with 11,280 recorded tests, 35 failures, 192 errors and 208 skips. These are
runner counts, not distinct defect counts. Exact original streams, command
capsules and unfixed source are preserved under
`full78r4-original-failure-custody`; the genuine failure-ledger SHA starts
`d4a0ec0e131a`. No final pre-push receipt exists.

Seven earlier repairs are integrated: real firmware-fixture leaves, complete
diagnostic imports and dependency selection, valid HTTP error framing, the
authenticated historical readiness adapter, Android fixture portability,
namespace/locale routine coverage, and tmux query lifetime. The tmux repair
retains immutable evidence pins while releasing completed query handles; live
prepare clients retain their own plans. Its causal checks passed, but the
original uninstrumented Linux scenario remains required.

The current work intentionally spans the recovery product/MCP code, causal
routine tests for discovered fixture failures, and this evidence ledger. The
three new routine modules for the captured display, carrier, signature and XKB
failures are integrated. The bootstrap-holder repair and its four causal
checks are also integrated and passed on canonical source. The reusable
recovery product/MCP code is integrated, including historical secured-account
provenance, current actor routing, frame provenance and explicit qualification
status. Its eleven focused checks passed on canonical source. The generic SSH
checks prove a pending request closes its source descriptors before the same
owner's reaper callback, and observation-only reconciliation never submits.
Public native dispatch correctly refuses this unpublished dirty source; the
candidate must satisfy the existing published-source gate before MCP acceptance.
The first e12 failed-first launch, `08c7aebc`, exhausted its caller's 15-second
readiness budget before creating any program journal. No managed test or source
delta ran. The private controller then queried that nonexistent worker and
rejected the unbound response. Its corrected controller uses the supported
60-second start budget and retains that exact pre-submission refusal without a
status call; unknown outcomes and existing owners keep their original guards.
`test_managed_supervisor_prestart` now enrolls the preserved controller, actual
stock response and four causal/control cases. The exact admission substep that
exhausted the original budget remains unproved. A separately identified native
managed launch is still required; the original is not replayed.
The successor `9e0a7cbc` passed admission and closed its exact execution owner,
but worker preflight lacked the trusted `hostMachineSourceSha256` binding. It
stopped before source replacement or tests; all native streams and nested
failures are retained. The corrected producer supplies the unchanged qualified
helper's exact digest and validates worker metadata before sealing. Integrated
`test_managed_preflight_final_bindings` reproduces the missing-key failure and
checks production, launch and post-read digest refusals with owned files. The
complete binding audit also checked the prepush-only PowerShell branch.
The next launch, `54ecb0ff`, passed preflight and applied and verified its
81-path source update, then stopped before managed checks. A loader imported
before the update remained in Python's normal module cache; its old source pin
correctly refused the replaced file. Original streams, source beforeimages,
closed owner and completed update evidence are preserved. Read-only observation
`c84b1162` verified the resulting 147-path physical snapshot, unchanged genuine
failure ledger and absent pre-push receipt. This updated snapshot is the forward
baseline; the earlier failed ledger retains its original source provenance.
`test_managed_postdelta_loader` reproduces the actual same-process failure, then
proves the repaired build-environment call with held final loader bytes in a
fresh private module and source scope. Five focused cases cover wrong pins,
unclosed earlier scope, same-byte replacement, forward admission and descriptor
closure. The normal module cache, historical pins and drift guards stay intact.
The new separately identified managed native launch remains required.
The repaired launch, `f5b66f07`, completed all 17 stock failed-first commands
on its unchanged 152-path snapshot. Fifteen passed, including the full Gradle
command and installer diagnostic. Two agent groups failed: four credential
fixture errors came from omitting the real epoch-action assignment in an AST
execution namespace, and one creator provenance assertion retained a six-path
expectation after the reviewed lifecycle change added a seventh. Original
command capsules, worker closure, the exact new failed ledger and unfixed
sources are preserved. The namespace now compiles the actual source assignment;
the provenance check retains the historical pins, refuses an omitted lifecycle
refresh and checks all seven current pins. Both original routines demonstrated
RED on their retained unfixed fixtures and GREEN with these corrections.

Read-only collection exposed two separate private harness bugs. `31f2af97`
applied a 4 MiB artifact bound to source inspection instead of its established
128 MiB bound. `df943f80` then assumed a successful response's `result` field in
a stock error response. Both original refusals and sources are retained. The
corrected collector separates the bounds, consumes the actual dry-plan and
failure envelopes, verifies timeout and retention status, and records missing
report custody explicitly. It authenticates both duplicate physical copies
while retaining one exact raw copy. Nine enrolled causal/control cases passed;
`0ae83d85` then collected all 17 capsules and 118 authenticated raw members with
no reference holds, unchanged source and failed ledger, complete streams and
closed owned processes. This is failure custody, not a passing managed check.

After final content edits, update the version note and exact source admission.
The current genuine failed ledger now selects only the credential and creator
provenance test modules. Rerun those recorded failures, then run the complete
managed pre-push on those same contents. Broad suites remain deferred until
product work is finished, per the user's instruction.
Independent display and VM owners now work in parallel; source and artifact
checks are batched without changing their acceptance gates.

| Product acceptance area | Still required |
| --- | --- |
| Host-reboot recovery | Verify the integrated public procedure through native/MCP acceptance, enroll current readiness aliases from authentic setup provenance, and restore the other two owned Windows fixtures with fresh aggregate resource checks. |
| Windows VPN/broker | Final-build DIRECT resource grant, sibling ownership, protected staging and cleanup; then matching real MCP evidence. |
| Windows updates | Collect the existing original operation without replay, then all 14 update, failure, recovery and ownership variants. |
| Windows reboot | Current-source sign-in, seven-category idle and enrolled aliases, then the three ordered migration/stay-off/reconnect pairs with postboot traffic. |
| Windows UAC | Final published-source trusted consent-window capture, matching crops and verified close. |
| MCP | Fresh source/catalog/package qualification, frozen-sweep eligibility, required real stdio route representatives and applicable admission dry runs. |
| UI and docs | All 58 current-source visual verdicts and the final receipts for the 16 Windows document clauses through eight procedures. |
| Delivery | Successful final managed validation, exact candidate CI, and independently successful `origin/dev` push workflows for the exact delivered SHA. |

All original Windows acceptance gates remain open. Fixture recovery and
focused checks do not establish final product acceptance. No release, main
merge, baseline promotion or stable publication is authorized. Older entries
below remain historical evidence, not newer receipts.

## Prior Windows implementation checkpoint (2026-12-03)

The corrected Linux failed-first run `57326f7b` passed all 13 recorded SSH
durable cases with no failures, errors or skips. Its original report, complete
streams, normal parent/child timer qualification and all worker/session/fixture
closures are preserved. It updated the owned source to fingerprint
`cecda04c62ac` and resolved the prior failed ledger.

Full pre-push `2b73707c` then closed failed. Four of its 27 planned commands
ran: whitespace and docs hygiene passed; release hygiene and the isolated
SSH-close safety gate failed. The gate correctly stopped the remaining 23
commands, so no pre-push receipt exists. Exact original command capsules and
unfixed sources are preserved. The new genuine failed ledger is `64d13c5db87b`.
The current-source close owner now pins the actual transport; its existing
inert-child regression produced RED on the exact beforeimage and GREEN with
the one-literal repair. The storage test now places its real retained claim
on the destination filesystem and separately proves that bare admission
would pass; same-device and split-device controls passed. Neither change
weakens production source or storage guards. Release hygiene also found
Node.js/npm absent before its JavaScript fixture could run. Read-only
observation `a4f3ab95` confirmed all four public candidate paths absent,
the unchanged native source and the genuine failed ledger. The runner requires
an isolated Node.js/npm toolchain before rerunning the two recorded failed
checks and a complete final pre-push. No Windows native, MCP, visual or delivery gate is satisfied by these
focused repairs.

The stock SDK install `69d2ab7c` published the owned Linux toolchain and
closed. The paired namespace check `0fb0f92c` reproduced the old socket-root
refusal and passed with the corrected mount and unprivileged worker.
The separate managed SSH run `4bdfd078` closed with two passed cases and
11 errors out of 13. Two errors directly prove the socket-root refusal.
The inner causes of the nine generic readiness errors remain open.

The inline fallback repair disposes only unused typed plans once their
owning local child is closed or positively absent. After review, nine
routine cases passed, including raw-close failure and no-extra-poll
controls. Two separate real-binder cases passed: stable cleanup releases
registered snapshots, while source drift refuses and canonical source
closure disposes its resources. The SDK harness suite passed nine cases.
The namespace suite passed four, including its three preserved failures.
The corrected mount renderer's five-case namespace suite passed privately.
The first Final77 native launch `411246bf` closed with exit 1 before any
source update or managed tests: implicit SDK ancestors were namespace-root
`0700`, so the dropped worker could not traverse them. Original streams,
terminal status, wait and beforeimages are preserved. The corrected renderer
creates only public SDK/cache ancestors as `0755`; its same-oracle RED and
GREEN are enrolled. Its original native preflight still needs the corrected
separately identified run. The corrected native mount preflight passed on `9e4fea11`, then its
source-copy guard refused before any publication or test. Read-only
`049bf78a` proved exactly three delta modes were wrong: Git projected
`0644` while the preserved physical files are `0600`. All expected source
hashes, the complete base fingerprint and the genuine failed ledger matched.
The delta now records the verified physical modes; no file permission or
native guard is weakened. Its same local Git/file oracle produced RED and
GREEN, with all six routine namespace cases passing. The corrected source
update and managed runs remain due. The repaired source supersedes Final56R2. Final source admission and the
managed run remain due. Delivery and published-source Windows native, all
58 visual, 16 document
and MCP acceptance gates remain open.
[Linux managed errors and inline-plan repair](parity-failure-regressions.md#s5-linux-managed-errors-and-inline-plan-repair-2026-12-04).

Managed failed-first completed five of six checks in 1,300.028 s on the
45-path repair source. The only remaining failure was the SSH durable
case with the current reader and preserved creator. It reached the final
5 s readiness deadline, and the cause remains unknown. All four managed
workers closed. Seven Darwin timer contexts failed qualification, and the
owned Mach latency setter refused without changing the policy. A fresh
Arch Linux host and its private namespace demonstrated normal parent and
fresh-child timing.

The Arch qualification exposed an MCP program-start routing defect.
The applied repair keeps the qualified route active for the public parent,
detached worker and remote observer. The original namespace scenario
closed successfully on the first fix. The returned-body owner repair
also passed its local causal case and two focused routine cases after
the post-EOF defect reproduced. The earlier four and three focused runs
retain their own source receipts. The 51-path source completed metadata
admission at version 2.3.5 with two Unreleased notes. Its stock source
fingerprint is `196a09105704`. The nine-case module and full managed
validation still need results for the final source.

The Linux bootstrap closed after preparing the exact earlier 46-path
checkout, the genuine failed-check ledger and a hash-locked environment.
The proposed failed-first run for that older copy remains unissued and
held. The later 51-path update and failed-first attempt `41b68b5a` closed
at the strict bootstrap receipt read, before the worktree update or any
tests. One metadata observation remains unknown; a later retained observer
closed and confirmed the original receipt's `0644` mode and exact bytes.
The private receipt writer correction reproduced the mode failure locally
and passed its causal check. The owned Linux copy still needs the exact
source update, remaining managed SSH durable module and full pre-push.
All five exact-SHA development workflows, fresh source and package
qualification, and the original Windows native, 58 visual and MCP
acceptance runs remain due.
[Failed-first, runner qualification and MCP repair evidence](parity-failure-regressions.md#s5-managed-repair-rerun-and-linux-qualification-2026-12-03).

The full managed pre-push closed on the unchanged 43-path S5 implementation
at version 2.3.5. Of 26 checks, 20 passed and six failed. All eight agent
groups finished across 474 unique modules and 6,593 tests, with two failures,
two errors and 185 skips. The eight managed workers were reaped, their
sessions ended and fixture roots were removed.

Of 33 new test declarations, 23 have successful test events, nine ran in
successful standalone modules and one recorded the UAC driver fixture
error. None were skipped. The SSH and ADB diagnostics passed on the
unchanged original source and budgets. Their earlier timeout causes remain
unknown. Three fixture-only repairs brought that change set to 45 paths.
All six focused baseline cases passed. Two focused
agent modules recorded 42 passing cases. Their runner ended incomplete
because the launch omitted the script directory needed for the session
observer import.
[Managed failures, diagnostic results and repair evidence](parity-failure-regressions.md#s5-product-final-managed-results-2026-12-03).

The last verified `dev` baseline is `7e54eb45a4e8`, with all five required
workflows passing. The original S5 tree passed all 26 local pre-push commands
with 6,064 agent tests passed and 184 skipped. Candidate `06a4c14060b1`
later failed Fast Checks in six agent modules. All four package workflows
succeeded, including Linux on attempt 2 after HTTP 429. The repaired hosted
selection passed all 151 local tests on the same source that had three
earlier durable fixture failures. Those failures remain unexplained.
[Hosted failed-first evidence](parity-failure-regressions.md#s5-hosted-failed-first-durable-fixture-follow-up-2026-12-03).

The next pre-push was cancelled at the user's request. Four checks completed
successfully and the interrupted worker recorded 192 successful test events.
The owned processes, fixture and managed lease closed. The cancellation
retained the previous receipt and failure ledger.
`PREPUSH3-CANCELLED-CLOSURE.private.json` (`a0cda55a8dba`) records the outcome.

The Windows product audit found the GUI and CLI ownership paths implemented,
including subscription source mode. Desktop ON and RESTART use the same
owner and cancellation limits in both interfaces. All three ordered reboot
pairs and their six MCP route shapes are implemented. Readiness, enrolled
aliases, signed-out and sign-in work, and native receipts remain due.
The separate Android source-selection defect is outside this Windows scope.

The MCP route now declares the fixed sibling-grant artifact inputs and maps
`exact-child-stop` to both proxy sibling-off and scoped TUN sibling-grant.
The UAC capture path binds new operations to published source and verifies
the original close. The shared verifier checks native frames and regions.
Visual review and MCP attestation recheck the nested capture and comparison
evidence. The original source and fixture inputs remain pinned. The edited
catalog and evidence tooling require fresh source and package qualification
and final-sweep eligibility under TEST-007. Windows native acceptance, all
58 visual verdicts and the MCP twins remain open.
[Code-review gaps and routine coverage](parity-failure-regressions.md#s5-code-first-windows-mcp-and-visual-evidence-2026-12-03).

| Lane | Latest native evidence | Still required |
| --- | --- | --- |
| Ordinary Windows `f9895386` | Full S4 desktop run `946c78d8` closed with 1,544 tests, three failures, 83 skips and 289 XML files. Product state, task, archives and runner cleanup were verified. | The native trace proves broad enumeration omits the stable shell taskbar; the explicit direct-child test oracle still needs its native rerun. The protected ACL fixture needs an enabled administrator or SYSTEM token. Discovery run `3dbf01b3` tests local commit `6abf5f3d` through the unchanged published S4 coordinator; its collected result retains the two tray failures and the correctly scoped protected-role skip. Final source needs a passing full DIRECT run and a frozen-sweep MCP twin. |
| Update Windows `580311c7` | Target 2.3.4 install and genuine reset `ce7e1359` to the verified 209-file 2.2.15 base passed and closed. Protected run `110710fe` found unowned SearchHost before the fault plant, install or prompt and closed with the base unchanged. | The original is `failed`. A separate S4 discovery request uses positive stock desktop settlement before a new case. All 14 update variants and final current-source evidence remain open. |
| Reboot Windows `41fda4d9` | Namespace, expiry, long lease, cancel, finite counter, full idle, reviewed locked frames and protected unlock passed. One reboot `580f6b8d` was independently confirmed by the advanced 19:01:48.500Z boot with the same VM, route and account identity. | Signed-out reference and sign-in, fresh seven-category idle, enrolled aliases and the three ordered product reboot pairs remain open. Two ancillary source-stage refusals are retained; they do not revoke the positive reboot observation or prove postboot idle. |
| UAC Windows `3edca302` | Native diagnostics isolated the suspended compiler image refusal, proved the retained-handle query and executed causal Windows PowerShell 5.1 RED/GREEN. Separate corrected SYSTEM proof `d131a07b` passed all three unchanged protected diagnostic ACL/readback/duplicate cases with complete cleanup. | The original UAC scene `0a07df7c` is closed but failed. Its complete fixed-source capture, matching crops and verified close still need a published-source native rerun. |

Scoped VPN discovery still needs DIRECT runs for `resources-grant`,
`sibling-grant`, and `stage-squat`. Ordinary `f9895386` can be reused after
the desktop run closes and cleanup is verified. The VPN profile and exact
discovery MSI install still need admission, along with the fixture-local
broker review. Sibling-grant artifact admission and the two-row
`exact-child-stop` mapping are implemented. DIRECT discovery remains due
before the corresponding MCP native proof.

The host boot changed to `9d86a1fc` and the old route was positively ended before
separately qualified route `5df613ce` was selected. Ended-epoch reservation
claims were released through stock proof. Old disks, uncertain originals,
credentials and evidence remain preserved. These four new fixtures have one
operator each. The approved temporary fifth-VM capacity includes the UAC guest;
unrelated VM actors remain counted and untouched. No host or gateway VPN change
is part of this work.

A real local child reproduced a source staging defect: `select.select` rejects
a writable stdin descriptor above its limit, leaving the generated receiver to
report `source_stage_header`. The scalable writer retains the existing budget,
nonblocking byte delivery and cleanup, and records only writer phase, reason,
descriptor and closure. Six real-pipe controls and the exact old/fixed oracle
passed. The two native refusals had no retained writer descriptor, so this
mechanism is proven independently and their precise cause remains unconfirmed.
Fresh native staging and idle on the published fix remain required.

Caller regressions execute authenticated original and corrected code for the
lifecycle credential locator, per-effect reservation refresh, setup-mode
agreement, child QoS, archived context, numeric process names, PowerShell array
projection and SYSTEM temp policy. The protected preflight now tests foreground
before any product child and admits the new harness classification only with its
exact zero-child closing sequence. The authentic S4 receipt with help/version
children stays `failed`. Required regressions cover malformed evidence and
unknown, foreign or unsettled desktop responses before case submission.

All 16 Windows document clauses map to eight native procedures. Historical
procedure coverage exists; their current final receipts are pending. Windows-only
completion records limited shared coverage. The 57 prior hosted scenes have been
opened and reviewed, but all 58 current-source visual verdicts, the frozen direct
Windows matrix, real MCP representatives and admission dry runs remain open.
No final native acceptance, release, baseline promotion or stable publication is
claimed.

## Windows UAC capture compiler identity (2026-12-02)

The S4 UAC capture `0a07df7c` refused before recording its first
bounds edge and later settled closed with no Esc or approval. The
correlated original helper terminal retained `helper_unknown`. Native
diagnostic `076be320` then reproduced `compiler_identity` on the owned
clone with consent and elevated shells absent before and after the read.
CIM supplied the matching parent, session and SYSTEM owner but no image
for the suspended compiler. The preserved raw diagnostic begins
`da77243da7d6` and the matching cleanup record begins `8f0b116de089`.
The job reported zero active processes and all three handles closed. The separate
no-resume probe `0d9d731c` read the exact 57-character image from the
same suspended process handle with job membership proven. Its raw
output begins `bfb4b26c550e` and its clean closure begins `907dc4ff4649`.

The current change authenticates the compiler image through its retained
creation handle before resume and preserves the parent, session, owner,
job and deadline checks. The causal test reuses exact S4 source and the
observed missing CIM image while running the actual PowerShell bootstrap.
Windows PowerShell 5.1 operation `7fa4299f` produced RED on exact S4
and GREEN on the fix, including nine refusal controls. The raw phase data
begins `72dcf63db450`. A strict offline projection verified the array
transport wrapper and ran the same routine assertions, with proof
`bee1b1c47f4f`. Both phases closed their private inputs and temporary
directories with zero remaining compiler or runner child processes.
The original native visual capture scenario on fixed source and the
exact-SHA delivery gate remain open.

## Hosted checkpoint follow-up (2026-12-02)

Checkpoint `d87169b6d82b` passed all 19 local pre-push checks with 7,502 agent
tests passed and 261 skipped. Android, Windows and macOS package CI passed.
Linux ended during dependency resolution after Maven Central returned HTTP 429.
Fast Checks shard 7 reported one missing-newline assertion. The complete first
batch is retained. The managed gate kept `origin/dev` at `79ed0026`.
[Linux run](https://github.com/Karapsin/vpn_control/actions/runs/46883083441)
[Fast Checks run](https://github.com/Karapsin/vpn_control/actions/runs/46883082961)

A controlled real child reproduced the missing newline when the receiver's
shortened test timeout elapsed between separately retained stdout writes. The
hosted log records the missing byte, and the actual scheduling boundary is
unknown. The focused regression waits for the child to finish both writes
before starting the same test timeout, then verifies the real kill and exact
retained bytes. An adjacent directory-custody success test also reproduced a
premature timeout. It now uses the normal receiver deadline with the existing
outer watchdog and checks both output lines. Both regressions passed locally
and the isolated module passed all 57 tests.

The same candidate produced a verified Windows MSI and 57 hosted discovery
captures. Review uses the baseline objects named by the exact commit's Git LFS
pointers. The separate UAC capture, owned Windows desktop suite, update,
reboot and VPN cases still need native evidence. The corrected candidate
requires a fresh managed pre-push and a complete exact-SHA CI gate.

## Checkpoint CI failures (2026-12-02)

Checkpoint `971f4b02` passed all 19 local checks. Its agent tests recorded
7,500 passes, 261 skips and zero failures. It then passed Android, Linux and
macOS package CI. Windows Package and Fast Checks each reported one failing
test. The managed gate kept `origin/dev` at `79ed0026`.

The Windows checkout test found zero matches for an LF-only control line in
`.gitattributes` before it reached the fixture conversion. A genuine CRLF
checkout reproduced the exact assertion. The
control input now accepts both line endings while Git still verifies the raw
pinned fixture bytes and performs the real conversion with the rule removed.

Fast Checks reached the local SSH fixture stage and read an empty reply. The
original log records the missing frame, and the child failure is unrecorded.
Controlled runs of the same local socket client reproduce that result when
the simulated guest inherits the coordinator argument pressure or a child
cannot start. Both show the fixture attempting its error reply after closing
the socket. Preserve the real kernel rejection and single execution oracles.

The current candidate Windows installer archive and both installer hashes
verified. The 57 hosted Windows scenes also verified against their exact
capture artifact. These are discovery assets of `971f4b02`. The corrected
candidate needs normal managed checks and its own exact-SHA CI before native
fixture work. The separate UAC capture and final Windows acceptance remain open.

## Windows recovery and capture integration (2026-11-30)

The baseline `b6122f4e` passed all five required workflows on its exact CI-branch
SHA. `origin/dev` still contains `79ed0026`. Its complete 19-check local pre-push
passed 7,704 agent tests with 261 skips and no failures/errors; that receipt does
not cover this integration. Fresh validation, a managed dev gate and exact-SHA
CI remain required. No release is authorized.

The first complete local run of this integration passed 18 of 19 checks. The
GUI lease reconciliation test alone returned `gui_lease_restoration_unresolved`
while exercising lost acknowledgements. Its isolated unchanged rerun passed.
A controlled real-owner run reproduced the same consumer error when the
restoration owner published its terminal receipt and exited between two reads.
The original failing log cannot identify its exact observation boundary. The
repair verifies the same derived terminal once more on the exact owner-missing
reason. Failed-first validation and a fresh complete pre-push are required.

The ordinary replacement completed genuine Python setup and installation of the
candidate 2.3.4 MSI, including 209 installed files, terminal owner, task deletion
and complete collection. This is discovery setup, not VPN, updater, desktop-suite
or final-package acceptance. Its subsequent display wake `2357fd94` lost the
original native action's outcome. The caller used a new recovery journal for
each attempt, losing persistent target history. The routine now checks actual
create-once collisions and a real Unix socket EOF after an intent is committed;
per-operation history is RED and retained target history is GREEN. The original
journal is preserved, and is never copied, reset or manually marked complete.

One separately authorized DIRECT cancellation `6a9f4e17` atomically claimed the
original automatic loader's execution slot before its mandatory exclusive claim.
The durable slot prevents even a late loader from executing the staged wake.
The original seven native phase records remained absent; all host guards closed,
both owned processes exited, and 195 tracked FDs closed. No wake, input, power or
VPN action was sent. The Windows-only retained-proof observer may record this
proof through the normal recovery journal after publication; that settlement is
still pending. Credential-bearing backends are refused before credential guards,
and no effect capability or other platform's admission policy is relaxed.

The new helper changes the genuine qualification closure from 37 to 38 sources
and the loaded qualification namespace from 62 to 63. Current-source controllers
and qualifications must use that measured set. Old source pins, qualification
records and the successful DIRECT proof remain authentic records of their
original source; do not repin them to the new code. The computed dispatch catalog
adds only the helper to one shared closure referenced by 415 actions. Existing
Windows effect guards and the shared provider module remain unchanged.

NF5's current-source full idle passed all seven gates with actual Defender Core
processes present. Lease expiry, long-hold cancellation, single-execution counter
and protected locked sign-in passed with collected original receipts and cleanup.
The attempted enrollment reboot `829cf104` failed before power dispatch: normal
journal inspection found no requested-reboot, budget or recovery entry, and a
fresh preflight confirmed the unchanged boot. It was never replayed. Sign-out,
a new admitted enrollment reboot, post-idle and aliases remain open, followed by
the three ordered product reboot pairs. NE6's fresh ordinary-user observation
stopped on a sleeping display; its context operation remains unissued and the
new updater pair still requires the supported dev-only dispatcher.

All 57 hosted Windows scene images and their baselines have been opened.
Source-backed dispositions explain systematic copy, palette and native-region
changes; no baseline was changed. Original UAC discovery `6a0f4915` failed because
the settled baseline retained an open Start menu, and its normal cancellation
positively closed the prompt. The fix moves the existing journaled Escape keys
before the baseline, preserving thresholds and key count. A separate pre-existing
geometry defect tagged Current Rules as Direct Domains; the tag now identifies
the actual domain editor and leaves a separate summary tag. Both actual old
consumers are RED and their fixes GREEN. Fresh native captures and a complete
58-scene verdict remain required on the published source.

Broker and updater orchestration regressions retain actual original sources,
same-consumer RED/GREEN, bounded cleanup, and normal routine discovery. Broker
one-use/duplicate and known-close descriptor reuse are covered; updater recovery
preserves original ownership, context stop and raw results before postguards.
The Windows desktop test toolchain and dependency export are prepared, but no
current guest desktop-suite pass is claimed. Sibling-grant has a recipe, executor
and routine tests; its MCP artifact admission entry is still missing. The private
registration/matrix patch stays held until DIRECT sibling proof. Final frozen
package DIRECT/MCP sweep, 14 updater rows, ordered reboot pairs, 16 limited
Windows document cases and development delivery remain open.

## Functional integration batch (2026-11-30)

At the start of this batch, `79ed0026` was the last source delivered to
`origin/dev`. The later `43650f6d` checkpoint passed all five exact-SHA required
workflows on its CI branch; it has not been gated into dev. Its local affected
run passed 757 tests with 17 platform skips, no failures/errors. All four original
failed Fast Checks passed locally. The full Gradle command passed, including a
fresh desktop suite of 1,542 tests with 129 platform skips. These are checkpoint
results, not the final managed pre-push or native acceptance receipts.

The complete `43650f6d` Windows job and causal output are retained in
`.runtime/windows-parity-20261107/codex/proceed/checkpoint9-integration/native-qualification/`.
Actual Windows executed both Defender Core before/fix controls and all four TUN
qualification methods successfully: owned-file APIs, genuine old progress RED and
fixed GREEN, genuine error rejection, and old/fixed PowerShell count scopes.
The former `8b5b56dc` PowerShell first-use progress and POSIX umask fixture
failures are repaired and the exact required workflows now pass. Maven Central
429 failures also cleared in this new run. No historical failure is relabelled.

The coordinator owns this intentional multi-bucket batch: runtime classifiers,
source-loader lifetime, TUN audit accounting, protected-storage/reboot oracles,
precise dependencies/attributes, product contracts and delivery metadata. All
private source reviews and original failure evidence are preserved. Shared task,
owner and dedicated-driver hashes are composed as individual entries; no worker
map replaces another packet's changes. Run focused checks, then complete affected
checks and the mandatory final-content pre-push. The normal tenth-note version
roll produced 2.3.4; no forced release or publisher is authorized.

The first integrated managed pre-push completed all 19 independent checks before
edits resumed. Its two affected groups ran 7,612 cases: six lifecycle test methods
failed with 18 failure events including subtests, and four errors covered three
collector imports and one SSH historical control. Six current collector bindings,
the TUN-only fixture audit role and two lifecycle source pins needed renewal.
Authentic historical fixtures and their assertions remain unchanged. The five
corrected Windows modules pass 74 tests with no skips; this focused result does
not replace the recorded managed failed-first and final pre-push gates.

The SSH error came from composing an old missing-helper capsule with the current
eager helper registration. The authentic published cc2873b5 test cohort restores
the historical control without weakening the current guard. Its private complete
selected-source module passes ten tests, with owned children, FDs and namespaces
closed. The real checkout-byte oracle reproduces manifest CRLF drift before its
exact `-text` rule and passes afterward. The authenticated cohort, that rule and
their additive dependency scopes are integrated; canonical focused and managed
validation remain separate gates.

The desktop suite ran 1,543 tests with two failures and 129 skips. Both failures
were Mac ACL fixture command waits reaching their unchanged 10/5-second bounds.
The two unchanged classes subsequently passed all 17 tests in an owned
single-use Gradle run, with their own children closed. The original host delay is
unproved; no ACL product defect, skipped assertion or timing-limit increase is
claimed. The full recorded Gradle command still needs its managed rerun.

## Runtime and source ownership

The strict Defender Core-parent policy is integrated with Microsoft signature,
SYSTEM owner, native birth/image/protection, running MDCoreSvc/PID and signed
services.exe ancestry requirements. Routine GREEN now uses the actual loaded
runtime; both historical qualifier phases remain data, with no saved-fix fallback.
Parent trust facts in controlled positives remain synthetic until the normal
full native idle scenario observes them. The actual native idle rerun is required.

The TUN correction accounts only one independently bound, owned, closed audit
stage with its native directory generation and published/admission receipt. All
other census conjuncts and unknown/extra-artifact failures remain. Every native
query receives the existing budget/context guard, while known handle/allocation
unwind remains unconditional. Routine Windows GREEN uses actual observer/template
bytes. New resources-grant and stage-squat discovery are still required. ND4's
old f497 ready lacks the new expectation and cannot be adopted; original cleanup
and acceptance remain UNKNOWN. Sibling-grant has a DIRECT recipe and
executor, routine composition and route tests, and the MCP artifact
admission and `exact-child-stop` matrix mapping. Successful DIRECT
discovery and the MCP native proof remain open.

SourceSession owns only configuration/key snapshots registered by its exact
source-bound automatic binder before guarded constructors/returns. The disposer
uses authenticated snapshot-close code; it never discovers arbitrary runtime or
process owners. The actual two old stock frontiers leak 24 FDs each; the corrected
ones close all, with ownership, idempotence and namespace controls and a routine
RED gate. This fixes local lifetime, not original remote operation outcomes.
NG5's new original-only host reader remains unbound until the published source
and physical preflight; two namespaces retain the canonical metadata guard.
Its old read purposes stay consumed, original397 lease continuity stays UNKNOWN,
and no current-idle or retirement authority is inferred.

Both old SSH channels are positively ENDED. Selected a68/d4 stayed byte- and
generation-identical through both normal new-VM creates; no route recovery was
observed. The old 37-source cohort is historical. This batch deliberately changes
the classifier and requires genuine new source-bound qualifications, controllers
and aliases. Old proof records, source pins and operation journals are untouched;
never repin an old qualification to the new code.

## Owned Windows fixtures

The user approved stopping only parked ND4 while keeping disk/evidence, and a
temporary fifth 4 GiB/4 CPU/64 GiB VM for owned UAC while preserving NF5. One
supported ND4 stop positively proved its original QEMU/TPM absent; normal exact
capacity release followed. Disk, TPM state, namespace and evidence remain. The
old native UNKNOWN is not a cleanup pass.

Two normal pinned-image creates completed once at `43650f6d`, all source/route
holders closed and all four prior actors preserved:

| Fixture | Deployment | State and purpose |
| --- | --- | --- |
| Ordinary replacement | `69397155-fc39-455a-aa83-091897e8ed5d` | Booted, reservation running; ordinary VPN/sibling/desktop tests |
| Temporary UAC | `e8b06d7f-d918-4276-985b-dd7b3837db77` | Booted, reservation running; dedicated windowsUacVisual/en-US |

There are five running VMs, 20 GiB configured memory. Each new VM has 4 GiB,
4 CPUs and a 64 GiB sparse disk. The fresh fifth preflight passed with clear
pressure samples; its post-start stock census reported a pressure warning.
Future normal resource checks remain mandatory. No creation receipt proves
agent readiness, product readiness, security, sign-in or qualification. Neither
new VM received a source9 qualification or prompt. Qualify/secure/requalify only
against the new published cohort; preserve NF5's historical completed enrollment.

## Update and reboot discovery

NE6's old a180/79ed target 2.3.3 pair remains historical engineering data. Current
2.3.4 discovery requires a new verified pair/set after the exact functional SHA
passes required CI and reaches dev: the supported pair dispatcher is dev-only.
Use its new target setup and fresh authentic old-baseline reset receipts. Changed
shipped tool bytes require a new bundle manifest/location, never a seventeenth
copy or relabel of the old manifest. The standard fault MSI and private semantic
fault formats are distinct and cannot be substituted.

The update table has 14 rows. Run protected-storage first only after the standard
SYSTEM preflight proves the genuine machine root absent. Never delete/adopt an
existing root. The new separate process-admission branch counts only the exact
local no-owner refusal joined to identical before/during/after interactive-status
probes, empty helper census, unchanged root/canary, installed files/version,
original controller/configuration/runtime, no updates.install and complete own
cleanup. Owner UNAVAILABLE and unexplained/delivered/unknown results do not pass.
Actual Kotlin and authentic old S_B source support the probe; the former revision
probe was parser-invalid. This is security refusal, not availability remediation.
Historical 5c54358f remains UNKNOWN. The new native row must run completely.

Seven old NE6 public attempts are known cancellations with collected evidence,
tasks deleted, holds retired and the old baseline unchanged. No second-admin
approval is proven. One closed original-only read recovered existing Down frames:
fixtureadmin, empty unfocused password, no visible second administrator. Those
forensic frames prove neither Down delivery nor profile/key authority. New
review and actual administrator1004/original-user worker1005 proof remain needed.
Different-admin and success-off are separate rows.

The combined reboot oracle retains per-user task ownership and checks selected
configuration independently of active runtime. Desktop list IDs are joined only
within one controller/revision; names are compared across owner replacement.
Explicit-off checkpoint schema4 nests persisted-intent schema2, requiring both
saved resume and interpreted saved-running false before any cleanup OFF. Primary
and recovery candidates are held/reobserved; decoder uncertainty holds. Each
native handle generation gets one close attempt, including false/throw outcomes;
unknown closes remain retained, while known-success numeric reuse is fresh.
Actual old consumers prove causal RED; the private combined batch passed 254
cases with ten platform skips, plus actual inlined 9 close and 46 reader tests.
Native enrollment/full idle and all three ordered reboot pairs remain open.

## Visuals and final delivery

The coverage audit distinguishes absent automation from unexecuted acceptance.
The matrix explicitly leaves Find Best with an already-active TUN unclaimed:
existing native cases start from proxy mode or switch into VPN mode. Related
unit tests cover VPN preconditions and restoration through injected runtimes.
Exact-child-stop has routine coverage, DIRECT recipes, row-specific MCP
artifact admission and matrix mapping. DIRECT native proof and the MCP
native pass remain open. The mapped stage-squat row covers a pre-created
ordinary directory and canary. Reparse-point stage squats and deterministic
connect-first pipe attackers remain without composed native/MCP variants.
Adjacent admission and retained
helper identity defenses have unit tests; a behavioral test of the broker's
specific wrong-client-PID branch was not located in the bounded test audit.
Update traffic checks sample before and after; these samples do not prove exact
downtime or uninterrupted transition traffic. Reboot checks restore intent after
restart and make no continuous-across-reboot traffic claim.
The UAC, updater, reboot, desktop-suite and visual procedures already exist;
their current-source native receipts remain open. The Android 48 MiB heap
document case is outside this Windows-only plan.

Hosted two-tray discovery at `8b5b56dc`, run46367636932, passed with one shared
registration, stable native crops and 14 terminal helper readers. Both images,
contacts and diagnostic frames were opened. Legacy baseline dimensions differ
intentionally; this is partial discovery, not official visual acceptance. Full57
and owned UAC must bind the settled source. UAC requires trusted schema1 native
bounds, two identical crops, verified close and the required MCP procedure.

All five Windows requirements remain open. After discovery closes, freeze source,
tools and installed packages, prove sweep eligibility, run every Windows DIRECT
row and required real MCP shape/longest/largest twins and remaining admissions.
The ordinary owned Windows desktop suite needs DIRECT and MCP receipts. Record
the 16 Windows document cases as partial shared coverage. All 58 visuals need
individual exact-source producer-backed review. Final-content version metadata,
workflow_status, managed pre-push and all five exact-SHA workflows on origin/dev
are required before completion.

## Resumption (2026-11-29)

Continue Windows installed-package GUI/CLI parity in the recovery checkout. The
original checkout has unrelated changes and an out-of-date `dev` branch. Keep
prior source identities, package receipts and operation journals for comparison.
Linux, Android and macOS native and visual acceptance remains deferred.

The approved plan resumes from `1557b750b8281145dc806857d44069da1cdb8f84`,
the verified `origin/dev` source. Managed startup on 2026-11-29 confirmed a clean
recovery checkout with no divergence. The connected MCP transport targets the
original checkout, so recovery operations use `agent_tools/mcp_tool.sh`.
The original checkout's dirty work remains outside this task.

The saved follow-up patch has SHA-256
`e4747d59e47386ad0eb83e2e8843810bd54b1ac2ee876a7dd9ca42cbdf30e601`.
It applied cleanly and restores the UAC crop validation, direct sibling-grant
scenario, bounded original SSH status diagnostic and their preserved regressions.
The coordinator owns integration, shared metadata, this ledger and delivery.
Separate workers own fixture admission, failed-first local validation and the
native consent-window capture extension. Native packets await fixture admission.

Current `matrix-status` shows zero passed records and 22 open requirements across
all platforms. The retained discovery logs extend beyond Claude's final response.
NG5 finished six direct scoped-VPN cases on S_D5. ND4 has three direct passes
and still needs a broker review. NE6 collected the second-admin step-0 frame and
closed the review operation. NF4 was retired with its disk retained. Its
replacement NF5 passed setup qualification, security cleanup and Python install
before enrollment. These findings describe the original fixtures and packages.
The first current status check, for NG5, refused
`connection_generation_changed`. The retained original returned a complete
`remote_intent/changed` refusal when its Unix socket-table read reached 65,537
bytes. The bounded status repair passed offline. Its live check stopped at
`nested_original_authority_changed` before the wider read. The gateway's
`known_hosts` changed on November 25. The fixture worker authenticated a
retained 4,726-byte snapshot against the selected original's recorded authority
using the existing source-pin and device normalization. The current 4,827-byte
file retains that exact prefix. A status-only extension holds the snapshot and
uses it as the original connection's SSH trust while checking the live inventory,
identity key and route. The supported native observation on published `aaf5af79`
positively ended the original `10c9` channel with unchanged held trust and source.
The 26 registered Windows deployments all use the same remote host, and local
inventory supplies no independently configured Windows fixture.

The two checkpoint CI fixes are published as `1557b750` on
`ci/1557b750b828`. The UAC crop fix validates new identity crops while
preserving route focus proof and exact matching. The direct sibling-grant
scenario has local coverage for the original runtime exit and the sibling's
identity, traffic and owned cleanup. The scenario awaits a real Windows
discovery run before adding its MCP and matrix entries.

### Current validation

The restored follow-up's 31 focused regressions passed with no skips. The
retained S_D5 discovery MSI still matches its registered SHA-256 and size,
`d43a2d28de27c0fc5163d5776b41505d3a553dac59bf448e92acd49cd3303df3`
and 131,449,204 bytes, with original product source `14453613`.
It remains historical discovery material.

The carried gateway failures reproduced in the inherited macOS background
scheduling class and in the existing launchd utility runner. Actual sleep
measurements showed timer coalescing. A private owned runner using normal OS
scheduling, real clocks and the existing launchd escape opt-out passed the same
three narrow cases, then the managed failed-first pass passed all 60 tests in
its seven recorded modules with zero skips. The original failure set is resolved.
No test or production source change was needed for that environmental cause.
Complete measurements and managed receipts remain under
`.runtime/windows-parity-20261107/codex/proceed-local-validation/`.

The authenticated trust-status extension passed 14 focused tests, including
its actual preserved-source RED and current GREEN, the bounded original table
diagnostic and local no-connect OpenSSH option parsing. The consent capture
extension passed its 75-test focused run with one PowerShell-parser skip on
macOS, followed by one additional deployment-start custody control. Native
dispatch source-closure validation passed. These are local component results.

The complete initial pre-push pass ran both affected-agent groups (6,017 tests)
and every remaining independent check. Gradle product checks, packaging graphs,
localization, visual tooling and hygiene passed. Two agent-test causes were
preserved and repaired after that pass completed. The frozen reboot runtime pin
lagged the restored sibling source, and three variant-set expectations omitted
`sibling-grant`. The existing failing tests proved actual RED/GREEN on isolated
before/fixed sources. Broader repair checks passed 256 tests with seven
PowerShell skips and 37 tests without skips. The recorded failed modules rerun
before the tooling checkpoint is published. A complete passing pre-push tier on
final contents remains a final acceptance gate.

The tooling checkpoint `ccf5d784` is published on its `ci/*` branch. Its
managed failed-first rerun passed 321 tests with 12 skips after the two local
repairs. All five required exact-SHA workflows passed. Linux passed after a
failed-job retry for preserved Maven Central HTTP 429 dependency-download logs.

The recovery checkpoint `aaf5af79` is published on its `ci/*` branch and all
five required exact-SHA workflows passed. Its 134 selected affected tests passed
without skips. The native `10c9` rerun retained the original refusal and bounded
end reply before publishing the exact original terminal and gateway-reboot
witness. No successor or Windows operation was submitted during that observation.
The original reply, consumed observer and held source/trust checks remain under
`.runtime/windows-parity-20261107/codex/fixture-access-20261129/`.

The older `ee4a2885` original has a version-2 intent and version-1 outer
authority. The same snapshot authenticates its complete original authority, but
the snapshot helper's version-3-only check refused before transport. The bounded
compatibility fix selects only the configured outer `known_hosts` row; the
legacy identity-key fingerprint and every other authority field stay intact.
Its exact original `6a67` programme has the same table limit. Preventive offline
qualification preserves that source and proves its actual large-table failure
before allowing only that exact source's status-only diagnostic. Original raw
capture still precedes any diagnostic; no native `6a67` failure is claimed.
Eight causal cases and the 118-test compatibility batch passed without skips.
The separately fixed original-only observer reruns after the next clean source
checkpoint is published. Every earlier original intent remains an admission gate.

The coordinator also qualified real MCP stdio against the physical recovery
server using the existing normal-QoS runner. It reports the expected checkout
and source. The desktop connector still targets the original checkout. The
cold Windows desktop preparation for `aaf5af79` verified all six archives and
exported 729 offline dependency entries; the full ordinary Windows suite and
its MCP twin still await fixture ownership.

Hosted Windows discovery run `46306651205` ended at its capture step. Its
original logs, 53 scene PNGs, four refusal frames and exact beforeimages are
retained under `build/visual-discovery/aaf5af79d036/`. The two tray scenes and
the open/save dialogs refused. Their native identity and locator causes remain
under investigation; the failed run has no capture provenance stamp and supplies
no completed visual acceptance. The visual fixes and UAC helper remain private
candidate work, separate from the SSH recovery source checkpoint.

The five Windows native requirements remain open. Fixture admission, discovery,
installed-package desktop tests, the frozen 57 currently mapped direct rows
plus the pending sibling row, their required MCP coverage and all 58 visual
verdicts still require native evidence. The capture extension holds its scene
when native session, window bounds or occlusion evidence is unavailable.

### Bounded assignments

Use GPT-6.1 Sol with high reasoning for individual fixes and scenario batches.
Assign each source path and fixture to one writer. The coordinator integrates
patches, manages artifact and source identity, and owns delivery and review.

| Assignment | Completion evidence |
| --- | --- |
| Keeper CI | Completed in the verified `1557b750` baseline with preserved causal coverage. |
| Controller CI | Completed in the verified `1557b750` baseline with source-bound checks. |
| Crop review | Restored with causal RED/GREEN and exact prompt matching. The native second-admin route remains open. |
| Fixture admission | Resolve SSH generation and host epoch, then classify each original VM and retained operation before reusing it. |
| Scoped VPN discovery | On an admitted fixture, collect the broker review and pass resources-grant. Run stage-squat after the other rows. |
| Exact child stop | Prove the scoped runtime exits after OFF while a separately owned sibling retains the same process identity and still serves traffic. Add the missing matrix mapping. |
| Second administrator | Review the retained step-0 image and qualify each permitted route transition on a fresh operation. Prove installation and original-user ownership through the native oracle. |
| Update discovery | Run ordinary success, deny and cancel first. Run reconnect, explicit-off, client-loss and lock cases in a second batch. Run MSI failure and protected storage cases in a third batch. |
| Reboot discovery | Enroll NF5 or its qualified successor. Prove autostart migration before reboot, then run migration, explicit-off and reconnect pairs in sequence. |
| Windows tests and visuals | Run the full in-guest desktop test on the intended SHA. One eligible hosted capture can produce 57 Windows scenes. Open the images in groups of six. The `windows-uac` scene needs an owned Windows VM and native consent-window bounds tied to the retained frame. Record all 58 scenes and their visual matrix evidence. |
| Final validation | Freeze the exact source and package set. Require sweep eligibility, all applicable direct scenarios, the representative MCP twins and remaining MCP admission dry runs. Record Windows requirements, partial document coverage and exact-SHA CI. |

Each discovery packet closes with a correlated terminal and collected native
evidence. Each distinct observed defect keeps its beforeimage and original
evidence, a causal routine regression and the native rerun required by TEST-001.
Keep unresolved submissions on their original status path. Serialize prompting
rows and separate installers and reboots by fixture ownership. Run the final
sweep only on eligible frozen inputs, with the representative MCP runs after
the direct results under TEST-002/007/008.

## Earlier state (2026-11-09)

- Source: the paused checkout's parity commit `a9aed701` is merged into `dev` on
  top of `17587717`, with the paused worktree's reviewed paths ported byte for byte.
- User decisions: commit the merge once tests are green, push to `origin/dev`
  early, and use the existing `scenario-start` family with a closed list of Windows
  scenario names, a Windows adapter and one closed action to approve or deny one
  reviewed UAC prompt. There is no new generic executor. The newer private
  composition (`final-freeze-v3`, 598 paths) was reviewed: 22 paths are taken,
  most of them adapted, in a later commit, and the rest is reported to the user.
- Fixture: clones `be766f0c`, `66ad4aad` and `a218e890` of image `637199a5` run,
  qualified and secured, with Python 3.13.15 and no package, and with no alias,
  screen profiles or lease and job namespaces. They are enrolled only after the
  sources settle. Arch host reboots on 2026-11-07 and 2026-11-08 stopped the
  earlier clones; their disks and stale running reservations stay as they are.
  Those reservations leave room for three running clones, not the four the user
  allows: the reviewed release refuses them, because their lease evidence is not
  terminal, and none is fabricated. Each clone runs its scenarios in sequence.
- Product acceptance: 0 of 22 matrix rows pass, and no package is installed on
  the running clones. Old receipts in the paused checkout are not current. The
  scenario route has run natively for the qualification row, the setup rows and
  the first family; nothing is recorded in the matrix yet.
- Private evidence root: `.runtime/windows-parity-20261107/`.

## Remaining, in order

1. Done: the merge is pushed, and all five required workflows pass on `4d221173`,
   with the Windows helpers on .NET 10.0.14.
2. In progress: the Windows `scenario-start` adapter and host job exist with only
   `windows-ordinary-qualification`. On 2026-11-08 it passed natively on source
   `32d32706`, clone `7bb1f0c0` (the Arch host rebooted and stopped clone
   `34e354eb`): direct context, publish and full runs (an InteractiveToken
   LeastPrivilege task in the ordinary session, exit 7 with exact output, task
   deleted, evidence pulled), then the same through fresh MCP servers with resume
   and a duplicate repeat start. The host outage exposed a status defect: a nested
   reconnect whose channel had definitely ended stayed pending, so the deployment
   status kept returning `recovery_outcome_unknown`. It is fixed with RED and
   GREEN, and a native status rerun is still owed. The first family is in: setup
   rows `windows-python-install`, `windows-msi-base-install` and
   `windows-msi-base-reset`, product rows `windows-packaged-cli-smoke`,
   `windows-disconnected-cli-config` and `windows-streaming-client-interrupt`, and
   the closed `windows-uac-decision` action. First native contact (2026-11-08):
   Python installed on all four clones; the MSI rows needed two reader fixes (an
   MSI property read that returned a list, and a SYSTEM registration read that
   missed per-user installs), then installed 2.2.16 or the 2.2.13 base on every
   clone; `windows-packaged-cli-smoke` passed directly as installed-package. The
   disconnected and streaming rows each parked their owner and blocked their clone:
   the jpackage Windows launcher restarts itself, so a third process shares the
   console and arguments containing `"` arrive mangled (a product defect, fixed in
   `main` by user decision: the original arguments are recovered from the waiting
   parent launcher and used only when re-quoting them reproduces exactly what `main`
   received), and the owner parks on known failures while its
   own children run. By user decision the two blocked clones are stopped with their
   disks kept, and two fresh clones replace them. Both tool defects are fixed with
   RED and GREEN: the console fence admits exactly the launcher's own restart
   child, and a known case failure in these two rows closes what the owner started
   and exits 1 instead of parking. The product fix and its follow-up are in
   `86a6d163` and `04ca7553`; the family reruns on an MSI built from them.
   Integrated offline on 2026-11-09, not yet run natively: the taken tools, the
   reviewed idle allowance for declared product processes, the reboot rows
   (autostart migration, reboot reconnect, explicit off, query owner GUI
   reconnect, document responsive), the proxy-lifecycle rows, and the
   public-update rows with the SYSTEM collector stage (three update variants are
   admitted so far; the UAC, grant and fault variants refuse before any journal
   until their native prerequisites are proven).
   Integrated offline on 2026-11-09 (round 2b), not yet run natively: the
   document rows (`windows-document-acceptance`, `windows-document-cold.<variant>`
   and `windows-document-responsive`), the scoped-TUN rows (only `restart-deny` is
   admitted), the ssh-import-routing row
   (`windows-disconnected-cli-config.ssh-import-routing`), the route marker and
   the matrix observation helper. Built offline after round 2b, not yet run
   natively: the SSH relay row
   (`windows-disconnected-cli-config.ssh-relay-transfer`) with its in-guest SSH
   relay, a stdin key import and refreshes through the relay, connected and
   disconnected; the matrix maps ssh-import-routing to the two SSH rows.
   Built offline on 2026-11-13, not yet run natively: the in-guest subscription
   source of `windows-document-cold.cache-bytes`, now admitted. Built offline on
   2026-11-17, not yet run natively: its closed-state corruption step (one byte
   made invalid UTF-8, the last byte cut, one byte appended; each kept aside with
   the typed status), so cache-digest-bytes maps to the row again; and the GUI
   half of gui-cli-transfer, `windows-document-cold.gui-picker`, which the matrix
   maps with `gui-owner`. No step of its click profile is reviewed yet, so its
   first native runs stop at the first unreviewed step with that step's frame.
   Still to add: the TUN grant collector route, dns-ws-ssh-cache-resources,
   pipe-storage-races, and an in-guest build
   for the complete
   `:desktopApp:test` and the local visual capture. Fix the tool defects
   the review predicted, each with RED and GREEN when proven.
3. Build the same-source package pair, enroll the fixture and re-prove status,
   display wake, lease and counter, direct and then MCP. By user decision, all
   scenarios run in sequence on one VM, updates may chain on it, and sign-in and
   reboot come last. The first sign-in freezes the sign-in source, so waiting
   keeps source fixes cheap.
4. Run each Windows scenario direct and then through its MCP route:
   `windows-native-cli` (15), `windows-installer-lifecycle` (8),
   `windows-scoped-vpn` (10), `windows-owner-lifecycle` (12), the 16
   Windows-applicable `document-persistence-transfer` scenarios, and
   `windows-visual` (3) with all 58 Windows scenes opened and reviewed.
5. Requalify the final source and verify `final-dev-ci` and the five exact-SHA
   workflows.

# Native tool recovery and retained parity history

## Handoff (2026-11-07)

`dev` in this checkout is clean and three local commits ahead of `origin/dev`:
the Windows lane, the 2026-11-05 checkpoint and the 2026-11-06 Windows native
tools. None is pushed and no workflow run covers them. The next task the user
named is finishing GUI/CLI parity.

Most of that work is not in this checkout. The paused
`/Users/karapsin_de/projects/vpn_control` checkout, left untouched, holds it:

- Local commit `a9aed701` on `d24c1904` changes 275 paths, 191 of them absent here.
  It includes the public `source set subscription` fix in `DesktopCli.kt` and
  `DesktopControlMutations.kt` with `DesktopCliSourceModeParityTest`.
- On top are 10 modified and 183 untracked paths, including the updater, lifecycle,
  document and TUN scenario tools and their fixtures.
- The parity ledger is the top of its `agent_docs/work-in-progress.md`, with matrix
  receipts under `.rag_index/native-acceptance` and private evidence under
  `.runtime/windows-parity-20261019/`.

At its last record the app was not installed on any fixture, and all 64 Windows
installed-package memberships and all 58 Windows visual scenes were open. The
user's last parity scope decision, on 2026-10-19, is Windows, with Linux, Android
and macOS native and visual work deferred.

## Earlier handoff (2026-11-05)

The Windows lane commit described below is followed by a local work-in-progress
checkpoint commit of every other lane that was uncommitted on 2026-11-05: Android,
Tart macOS, Windows sign-in, idle and sleep tools, scripts, fixtures and test
enrollment. The checkpoint was committed as found, without separate review or
native qualification, so its lanes keep the open items recorded below. Its next
task, the Windows sleep and related tools, finished as described next.

## Windows native tools (2026-11-06)

This round is committed locally and not pushed. The
Windows sleep route, idle proof, protected sign-in and unlock, display wake,
leases, finite counter and `readiness-reboot` pass natively on clone `246a3304`,
direct first and then through MCP and the CLI on the same sources. That clone was
then stopped by `windows-vm-deploy-stop`, a public blank start and stop passed, and
new clone `34e354eb` of image `637199a5` is running, qualified and secured, with no
alias, screen profiles, or lease and job namespaces yet. Results, failure types and
limits are in the [recovery ledger](tool-recovery-ledger.md); exact private handles
are at the top of `.runtime/tool-recovery/CONTINUATION.md`.

Fixtures now take no unexpected updates, by user decision:
`windows_vm_unattend.UPDATE_POLICY`. Sign-in source is frozen on a clone after its
first real submit, so finish edits to the remote packet, instance, guest session
and embedded login source before that; afterwards use a new clone.

Open: S3 itself cannot run on this guest, which refuses it. The libvirt provider
was not run. Android and macOS stay deferred and R1 and R2 stay rejected. Delivery
still needs the user's push decision, then exact-SHA CI; the full managed pre-push
cannot finish on this Mac.

Same-disk restart has no public route: `windows-vm-deploy-stop` is a hard quit, and a
stopped clone can only be replaced. `powerdown_program`, `existing_start_program`,
`start_observation_program` and `readiness_windows_managed_start.dispatch_program`
have no public caller. Known gaps from the 2026-11-06 reading, none attempted:

1. No route or capability reaches them.
2. A durable powerdown refuses itself: its namespace under the VM root makes idle
   visibility false, and enrolling it also blocks a later reboot.
3. A restarted actor is invisible: the actor identity reads only `qemu-started.json`,
   so lineage, status and the reservation observer report it stopped.
4. A clean stop's terminal lacks `state=submitted`, and an `existing-start` intent is
   an unclassified receipt.
5. Storage: `start` never claims it, while the existing-disk start needs a retained
   claim, and no Windows route settles a pending one.
6. `observe` needs the QMP socket that an existing-disk start requires to be absent.
7. A restarted VM would count against two reservation rows.

## Windows tool-recovery lane (committed 2026-11-05)

At the user's request the Windows tool-recovery lane was committed locally on
`dev` on 2026-11-05 (parent `2efd2569`, not pushed). It holds the nested SSH
transport fix for gateway and local reboots (`test_ssh_gateway_reboot_ended`)
and reusable generalized Windows fixture images: `windows_vm_image.py` with the
`create`, `generalize`, `capture_image`, `images`, `retire_images`,
`disk_logs`, `vm_inventory` and `vm_cleanup` API. Image schema 6 runs sysprep in
the built-in Administrator's elevated interactive session; clone `246a3304`
qualified natively and is left running as the Windows fixture. The commit also
holds routine RED/GREEN regressions for the clone failures F3 to F3e
(`test_windows_vm_image_failures`), the closed reason of unverified deploy
replies (F6a), executable-based VM process detection (F6b), the strict
fixture-home prefix of `vm_cleanup`, the Windows stale-registration projection
(F1), dispatch review of the shipped image module, the private-output harness
fixes, and the 2026-10-28 conservative Windows capacity policy that every
image-round start used. By user decision the creator pre-VM writer `7e8b2dcd`
keeps its frozen source pins and now refuses `source_epoch_changed`. Failure
types, regressions and native limits are in the
[recovery ledger](tool-recovery-ledger.md); original evidence is indexed by
`.runtime/tool-recovery/windows-lane-20261103/handoff.json`.

Open: push and exact-SHA CI were not requested. Native acceptance is still
owed: a `vm_inventory` while clone `246a3304` runs must list its QEMU and
swtpm. The F6a trigger is unresolved; read the next occurrence's `reason` and
`capture`. The F3d guest-side guard has native evidence only. Follow-ups: the
deploy policy's `no_tpm` check matches exact executable names, so a replaced
`swtpm (deleted)` passes it, and Linux, Android and libvirt helpers still
detect VMs by `argv` or `comm` only. Superseded image `0a762488` (holder
unknown) and the failed clone roots `vc-rw-f7619b39` and `vc-rw-ee0d45b1`
wait for `vm_cleanup` or `retire_images` while no VM runs.

## Native tool follow-up (2026-10-28, active)

Continue in `/Users/karapsin_de/projects/vpn_control_tool_recovery` on `dev`.
On 2026-11-05 the user moved `dev` off the verified checkpoint
`2efd2569ce39d86a991b32f68d8e89419360ac5c` with the two local commits above, so
the single already-built Android target APK update must be re-qualified against
the new HEAD before it is collected. The user explicitly
authorized the original Android lease closure and one real PackageInstaller update,
the same persisted Tart macOS restart, and the existing raw QEMU and libvirt Windows
protected sign-in, idle and lifecycle tool verification. Earlier "Windows explanation
only" and pending-approval notes are historical and superseded by this scope.

Intentional source buckets are Android-scoped durable successor/qualified filesystem
continuity and installer orchestration, the Tart renderer and provider qualification,
Windows qualified protected-input/idle/lifecycle adapters, causal regression fixtures,
portable checks under `scripts/`, and affected-test/byte-custody enrollment. Each subsystem has one implementation
owner; the coordinator owns enrollment, documentation, checks and delivery. Shared
source changes require renewed source qualification of affected native scenarios.

Full VPN Control product acceptance, VPN connectivity/reconnect acceptance, product
UI/visual review and the wider installer matrix are **skipped by user instruction**.
The Android update remains required to verify installer orchestration. Mandatory
managed pre-push checks and all five exact-SHA development workflows remain required.
Do not replay UNKNOWN operations, stop the user's VPN/gateway, restart retired Linux,
alter unrelated Virtualization.framework PID 25339, or reuse an old UNKNOWN history for a new effect.
Run at most one actual local test VM. Tart starts only after actual disk, memory and
reservation admission passes; its prior stop cause remains `off_unknown`.
Following the user's latest fresh-VM steering, prepare new remote Windows
fixtures for the positive tool scenarios while preserving the old fixtures and
UNKNOWN histories. Qualify trusted clean assets, account/custody and normal
capacity first; coordinate host mutations with the Android owner and use one
fresh Windows fixture at a time. Full product acceptance remains deferred.

Current original-operation receipts and finite progress are kept under ignored
`.runtime/tool-recovery/native-followup-20261027/`; original evidence remains at
`.runtime/tool-recovery/native-approvals-20261027/` and the single APK's original
`android-head-target-1f2025d9-8e2d-4d2d-8919-f9a785bdf7a7` directory. The
[infrastructure ledger](tool-recovery-ledger.md) retains historical outcome limits.

Android starts `0e75d7ee` and `0ed4b592` are positively closed before any VM fork. The
distinct current1e15 closing-reader correction and original-root collector are
promoted: actual Linux child control `6caaeb65` and fixed-helper collection gate
`a3383cc8` passed with complete original output and child closure. Same-AVD boot,
lease closure and the update remain open. The distinct current-authority template
is promoted after full closing-predicate review and 25 causal controls; it remains
unsealed pending genuine new-boot/native evidence. The latter start refused an
ordinary process's transition to an empty-command zombie. Its failed interval
and original UNKNOWN result remain immutable. A separately reviewed local cleanup
reaped its observer and released all three coordinator locks. Explicit factory
`1c732a53` is promoted after three real owned Linux controls: the old refusal,
two complete terminal identities, and two directory-absence witnesses. Each
retains its original UNKNOWN interval and requires a new whole-host observation.
Observer `ab09df50` has routine real-lock and fresh-context coverage. A test's
incorrect default selector was separately reproduced and fixed with actual
unset-environment RED/GREEN; final combined checks are being refreshed. The
new boot-only recipe remains unbound pending fresh admission. Tart remains off:
latest available memory is 5,790 MiB against 6,144 required despite normal pressure.
Fresh Windows blank-install plans and read-only media/capacity preflights are
prepared under the latest steering. The normal caller capacity mismatch is fixed
while preserving the raw census, every held claim and all old UNKNOWNs. New
source-qualified allocation getter and ordinary/root bridge proofs passed. Fresh
raw Windows fixture `62b489bc` has started once under positive source/terminal
closure, retaining all old claims plus its own 4 GiB. Windows installation,
guest-agent readiness and the ordinary-user session are positively qualified.
Exact new-actor storage registration and a fresh 46 GiB allocation proof passed.
Protected administrator setup `d546cbd2` passed with fresh exact account/boot
checks, protected credential verification, source closure and setup cleanup.
Canonical display wake, lease expiry/restoration and cancellation/restoration
passed. Counter `ee9a19ba` reached terminal with 80 steps and one execution.
Ordinary protected sign-in/unlock, full idle and lifecycle remain open.
Idle refusal evidence identifies unclassified guest jobs, an unreconciled
completed inspection, and a nine-field producer-order mismatch. All remain
blocking pending qualified corrections; historical reservations are retained.
Android lease release still needs an exact owned-transition guard; that source
work remains private while boot-only preparation continues.
The first 9,017-test focused pass exposed three integration
issues; all three recorded modules passed the managed failed-first rerun after
narrow fixes. The Windows capability/path and Git/process regression suites also
pass. The current-authority, Windows harness and Git-byte cohort passed 52 tests;
release hygiene passed. Final native scenarios, source freeze, version note, managed prepush, push
and five exact-SHA workflows remain open.

The independent 2026-10-20 automatic readiness/recovery implementation is tracked
in [its infrastructure ledger](tool-recovery-ledger.md). It runs in a separate
clone; Windows product parity and its original remote operations remain paused.
The ledger records task ownership, isolated fixtures, original job identities,
causal regressions and the incomplete provider acceptance matrix. It does not
supersede the retained parity history below.
Permissions recorded in that earlier campaign do not authorize terminating this
task's retained UNKNOWN work or changing the paused checkout. Use the current
infrastructure ledger and resume guide for those boundaries.

## Recovery delivery follow-up (2026-10-27)

The active recovery checkout is `/Users/karapsin_de/projects/vpn_control_tool_recovery`
on `dev`, starting from `3a753cbe830f5793d19d2b283b5fa3630a0d6d20`. Its Windows
package and Fast Checks workflows failed; Android, Linux and macOS succeeded.
The current patch owns the two CI test failures and the terminal-publication
fixture race found by prepush, their causal regressions, portable capability
coverage, dependency/byte-preservation declarations and required delivery metadata. Original logs and beforeimages are retained under
`.runtime/tool-recovery/ci-completion-20261027/`. Final managed prepush and all five
required workflows for one new exact SHA remain mandatory.

The prepush race's original stderr, timings and whole beforeimage are preserved
in that packet's `prepush-01-gateway-failure/`. The actual old delayed-release
body reproduced an empty-file JSONDecodeError; atomic publication passed the
same synchronized reader/writer schedule on Python 3.12.13 and 3.14.3. Both runs
proved owned helper closure. Evidence and hashes are in `gateway-terminal-draft/`
and the committed beforeimage provenance; these focused proofs do not replace
the final managed pass or exact-SHA CI. The regression also defers its POSIX
fixture import until after the platform skip; both interpreters passed discovery
with `pwd` unavailable and no fixture import.

Native VM/emulator lanes stay closed. The Linux retirement, single Android APK
and installer update, Tart macOS restart and Windows login/idle work need user
decisions after CI is green. Operations `575c610c` and `8042e683` stay UNKNOWN;
no replay, VPN interruption, merge to `main`, tag or release is authorized.

# Paused-checkout parity ledger through 2026-10-20

Retained from the paused checkout at the 2026-11-07 merge. It is history: nothing below is current evidence.

The user resumed Windows product parity, installed-package native acceptance and
Windows visual review on 2026-10-19. Linux, Android and macOS product-native and
visual work remain deferred; all five development CI workflows remain mandatory.
Delivery is to `origin/dev`; no release or host VPN interruption is authorized.
The retained repair history below is historical and does not override this scope.

Startup found clean `dev` at `d24c19047ec15689948404ede40f50c5ec284e77`,
version `2.2.13`, equal to `origin/dev`. Fresh managed exact-SHA verification
confirmed Fast Checks and Android, Linux, Windows and macOS package success.
Read-only `matrix-status` still reports every Windows requirement and shared
document-persistence-transfer open. No product acceptance is inferred from CI.

Current owned work intentionally spans the desktop public CLI adapter and its
causal regressions, this ledger/failure mapping, and fresh Windows fixture/native/
visual evidence. The coordinator owns documentation, source/artifact admission,
versioning and delivery. The CLI worker owns the public mode-only subscription
fix and focused Kotlin tests; independent readers audit public adapters and retained
evidence. One Windows operator owns all fresh guest actions. Private evidence is
under `.runtime/windows-parity-20261019/`.

The first product blocker, `source set subscription` without an ID, is fixed in
the public argument adapter by separating typed validation from optional legacy
translation. Owner validation/revision guards remain unchanged. Actual public
argv/transport coverage produced three failures on the preserved implementation
and passed all five tests on the fix; the 31-test adjacent slice passed. The
packaged smoke now checks human/JSON empty, remembered and explicit-ID selection,
invalid arguments, guards and readbacks. Installed Windows verification remains
open. Exact causal mapping is in `cli-entrypoint/failure-to-regression.json`.

Fresh fixture qualification must bind environment, ordinary account, credentials,
source, package/helper/runtime bytes, architecture, signer, workspace and controller.
`setupReady` never implies `productReady`. Historical closed sessions remain closed;
preserve disks, original jobs/leases/evidence and every failed or unknown outcome.
The retired CP117/MSI start routes grant no authority for new work. Protect the host
VPN and unrelated processes.

Remaining gates are every Windows-applicable scenario from
`native_acceptance_requirements.json` (native CLI, installer lifecycle, scoped VPN,
owner lifecycle, document persistence/transfer), complete DIRECT success/failure/
recovery/cleanup before the matching MCP replay, all 58 Windows visual scenes with
geometry/contrast and opened-image review, final-source/artifact requalification,
routine causal regressions, fresh version/prepush and exact-SHA five-workflow CI.
No product-native or visual result has yet been qualified for this continuation.

### Current source checkpoint and protected Windows files

The complete 51-stage managed prepush passed on the source fingerprint
`925666fba6860e321b5c88d6994c963d3d8f2d631b89366cc39b51c766adc7ed`.
That coherent 275-path bucket is saved in local-only commit
`a9aed70190cff5af2b7123981a976dc9091f7eb1`; it has not been pushed.
Subsequent regression and startup fixes require a fresh final version/prepush
receipt before delivery. `origin/dev` remains the original `d24c1904` source.

The baseline MSI and Python installer have both reached the guest through two
actual physical copies, each with its separate endpoint and transfer observations.
These four DIRECT preparatory operations qualify transfer custody only. The first
full SYSTEM intake failed at the generic single-link file guard. Its guest exit 1
is known; its original host observation remains UNKNOWN and abandoned. The exact
owned parked observer was retired once after independent identity qualification;
the original operation was not replayed or promoted to success.

A separate read-only native observation then found that both exact System32
PowerShell and Windows Installer executables are regular, non-reparse files with
two hard links, TrustedInstaller ownership and protected ACLs. The narrow successor
admits only those two fixed OS roles under protected-writer checks and retains all
observed identity, content, held/named and security comparisons. Transferred files
still require one link. The fixed full native intake passed on Windows PowerShell
5.1: original tool session `80482` exited zero, both raw streams reached EOF and
all 49 held input generations and hashes closed unchanged. Qualified receipt
`12c58a279189481e25139f87ae6d1d8d8ec46110695dd0cf521bf27d6d3b146d`
binds nine directories, four files and thirteen complete ACL observations;
completion is `c513d53ea21371bf2b1375b4b24f17b2569fc3b112ea097c6fa99cd328431d74`.
The canonical three-owner fix and its original-source causal tests are now
adopted. All 28 ordinary-task tests, including the 38-case PowerShell policy
component, passed with the verified local PowerShell runtime and no skips.
MSI signer/product admission, ordinary task launch and installation remain open.

The earlier whole-caller `__name__not` typo now has a registered routine getter and
an authentic complete-source causal regression: the old caller fails before
guest-exec, while the one-space correction executes the actual registered decoder.
The lost-acknowledgement control still retains UNKNOWN without replay. All nine
canonical recipe tests and four capability checks pass with the verified local
PowerShell runtime, without skips. This source-only follow-up does not qualify
Windows installation or product behavior. Evidence is under
`windows-product-runner/system-intake-caller-lexical-recipe-preparation-v1/` and
`windows-product-runner/windows-protected-os-pin-policy-preparation-v1/`.

The following native MSI metadata operation failed before evidence-file creation
or any installer action: guest PID 7820 exited 1 at the first `_Tables` row
consumer with `Cannot index into a null array`. Its consumed status is preserved;
the original host observation remains UNKNOWN and abandoned. The exact parked
host observer was retired once, with positive pidfd exit/absence and full EOF on
the separate disposition. Its original operation is not replayed or relabeled.
The registered complete-body getter now suppresses the two COM method success
values. Authentic before/current PowerShell peers give 24 RED plus four true-void
controls on the original and 28 GREEN on the fix. The nine-path routine proposal
is adopted. All ten canonical recipe tests and four capability checks passed
with the verified PowerShell runtime and no skips. The corrected native run then
passed: original tool session `8394` exited zero, complete 102,640-byte stdout and
empty stderr reached EOF, and all 51 source generations/hashes closed unchanged.
The original guest file handle delivered and closed the verified 74,621-byte
metadata file. Receipt `c3bcb48a850e8bb7eb4c95bb6b3a6e154fbbccca8fa0754c8063db530d9daa4f`
observes the baseline version 2.2.13 and its package identity; it does not qualify
installation. Completion is
`cdb84e1045ee126abbed4c985f75e480e84b29b92d67b2a1f0f4e1ea161a5efa`.
Evidence is in
`windows-product-runner/posttransfer-msi-metadata-rows-cause-preparation-v1/`.

The next source bucket adds the reviewed ordinary CLI/document dispatch, owned
desktop support, isolated failing-MSI consumers, updater/SYSTEM collection,
runtime/lifecycle bodies and input controls. Its 152 source paths and 56 guarded
policy-row operations are now adopted from private handoff `547417a1`; root
adoption receipt is `00be35485d4f780141978f040be83677c33156cabaf79a3270b3d1dac0ae5e81`.
These tooling associations do not close any installed or visual membership.
The canonical 85-test ordinary suite and platform capability checks passed.
The separate source/pin-only EOF normalization is now adopted from `e0ae715b`:
one trailing newline was removed, executable ASTs stayed unchanged and current
hash dependencies were renewed. Historical beforeimages remain exact; the
historical loader's one test-input hash renewal is explicitly labeled.

The original nine-module run then exposed a test-cleanup defect: 263 tests ended
with two failures and 23 errors after an expected causal failure left fake
interpreter globals installed. Three inner `TestCase.debug()` calls skipped their
registered cleanup stacks. The owned `TestCase.run()` correction preserves the
original exceptions and always executes those cleanups. Its authentic whole-source
regression reproduces the leaked globals and failed real Python child launch on
the original, then restoration and a successful child on the fix. The seven-path
proposal `ac3a8e33` and report-only metadata-disposition proposal `b4ba5ece` are
adopted through 18 source paths and 15 guarded policy operations. Root adoption is
`aed19e00210859927735cef1572236c46a93fd7a4c30ee45401c99da9d31db5b`.
The original nine modules now pass together in one interpreter: 264 tests, no
skips, receipt `5bae4b37ca398c2aa8e4b02ea669aa5222dbd1e7b15c9cc78e42864d698667db`.
All ten recipe tests and four capability checks also pass without skips,
receipt `079d6cd50b5568e13677e9f24167f183a0a72d8e7d220f8b35f5e46793be8079`.
Production planner/owner/PowerShell task bytes remain unchanged by this adoption.

The first actual ordinary publisher initialization passed: original tool session
`10294` exited zero, both streams reached EOF, and all 59 held input generations
and hashes closed unchanged. It created only the private qualification directory;
no source endpoint, file transfer, task or installer was started. Qualified
receipt is `b162a00903e362b48c9a88625c2d98fe8c61306b6ac3e51f17c8def63ff84df8`,
completion `652f005569492859ad07c7ac20dd0622d1e5e3b72982ffc6b32e4fc5ccc015f7`.
The following transfer handoff needs an explicit export of the same original
phase's raw native result and plan; its whole-source causal correction remains
private. Initialization will not be replayed. Publisher/responsive-document and
postboot routine enrollment, final version/prepush and delivery remain open.
Three-file publication, ordinary task qualification, Python/app installation and
all 64/58 memberships remain open.

### Fresh fixture admission work

The fresh Arch/KVM deployment is `d493a373-1d2c-4ab0-bfd4-e93575019dce`
at `/home/kardinal/vc-win-d493a3731d2c`, 6 GiB RAM, four CPUs, 96 GiB disk,
loopback VNC 5955, Enterprise Evaluation amd64/en-US and distinct fresh ordinary/
administrator accounts. Setup qualification observed Windows 11 Enterprise
Evaluation 25H2, build 26200.6584, an ordinary non-administrator desktop account,
its Explorer session and the SYSTEM QEMU guest agent. Actual MCP
`windows-vm-deploy-secure` rotated the temporary administrator secret, disabled
automatic sign-in and removed password-bearing setup files; a separate MCP status
confirmed completion. The qualified private context is
`windows-fixture/native-environment-context.private.json`. `setupReady` and
`setupSecured` are true; `productReady` is false. No app is installed yet.

The first preflight refused `package_integrity`: an unrelated missing pacman sync
database advisory precedes the one policy-correct swtpm UID difference. Preserve
the raw native result and helper beforeimage under
`.runtime/windows-parity-20261019/windows-fixture/`. A narrow parser repair and
causal helper/whole-preflight regressions now pass: authentic before two tests/four
designated assertion failures, fixed two passes and the full 18-test module green.
No host package,
repository configuration or CA-directory metadata change is authorized or needed.

Four historical running capacity claims still account for stopped actors. Exact
original start/reset-stop receipts and fresh same-boot PID/start-generation
absence are joined under `windows-fixture/direct-running-claim-reconcile/`.
The Windows operator closed only these four capacity rows through existing
correlated-observation/release APIs after a fresh recheck and copied-ledger guard
qualification. The real closure receipt is
`windows-fixture/capacity-closure-real/closing.json`
(SHA-256 `ef3709fb415eb16cc0fa2978d31684e04c3563d1904c014e0db16d04171ff5c0`).
All eight exact ledger-operation children exited zero with complete raw streams.
Original ledger bytes, jobs, leases, unknown product outcomes, disks and evidence
remain preserved; the three pending 12 GiB claims are unchanged and counted.
The pre-start privileged census found no running VMs; only the new deployment was
then started. No old guest/session was restarted, and no raw ledger edit or guard
bypass occurred.

### Current test-tool and transfer work

The first managed prepush stopped waiting at its unchanged 3,000-second agent
suite limit. The separate original worker continued naturally. Both original
processes are now absent; its final result is 6,963 tests across all 513 selected
modules, with two assertion failures, one error and 200 skips in 3,537.226 seconds.
This is a failed run, not a managed prepush receipt. Full original artifacts and
52 source beforeimages are retained at
`prepush-failure-investigation/natural-worker-terminal-v1/`; the managed timeout
and its separate worker custody are retained under `outer-timeout-v1/`.

Two existing routing-diagnostic tests assumed a Python child had emitted bytes or
exited before a 50 ms measurement. Their actual failures were an empty stderr
prefix and a still-live parent classification. Explicit readiness fixes those
fixtures without changing production measurement budgets; both authentic
before-source assertions reproduce RED and the complete 14-test module is GREEN.
The generated Android batch-shell test also exceeded its 30-second fixture limit
during its first normal case. Original exception output did not retain that
child's raw channels, so the historical cause remains unknown. Separate controlled
latency and changed-file diagnostics preserve their own originals; their canonical
59-method check completed naturally in 1,002.877 seconds with no assertion
failures, one fixture-loader error and one expected platform skip. Both streams
reached EOF and all 50 held sources were unchanged. The loader incorrectly
dedented an authentic method whose multiline string contains column-zero lines;
it failed before the historical child could start. An unchanged-byte class wrapper
now passes the actual before-loader RED/current GREEN and the same real delayed
before-30/current-252 scenario: two focused tests pass in 99.551 seconds, with both
EOFs, positive process closure and all 50 input generations unchanged. The routine
module now has 60 methods; no complete 60-method pass is inferred. The production
generation guards passed their early and final changed-file scenarios. Exact
scope and receipts are `evidence-audit/installer-completion-v1.json`
(SHA-256 `5f4a5739dd52b6afe765c1b824f1724a6dd15d8322b8c42caa0facdb282c4b1b`).

The selected suite intentionally ran serially because its source isolation
reviews were absent or stale. Its measured total could not fit the aggregate
3,000-second command limit. Managed-only consecutive batches of 16 modules retain
the exact original order and complete coverage. A scoped runner owner now requests
the existing cooperative SIGTERM cleanup on timeout and retains the original
process, lease and both streams through closure. Eight new controls, actual
before-source RED/GREEN and the 126-test adjacent slice pass. A fresh complete
managed prepush remains required after all content and version edits.

The unrelated desktop update-watcher fixture now supplies an in-process no-op
sleep function while preserving the production watcher, 300 attempts and
ten-second observer. The otherwise reachable fake executable exits 97 as a
tripwire. Actual JVM before-source RED reaches that tripwire; the fixed five-test
suite passes. The original full-suite timeout's unretained phase remains unknown.
The joined receipt is
`cli-entrypoint/unrelated-desktop-failure/tripwire-causal-v1/summary.json`.

The user additionally requested a reusable MCP tool accepting generated programs
and automatically using saved-file transport for oversized commands. The new
`program-start`, `program-status` and `program-collect` path is in progress, reusing
the existing internal SSH automatic-program transport. A real kernel E2BIG
before any child starts now selects one saved-file plan for the same immutable
program; the preserved owner fails that witness and the fix executes it once.
Status observes the same operation; timeout, disconnect or lost acknowledgement
never permits replay. This owner preserves collected output and operation records;
it does not guarantee remote process survival through an active SSH disconnection.
The 60,000-byte outer command limit remains, with the separate Windows command
limit measured in UTF-16 units including its terminator. The final combined
53-test slice passes. The earlier configured-host DIRECT small/oversized programs and
the matching actual MCP programs all pass, with identical source hashes across
entrypoints, exact argv/cwd/Unicode streams/exit 7, pending reconciliation without
replay, both EOFs and unchanged source closing. The oversized 126,544-byte source
would require a 634,823-byte inline command; its saved loader is 3,735 bytes. The
joined receipt is `program-tool-native/native-direct-mcp-qualification.json`
(SHA-256 `d286099b9a9899e27bde4236b04a7367b3ebf13ff6173737b50c9225ac2f29b1`).
These are SSH tool proofs, not Windows product results. The Windows QGA engine
will compose through the same Python API; no second public Windows language is
advertised.

A final coordinator guard refuses these POSIX-owned program actions on Windows
before importing the POSIX keeper. Three focused client/dispatch tests pass,
including a controlled missing-import failure on the preserved dispatcher. This
seven-line server change required retiring the verification channel's original
source context before preparing a final current-source channel. The narrowly
owned retirement helper passed 16 focused tests, its actual owned-channel exit,
independent process/socket absence, authentic terminal publication and matching
current-MCP ENDED observation. The first read-only probe exposed a default-config
argument mismatch; its original refusal and helper beforeimage are preserved,
with actual before-source RED/current GREEN. The joined receipt is
`program-tool-native/retirement/retirement-qualification.json`
(SHA-256 `4f10f09e419f1e0f97424459b55f40fe8e66e76a0945a0828c384a30c9a6232b`).
No old READY context is adopted, no unknown program is restarted, and a new
current-source channel was subsequently prepared after finite dependency enrollment.

The first enrollment selected 552 of 598 modules and preserved exact coverage in
35 serial batches of at most 16, plus one SSH gate. Its canonical policy is
`676e7fe83f5326c05f65986f2cdbd5721d478f87f0455e4e5ec729ec4b1eeeb9`;
the apply receipt is `dependency-enrollment-final-private/canonical-verification-receipt.json`
under `prepush-failure-investigation/` (SHA-256
`ab1c33d1d31bd98043a8ea0095aba5bbe8541477a65039df8485fb0151b30d45`).
This is dry selection, not a passing prepush receipt.

The new `315960df-9513-4764-a39c-ca602d36df76` channel reached READY and SELECTED.
Its small current-MCP program passed, but oversized operation
`bc6ed15f-36ba-492a-88ac-13eaca58fa10` ended UNKNOWN with `SshConfigError`.
The worker retained only the error class, losing the original message, traceback
and inner admission result. Capture absence is not proof that nothing started.
Exact read-only reconstruction and nine fresh channel observations pass; the
original cause remains unresolved. All 26 original source generations, request,
worker/owner records and raw SDK frames are preserved. The joined read-only
boundary is `program-tool-native/final-748-676/read-only-causal-boundary.private.json`
(SHA-256 `27f37cecb4b0366f7872e9343ac1094788482c045163a4cbfb879cfbf32624ac`).

After proving program owners closed and keeper absence, the second explicit
owned-channel retirement passed native quiescence, its sole exit request,
independent original PID/socket absence, authentic ENDED publication and current
MCP ENDED observation. The original oversized UNKNOWN was not replayed or promoted.
The joined retirement receipt is
`program-tool-native/final-748-676/retirement-315/retirement-qualification.private.json`
(SHA-256 `b11b80b0fff6e4d4522bf6c1b554e750634531f34af4a4c3ad7fcb47076a55d0`).
The two explicitly owned correlations are the helper's entire retirement scope;
all 20 focused retirement tests pass and all original source holds are closed.
The narrow diagnostic fix preserves the outer exception and passes the existing
private capture callback through the same read-only observation; no new query,
retry, admission decision or deadline is introduced. Bounded private evidence
includes phase, message, structured traceback, suppressed typed refusal/context
and captured original status data. Capture/write/overflow failures preserve the
primary failure and custody. Initial admission within the validated operation
scope reports privately then rethrows the same exception; earlier bootstrap,
imports and intent reads remain outside this diagnostic scope.

The final two-module slice passes all 33 tests, including 12 new controls, with
all source generations unchanged and no active SourceSessions. Independent
review is clear. The owned handoff is
`program-tool-native/worker-diagnostics-preparation/owned-handoff.json`
(SHA-256 `903e84d882e2808efc26913dc066bc97d1173abcb3a077b29f0f80f27126bb09`);
its focused summary has SHA-256
`ef63a1728be2b2d63849d2cb4351f84c74f5d67edd9a3941a31a1e4654c72acf`.
The diagnostic policy update is applied as exact SHA-256
`638f701294ac2fd69e40ead2780c4dd28cb17a94dfcffdb5b1fd9fbaeab6bc21`.
It renews three test rows, declares one archival-data beforeimage with no runtime
scope, and adds 11 exact ownership edges without widening directories or globs.
All 20 source byte and identity pins closed unchanged. The apply receipt is
`prepush-failure-investigation/dependency-enrollment-diagnostic-private-v1/canonical-apply-receipt.json`
(SHA-256 `c57ffb8b7a03e0aa93b77aac84365e7cbe23a972fe75f7fba5f668be86d0d29e`).
Dry selection remains 552 of 598 modules with the same 35 serial batches and SSH
gate; no passing prepush is claimed. At that checkpoint, fresh direct/current-MCP
qualification remained open and all seven prepared Windows native requests were
unsubmitted and on hold. The original oversized cause remains unresolved.

The user requested five hours of idle persistence after an unused fresh SSH
channel expired under its original 60-second policy. New independent channels now
emit `ControlPersist=18000`. A complete emitted-prepare argv test fails on the
preserved 60-second producer and passes on the five-hour producer; all 55 focused
tests pass. Connection-attempt and launch deadlines, historical embedded sources
and ended identities are unchanged. Evidence is under `five-hour-idle/`.

Fresh whole-caller checks preserved a missing RPC argument and an absent caller
global, both before guest command submission. Separate native Windows attempts
preserved omitted XML RunLevel for a genuinely Limited task and a 35,599-unit
encoded command that could not start. The saved-source bootstrap then refused a
file owned by Administrators: SYSTEM's default token owner differs from its user
SID. Explicit owner assignment qualified the saved source, and the single V5
ordinary-user task passed its SID, session, non-elevation, quoting, stream and
closure checks. Its exact task was removed and independently absent. The joined
context is `windows-fixture/native-environment-context-qualified-ordinary.private.json`;
the causal map is `windows-fixture/causal-map-after-token-v5.json`. New direct
boot/PID checks also pass the original SYSTEM bootstrap and reject the wrong boot
before file effects. Routine enrollment and matching current-MCP acceptance remain
open; no app or product scenario has run.

Two further infrastructure failures are preserved separately: an absence query
omitted progress suppression and emitted PowerShell CLIXML on stderr; its corrected
native query passes. An atomic directory helper named its C# method `New`, which
PowerShell resolved as a constructor; native failure and positive original-root
absence precede `CreateExclusive` native GREEN. Their canonical consumer is the
new pure `windows_artifact_transfer` producer used by the complete QGA engine.
Exact ACE flags, original directory/file identities, retained token lifetime and
boot/PID closing are being qualified before package transfer. Neither generic
user-program stderr nor product acceptance is inferred from those repairs.
The retained QGA reply/capture owner is also being promoted into the canonical
`windows_qga_transfer` module, with tests exercising its actual consumer rather
than copied current helpers. Private review found reply-cursor, source/capture
closing and exception-custody gaps; the canonical owner and complete emitted
callers now pass independent static review, 42 primary local cases, one
non-replay refusal and 32 fault cases. Single sequential inert streams of the
full 131,228,020-byte MSI and 29,452,944-byte Python installer match their hashes.
The joined local receipt is
`windows-fixture/qga-transfer-preparation/final-canonical-v11-qualification-summary-v2.json`
(SHA-256 `f810171cba11774ea13cd4b2f2a72e5d6dd4fee9d4683413f9ed7f41eeaf0af6`).
These simulated-peer results do not qualify native Windows execution. The final
routine slice has 35 tests: 32 pass and three PowerShell-only cases are skipped
on this coordinator. The owned handoff is
`qga-transfer-preparation/routine-regression-qualification/owned-handoff.json`
under `windows-fixture/` (SHA-256
`908c2475f2e81057cff1d7cdc162724e04150f42ab60de4f9e261587f21ae501`).
All source holds are closed; native causal cases and the complete canonical
direct/MCP procedures remain open. No guest artifact transfer has started.

The ordinary-user task planner, retained PowerShell owner and retained Python
process owner now use their actual canonical sources rather than duplicate
private implementations. The focused module runs 13 tests: 12 pass and one
PowerShell-only case is skipped on this coordinator. This addresses the
routine-coverage gap for the original omitted-RunLevel XML: matching independent
Limited/Interactive native facts are
required, rather than accepting an omitted XML field alone. Exact original XML,
validator source and native 13-control evidence are preserved. Local producer
tests and native PowerShell causal tests are separate gates; coordinator platform
skips do not qualify the original Windows behavior.
Final review also found an extra ComHandler accepted alongside the expected
Exec. The preserved immediate planner fails the actual validator regression;
the fix requires exactly one Actions container and its sole Exec. The current
native packet adds that refusal to 14 controls without changing the original
13-control receipt. Two exact-byte Git attributes protect the canonical
PowerShell owner and raw original XML; all 15 checkout tests pass, including
actual old-attributes conversion RED and current preservation GREEN.

The exact baseline 2.2.13 MSI from successful Windows run 39012808166 is held and
hash-verified on the fresh Arch host, with no guest installation. The pinned
Python 3.13.15 AMD64 installer is acquired and catalogue-verified; native PSF
signature and resulting interpreter admission remain open. Artifact receipts are
under `artifacts/`. No historical guest or connection was restored.

The remaining native UAC visual baseline requires a filtered administrator's
interactive desktop, while the product VM deliberately uses an ordinary user.
An isolated `windowsUacVisual` setup purpose is implemented for a future separately
owned blank visual VM. Legacy four-key setup dictionaries, standard-account
autologon, ordinary qualification, spec serialization and the live product guest
remain unchanged. The final source-bound 49-test slice has two platform
skips. New boot/Explorer FILETIMEs remain exact decimal strings, including values
above JSON's exact-number range; Explorer must be `C:\Windows\explorer.exe`.
Native visual creation/capture is not yet performed; securing and requalifying
the same filtered-administrator session, actual native UAC capture and image
provenance still require direct and matching MCP qualification. The visual
contracts require real full-screen capture, full-pixel comparison, exact-source
provenance and opened scene review; an additional programmatic secure-desktop or
consent-subject observer is not a required gate.
The thin remote collector uses the existing capture-local route and copies the
original owned frame unchanged to `windows-uac.png`; all 12 focused tests pass
and independent review is clear. The coordinator host stamp stays truthful;
actual remote Windows context remains in the original native journals. This
qualifies local collection only, not a UAC scene or image verdict.

### Current trust, recovery and private adoption boundary

The later channel `546de964-29aa-4b9c-8ea6-332b1c549182` qualified all four
small/oversized DIRECT and actual fresh-SDK MCP programs at the final 748/638
source boundary. Each retained exact 147-byte stdout, 17-byte stderr, exit 7,
both raw EOFs, source closing, keeper absence, identical-request reconciliation
and conflict refusal. All 26 original source pins closed unchanged. The 65 SDK
RPC servers are observations and submissions around four actual programs, not 65
program starts. The joined receipt is
`program-tool-native/final-748-638/native-direct-mcp-qualification.private.json`
(SHA-256 `55b5b9302d8e5bc6f6e1f0f3c1e712fc26e1c5e9b5155b38bea4e91153edf612`).
It is separate from the earlier `d286099b` receipt above.

Subsequent `known_hosts` drift makes channel546's original READY authority stale.
The retained old/new hashes are `c907aa5b` and `20bb94d7`; equal size does not
establish equivalent trust, and the change is not an append. Its actor/cause and
key equivalence remain unproved. Do not restore trust bytes or reuse that READY
record. The original drift evidence is
`windows-fixture/known-hosts-drift-before-diagnosis/drift-preservation.private.json`
(SHA-256 `5111993c9951a817612ce13064eba933d01f99d675f5fdf39514debddde9b7cd`).

Two separately admitted large carriers completed automatic stdin source transfer:
470,783 bytes for the exact host-actor cleanup and 1,853,826 bytes for the once-only
original PID4120 status query. The latter retained its original carrier child,
exit zero, both raw EOFs and source closing; no new guest exec or endpoint replay
was submitted. It establishes `created-terminal-observed` for the original create,
including its bound bootstrap and empty probe file. It does not qualify the full
original operation `ba9620b4-e5d3-4f61-82a9-ee4ce38522ec`. That full probe remains
`unknown-unverified`: original local owner57875 and SSH58163 are absent, their
completion custody is lost, and original dual EOF/source closing remain unproved.
The later status receipt is
`artifacts/original-pid4120-status-direct-preparation-v1/packet-final/operator-joined-status-observation.private.json`
(SHA-256 `9d4b748bd9977220031dbb487e48e0d8dea59d640dc972e41ced50625ea58846`).
It supersedes the earlier guest-status UNKNOWN only for that create component.

Stage A applied fourteen exact source/fixture overrides plus policy
`33f6144e` while retaining all sixteen original DIRECT sources through retirement.
Canonical helper `49a9fa28`
and test `ba8be2c2` pass all 37 routine methods in 18.755 seconds; diff check is zero.
Receipt `stage-a-canonical-adoption-v1/root-canonical-adoption.private.json` has
SHA-256 `19a6067480b6baf486631de3364eed1e427587c0b07c1be96158bc1a787371d1`.
The exact owned retirement `9c0d9d65-e136-4baf-b8ec-9e09a20d0cdf` then completed:
retained outer80423 and exit-client2108439 both exited zero with dual EOF,
independent absence and original-channel ENDED publication/readback. Root verified
all thirteen joined records and decoded native output. The adjudication is
`stage-a-native-retirement-546-v1/root-retirement-adjudication.private.json`
(SHA-256 `a405c991fac3d7f6f872d1ec12d1c2820454968a7da91569cf29b6c7562c9fad`).
It preserves the original UNKNOWN/lost-custody limits and grants no trust equivalence.

Stage B's thirty exact source overrides and policy
`b204105250d461301f8f3c4b3f3c70700439293c8bf77152d12d627d7a3456dc`
are now applied against accepted Stage A `33f6144e`. The joined packet is
`metadata-consolidation-final-staged-packet-v1/handoff-final.private.json`
(SHA-256 `050ef135c0d071e457866d5f8854ba5711c5d25dbf71bb76246d2c350c071214`);
root verified all thirty before/candidate generations and seventeen handoff references.
Canonical focused checks across seven modules pass all 203 distinct methods.
The bare-Python run skipped one MCP SDK case; that same case then passed in
`.agent_venv`, leaving no unresolved skip. Root rechecked all 44 adopted source
hashes and the policy after these checks. The code/policy closure receipt is
`stage-b-canonical-adoption-v1/root-canonical-adoption.private.json`
(SHA-256 `df8f3de570f416e399af17b1b41a778e7c0a3b9471f33412ed689c51a5fb4470`).
The earlier bf05 nineteen-test and capture 121-test receipts retain their original
pre-adoption scope. Neither the canonical slice nor the separate bf05 native
status component establishes native product acceptance. At that post-check
checkpoint, documentation/version updates and a fresh channel were still pending.

The order is actual546ENDED, then Stage B exact adoption/checks/source-policy freeze,
then NEW normal prepare/select and current DIRECT/fresh-SDK MCP tool proofs, then
seven freshly generated native callers. Do not prepare a channel before Stage B and
then change its bound sources. At that checkpoint, no fresh channel or full native
rerun had started; subsequent channel267 observations are recorded below. No
unknown operation or consumptive status query is replayed.

All seven complete native reruns remain open, as do all 64 Windows/shared
memberships and all 58 visual scenes. The app is not installed. There is no current
passing prepush receipt or pushed continuation commit. Final source/artifact
admission, validation, versioning, push and exact-SHA CI remain outstanding.

### Fresh channel267 prelaunch and diagnostic retention

The later `26708975-2783-4f95-bd72-cf5bda811155` channel reached READY/SELECTED.
DIRECT small program `2525f4ef` qualified, but oversized operation
`c79d4b6e-12d7-4869-961b-6f0e1e8895c4` raised prelaunch `SelectionUnknown` through
`automatic.bind -> _route_sha -> selection.selected_route_options`. Its original
job/intent/owner/child/terminal are absent; all thirty source pins stayed unchanged.
The original cause remains UNRESOLVED; no matching MCP program had started at that
failed checkpoint. Later distinct operations are recorded below.
Evidence is `program-tool-native/stage-b-b204-native-v1/oversized-original-failure-before-diagnosis/`.

Actual diagnostic1 then lost its own result/raw bytes while serializing captured
stderr bytes as JSON. This does not explain c79. Separate local complete-entry
controls reproduce that failure, v2's empty binary readback rejection and v3's
same-byte replacement adoption; private v4 corrects them in nine inert cases with
zero network/program starts. The map is
`program-tool-native/stage-b-b204-native-v1/diagnostic-retention-qualification-v1/handoff.private.json`
(SHA-256 `4ba329a1ace321624a528eb1a008dfcf64531aeb736d6e453725efbe998eb2c1`).
Actual diagnostic2 (exec59233, natural exit0) then built `PlannedArgv` once, with
four complete zero-exit same-call admissions, full raw streams and source closing.
Its twelve traced `FileExistsError` events were caught existing-directory/lock
handling, not `SelectionUnknown`/`ChannelUnknown`. No program/argv was executed and
no canonical fix was made. This current observation does not recover diagnostic1's
LOST outcome or establish c79's cause.

The preceding b204/0b0d source window qualified all four SSH tool cases: retained DIRECT
small `2525f4ef` (without rerun), new DIRECT large `e5ffaccf`, MCP small `1ee7a205`
and MCP large `7e6ed39d`. Each has exact 147/17-byte stdout/stderr, exit7, owner
closing, raw dual EOF, source closing, keeper absence and duplicate/conflict checks.
Large 634,823-byte inline argv becomes a 3,735-byte saved-file loader. Root verified
274 physical records and thirty source files through unchanged full generations;
41 SDK RPC servers represent four actual programs, with zero Windows guest actions.
The joined proof is
`program-tool-native/stage-b-b204-remaining-proof-v1/native-direct-mcp-qualification.private.json`
(SHA-256 `f88104b12b0fdfe995ef362d312915d7c6044205f04028430c87b25a761858ba`),
with root adjudication `root-four-program-adjudication.private.json` in that directory
(SHA-256 `fba549716ff1d11e5accd09f22a24af79bf7c59be26da58840b6df7249ab8671`).
These results leave original c79 UNRESOLVED and diagnostic1 LOST.

A private routine candidate retains the 37 retirement methods and adds nine exact
whole-entry diagnostic controls: 46 GREEN in 4.429s, handoff
`channel546-diagnostic-retention-routine-v1/handoff-final.private.json` (SHA-256
`61bfb1d43c4fcca93a878568536df751a5c146e78df53241456bb2eecddafb63`).
Their exact routine wiring is adopted; source-current canonical diagnostic46 passes
in the final 88-method check below. These three wrapper routine-enrollment gates
are closed; canonical37 alone was never their causal RED witness.

The seven bf05 callers' local guest17/request7/whole-outer18 GREEN preceded native
submission. The first prerequisite b7 then reached original-operator UNKNOWN
(observation98/exec73992 exit1) across a terminal-publication gap. One later pure
LOCAL status recovered the original component terminal and matching owner-close:
exit0, dual EOF, qualified inner result and source closing. Root held 442 physical
files/221 source rows unchanged; no new start or remote query occurred. Receipt
`windows-fixture/seven-engineering-b204-native-v1/root-b7-recovered-component-adjudication.private.json`
(SHA-256 `89b4fd740117f0f0e42d07f3451f7907b17ce53ae26cdc7e5c248bf0f5e2c426`)
qualifies that recovered component, not original-operator success. The remaining
six callers are held. The final private program candidate e286 has actual whole-
worker before0b0d UNKNOWN/current redacted PENDING until the exact original publisher
naturally closes; late known terminal validation stays strict. Its separate private
9f1 false-PENDING foreign-operation defect is corrected to UNKNOWN without actor
lookup. The program slice passes 37 methods (25 retained+12 new), 15.857s, under
`program-source-closing-gap-private-v1/handoff-final.private.json` (SHA-256
`577992cb58251d263b41fb36293c963f68e69e56040152b4766e206c14f8d807`).
Stage C adopted it; final source-current canonical program37 passes. Routine
enrollment is closed; fixed-source native proof remains OPEN.

The final recipe S preparation recorded 31 adoption targets, 32 current readers
and five routine methods, including whole manifest-path DIRECT/MCP, actual old312b
post-exec replacement RED/fixed d03 GREEN, FIFO and three terminal/EOF routing
variants. The missing-POSIX-capability witness is old3 ERROR to current5 declared
SKIP, not native Windows execution. Its live UAC producer consumes the exact
normally registered helper; original N and all seven identities remain frozen,
without successor launch authority. Handoff
`windows-fixture/native-packet-recipe-successor-v1/final-successor-handoff.private.json`
(SHA-256 `e85de32ad4f637f8e04ca9a0e75efca393750d6c5728341c929891a316d2db3f`).
Recipe S is adopted, with its final five source-current methods passing after the
fixture-isolation correction below.
Existing canonical UAC
foundations plus private31 foundation and13 whole-outer passes create no new
canonical feature, visual-purpose VM, screenshot or native visual acceptance.
Stage C applied 42 exact source/fixture targets and policy9e558, with candidate
closing and policy last; receipt `stage-c-canonical-adoption-v1/adoption.private.json`
(SHA-256 `ed41525cdd58151ddd4775d5fc1d7dae88ac0be33a13b4ba7eb2b1b3313fa81d`).
The first canonical88 run remains FAILED with two recipe routing setup errors in
stdout-EOF and dual-EOF: `inspect.getsource(guest.qualify_instance)` unavailable.
The fixture imported a canonical test alias while staged source was active, then
left its global guest/package binding pointing to deleted temporary source. This
was a test-fixture isolation defect, not a product/native failure. Handoff
`recipe-routing-canonical-failure-private-preparation-v1/handoff-final.private.json`
(SHA-256 `c095504a2dea32bfbf22bc9efcdbf5bda82b91485df9cd35ba2088aad6e1dd5f`)
preserves the original errors and source beforeimages. The strengthened same
routing oracle produces actual old-boundary RED3 failures/0 errors under a preloaded
worker, then fixed five-method GREEN, covering three cold variants, warm normal,
and exact module/parent-alias restoration. Earlier preloaded-old PASS was masking
evidence, not a causal witness; two private pretest import/setup mistakes remain
separate retained harness failures.

Stage D adopted only boundary41806/helper0a51 plus policy3a4eaf, leaving production
e286 unchanged; receipt `stage-d-canonical-isolation-adoption-v1/adoption.private.json`
(SHA-256 `421242a931c19fa6a335ea22f2097308bc2bdb3d0a6e432ea93872a8005ede4e`).
Its final canonical check passes all88 methods in16.885s (program37, retirement/
diagnostic46, recipe5) and fresh platform probes (two import/seven capability),
with all43 held source hashes and full nine-field generations closed unchanged.
Joined receipt `stage-d-canonical-isolation-adoption-v1/joined-validation.private.json`
has SHA-256 `e0d15f8f9224e060b5b3381c19a9089e96c121bbb671e72d3b8543f973b72e37`.
These local routine-enrollment gates are closed at the final source. Earlier
four-tool proofs retain their b204/0b0d scope. At that checkpoint, fixed-source
native first fresh T and the remaining six callers had not run, and full current
prepush had not started; subsequent first-caller/prepush observations follow.
No push or app installation has occurred. The task, all64 Windows/shared memberships and
all58 visual scenes remain unfinished.

### First post-adoption caller4835 refused before program loader

Original operation `4835b6ea-e758-44b0-b024-0972f8fe6594` remains UNKNOWN. Its
130,341-byte wrapper carrying114,293 source bytes transferred through automatic journal
`b9ab4023bd544d08a5e0451e18b67260`, but selected-channel admission refused before
the program loader. Typed refusal is `master_closing` / `fd_changed`, wrapped by
`SelectionUnknown` / `SshConfigError`; the exact changed FD/master type and original
cause remain UNRESOLVED. The program launch capture is null, with no captured
program bytes or EOF proof. This is not an executed-program or Windows acceptance
result. Original evidence and all84 reviewed source pins are preserved in
`windows-fixture/post-program-adoption-prerequisite-preparation-v1/native-run-v1/first4835-unknown-preservation-v1/preservation-index.private.json`
(SHA-256 `86702dc6f43df4af79d9b89ec1747d17b843880821ca9e02cfa3cc854519cbf7`);
its automatic-journal complement `b6c8df1f` records absent execution-intent and
submission-returned files. No replay or remaining-six start is authorized.

A separate private FD-enumeration false-refusal case is now causally qualified:
authentic whole providerfb8dfa observes listener3 then a removed listed FD99 and
returns `fd_changed`; candidate179c97 positively joins the listener and passes.
The one-line change skips only per-entry readlink `FileNotFoundError`; missing
required listener, changed birth/lost stat and `PermissionError` still refuse.
Private55+4=59 methods PASS16.824s. Handoff
`master-fd-enumeration-private-v1/handoff-final-v2.private.json` (SHA-256
`009c4f96e8e71e621d36d848a9b2bbe578c00527b047cc9a90faf24f838bd205`)
binds qualification523eda03 and source freeze63deda28. The unchanged same case
naturally ERRORs with `fd_changed`/exit1 when whole beforefb8dfa is selected as
CURRENT, and passes with179c97 in the59-method suite. The skipped original entry
is unclassified; this controlled case does not identify the original4835 FD/type
or cause. Private test-placement, witness-order and report-writer preparation
failures remain separate retained harness observations. Actual267 retirement and
subsequent FD-fix Stage B adoption are recorded below.

Original frozen8e55 prepush90637 naturally FAILED with one gateway fixture
`writerAliveAtReturn` assertion; all managed workers closed and root returned1.
Its injected writer used a .16-second sleep, so sufficiently late observation
invalidated the liveness assertion. The original scheduling specifics were not
retained. The fix holds that exact writer on an owned Event until its actual join;
the same existing routine adds a bounded delayed-base-join condition. Authentic
full before plus that identical fixture condition naturally REDs at the unchanged
assertion, while Event-release current GREEN and the14-case private class pass.
This is a local test-oracle mechanism, not original4835's native cause. Handoff
`gateway-stage-prepush-failure-private-v1/handoff-routine-final.private.json`
(SHA-256 `f0d24c0a8d451fa66f3ebb5809ec6eda36da740a2a6b954a9a96031f5ed0d00e`)
preserves exact before/control/fix boundaries.

The twelve-source retirement-profile/gateway Stage A is actually adopted:
helper18ab, retirement testcf8, gateway testa854 and policy21df. Receipt
`stage-e-profile-gateway-adoption-v1/adoption.private.json` has SHA-256
`468884d65bd012a5c7de152ad1b336331713abc15b004fce4a8ac89ea3b028b4`.
Canonical retirement50+source-stage52=102 PASS36.782s; the historical output filename
`canonical-64.stderr.bin` does not change that count. Pure LOCAL real-original
preflight qualified17 program members/50 held proofs and both absent execution
markers, with zero native calls/exit claims/source16 changes; receipt
`stage-e-profile-gateway-adoption-v1/local-original-preflight.private.json`
(SHA-256 `4ec358ff3dcaa78ab471ef31c828a331ef49949111620fdf23ecdbda04578992`).
That preflight made no native claim. Subsequent once-only retirement
`3f7beb36-9cb7-44ca-920c-d32f5e784060` naturally returned0 on originalexec11155;
the normal publisher and final original status are ENDED, with nativeActionAllowed
false. Native probe, inner exit0, exit request, independent absence and final status
all retain complete dual EOF/zero exits. Root qualification holds98 records,
including all50 historical proofs and16 unchanged sources:
`windows-fixture/267-retirement-preparation-v1/retire-call-preparation-v1/root-qualification.private.json`
(SHA-256 `f49f564a8188c76ddbcabef82bfa1185e63cbfe2e9ddf95422534cbc28aff26e`).
This closes only original267; original4835/c79/b7 outcomes remain unchanged.
FD-fix Stage B then adopted exactly four reviewed sources (provider179c/teste5b5/
fixturea3ab) with policy21df unchanged and no policy write; receipt
`stage-b-fd-adopter-private-preparation-v1/adoption.private.json` (SHA-256
`6ed71d3b02276f5daa1f148ba676a3474e5d9980c252ddde45c4de43cd7b4002`).
Fresh provider59+retirement50=109 PASS14.526s, originalsession7246 natural0;
`canonical-focused.stderr.bin` in that adoption directory has SHA-256
`eeebbd4eb137ec7ce422c37fdc320e714346cdd5c239dfb96d7aeaf40b16af68`.
The FD routine-enrollment gate is closed at the adopted source, without identifying
original4835's cause. At that checkpoint, four-tool proof and native-seven successor
plans were private and no new channel had been created; later observations follow. No passing current prepush or push exists. All other
native callers remain unstarted; the app is not installed and all64 Windows/shared
memberships and58 visual scenes stay OPEN.

### Current four SSH tool proofs after267 retirement

Fresh channel `11dda7ac-6cad-4eb1-9bd4-d46f8a9ade94` was prepared, observed READY
and selected with idle18000; all three original calls naturally returned0, receipt
`3af388db4117b0c465e1855d050cdc6b271e524111efabc64f1000ba6bf1423d`.
Four actual programs (DIRECT small1870/large851d, fresh-SDK MCP small0e5f/large4ea8)
qualify: deliberate exit7, exact147/17-byte stdout/stderr, complete EOF/source
closing, same-ID/same-PID duplicates and changed-body conflicts. Large126544-byte
source uses automatic saved-file transfer within the60000-byte command bound.
Root joins33 unchanged source generations/hashes,608 held records/5207328 raw bytes
and141 local actors positively absent;66 SDK RPC servers are four program starts.
Proof `program-tool-native/post267-stage-b179c-native-v1/native-direct-mcp-qualification.private.json`
has SHA-256 `e85c9f444ce53089cd674deaa68c8a542faeada32fdfbef4fe551cc0f732306a`;
root closing `e1840795` preserves original unknowns and old267 ENDED.
Before these calls, source review found normal `SystemExit(0)` skipped d03's
post-exec guard. Engineering21's finally loader guarded all four actual calls;
the reusable getter fix has actual natural-process before/current RED/GREEN.
Stage F then adopted six reviewed source/fixture paths and policy688 last, receipt
`stage-f-held-sdk-recipe-adoption-v1/adoption.private.json` (SHA-256
`9e20ef17160d80e3f504fcc4ed76026854127de7e40505a8c270ff19fe3ca4f3`).
The existing five-case family passes canonically in5.678s, original25904 natural0,
`canonical-five.stderr.bin` SHA-256
`3cfcd30e55440b7f731ee02b59e5c377885706a7fe6c8c8d2193f614b2cc742b`.
This source-current unit regression gate is CLOSED, with no production/native
failure claim. Policy renewal changes only two existing pins/three scope edges;
selected source16/core/e286 stay unchanged, so the four tool proofs remain valid
for their consumed runtime sources. At that checkpoint, Windows-seven execution
was pending and these tool proofs had made no guest action. Subsequent DIRECT
native observations follow. The app is still not installed. All 64 installed-package
memberships and all 58 visual scenes, fresh prepush and push remain OPEN.

### Current Windows prerequisites and remaining acceptance

DIRECT and fresh-SDK MCP infrastructure qualify canonical probe, six causal
cases (expected three RED/three GREEN) and XML policy (before `TOKEN_TASK_XML`,
current 14 GREEN), with natural exit 0/full EOF/source/owner/PS5 actor/boot closure.
Prior QGA/namespace/diagnostic routine gates remain qualified; full chronology is
in [the failure map](parity-failure-regressions.md). Original `8ced` guest and
`9226` host-operator UNKNOWNs remain unchanged; guest PID `6244` has a separate
known exit 1. Host-only retirements and exact old-three cleanup qualify; fresh
causal scopes/later MCP probe remain retained, without replay/child-absence claims.

Managed prepush `93618`/PID `81475` naturally failed/fully closed at its first
release-hygiene command; preserved logs remain in
`checkpoint-prepush-current-prerequisites-v1/`. No passing receipt follows from it.
Authentic failed-script `e007` bytes/name remain unchanged; exact path/SHA archive
correction `0894` has whole-before RED/current six-case GREEN (`e9bb6599`).
Core nine-path adoption `a714b1e0` fixes isolated diagnostic import, stale capability
counts, direct-entry discovery and host `generation` shadowing; canonical recipe
eight/platform sixteen pass with explicit PowerShell/no skips. The host whole-entry
causal pair retains actual TypeError/virtual-FD evidence; actual read separately
qualifies `3b46c5e7`/`5a2ae30f`. Private controls do not qualify installed acceptance.

Late self-review separately found the test Path alias reset by Python 3.14's
initializer. Preserved `117de` constructor RED/current `42933` GREEN uses an
alternate-root peer; no whole alternate-checkout/native flow is claimed. Two-path
successor adoption `e39a449b` updates that boundary and policy `939e` only; current
standard-module host routine passes one case/no skips (`df9b69b5`). The earlier
core eight/sixteen results precede this alias successor; fresh prepush remains due.

At this evidence checkpoint, the source hold was released and bindings were being
renewed for four unchanged, still-unsubmitted DIRECT preparatory operations:
MSI endpoint/transfer and Python endpoint/transfer, producing two physical copies.
Those preparations close no product membership; full product-scenario MCP remains
required. The app remains uninstalled; all 64 installed-package memberships and
all 58 scenes remain OPEN. Baseline/fixed-package acceptance, visuals and fresh
final-source prepush/dev delivery with all five exact-SHA workflows remain required.
At this evidence checkpoint, no commit or push had occurred.

### Retained-evidence reconciliation

The stale companion count is already resolved by the final retained O qualification
at `.runtime/mcp-ci-d24c19047ec15689948404ede40f50c5ec284e77-readonly-O-2026-10-17/final.json`
(SHA-256 `9f116cd5808ce3e3ddf7fd61e4c20cb71e9f878394dc9516a9a12e49082a3278`).
Its independent resource closing at
`.runtime/mcp-next-O-collector-owner-preparation-v1/closer-template-v1/actual-O-resource-closing-v1/closing.json`
(SHA-256 `784a57775afca707ed39827c07695fc2ae90cfc481f521c4014a762edb24088b`)
qualifies validation/resource closure with no native product claim or collector replay.
The failed N report remains unchanged: its sealed Linux plan had 102 entries but
the companion expected 99. O retains those obligations and adds the original
receipt test plus its new regression: 104 Linux obligations (93 Fast, four direct
cleanup, seven direct enrollment). The separate Windows tooling plan has 102
retained identities plus the Function source-body routine, totaling 103.
These source-bound tooling results need no duplicate broad audit solely for the
old count mismatch. They do not qualify current deployed product callers.

The current Windows matrix has 48 memberships (CLI 15, installer 8, scoped VPN 10,
owner lifecycle 12, visual 3); 16 shared document scenarios also apply to Windows.
The Android-only 48 MiB case remains deferred. All 64 applicable memberships are
open. The manifest requires 58 Windows scenes, including eight native surfaces.
Private reconciliation and verified identities are in
`.runtime/windows-parity-20261019/evidence-audit/summary.json`.

## Earlier MCP repair history

The user deferred the Windows parity plan on 2026-10-15 and requested the
MCP/tooling repair described below. The later instructions in the active chat
permit subagents and authorize stopping all prior unknown or historical test VM
sessions and SSH connections before fresh validation. Preserve disks, fixtures,
source edits, original evidence and durable job/lease records; no purge or replay
is authorized. Do not resume Windows product acceptance, H14, visuals or the original
Windows plan without the user resuming it. Linux, Android and macOS product-native
and visual work also remains deferred. No release.

The latest pushed repair checkpoint is
`a5cd9b73d49ff0b52f4a04a29a9122d4fe48b173`. Its preceding cold full audit
passed all 7,421 executed tests, including the separate SSH gate, and its fresh
managed prepush passed all 17 commands. Those receipts qualify that checkpoint
only. Windows then reached previously blocked tests and failed its CP117 step:
497 tests, 11 failures, 100 errors and 148 capability skips. The selector did
not broaden its input: 206 existing methods became reachable after seven module
setup errors were repaired, and 30 new routine cases passed. Keep all 67 explicit
test specifiers and every applicable native scenario.

Original Windows logs, all 111 failure blocks and exact checkpoint beforeimages
are retained in `.runtime/mcp-ci-a5cd9b73-windows-failure-v1/` and
`.runtime/mcp-ci-a5cd9b73d49ff0b52f4a04a29a9122d4fe48b173-readonly-v19-2026-10-16/`.
The finite repair covers inert POSIX recipe/source contexts, genuine local POSIX
capability boundaries, strict byte inputs and complete-program carriers, and
native PowerShell fixture prerequisites and output contracts. Production source
authority, private-file custody, ownership, non-replay and command/chunk bounds
remain required. Original failures stay failed; each new cause needs its actual
preserved-source RED and fixed-source GREEN, routine coverage and applicable
native CI proof. The checkpoint's Android, Linux and macOS workflows passed; no
completed delivery is claimed for it. Fast Checks failed two actual emitted
Android transport fixtures at their 150-second outer timeout. Their original
supervisor budget was 1,800 seconds, but the blocked phase and detached-worker
closure were not retained. Keep that original outcome unknown; do not infer a
slow interpreter, raise the timeout blindly, replay an unknown operation or
delete its evidence. The exact logs and 23 immutable inputs are preserved in
`.runtime/mcp-ci-a5cd9b73-fast-failure-v1/`. A fresh inert local diagnostic must
observe the same submitted supervisor through its natural terminal outcome,
with phase/stack evidence and both streams, before selecting a repair.
The original CI collector and Git SDK closed with
their unchanged source brackets and all 87 HTTP children reaped. A GitHub TCP
timeout is retained separately from the definite Windows failure.

The corrected focused slice passed 653 tests on both Python 3.12.15 and 3.14.3,
with 141 platform skips per run. It includes both original emitted Android full
flows and all 82 Windows workflow specifiers. The preserved native-caller
counterfactuals failed their seven positive cases on each interpreter; fixed
cases passed. Namespace repairs retain the actual source filenames and genuine
module imports. Public-source custody still refuses oversized or changed inputs;
private and undeclared inputs retain the original reader's authority. A physical
read demonstrated access-time changes alone;
stable generation comparisons retain all nine ownership/object/size/nanosecond
fields. These local results do not claim native Windows acceptance.

The fresh inert Android diagnostic completed naturally in 72.295 seconds, with
both streams at EOF, the supervisor reaped and the original worker terminal.
It did not reproduce the historical Linux timeout. The two test callers now
derive their 1,820-second capture bound from the unchanged supervisor's 1,800
seconds, its existing five-second wait and 15 seconds of fixture cleanup grace.
They retain uncertain journals and every observed raw prefix, and close only
the harmless subprocess handles they actually created. Six routine controls
cover real EOF/raw collection, partial timeout streams, owned-child closure,
storage failure and registered cleanup retention. The original two bodies and
scenario assertions remain intact. Actual retained caller code failed under a
scaled cutoff; the fix passed with identical saved child bytes, arguments and
READY-to-release input timing. The original Linux blocked phase stays unknown.
Evidence and closing receipts are in
`.runtime/mcp-repair-execution-2026-10-15/focused-final-v22/` and
`.runtime/mcp-android-direct-timeout-diagnostic-v1/actual-whole-worker-001/`.
Fresh final full audit, managed prepush and all five exact-SHA workflows remain
required. Previously closed environments remain closed; no release is authorized.

The following paragraphs retain the earlier checkpoint history and evidence.

The first repair delivery, `843c4740474a7b1c4038c51f7a941500dae0ce01`,
passed the managed prepush (6,695 pooled agent tests, 186 platform skips) and was
pushed to `origin/dev`. Windows CI then failed importing the core source capture;
that SHA is not a completed delivery. Original logs and ten exact beforeimages
are preserved in `.runtime/mcp-windows-core-capture-failure-843c4740474a/`.
CPython 3.12.10 gives pathname and descriptor `ctime` different Windows meanings;
the old loader compares them directly. The original exception did not retain its
failed field. The repair preserves full generation checks separately for each
API and cross-binds comparable object metadata. A preserved-function regression
and the native Windows counterfactual distinguish this mechanism; final new-SHA
prepush and all five development workflows remain required.
The unchanged-file assertion reproduced RED on the exact preserved function and
GREEN on the fix using physical file IO and the documented Windows metadata
projection. The expanded 28-check slice passed, with two native Windows bootstrap
skips; 102 selector and seven workflow/checkout controls passed. A macOS temporary
path alias in the new wrapper initially failed after successful capture; its
beforeimage and failure remain preserved, and resolving the owned fixture root
passed the same assertion. Evidence is the packet's `causal-local-v1/`,
`causal-local-v2/` and `dependency-review/`; these local results do not claim
native Windows acceptance.

Fast Checks on the same first SHA was subsequently cancelled after 45m14s;
GitHub's annotation explicitly says the 45-minute job limit was exceeded. Its
agent-test phase consumed 40m43s after setup, and 13 later steps never ran.
There is no per-module timing artifact, so no particular slow or hung test is
inferred. Original logs, selection and beforeimages remain in
`.runtime/mcp-fast-checks-timeout-843c4740474a/`. The workflow repair gives the job
90 minutes and the agent-test phase 50 minutes while retaining every command,
selection and the existing managed-command bound. Causal coverage runs an inert
saved producer under scaled real deadlines read from the original/current
configuration; the actual new-SHA GitHub run remains required proof.
The identical completion assertion was actual RED on the preserved 45-minute
configuration and GREEN on the fix. All four deadline controls passed, including
refusal beyond the 50-minute phase cap; 102 selector and nine workflow/checkout
controls passed. The parser found no errors across 1,344 source versions, and
all five saved-producer children closed. Exact raw streams, markers and identical
producer bytes remain in `.runtime/mcp-fast-workflow-budget-843c4740474a/`.

The healthy local prepush v8 was deliberately cancelled before that workflow
edit. Its 3,280 partial timing observations are not a passing receipt. Exactly
one guarded signal went to its owned runner; the worker/session/fixture closed,
the lease is free and source closing matched. Evidence is
`.runtime/mcp-repair-execution-2026-10-15/prepush-final-v8/cancellation/`.
Fresh final prepush and exact-SHA delivery follow the final workflow/content edit.

The second delivery, `c68058eb64f8452207bf2091bd2950e5a06231da`, passed a
fresh managed prepush (6,660 pooled tests, 184 platform skips) and was pushed.
Windows then passed core import, all seven fingerprint checks and all nine
collector controls. Its new native counterfactual stopped at the fixture's strict
metadata assertion: `os.utime()` did not establish distinct creation/change
clocks. The actual fixed capture had already succeeded. The original failure,
numeric metadata and exact beforeimages remain in
`.runtime/mcp-ci-c68058eb-failure/`. The fixture correction must physically set
and verify the owned file's change clock, retain the strict assertion and prove
the preserved original capture RED and fixed capture GREEN on Windows.

macOS on that same SHA failed the resource-monitor test's assumption that a
50-millisecond timeout always lets a fake child journal its startup. The monitor
retained the uncertain receipt and live child. The original log and exact
beforeimages remain in `.runtime/mcp-ci-c68058eb-macos-failure/`. Deterministic
dispatch/timeout coverage must preserve one attempt, no replay and child survival;
the original physical subprocess scenario and fresh native CI remain required.
Neither failure authorizes relaxing production guards or claiming that SHA green.

Both fixture corrections reproduced their retained assertions RED and passed
GREEN. Windows' portable clock model retains physical file/descriptor IO; its
12 controls passed without skips. macOS used actual owned subprocess dispatch
with a gated child journal; all 15 routine controls passed without skips, with
one dispatch, an uncertain receipt and an advancing surviving child. Every owned
test process closed. These are tooling fixtures, not deferred product acceptance.
Evidence is `.runtime/mcp-core-native-setup-c68058eb/summary.json` and the macOS
packet's `focused-v1/causal-summary.json`; actual new-SHA Windows CI remains required.

The new dependency declaration initially omitted the exact original macOS test
hash. Selection correctly refused it. Its preserved manifest reproduced RED;
adding the reviewed original hash passed the same selection and all 102 selector
and checkout controls, retaining every scope and historical pin. Evidence is
`.runtime/mcp-repair-execution-2026-10-15/fixture-dependency-check-v10/`.
A physical Git `autocrlf` roundtrip also reproduced RED with the old attributes
and GREEN with exact byte preservation for both new macOS inputs; the Windows
beforeimage stayed exact under both. All eight Git children and temporary roots
closed. Evidence is the Windows failure packet's `checkout-roundtrip/summary.json`.
Fresh versioning, managed prepush and all five exact-SHA workflows follow these
final content edits; none of the retained failed runs is relabeled successful.

The user's subsequently identified current SSH client is explicitly excluded
from cleanup. It received no signal. Previously closed sessions remain closed;
no global-zero-SSH claim applies while that user client is open.

Fast Checks on `c68058eb64f8452207bf2091bd2950e5a06231da` subsequently
completed its affected suite inside the revised time budget but failed: 6,660
tests, 18 failures, 135 errors and 175 skips. Its 153 failure blocks represent
150 distinct test IDs across 36 modules. The complete original log, 58 exact
beforeimages and disjoint 77/40/36 ownership matrix remain in
`.runtime/mcp-ci-c68058eb-fast-failure/`. Android and Linux passed that SHA;
Windows, macOS and Fast Checks failed. It is not a completed delivery.

The healthy local prepush v10 was cancelled before these further edits. Exactly
one identity-guarded signal went to its owned runner. Its SDK, worker, descendants
and fixture closed, the lease is free, and source closing remained
`4f344a9366e4229e83e2e1d3ff4774f21b1bdc61f884d0db05bc01800f59476b`.
Its 1,627 partial observations supply no final unittest count or passing receipt.
Evidence is the execution packet's `prepush-final-v10/cancellation/`.

Runtime diagnostics distinguish local Python 3.14.3 from hosted Python 3.12.15.
Isolated owned Python 3.12.14, 3.12.3 and 3.12.15 runtimes leave the prepared
environment and user configuration intact. Actual copied-source 3.12.3 cache
creation followed by 3.12.15 consumption reproduces both strict code-identity
refusals: unchanged timestamp-valid bytecode has different line tables. Preparing
3.12.15 first passes the same guards. The original hosted bytecode was not
retained, so that exact artifact remains an inference. Evidence is the Fast
packet's `mixed-patch-cache-v1/`; no source guard is relaxed.

All seven historical gzip builders likewise reproduce their fixed-output
refusal on Python 3.12; changing only the gzip OS-header byte restores all 14
original output hashes. Their execution is confined to inert historical test
graphs, outside the current public adapter/import closure. The scoped fixture
compatibility repair preserves every production source and authority pin.
Missing annotation context also reproduces on Python 3.12 in extracted/inert
test helpers. Those findings led to the finite corrections and causal checks
recorded below; the original failed workflow remains failed.

MCP startup now captures the loader and native custody backend from held raw
source in a private package before native requests. The complete original entry
really refuses unchanged timestamp-valid Python 3.12.3 bytecode under 3.12.15;
the fixed entry passes with private fresh source, unchanged cache generations
and no native effects. The actual entry proof and eight bootstrap controls
are in the Fast packet's `entry-source-bootstrap-v1/`. Fast Checks prepares its
Python runtime and dependencies before hygiene and installs only the qemu-img
prerequisite for owned file tests; it starts no VM. All strict code/source guards
remain intact.

The subsequent source-frozen slices reconcile all 153 original blocks: 151
blocks representing 148 test IDs pass locally; two original Linux-native cases
still require the next hosted run. Both Python 3.12.15 and 3.14.3 pass the 40-case
slice and the complete 245-case historical base/server slice, with 62 existing
Windows-only skips. The historical gzip slice and catalogue pass all 59 checks
per runtime without skips. Preserved actual RED/GREEN also covers the newly
exposed fixture mistakes: missing local import, already-byte program output,
complete original base source, function-local gzip imports, synthetic action
hash binding and nested unittest module setup. The final routine lifecycle
counterfactual uses the exact full unfixed file under its actual owned filename;
its fixed routine checks pass both runtimes. No native capture or historical
source/authority pin was refreshed. Evidence and exact ID/receipt links are in
`common-focus-v3/`, `common-focus-v4/` and the corresponding failure packets.

The remaining Linux cases are the diagnostic output classifier and one-use HTTP
listener. The latter's new routine control preserves the exact old positive
method and uses a real server-first close, TIME_WAIT row and EADDRINUSE before
its strict served assertion. The fixed client sends FIN before the real parser
dispatches and must reach strict served without replay. Darwin probes preserve
both actual served receipts but cannot prove Linux binding policy; they are not
claimed as causal Linux RED. The unchanged worker and ownership/free-port guards
remain strict. Windows CI additionally enrolls the raw bootstrap and held
historical archive controls. Final versioning, fresh SDK/native staging,
managed prepush and all five exact-SHA workflows remain completion gates; prior
VMs stay closed and the user's current SSH client remains untouched.

The next managed prepush, v11, found one additional isolated runner fixture
failure: its copied MCP omitted the newly required loader and custody backend.
Its original partial failure and 117-input archive remain preserved; its runner,
worker, SDK, fixture and lease closed before edits, and source closing matched.
The exact unchanged positive then reproduced RED with the full missing-loader
trace. Adding only the two explicit copied inputs and finite dependency scopes
passed that same assertion and all nine self-input checks on Python 3.12.15 and
3.14.3, with no skips or leaked children/descriptors. Historical pins, accepted
beforeimages and unknown-dependency refusals remain unchanged. Evidence is
`.runtime/mcp-runner-self-input-failure-d2290d35/`; v11 remains cancelled and
supplies no passing receipt.

Fresh twelve-tool SDK checks and inert saved-file SSH staging passed under their
recorded source bracket. The receiver verified exact saved bytes without executing
the inert source; commands remained below 60,000 bytes, all owned sessions closed,
and original records stayed unchanged. A separate invalid-input UNKNOWN remains
preserved and is not replayed. Final metadata, a new source freeze, fresh tool and
staging qualification, managed prepush and all five exact-SHA workflows follow
the runner fixture correction. No prior VM or connection is restored.

The next delivery, `308172ff07e7246a02129ec436193ed9bc81f44e`, passed
all 17 managed prepush checks (6,702 agent tests, 187 skips, zero failures/errors)
and was pushed with a clean worktree. Windows then passed the native core,
collector, loader bootstrap and fingerprint groups, including the actual
Python 3.12.10 creation/change clock RED/GREEN discriminator. The historical
archive group passed eight cases but errored in two retained-context controls:
their POSIX-only dependency import legitimately leaves `closure.base=None` on
Windows, before the intended source-mismatch predicate can run. The complete
original Windows log and 64 exact commit beforeimages remain in
`.runtime/mcp-ci-308172ff-evidence-2026-10-15/windows-failure/`.

The same two original methods reproduced those exact errors under only that
missing-dependency state on Python 3.12.15 and 3.14.3. Supplying the actual current
producer for each negative case preserves its real filename, mismatched full
source hash and strict `package-fixed-source` assertion; its original reference
and bytes are restored on success or exception. A new routine control runs both
cases from the unavailable dependency state and checks restoration. The same two
assertions and all eleven module controls then passed on both runtimes without
skips or leaks. Production code, all historical source/authority pins and finite
dependency scopes remain unchanged. Local causal evidence is in that failure
packet's `local-causal-v1/`; its private harness syntax error is retained separately
and is not project RED. The original remote runs remain untouched. Fresh final
metadata, managed validation and all five workflows for the next exact pushed SHA
remain required; the failed Windows run is never relabeled successful.

Android, Linux and macOS subsequently passed that same SHA. macOS reran the
original resource-monitor scenario twice, with all fifteen checks passing each
time. Fast Checks exceeded its explicit fifty-minute agent-test phase after the
27-test serial close gate. Its complete log has no terminal worker report or
per-test progress identifying the slow or stalled test, so the cause remains
unknown. All five original terminal results, annotations, exact beforeimages and
the source-derived serial topology remain in
`.runtime/mcp-ci-308172ff-evidence-2026-10-15/`; this SHA is a failed delivery.

The follow-up gives only explicit hosted CI calls two deterministic complementary
shards in separate checkouts. Complete global selection and unknown-dependency
refusals precede partitioning; default managed checks, include selection, runner
isolation pins and the existing time bounds remain unchanged. A final job requires
both current-attempt parents to succeed and verifies source-bound complete,
disjoint coverage. Bounded public progress omits private identities, reasons and
raw output; missing closure, source drift, cancellation and incomplete evidence
cannot produce a successful receipt. The retained serial selector and original
workflow support a physical scaled workload counterfactual. This demonstrates
partition throughput, not the unobserved cause of the hosted timeout.

Static inspection also found an unbounded EOF receive loop and teardown in the
inert local QGA test fixture. The repair adds absolute work and cleanup deadlines,
EOF and line bounds, and cleanup through exact owned handles. The original
28-case native method and production dispatcher remain unchanged. Its preserved
reader regression requires an actual physical EOF witness before the completion
watchdog, distinguishing causal failure from startup delay. Original helper
beforeimages and independent reviews remain in the same packet's
`native148-bounds/`. On both Python 3.12.15 and 3.14.3 the preserved reader produced
the sole expected failure after verified kernel EOF, all ten fixed controls
passed without skips, and the original 105-test module passed with eleven
platform skips. Every owned child and log handle closed; source closing matched.

The first CI-focused run exposed two test issues: an undeclared optional YAML
import and an old tail oracle counting the new public artifact step as build
work. Exact failed source and logs remain in `fast-timeout/shard-repair/focused-v1/`.
The corrected strict standard-library reader runs with site packages disabled;
the tail reader admits only the entire exact public uploader block. Actual
preserved-source RED/current-source GREEN pairs cover both failures without
changing the original validation assertions. Both runtimes passed 53 focused
checks, including the serial deadline RED/two-checkout GREEN, cancellation,
privacy, unknown dependencies and current-attempt coverage. The selector and
runner input slice also passed 98 checks per runtime, and workflow syntax passed.
All source brackets and owned resources closed. Evidence is in `focused-v2/` and
the execution packet's `final-integration-v14/`.

Native Linux acceptance, final metadata, fresh managed prepush and all five
workflows for the next exact pushed SHA remain required. No old VM or connection
is restored; the user's identified client remains untouched.

Managed prepush v14 stopped at its first whitespace check because the workflow
had one extra blank line at EOF. No test worker started; the SDK closed with
unchanged source. The complete failed check and exact workflow remain in
`prepush-final-v14/`. The same check reproduced RED before removing that single
blank line and passed GREEN afterward. Fresh final receipts follow this edit.

Managed prepush v15 found four failures in the old workflow reader's single-job
assumption. Its 3,414 partial observations comprise 3,399 successes, eleven skips
and those four failures; no final unittest aggregate or passing receipt exists.
The owned runner was cancelled once and fully closed before edits, with unchanged
source. Its final report, partial timings, original sources and closing evidence
remain in `prepush-final-v15/`. A static review also identified the discovery
fixture's missing copy of the new evidence helper.

The original two test files then reproduced the exact five failures on Python
3.12.15 and 3.14.3; the original compiler-order counterfactual still passed.
The clean causal evidence and full beforeimages remain in
`.runtime/mcp-fast-interpreter-order-failure-2026-10-15/red-v2/`.
An earlier harness cache-prefix failure is retained separately and is not project
RED. The fixes scope the reader to explicit jobs, reject duplicate local labels,
admit only the exact two first-shard suffixes and complete public uploader, and
copy the one missing helper. Original action equality and source guards remain
intact; checks now also cover preparation in both shard jobs. Fresh focused GREEN,
final managed validation and all five exact-SHA workflows follow this checkpoint.

The next delivery, `9a6d4b3cf4850750253af8339a12b9d7b425e5f1`, passed
all seventeen managed prepush checks, including 6,761 pooled tests with 187
platform skips. Android, Linux and macOS packaging passed on that SHA. Windows
then failed its tooling fixture step with twelve failures and 41 errors; Fast
Checks' first shard failed five whole-observer cases at `boot-binary-trust`;
the second shard failed five preparation cases at `source-lock-birth-changed`.
Neither the local receipt nor the three successful workflows qualifies this SHA
as a completed delivery. Complete logs, exact pushed beforeimages and the
53-block Windows diagnosis remain in
`.runtime/mcp-ci-9a6d4b3c-windows-full-v1/`; the Linux five-block log is in
`.runtime/mcp-ci-9a6d4b3cf4850750253af8339a12b9d7b425e5f1-fast-main-failure-v1/`.

The second Fast Checks shard's completed log records 3,562 tests with one
failure, four errors and 115 platform skips. All five cases hit the same earlier
source-lock birth guard. The fixture invokes the actual read-lock constructor,
which observes a positive Linux process birth, then writes the synthetic value
123 into its private process table. The unchanged production closing guard
correctly refuses that inconsistent identity; Darwin's unavailable process birth
had masked the fixture mismatch. The fix retains the observed positive value and
uses the existing synthetic value only when the original constructor has no birth.
Its preserved-source regression must exercise actual closing checks over owned
physical source/process-table files, with an explicit Linux metadata model on
Darwin and the original five genuine Linux cases still required in CI. Evidence
and exact pushed beforeimages are in
`.runtime/mcp-ci-9a6d4b3cf4850750253af8339a12b9d7b425e5f1-fast-shard2-once-v1/`.

Managed prepush v17 was deliberately stopped before this further edit. Exactly
one guarded signal went to its owned runner; the SDK, runner, worker, descendants
and fixture closed, the same pinned lease inode is free, and source closing stayed
`a85806323c5a781f7c6bfe404c163e7b163ccbe10f1a83699f861c1071c0d12e`.
Its 1,222 partial observations comprise 1,219 successes and three skips; there is
no completed unittest aggregate or passing receipt. Evidence remains in
`prepush-final-v17/cancellation/`. Fresh final checks are required after the fix.

The next test-only repair preserves production sources and historical authority
pins. Exact Git attributes protect authenticated C#, PowerShell and provenance
bytes. Historical public source labels use held source without importing POSIX
coordinators merely to obtain filenames; remote Linux recipe fixtures use a
scoped POSIX path view, with physical POSIX custody cases explicitly marked by
capability. Portable helpers retain their actual source. Other corrections use
binary fixture reads, disjoint case directories, strict UTF-8 bytes and the
existing authenticated complete-program carrier with unchanged bounds. The Linux
whole-observer fixture supplies a fresh owned executable copy under the existing
current-UID trust policy, with source generation and copy closing checks.

Finite preserved-source regressions cover checkout conversion, source context,
Python fixture IO, complete PowerShell transfer and owned executable preparation.
All five groups reproduced authentic-source RED and passed the same positives
GREEN on both Python 3.12.15 and 3.14.3, with unchanged source and closed owned
children/streams. The checkout routine passed eight controls; source context ten;
owned binary six; Python IO five; PowerShell seven with one honest native skip.
Original consumer batches also passed. Evidence remains in each failure packet's
focused or wave1 directory and `focused-final-v17-freeze-v2/final-closing.json`.
Selection first refused a missing original campaign-test digest; preserving that
failure and adding only the exact pushed baseline digest passed the same gate.
Original applicable native cases and fresh final managed prepush remain required.
The native decoder parameter collision remains a candidate until the old/current
Windows pair runs.
The native target-owner failure has no retained stderr and its cause remains
unknown; the exact original factory and assertions remain, with both streams
included in the status assertion. No synthetic result qualifies that native case.
All four new Windows regression modules are explicitly enrolled in package CI.

A private read-only CI collector separately confused dynamic run titles with
workflow names. Its original incomplete result is preserved. A corrected private
collector binds workflow identity to the exact pushed manifest, definition IDs,
paths, attempt and SHA, and treats skipped optional jobs as metadata rather than
missing logs. The old collector was identity-checked, stopped once and reaped;
all 49 owned CLI readers closed before edits. This diagnostic repair changes no
production MCP authority or CI outcome. Original failed runs remain failed.
Previously closed VMs and connections remain closed, and the user's identified
SSH client remains excluded from cleanup. No product-native or visual work resumes.

The current repair plan and copyable prompt are:

- `.runtime/mcp-repair-handoff-2026-10-15/plan.md`
- `.runtime/mcp-repair-handoff-2026-10-15/next-agent-prompt.md`

The original Windows plan remains preserved at
`.runtime/windows-only-handoff-2026-10-14/plan.md`.
The previous detailed WIP and capsule are retained in the new handoff's
`before-handoff/` directory. Full evidence remains in
`.runtime/agent-tool-reproducibility-audit-2026-10-15/`.

## Repair snapshot before final validation and delivery

Dirty dev work is based on `e167a73ee8acd7fbb9844380dc12f310f537d0e6`.
The original full audit is terminal FAILED: 7,074 tests, 177 failures, 62 errors,
189 skips; all owned audit workers closed. Its failures and the four later focused
failures remain preserved. Current focused CP117 (324 tests, 75 Windows-only
skips), SSH/tmux/keeper (269), residual/native routes (52), source loader (13)
and dependency selector checks pass after reviewed repairs. The selector also
applies every matching finite declaration to statically resolved source readers;
an explicit declaration cannot silently disappear when a loader becomes static.
These focused results
do not replace the final affected selection, intentional full audit or prepush.
The old MCP process's unresolved Linux loader reflects stale loaded declarations;
fresh selection also exposed missing archival mappings. Finite reviewed mappings
and source-mutation refusal tests repair the latter without widening authority.

Both original hosted fixture builds succeeded. DIRECT collection verified;
MCP build run 38698053628 is complete but its original artifact is not collected.
Neither validates current dirty source. At this snapshot, no final version bump, final managed
prepush, task commit/push or current-SHA CI has occurred.

The owned secured Windows deployment 71872a25-5f16-496f-957f-8b1133eccf7a
has no app installed and productReady=false. All six prior QEMU guests and their
TPM are stopped; the historical SSH tunnel and its autostart job are stopped.
The expanded closure includes SSHFS mounts and the old ADB server. The old tunnel
LaunchAgent and both SSHFS keepers have persistent autostart disabled; their
definitions remain preserved. Closed things must not be restored. Fixture files,
original outcomes and reservation bytes stay
preserved. Historical disk cleanup is already complete; do not repeat it. The
host VPN and service infrastructure remain intact. Closure evidence is under
`.runtime/session-reset-2026-10-15/` and
`.runtime/session-keeper-no-restore-2026-10-15/final-state.json`.

## Current ownership and evidence

This intentionally spans source loading/selection, saved-file SSH transfer,
argument-driven VM infrastructure, observer/ownership guards, route fixtures,
causal tests, Windows CI enrollment and agent procedure documentation. Product
code, native runtime binaries and deferred product acceptance stay outside scope.
The coordinator owns this ledger, final scope review, versioning and delivery.
Separate workers own dependency declarations, CP117 route fixtures, SSH/tmux
fixtures and pin chains, residual audit tests, and environment session closure.
An independent reader reviews the full public tool surface. Source edits began
only after the original audit's three workers were reaped, their sessions absent,
fixture roots removed, and a fresh local census found no active test bracket.

Current execution evidence is `.runtime/mcp-repair-execution-2026-10-15/`.
The original handoff/audit evidence remains unchanged. Focused checks precede a
final source freeze, affected selection and intentional full audit; the final
managed prepush receipt must follow the final content and version edit.

Focused repair evidence:

- `.runtime/mcp-repair-cp117-routes-2026-10-15/repair-evidence.json`: route mocks,
  oversized self-source harness, exact historical labels and sealed context;
  original harness RED and current GREEN, with production guards retained.
- `.runtime/mcp-repair-ssh-2026-10-15/summary.json`: frozen/current authority,
  current tmux pin chain, explicit account/home fixtures, keeper closure source
  graph and invalid-host configuration reads; causal RED/GREEN and no native effects.
- `.runtime/mcp-repair-residual-tests-2026-10-15/summary.json`: sticky temporary
  ancestor seam, explicit timestamp pyc, AST route namespace, finite route mocks
  and complete captured policy copies; actual before/fix outcomes retained.
- `.runtime/mcp-repair-handoff-2026-10-15/dependency-repair/summary.json`: finite
  dependency declarations and unknown/mutated-source refusal, with actual RED/GREEN.
- `.runtime/agent-tool-reproducibility-audit-2026-10-15/cached-recovery-custody/causal-receipt.json`:
  three cached recovery/probe imports replaced by request-scoped source loading;
  identical RED/GREEN assertions cover seven routes and closing drift.

The macOS historical staging start is fenced because it implicitly selected a
previous Tart guest/account. Its separate explicit-context staging path has 43
passing controls, including physical current-Mac filesystem and boot observations,
bounded transfer/capture and artifact closing. It neither starts/restores a guest
nor establishes deferred product acceptance. Evidence is
`.runtime/mcp-repair-execution-2026-10-15/macos-generic-stage/test-evidence.json`.

Fresh SSH channels take an explicit configured host and isolate new journals by
that host. Historical global journals retain original read/closure authority only;
UNKNOWN correlations cannot be replayed or adopted. Channel selection follows
the actual configured aliases and refuses unavailable explicit selections.

Automatic oversized SSH programme handling passed 38 canonical focused checks
with no skips and six actual causal RED/GREEN pairs.
The existing operation owner selects saved-file transfer before submitting a
generated Python carrier that would exceed 60,000 bytes. A private immutable plan
binds source, route and configuration; bounded chunks carry the complete file,
then a short filename/hash loader executes it once with the original stdin.
Ambiguous failures remain UNKNOWN. Unsupported oversized forms refuse before
effects. This is internal transport for existing admitted operations, not new
arbitrary remote execution authority. Native transfer validation and the full
audit follow this snapshot; old sessions are never restored for these checks.
Evidence is
`.runtime/mcp-repair-execution-2026-10-15/ssh-automatic-program/evidence-owned-final.json`
and `canonical-final-after-loader.log` in the same directory.

The final generic SSH slice passed 157 checks with no skips; the original keeper
slice passed 40. Evidence is `.runtime/mcp-generic-channel-context-2026-10-15/summary.json`
and `.runtime/mcp-keeper-legacy-fence-2026-10-15/summary.json`.
The standalone source loader now authenticates its custody primitive before
executing it. An actual preserved-source RED proves the previous symlink ordering
failure; 26 focused checks and three compatibility checks pass. Four native
Windows checks skip locally and are enrolled in Windows package CI. Evidence is
`.runtime/mcp-source-loader-bootstrap-2026-10-15/summary.json`.

Fresh MCP checks exercised all 12 tools and the inert native transfer passed
DIRECT and MCP with unchanged original records and no restored sessions. The
first full audit then stopped at its serial close gate because reviewed current
dependency pins still named the transport before automatic submission. That
failure and all beforeimages remain in
`.runtime/mcp-repair-execution-2026-10-15/full-audit-v4/`. Reviewing 14 current SHA
bindings across 11 files restored the current chain; 206 checks completed, with one
expected skip for absent historical state. Historical source and authority pins
remain unchanged. Evidence is
`.runtime/mcp-current-pin-refresh-2026-10-15/summary.json`.

The native execution catalogue also needed the one new fixed automatic helper
declared. Actual preserved-source RED and GREEN cover the original future driver,
held-helper capture and unknown/missing dependency refusals. Its 22 checks and a
59-check entrypoint/close/resource slice pass. Final selector controls pass 102
checks; 1,505 current/baseline source versions have no unresolved mappings. The
affected plan selects 499 of 556 modules; the intentional audit covers all 556.
Evidence is `.runtime/mcp-native-catalogue-automatic-2026-10-15/summary.json`
and `.runtime/mcp-repair-handoff-2026-10-15/dependency-repair/final-summary-v3.json`.

The next intentional audit passed its 27-test serial close gate. Its 555-module
pool completed 7,228 tests with 22 failures, seven errors and 191 skips; all three
workers closed, and source was unchanged. All 24 modules that failed in the
original handoff audit passed in that run. The 29 additional failures came from
stale fixtures: an empty selected route, incomplete private SSH inventories,
iteration of guarded oversized plans, an inline PNG producer hitting the command
bound, a process-wide Windows platform mock, a missing authentic original host
producer, a formerly restricted valid host alias, and an oversized inert diagnostic
bootstrap shared by the gateway reconciliation tests. The unfixed sources and
complete failure logs remain in
`.runtime/mcp-repair-execution-2026-10-15/full-audit-v5/`.

Eleven exact original cases reproduced RED before the test-only repairs and
passed GREEN afterward. The expanded 11-module slice then passed 352 tests with
21 justified platform skips; all 29 audit failure identities and the new
oversized-diagnostic non-dispatch control passed. This retained the historical
compression/source assertions, source and ownership guards, and 60,000-byte
command limit. Two existing finite dependency declarations gained reviewed current
test hashes without changing their scopes or dropping historical versions.
The final parser reviewed 1,513 source versions with no errors, and 102 selector
checks passed. Evidence is `.runtime/mcp-audit-v5-fixture-focused/` and
`.runtime/mcp-repair-execution-2026-10-15/original-failure-reconciliation-v2.json`.
At this checkpoint, the final native qualification, version note, managed prepush
and exact-SHA delivery verification still follow; none of these earlier results
is a final prepush or CI receipt. Prior VMs and connections remain closed.

The subsequent automatic SSH qualification executed its saved program with the
expected exit 23, complete stdin and both output EOFs; its remote journal verifier
exited 0. The private collector then counted its authority file as a fourth wire
event. That original UNKNOWN and all beforeimages remain unchanged. A separate
read-only inspection validated the three exact events and source closing without
any replay or new connection. The exact preserved collector fragment reproduced
RED, and the same positive assertion passed with explicit event admission. Its
nine routine controls and 38 automatic-program peer checks passed without skips.
An earlier wrapper import failure is retained separately and is not causal RED.
The final dependency parser reviewed 1,515 source versions with no errors; all
102 selector checks passed and the plan selects 500 of 557 modules. Evidence is
`.runtime/mcp-native-automatic-closure-2026-10-15/`. Final stage qualification,
managed prepush and exact-SHA delivery remain separate gates.

Review then found a POSIX permission assumption in the synthetic collector test
wrapper. Its preserved code reproduced RED with an isolated writable Windows
mode projection; the pure input fixture passed the same assertion, and all 47
collector and automatic-program checks passed without skips. The exact original
fragment and production custody guards remain unchanged. This routine collector
module is also enrolled in native Windows package CI. Evidence is
`.runtime/mcp-wire-evidence-windows-portability-2026-10-15/`. The first final
prepush was intentionally cancelled before this edit: all owned workers closed,
its 1,212 partial test observations had no failure, and no successful receipt is
claimed. A new final prepush is required.

Final native staging and refusal checks completed under their recorded source
bracket. A separate strict census found two interactive SSH connections; the
user's explicit instruction to close all connections authorized their exact
identity closure. The subsequent census found no VM/SSH actors or SSHFS mounts,
with keepers disabled and prior records unchanged. Original failed census
observations remain failed; their original cause was not recorded, and no later
observation rewrites them. Nothing was restored. Evidence is
`.runtime/mcp-native-final-2026-10-15/final-native-v6-closure.json`.

Never change captured source/policy/dependencies while a tool/native/test source
bracket is active. Inspect original terminal/closing receipts before any replay.
For every failure, preserve original evidence and unfixed source, obtain actual
causal RED/GREEN and enroll required coverage without weakening production guards.
Finish the MCP repair with reviewed scope, version_bump, fresh managed prepush,
explicit reviewed paths and origin/dev push, then all five required workflows
green for that exact SHA. No release or main merge.

### 2026-10-16 — remaining MCP audit fixtures

The intentional full audit of all 576 discovered modules closed with a failed
575-module pool: 7,392 tests, two failures, one error and 195 platform skips.
All three affected modules had passed the earlier managed prepush. The audit's
restrictive umask and empty Python cache exposed additional fixture assumptions:
an intended public directory became private, the conversation deadline expired
before its intended stdout EOF phase, and a bytecode test used the parent's cache
location instead of the isolated child's normal cache. Original source, complete
streams, exact tracebacks and natural process closure are preserved in
`.runtime/mcp-repair-execution-2026-10-15/full-audit-v6/`. That audit remains
failed. The preceding 53 validated paths were saved locally as `ce740ac`; this
checkpoint has not been pushed and grants no passing full-audit claim.

The remaining changes belong to the same MCP repair. Fixtures explicitly set
and verify their intended permissions, allow one existing protocol slot for the
complete cold conversation while preserving deadline UNKNOWN and non-replay
assertions, and calibrate the isolated child's actual pre-guard cache location.
Coverage includes both permission masks, controlled startup latency, physical
EOF evidence and the authentic old bytecode fixture in real copied layouts.
Production ownership, source, deadline and non-replay guards remain unchanged.
The preserved old sources and current scenarios still require actual causal
RED/GREEN, followed by a passing intentional full audit, a fresh managed prepush
and all five workflows for the final pushed SHA. No closed environment is
restored, and product parity, H14 and product-native/visual work remain deferred.


### 2026-10-16 — exact-SHA tooling fixture follow-up

Commit `30901b9f793f72534dae3441e45b67c3587719e8` reached origin/dev after
all seventeen managed prepush checks passed. Its intentional full audit covered
581 modules and 7,462 tests, with 201 justified platform skips. Those receipts
qualify that source only. Android, Linux and macOS packaging succeeded, but
Windows and Fast Checks failed; this delivery remains incomplete.

Windows preserved 77 failure/error blocks (six failures and 71 errors) from its
527-test CP117 batch. The earlier 67-test native batch passed with nine skips.
The complete original logs, exact pushed source archive and cause ledger remain
in `.runtime/mcp-ci-30901b9f-windows-failure-v1/` and the matching read-only
collector directory. Fixture causes include incomplete finite public-source
contexts, a POSIX recipe context that ended before complete program production,
text-mode writes of authenticated source bytes, and task extraction that selected
a nested catch instead of the outer catch and complete finish branch. The command
cap and native successor cases must be rerun after these earlier guards pass.
The production source, custody, ownership, non-replay and validation guards remain
unchanged.

The stage guard reported source refusal without retaining the two actual hashes;
which raw pin differed remains unknown. The exact tracked ACL helper is eligible
for Git newline conversion, so targeted attributes and real Git checkout controls
will prove this concrete byte-authority gap without refreshing either sealed pin.
The same finite audit identified two additional guarded public credential inputs,
`windows_task_admission.ps1` and `windows_credential_validity_qga.py`; these are
newly discovered eligibility gaps, not observed original credential failures.
Each unchanged guard gets independent checkout coverage. Private operational
inputs remain outside the inert public-source registry.

The native module control also overconstrained missing commands and admitted only
Cmdlets although a genuine PowerShell function can implement Get-FileHash. Its
original command types were not retained. The fix requires actual trusted module
and command-type provenance, the existing physical ACL/hash oracle, and a third
fresh native invocation of the exact retained C script against the same data and
sanitized environment. A portable typed-filter model is separate evidence. Native
proof must observe the function and the exact original predicate RED; it cannot
conditionally pass when either is absent. The original PowerShell parser error
IDs/extents were likewise unretained; new parse-only old/current controls preserve
them while keeping both original native task scenarios mandatory.

Fast Checks completed its agent-test stages, then failed installing pinned NDK
28.2.13676358 with `Error on ZipFile unknown archive`. The downloaded archive was
not retained, so the external acquisition cause remains unknown. Complete main
and verifier logs plus the exact workflow and preparation script are preserved;
no product defect or reproduced source RED is claimed for that download failure.

The original CI collector ended naturally with failure. All 244 accepted HTTP
children, readers and full output streams closed; all 3,012 frozen source rows
were unchanged, and HEAD matched origin/dev. Its independent closing receipt is
`collector-independent-closing-v1.json` in the matching collector directory.
Only then did the reviewed fixture edits begin. Required coverage uses the same
positive assertions on preserved unfixed source and the fix, both Python 3.12.15
and 3.14.3, genuine Git checkouts, and the enrolled Windows native tooling cases.
Fresh full audit, managed prepush, normal version note and all five workflows for
the next exact pushed SHA remain required. Previously closed VMs and connections
stay closed; product acceptance, H14 and visual work remain deferred.


The fixture follow-up is now focused GREEN on both Python 3.12.15 and 3.14.3.
Seven actual before/current positives per interpreter cover the complete source
context and module hooks, including an explicitly portable command-type model.
The unchanged old caller expressions also reproduce incomplete outer/final and
finish sections; all three independent real Git checkout guards reproduce RED
with the exact C attributes and pass GREEN with targeted byte rules. Per runtime,
the context/environment peer batch passed 93 tests with four genuine native skips,
and the caller/checkout batch passed 269 with 64 native skips. These overlapping
focused counts are not a full-suite aggregate or local Windows acceptance.

A final evidence audit found that successful native causal tests swallowed their
captured stdout and discarded temporary evidence with the runner. The retained
uncommitted source has its own original fingerprint, not an invented Git commit.
Actual old ca1 nested file writers and the complete e97 caller method reproduced
the missing-receipt assertion on both interpreters; the same positives passed with
the fix. Four new portable binary/partial/typed controls and the complete 16-test
environment module passed, with one genuine native skip. The complete 10-test
caller module passed with two genuine native skips. Nine strict caller controls
reject replayed, missing, reordered, altered, foreign and malformed frames.

The logger retains exact public synthetic streams, terminal flags and existing
native proof dictionaries. Ordered 8,192-byte chunks, unique capture identities,
whole-stream hashes and complete manifests fit the unchanged 16,384-byte collector
line guard; neither the native calls nor their acceptance assertions changed.
Synthetic portable markers are contained and cannot qualify a native case. The
new authenticated before-fragment has one additional exact byte rule, bringing
this follow-up to six targeted rules. Source/dependency guards remain strict.

All 102 selector controls passed on both interpreters in the first focused freeze
and again on the current interpreter after the logging-only delta. The final
finite parser checked 1,421 current and changed-baseline source versions with no
errors; selection is 514 of 581 modules. Independent closings qualified all known
children, captured EOFs and unchanged source/HEAD before any further edit.
Evidence is in `.runtime/mcp-ci-30901b9f-focused-v1/`,
`.runtime/mcp-ci-30901b9f-focused-v2/` and the referenced owner packets.
The final version note, fresh MCP surface check, intentional full audit, managed
prepush and all five exact-new-SHA workflows still follow this checkpoint.
Original failures stay failed and preserved; nothing closed is restored.

The next delivery, `fd4a3c77e8935c4c5669e61a26bbfca41e171850`, passed
Fast Checks and Android, Linux and macOS packaging. Windows failed two native
batch assertions because an inert fixture executed a target-Linux definition
prefix that imported unavailable `fcntl`. Its CP117 batch did not run. The full
original logs, exact source archive and closing receipts remain in the matching
`.runtime/mcp-ci-fd4a3c77*` evidence directories. All original collection actors
and streams closed before the ten reviewed fixture/dependency paths changed.

The fixture now copies the authenticated AST, removes only the proven unused
target-only import and exact timer setup calls, and leaves emitted program bytes,
source pins and complete operation assertions intact. Finite review also found
the same assumption in direct and copied Dismiss fixtures. Independent missing
capability models distinguish these predicted paths from the observed native
failure; the signal-only model honestly requires POSIX, and genuine Windows
counterfactual evidence remains a required CI case. A focused run then exposed
escaped nested traceback text in the test harness. Its full original trace and
unfixed source are retained; joining raw tracebacks fixes reporting while keeping
the exact-cause check. The same aggregate reproduced three failures on the real
unfixed source in both Python runtimes; its diagnostic subcase passed after the
one-line fix, while two further source-context failures remained preserved.

The direct and copied old modules then exposed a missing compression-fixture
lifetime: they are isolated from the module cache, and their decorated methods
do not expose the original producer through wrapper globals. Supplying those
actual modules to the existing scoped historical gzip context preserves the
original generated-source guard and global standard-library behavior. The exact
unfixed aggregate and both-runtime fixed positives retain this causal evidence.

Both-runtime focused fixture and finite dependency checks passed before this
checkpoint. The four authentic beforeimage/provenance resources and only the
reviewed dependency edges join the existing dirty bucket. Original failures stay
failed; prior audit and prepush receipts do not cover this follow-up. Fresh full
audit, managed prepush and all five exact-SHA workflows remain required. Closed
VMs and connections stay closed; product acceptance, H14 and visual work remain
deferred, and no release is authorized.

The next frozen full audit retained 7,496 test outcomes, including 23 errors and
204 platform skips. Managed prepush stopped at its fifth command with the same
22 Windows errors; four preceding commands passed and twelve were not started.
Its older global receipt was rejected. Both failed runs ended naturally, with
all owned workers, sessions, streams, fixtures and source captures closed before
further edits. Their full original traces and source archive remain in
`.runtime/mcp-repair-execution-2026-10-15/full-audit-v10/` and
`.runtime/mcp-fd4a3c77-repair-2026-10-16/prepush-final/`.

The Windows errors were a missing helper name in copied function source. A real
local import now travels with the common function. Full-inventory review found
thirteen current copy sites in ten consumers and four retained copies. The new
routine regression copies the actual function into the legacy namespace and
runs its unchanged positive, stale-child and foreign-listener assertions. The
preserved unfixed function produced three exact NameErrors on both interpreters;
the same assertions passed after the fix.

The separate cleanup error was a cached-versus-fresh ancestor generation
mismatch. The original trace did not retain which ancestor or field changed.
A controlled sibling mutation reproduced the exact predicate on the preserved
method; the same positive passed using the existing test-owned root boundary.
Actual root and descendant generation guards, producer pins, the 155-record
tuple assertion and the old cleanup TypeError remain intact. Three routine
controls cover the sibling mutation, owned-tree tampering and eight partial
admission cleanup points. Cleanup begins before any descriptor admission.

The strict focused process check also caught four descriptors left open by the
provider credential test's two in-process generated operations. A separate
import-only check opened none. Each actual operation owned a parent directory
descriptor and a job directory descriptor. The test now closes those exact
namespace-owned handles in nested cleanup, after checking their path identity,
private directory mode, owner and noninheritance; it verifies EBADF immediately
and checks the whole descriptor set on exit. The preserved test leaked four
handles on both interpreters and the same original assertions passed without
leaks after the fix. An initial private proof used the wrong copied repository
layout and was refused for the wrong cause; that failed attempt remains failed.

This follow-up changes three test files. Both-runtime focused checks and ordinary
dependency selection qualify their actual canonical source before the next
normal version note, full audit, managed prepush and exact-SHA CI attempt.
The manifest needs no new opaque loader or digest update. Original failed
receipts stay failed; closed environments stay closed. Product acceptance, H14,
visual work and release remain deferred.

The next exact development commit, `a59ad586d64d2d5359be92ed4255e9981b426298`,
passed Android, Linux and macOS packaging but failed Fast Checks and the Windows
native MCP checks. All original job logs, beforeimages and source proofs remain
preserved. Fast's main job stopped at the first real Gradle configuration-cache
probe, while dependency POM resolution failed. Its underlying HTTP/backend cause
was not retained and remains unknown. The skipped shard-zero artifact and failed
coverage verifier are consequences of that earlier failed step.

Windows retained 86 native test outcomes, including five failure events and ten
platform skips; CP never ran. Four failure events reached actual programme
emission with no archived base bound to the recovery closure. The remaining
native counterfactual inherited the historical factory loader's inert importer,
so the old diagnostic incorrectly passed. The testcase coordinator now holds
the existing authenticated full base through the actual before/current calls
and restores the original reference. Executable archived testcases compile
their verified original bytes with genuine coordinator builtins and their real
retained filename/package. The pure production-factory loader, QGA bytes and
producer pins remain unchanged.

Two new routine controls exercise the actual missing-base and importer
boundaries. Preserved whole-E source produced two and four subtest failures on
both Python versions; the same controls passed on the fix. All nine candidate
boundary cases passed with one genuine Windows-only skip. Static propagation
review found no additional instance across strict MAIN73 and CP45 cases. Those
original native Windows scenarios remain mandatory in the next exact-SHA CI.

The Gradle probe already captured both complete streams but discarded their
prefixes when reporting each failure. It now retains those complete captured
streams. The same early-detail regression failed on the whole original E probe
and passed on the fix on both interpreters. Five routine cases preserve first
and second failures, missing-reuse refusal, actual argv/two-probe success and
the original timeout, without retries or real Gradle/network calls. Hygiene
runs these cases verbosely before the unchanged real two-probe check; the probe
and its new routine script are covered by the existing PR path filter. This is
a diagnostic-retention repair, not a claimed fix for the unknown resolver cause.

Only the new, executed controller digest is appended to its existing dependency
declaration. All previous 174 rows, scopes, accepted versions and fifteen
resource pins remain intact. This MCP-only follow-up deliberately spans its
test coordinator, diagnostic script, hygiene wiring and workflow selector.
Completion requires fresh managed checks and all five workflows successful for
the final pushed SHA. Closed environments remain closed; product parity, H14,
visual acceptance and release remain deferred.


The next exact development commit, `3a7f6d3414f25c232f2512112ed527c819a7bb21`,
reached the Windows CP117 batch after its main native tooling checks passed.
The CP117 batch retained 532 outcomes: four failures, four errors and 157
platform skips. Its complete original log, eight trace blocks and exact 372-file
source archive remain in `.runtime/mcp-ci-3a7f6d34-windows-failure-v1/` and the
matching exact-F collection directory. All five exact-F runs then completed:
Fast Checks and Android, Linux and macOS packaging succeeded; Windows failed.
The collector and every owned actor, raw stream and source capture closed before
any source edit was authorized. That failed delivery is not relabeled successful.

Five fixture failure types are addressed in one explicit MCP-only bucket.
Four Dismiss cases lost the archived base when their module ran independently;
the module hooks now hold the authenticated historical base, recovery reference
and public-source context for the complete unittest module lifetime, including
setup-failure cleanup. The preserved whole F module reproduced the four actual
`_QGA` errors; the same four original positives passed with the lifetime fix on
both supported Python interpreters.

The cold PowerShell check used a command lookup that could alter the catalog it
was observing. The new source-selected observation avoids autoloading and
retains exact before/after counts. The preserved guard failed and the same
positive passed against a real, explicitly controlled PowerShell catalog on
both interpreters; six routine controls also passed. This component proof does
not identify which branch caused the original Windows PowerShell 5.1 compound
refusal. The actual physical ACL, hash, environment and exact-old-script native
scenario remains required on Windows.

The successor constructor emits a source witness before its terminal record;
the caller had required the terminal record to be the first bytes. The strict
observer now accepts exactly the complete two-record grammar. A separate writer
control wrongly required an authenticated stdin frame for the original bounded
inline parser call. Its actual raw trace retained `authenticated-frame-required`.
The correction recognizes only that declared finite inline shape and preserves
its source, command and transfer bounds. Both components have actual preserved
F RED and fixed GREEN evidence. Full failure streams now travel through a small
public chunk schema after the owned child returns, with byte counts and hashes,
8,192-byte chunks and the unchanged 16,384-byte collector line limit. The
constructor's earlier unreported child branch is not inferred from this proof.

The task-consumer fixture inserted an unescaped single quote inside an existing
single-quoted generated literal. Its replacement uses the matching double-quote
form. The actual preserved method failed the complete emitted-source contract
and the fixed method passed on both Python versions. A genuine owned Python
failure child separately proved that the original nonzero return guard still
fails, that the unfixed caller loses its diagnostics, and that the corrected
caller retains both complete streams through the existing bounded carrier.
These controls assert the real coordinator importer and held source generation;
they do not fabricate a PowerShell result. The original Windows task-consumer
failure retained only `1 != 0`, so its underlying native child cause remains
unknown until the unchanged native scenario and new native counterfactual run.

All frozen production bodies, action hashes, semantic pins and acceptance
assertions remain intact. The shared base test stays below its existing one-MiB
source guard. Six authentic beforeimage/provenance resources are added. The
raw-hashed Shortcut JSON and retained enrollment YAML receive only their exact
byte-preservation rules; parsed-only provenance does not gain a raw byte guard.
The merged dependency declaration preserves all 174 existing rows, prior
versions and fifteen resource pins. It appends seven finite lists across four
existing rows and one new five-input declaration for the enrollment regression,
for 175 rows total.
Private source-controlled checks completed with actual RED/GREEN on Python
3.12.15 and 3.14.3. Their owned actors, raw streams and source handles closed
before integration; honest platform skips are not native success.

A sixth failure type was found by strict native coverage verification. Four
required Temurin cleanup methods had no native start or finish records; only
55 of the required 59 Linux identities qualified. The successful 511-module Fast
union does not establish those four native cases. The ordinary Ubuntu package
job now explicitly invokes the exact cleanup class verbosely after its unchanged
native-JDK launcher command, under the existing unconditional Temurin 17 setup
and fail-fast step. The preserved whole F workflow produced the exact missing-
enrollment failure on both interpreters; the fixed same positive and six routine
controls passed. The controls reject conditional, dispatch-only, ignored,
duplicate and launcher-dropping enrollment. The original 59 identities and
coverage guard stay intact: those four cases must run successfully in the next
actual Linux job, while the other 55 retain their actual Fast provenance.

The reviewed sixteen-path code and evidence batch was applied after both
exact-F verification processes and their source readers closed. The source
bridge verifies the exact 3,031-to-3,038-file change, preserves all nine original
physical modes and creates the seven new files privately. Every other source
byte and mode remains unchanged. The batch still needs fresh focused checks,
the normal final version note, the intentional complete agent audit, managed
prepush and all five workflows successful for the next exact pushed SHA. The
earlier failed receipts stay failed. No VM, SSH connection, job or lease is restored, replayed or purged.
Windows product parity, caller product acceptance, H14, product-native and visual
work remain deferred; no release is authorized.


The final static review also found an LF-only assumption in the new Linux cleanup-enrollment test. The preserved `b4990b38` test fails its actual positive on a physical CRLF workflow; the reviewed `bb9f2913` parser accepts LF and CRLF after raw evidence verification, rejects lone CR, and keeps all hostile workflow controls effective. Both Python 3.12.15 and 3.14.3 proved that same positive RED before the fix and GREEN afterward; all six current cases pass without skips. The eight owned children, all streams and held inputs closed in `.runtime/mcp-ci-3a7f6d34-temurin-coverage-v1/crlf-repair-v1/actual-focused-v1/closing.json` (SHA-256 `ea73f9fa64f4776f108f503d1edb9717907b72faf54816ea53ab060091661dc5`). This is a portable source-input regression, not a claim of native Windows acceptance. The finite dependency declaration only appends this reviewed source digest; all previous entries remain.


The final managed prepush exposed a separate Windows packaging-graph fixture
failure: its second successful Gradle invocation reran the native-helper task
instead of reporting UP-TO-DATE. The original log did not retain Gradle's
invalidation reason. A closer diagnostic of the unchanged actual test, with
the known relative Python cache prefix and only --info added, reported newly
created cache directories under the native source file-tree input. This is a
measured reproduction; the original run's unrecorded invalidation reason is
not inferred from it.

The fixture now gives Gradle's Python children a fresh absolute cache under
the owned fixture root, outside the native input tree, through a copied child
environment. The original three-call test routinely supplies a hostile
relative parent prefix and allows actual bytecode writes; its UP-TO-DATE,
intentional bundled-runtime mutation and installer assertions remain strict.
No Gradle inputs, outputs, task policies or product runtime source changed.
The existing nine cases remain in Fast Checks and managed prepush.

The authentic before and reviewed fix each ran the same real Gradle positive
on Python 3.12.15 and 3.14.3. Both before cases failed only the UP-TO-DATE
assertion after the measured cache-directory invalidation; both fixes passed
all three invocations, including the deliberate runtime rebuild. All four
children, ten Gradle calls, streams and held source descriptors closed, the
parent environment was restored, and all 3,038 frozen source bytes and modes
remained unchanged before integration. Full raw output and physical projects
are retained with the causal summary c0adfd1b5d20c23af93c168c6145a00a4472be40c3ddb9dd0ee2d8964f41d90a.
The new content still requires its canonical focused checks, a final version
note, a fresh managed prepush and all five workflows for the next exact SHA.


Exact development SHA `dff1f4723f323909109d62f845ec1e3e10eec4f6` reached
the Windows CP117 step and failed one of 555 tests (157 skipped). The complete
767,186-byte job log remains SHA-256
`544b6761525b98ee169a2be58b8c1c91ab598a29fb817748808b2fb01b4694cb`,
with the original failure packet `fd7c90c95aa19fe7e86cb25a93667bc7ebd5dc9e12b0f7f27620d4b6329c9f79`
in `.runtime/mcp-ci-dff1f472-windows-failure-v1/`. The controlled native child
returned `PUBLIC_NATIVE_HASH_MODULE_RUNTIME` before the expected missing-command
outcome. Its actual ModuleBase, Module.Path and PSHOME operands were not printed,
so the underlying comparison cause remains unknown. The original F native
inner failure remains unknown as recorded earlier; this checkpoint does not
claim either native cause fixed.

The reviewed change adds diagnostic output immediately before the same module
root comparison. It reports 35 public command/module/runtime/process-environment fields (including the child process PSModulePath presence and value) through
bounded UTF-8/Base64 records: at most 4,096 bytes per field, a 262,144-byte
aggregate diagnostic bound and 16,384 bytes per rendered line. Diagnostic
collection is best effort and cannot admit the command or replace the original
guard failure. Every existing module, runtime, ACL/hash, cold-state and native
assertion remains unchanged; the saved-file carrier and 60,000-byte command
bound remain in force. This is a diagnostic checkpoint, not native acceptance.

Five isolated controls parsed the complete saved script and exercised null
function, null cmdlet, oversized-field and equal-base paths under the verified
portable PowerShell engine. All five children and their streams/source readers
closed in the model-only receipt
`.runtime/mcp-ci-dff1f472-module-provenance-diagnostic-v3/private-control-v1/closing.json`
(SHA-256 `820db5ae691d15a8f5e38884c430a03a51b05e6fe410e538dba3196130d935ab`).
These controls establish bounded, nonmasking diagnostic behavior; actual Windows
operands and the original native scenario remain required in the next hosted
run. The finite dependency declaration appends only this reviewed current test
digest, retaining all 175 existing loader rows, all 15 resource pins, every
historical digest, scope and reason.

This three-path checkpoint requires its own focused checks, normal version
note, fresh managed prepush and all five workflows for its exact pushed SHA.
Earlier successful G source receipts do not authorize the changed checkpoint,
and the failed G workflow remains failed. Windows product parity, caller
acceptance, H14, product-native and visual work remain deferred. No VM or SSH
connection is restored or created, no unknown job or lease is replayed or
purged, and no release is authorized.


### 2026-10-16 — MCP PowerShell provider repair after diagnostic checkpoint H

This remains the MCP-only repair bucket. Windows product parity, caller acceptance, H14, and product-native/visual work remain deferred. Historical VMs/connections remain closed and are not restored; original evidence, fixture files, unknown job/lease records and the protected user SSH client remain intact. Saved-file/chunked transfer, the 60,000-byte command bound, ownership, source authority, validation and unknown-outcome non-replay guards remain required. No release is authorized.

Diagnostic checkpoint `e14f6b04726885df28c0d49313f43dbf22752b01` preserves the original guard. Its actual Windows PowerShell 5.1.26100.33438 children both discover a genuine Utility `FunctionInfo` backed by the manifest and defining PSM1. Both selected and defining-script `ModuleBase` values are `PSHOME`; the old guard incorrectly requires the manifest directory. The copied empty-module-path environment and sanitized environment both reach that same guard and exit 1. This does not establish environment sanitization as the cause. The separately retained exact-C child exits 11 because its Cmdlet-only precheck rejects the observed Function. The historical F inner failure remains unresolved.

Original H job 116999730028, exact run 38908990406/attempt 1, full 775731-byte log SHA-256 `6b668cb3373b54355589e581419cc7dce11180947b211b895caad27f0efdd103`, two 35-field records and exact immutable source are retained under `.runtime/mcp-next-H-windows-provider-diagnostic-v8/actual-H-e14f6b04-once-v1/6c360b4c5fae41ad9c6e7f3e0ba748d6/`. Capture closing `ea57765089eec1415b8e6412829730d0a21c2cac1ac729e5f56f62745e6f42fc` and independent review `7c56e17709a13789097ef6d036ac2e60885ba9a2c3fdaf15ab7b45bbd5d791db` qualify capture and 16-reader/32-stream closure only. They do not prove native repair, unprinted nested-object identities or manifest encoding. H Windows failed; H is not an accepted final delivery.

A separate actual PowerShell parser failure was preserved before repair: null `EndBlock.Traps` is the first failing `.Count`, with the two nested Traps collections likewise nullable. The original v3 source/raw failure ZIP `255f87f306e8af49dd8ba7829aa17fb93e3a82f962f8bc2b8582f01429ca5156` and typed diagnostic `96b8966619065bcd3bfe014d1b6f4b32ae5721c9c12ea7f72d1861bf21442fe9` remain. Actual same-manifest v3 RED/v4 GREEN, genuine empty-array acceptance and all three nonempty-trap refusals closed as `7c865299c480d6866981781bc946b6ab75efdf27290080f08fb82b93f701cf1d`. Mac Cmdlet export-graph/hash side evidence `fa6b19d8d5856cbad79d9ab7dd0b1855680a7ee41b93d2095abc75a7a5202c8c` is not Windows Function or ACL acceptance.

Diagnostic-only collector failures were also preserved: a missing README admission after the normal version roll, then a display-name versus workflow-path mismatch. Exact preserved-source predicates reproduced RED and GREEN on Python 3.12.15 and 3.14.3, retaining unexpected-path, SHA, repository, branch, event, attempt and bound refusals. V7 was explicitly stopped only during owned-reader-complete backoff, exit 130; its 16 readers closed without unknown outcomes. V8 completed naturally. None of these reader operations cancelled CI jobs or restored native environments.

Required coverage for the repair is the preserved G guard beforeimage versus current provider decision, real parser null/empty/trap cases, and the actual Windows manifest/nested-script/export identity plus ACL/hash operation. Exact C and environment sanitization keep independent evidence roles. Final current-source focused checks, fresh all-12 MCP verification, intentional complete agent audit, fresh managed pre-push checks, and all five required workflows for the final pushed SHA remain delivery gates; diagnostic or component passes cannot replace them.

The private component checks now closed without qualifying Windows repair. Python 3.12.15 and 3.14.3 each retained the authentic 433-byte G document-boundary same-positive RED, current GREEN, and five routine passes (closing `cdfdf85c733bdd5bfe7e0904e9c58136cf75fb20bcea3e7f566a9ccc9f1f1113`). The final actual PowerShell subset retained whole-program syntax success, old nullable-Traps parser RED/current parser GREEN with encoding, empty-array, trap and Function-schema controls, and authenticated H normalized-origin old-G-decision RED/current-origin GREEN with twelve refusals (closing `4729539a29270a030a2612fc0f4e3016881a4bcaf4c7fb19e95b30edaf9e3ae8`). All accepted children, streams, held sources and descriptors closed. The Python cohort used the preserved pre-comment candidate; the final producer differs only by the reviewed comment. These are component/source-causal results; the complete current Windows Function provider graph, physical ACL/hash positive, exact-G whole-script native RED, and independent exact-C control remain required on the next exact pushed SHA. No interim candidate digest is accepted as current source authority.

The first complete audit of frozen source `01ac055964d9df67649d425c3fe52aea57b2ec02913c842359df348cb5cac4c2` completed 7,532 tests with one failure, no errors and 211 skips. The failure was the inherited setup socket assertion at original line 46 of `test_ssh_gateway_tmux_ready_reconciliation.py`; the canonical-symlink test body was never reached. Its eight-second socket wait included unacknowledged startup before the deliberate 6.1-second delay. The original child startup or exit cause remains unknown because that fixture did not retain stage diagnostics. The complete failure packet `0a191f7ae23b8667a0bca94d221826518129c39e066b9fb95d87524036c14b9c` and 17-source beforeimage archive `322d27d3cb814980660a67145a31a8d0b48eeb892f5451b23aafe5a21caa7faa` are preserved under `.runtime/mcp-after-e14f6b04-final-repair-2026-10-16/full-audit-v1/first-failure-event-preservation-v1/`. The failed audit and the separately passing 6,912-test managed pre-push run both closed all owned resources; their old receipts do not validate subsequent edits.

The owned late-ready fixture now acknowledges child entry after the real release return, checks the exact nonce/PID/socket, and then starts a fresh bounded eight-second socket wait. The real 6.1-second delay, original unknown/no-ready assertions and all ten original test bodies remain. Its finite parent and cleanup lifetimes cover the admitted phases; product timeouts and ownership/non-replay rules are unchanged. Failure diagnostics retain complete bounded snapshots as lossless chunks and explicitly do not claim producer EOF. The whole genuine 9,921-byte before module and parsed provenance are routine fixture resources, with one current-reader declaration limited to those two inputs; all previous declarations and resource mappings remain intact.

Actual controlled three-second pre-entry workloads on Python 3.12.15 and 3.14.3 each produced the original line-46 socket assertion RED with zero errors, then current GREEN. Each runtime also passed all 22 real ready/status cases, including four new regression controls and the original publication, adoption and symlink scenarios. Closing `566cbbb5b1b22e0af7f88474b2933277daa98b494e8feba663e4e0599b3b5a62` under `.runtime/mcp-late-ready-fixture-repair-2026-10-16/causal-run-54afae86-1532-4669-be10-c71a5f4da063/` qualifies six original children, twelve complete streams, source generations and descriptor closure. This proves the controlled timing gap; it does not establish the original transient child cause or native Windows acceptance. Fresh final-source MCP checks, complete audit, managed pre-push and exact-SHA five-workflow delivery remain required. Historical VMs/connections stay closed; product-native, visual, H14 and Windows product parity work remains deferred. No release is authorized.

Ordinary dependency selection then correctly rejected the new current-only declaration because it analyzes both the current and committed baseline generations at a changed source path. The actual baseline blob is byte-equal to the preserved 9,921-byte before module. The corrected declaration lists only those two reviewed digests, keeps the same two resource paths and preserves unknown-generation refusal. Original failure streams and unfixed sources remain under `.runtime/mcp-late-ready-selector-declaration-failure-v1/`; the original selector child exit code was not retained by its outer wrapper and remains unknown. Before correction, the same positive regression produced the actual selector `SelectionError` on both Python versions (one error each, closing `34433d4722ceb7c656a964065dc995a657d10f71ed4c5ce8e1d442fb05060279`). After correction, all five routine regressions passed on each version (closing `cd90a2e921e799710eb973f7f998af9f682a9aad898ebc26684343850c2e0854`). Ordinary selection then completed once with 517 of 584 modules and all 17 changed paths (closing `1a332ecec39d27c7c92310fd0f972b3ba9044299eb6ffb36ae6764b3f7720da6`). All owned children, complete streams and held source descriptors closed before the next documentation or version edit. These focused passes do not replace the fresh final-source gates.

### 2026-10-16 — MCP provider encoding after checkpoint I

Checkpoint `72d140131a2c5ab4a81bfe5ede5e0171b355fa8e` completed four required workflows successfully, but Windows failed its native MCP environment control. The current child exited 1 with `DecoderFallbackException`: strict UTF-8 `GetString` rejected byte A9 at index 128. The original provider file, BOM and code page remain unknown because that attempt did not retain the PSD1/PSM1 bytes. Full original job log SHA-256 `958c7b6818fa1e748c7be18f150ec053c8215f6577c91e751d246c2a1e83adc5`, exact source archive `d10f9d1b24ee29fbd6c6f68c3268306184a738a60eaed798e84d7ac37b5b6009` and lossless failure packet are preserved under `.runtime/mcp-next-final-I-source-proof-v1/`. All original CI readers and frozen source resources closed; I remains a failed delivery checkpoint.

The generic decoder still defaults to strict UTF-8. Actual provider callers now select no-BOM encoding from the observed PowerShell engine: Windows PowerShell 5.1/Desktop on Win32/.NET Framework uses its actual default code page; Core uses UTF-8. Both encoder and decoder use exception fallbacks, and the decoded text must round-trip to the exact original bytes. Explicit Unicode BOMs remain terminal, unsupported or malformed encodings still refuse, and literal-manifest, typed export-graph, source-origin, hash, cold-state and physical ACL/hash guards remain required. There is no guessed code page or UTF-8-to-ANSI retry.

The authentic whole I program is retained as a byte-pinned routine beforeimage. The routine encoding regression asserts its actual strict-decoder RED before launching the corrected GREEN on the same controlled legacy-encoded manifest. The earlier isolated component closing `568759b4498f02a4af1b28097d1dc8ced910bd56579bfbb76410af66751ef76c` proves that controlled format difference, all retained parser controls and encoding refusals; it does not identify I's missing original input. The new exact Windows scenario separately requires whole G/I/current/C outcomes `1/1/0/11`, the original C/G proofs, an actual I decoder exception, matching held provider bytes and policy context, and the corrected physical ACL/hash oracle. No component result substitutes for that native scenario.

A separately pinned wrapper holds the unchanged I carrier or current carrier, data and actual provider files. Current decode sites must join their exact buffers and existing hashes to those held inputs. Records distinguish per-process custody from cross-case equality; no continuous cross-case lock is claimed. Fresh constructor-owned nonces, finite filenames, pending-record refusal and original exception preservation remain mandatory. Actual source-selected wrapper controls passed all 22 modeled cases plus normal return, exit 11 and terminating-error paths; all four children, eight complete streams, 628 runtime files and source/FD resources closed in receipt `0293e7e0ce8ef54249e973fbbbb0beec253d2a172d6c134d3f9718e6d4c8011b`. These are component results, with no Windows provider acceptance claim.

The Windows MCP step always uploads its exact run/job/attempt-owned evidence root after it starts. Both full provider pairs, partial records and original native streams survive failures; the finite artifact manifest reports actual presence and never claims upload completion or native acceptance. This separate 40 MiB evidence channel preserves the existing 16 MiB job-log, 12 MiB provider-packet, 60,000-byte command, saved-file and chunk limits. Existing fixtures and dependency history remain intact; only the two reviewed loader generations/scopes and two new raw PS1 byte attributes are added. Final-source focused checks, all twelve MCP tools, the complete intentional audit, fresh managed pre-push and five successful workflows for the exact final pushed SHA remain required. Historical VMs/connections stay closed, unknown jobs/leases remain preserved, and product parity, caller acceptance, H14 and product-native/visual work remain deferred. No release is authorized.


### Windows native provider path ingress after J

The exact J95f18a92 Windows artifact preserved original SourcePath and DataPath spellings below `C:\Users\RUNNER~1\AppData\Local\Temp`. The unchanged custody wrapper rejected their noncanonical spellings at `PUBLIC_NATIVE_CUSTODY_ARGUMENT_PATH` before provider files or either I/current native body were read. The caller now admits the original data name with the genuine source bootstrap first, holds its original ancestors while resolving it, and rechecks canonical and original file/parent identity, all generation fields except access time, exact bytes, SHA and closing guards. It then uses that admitted canonical owned directory for the four case scripts. The wrapper, native programs, argv structure and custody/proof schemas remain unchanged.

Four routine controls passed without skips on both exact Python 3.12.15 and 3.14.3. They include an authentic retained 183-byte J setup with exact whole-source/offset/hash provenance: the same physical input produces one actual assertion failure with zero errors before the fix and passes after normalization; the other controls preserve identity/bytes and refuse original symlinks or a same-byte foreign file. Windows uses real GetShortPathNameW and reports unavailable/non-distinct aliases as capability skips; that Windows branch has not been run locally. The isolated official macOS PowerShell 7.5.4 component selected and executed only the exact preserved wrapper argument loop: the genuinely admitted POSIX `//` alias returned 1 with the original guard marker, then actual caller normalization and direct canonical spelling each returned 0. This is explicitly a synthetic non-Windows alias component, not Windows 8.3 or full-wrapper acceptance.

The once-only private cohort closed naturally with all five original children reaped, full raw streams retained, no truncation, unchanged 3,051-file J source and 628-file official engine, unchanged parent environment and descriptor counts 4 to 4. Evidence: `.runtime/mcp-J-native-argument-path-normalization-proposal-v5/actual-once-v1/closing.json` SHA `2dbdd05371fabacd4f44b340120538944b0fd85696117e12f46f155157ee0bfa`; guard component SHA `6f7e2f9c9cf613f52bc6ef725859ca9400e4e85c73ab0b49c7ab9203a3ef8f6a`. Canonical focused checks, a fresh managed prepush receipt, the next exact-SHA four-role native Windows scenario and all five required development workflows remain delivery gates. No release or product-native acceptance is inferred.


### Direct Linux cleanup enrollment after J

The preserved exact-J collector refused `linux_union_fast_case_not_success`. The complete Fast command module lists omitted the Linux enrollment and Temurin continuity modules; its successful disjoint 513-module union supplied no started or finished rows for the six enrollment methods. The Linux direct native step correctly ran its separately assigned four Temurin CleanupOwnershipTests methods. Original evidence and the three complete raw log paths/hashes remain bound in `.runtime/mcp-ci-95f18a92-linux-obligation-failure-v1/packet.json`, SHA `bcb1af06a3620b47ab6707e0ffd9414108297f0f3bf300bd7363cbeeeab60785`.

The Linux workflow adds a separate unconditional `Verify Linux cleanup enrollment guards` step running the full existing enrollment module with verbose unittest output. Its seven methods include the original six unchanged bodies and a new check requiring the genuine ordinary Linux job to execute this exact command unconditionally. The original two native-JDK commands and their guards remain byte-identical. The existing dependency declaration retains its exact five input edges, all 177 loader rows and 16 resource channels; only the reviewed current enrollment-test digest is appended.

The same seven-case program and argv ran against the authentic J workflow and corrected workflow on both exact Python 3.12.15 and 3.14.3. Each original workflow produced exactly one assertion failure with zero errors or skips; each corrected workflow passed all seven cases. All four original children closed naturally, all eight complete regular stdout/stderr files were retained, copied input bytes/modes/generations stayed unchanged, and eight held input readers reread and closed with descriptors 4 to 4. This was regular-file capture with no pipe-EOF claim. Actual proof: `.runtime/mcp-J-linux-enrollment-coverage-repair-v1/actual-focused-v1/closing.json`, SHA `2a5dff07fc92392de3b7dda0da894fb974370dc5272e54bad7650ac5dd529518`. It does not establish native Windows acceptance.

Final canonical focused checks, normal version metadata, an intentional full audit, the complete fresh managed prepush tier, and all five required development workflows on the next exact pushed SHA remain pending. The new direct Linux step must demonstrate all seven case successes, and the original Windows four-role native scenario remains required. No release is authorized.


### K CI follow-up: provider identity and buffered guest commands (2026-10-17)

This intentional bucket contains the PowerShell fixture producer/parser regression, guest-input producer/protocol tests, finite dependency metadata and this work record. All exact K failures, unfixed beforeimages and complete traces remain preserved. Windows current refused at `PUBLIC_NATIVE_HASH_FUNCTION_NESTED`; the offending live name/type was not recorded and remains unknown. Its provider files are intact; the script decode join was not reached. The graph change replaces display-name classification with the defining ScriptBlock object identity and genuine binary assembly plus the actual nonempty manifest-exported cmdlet subset. Existing path/PSHOME/type/manifest/decode/hash/function-export/source-body/closing guards and wrapper/four-role schemas remain. Local proof `6a01de870c68c2fba4984c91dda23e76170960b332f961ff01fdd63bb8e135cb`, independently closed by `1567f8027d4a2e498f86fe0c58c1c2184c0d1f5f7588745d8840b753c5138507`, qualifies both Python versions' exact inline K selector RED/current genuine typed fixture GREEN and graph refusals. This synthetic component neither identifies K's unprinted operand nor substitutes for native Windows ACL/hash acceptance; its harmless function is never invoked.

The separate Fast shard-2 observer failure retains an UNKNOWN historical reason/stage (packet `44f137e22a5487c3ab117013d40ee402cdf41dc19ed9306547c650c638b26bfc`, beforeimages `815a260528f0775f4c08641f5f2488425ebe0eb5791b13d1750387ceced48291`). The bounded raw-read fix addresses a deterministic physical-pipe case where BufferedReader-prefetched commands wait for new kernel readiness. It preserves command/deadline/EOF/schema/source/native/non-replay guards. Eight ordinary POSIX tests cover coalesced progress, partial completion, exact 8192/over 8192 bounds, empty/valid/malformed EOF and invalid coalesced decisions, using actual emitted source and inert native callbacks. Their controlled checkpoint is not a claim about the original CI cause or a production timeout change. All eight original private invocations closed naturally on CPython 3.12.15 and 3.14.3. Each authentic old positive had exactly one assertion failure and no errors at the final pre-EOF ACK assertion: three complete commands were physically buffered with kernel readiness false and no ACK before EOF; after the same EOF, the owned child exited 0 and emitted all three packets. Each current positive, all seven additional buffer controls and the unchanged original observer case passed on each interpreter. The original driver `f4681` nevertheless recorded `expectedOutcomeQualified:false` for the two old REDs because its unittest summary-line parser did not admit that authentic failure rendering. Those primary records (`26a1737b62a0176b6a43e0d2624aaa6804f3078529aedce3ef06fa0502ccbc65` and `9ec996fcc6fbd76c4ea3b18ffec4be8dc130fda81a1b6c2f116f94f1df041ef7`) remain unchanged. The separately reviewed all-eight DATA closing `a3cec9880e00887516dae54d5f242d525a75e0a54ff174586b0a62b1c53c366d` qualified two expected REDs and 18 current passes with no errors/skips, preserving the driver's false results without replay. Its 173 readers closed FD4→4. The successful original observer cleaned its private fixture after closure; its retained full unittest stream and source-FD/key/owned-closure attestations qualify that local pass, without a claim that deleted temporary raw files remain available. Root's natural-terminal inventory `732130f113381bb01bfda682950138801d6851ce7a1ad8a014356919738f66ab` records no replay and byte-identical source before/after (`f4171089e2ff3016be7b8641a8ac58a4e1fe788f96baa6fa924bfd6d7a135f05`, all 3051 K source files).

Metadata appends only the three reviewed current test digests; all 177 loaders/16 resource channels, scopes, reasons, old hashes and unknown refusals stay. Existing parser/guest modules enroll the new routines through ordinary affected selection; no loader-row invention, committed fixture, raw attribute or workflow change is needed. After final content, normal version/fresh source freeze and focused/lifecycle/full-audit/managed-prepush gates remain, followed by reviewed push and all five exact-SHA workflows. The original native Windows G/I/current/C `1/1/0/11` scenario remains mandatory. No historical VM/SSH restoration or deferred product/parity/H14/visual acceptance is claimed.


### Focused observer fixture root and startup evidence (2026-10-17)

The frozen canonical focused run completed 24 passes and one original-observer startup failure, with no errors or skips. Its original `UNKNOWN` startup reply and complete source beforeimages remain preserved in `.runtime/mcp-L-focused25-original-startup-failure-v1/packet.json` (`be56acef06c79051dcc363f7422870499e9b8a884568b3f67f4b1bd3b0e7073d`); independent closing `ddcb8e619fa9d9fb7165820736864ab8a82e8711691febdd1b6ea82cd220c21c` qualified source/engine/resource closure. The inherited TMPDIR was 157 bytes and the resulting fixture QMP path was necessarily beyond the 103-byte fixture bound, but the old child stderr was deleted: its actual errno and historical startup cause remain UNKNOWN. A controlled long-path witness must not be relabeled as that unrecorded original errno.

This test-only correction creates a fresh owned short AF_UNIX fixture root without changing inherited TMPDIR, the production input producer, or source/native guards. Startup failures retain the full reply and the exact owned constructor's naturally closed stdout/stderr before assertion cleanup. Three POSIX ordinary routines cover the original source-lifetime flow under long and short inherited TMPDIR and controlled startup-refusal evidence retention. The inline 89-byte constructor and 1735-byte startup beforeimages remain authenticated against exact `860b6b7b7692c2177f719d9d610af9ce220e70b9d4eea0b03d22b7d089193643` source bytes; current-file `inspect.getsource` needs no ignored historical path or new committed resource.

All six original private probes closed naturally on CPython 3.12.15 and 3.14.3 with expected outcomes. On each interpreter the authentic before variant produced exactly two designated assertion failures and no errors: the controlled 177-byte socket path yielded actual `OSError: AF_UNIX path too long` and child exit 1, and the original startup body failed the required retention oracle for the owned controlled exit 23 child. The current causal pair and short-root control all passed on each interpreter: six current passes and four expected before assertions total, with no errors/skips. This controlled socket cause is established for that witness; the earlier focused startup errno remains unknown. Current startup diagnostics retain actual raw streams and reply before the assertion. The independent all-six DATA closing `d1754f4d3ea74db7b35a4ad8131387890204bd6bcd1b419715e775f505d8b6eb` qualified these expected outcomes and resource closure, with 75 readers closed FD4→4. Successful source-lifetime flows cleaned their temporary raw files after closure; their retained unittest streams and source-FD/key/owned-closure attestations qualify the pass without claiming those deleted files remain available. Complete source before/after all six is byte-identical (`c083`, all 3051 frozen K sources/`0b8`); no canonical edit or production/native acceptance is inferred from these private probes. The finite metadata change adds only this test's real self-source scope and its reviewed final digest to the existing row, preserving all prior versions, other scopes, reasons, 177 declarations, 16 resource channels and unknown-mapping refusal. No fixture resource, byte attribute, workflow or production change is introduced. Final version/freeze, canonical focused and required lifecycle/audit/prepush checks, reviewed push and all five exact-SHA workflows remain required; original Windows native acceptance is still pending.


### Native Function provider source-body representation (2026-10-17)

The original L native Windows refusal remains the distinct `PUBLIC_NATIVE_HASH_FUNCTION_SOURCE_BODY` subtype. Its actual runtime AST kind and failed comparison operands were not printed and remain UNKNOWN. A separate local genuine-engine observation produced `FunctionDefinitionAst` for an imported function; that observation is not the missing Windows operand or native acceptance. The source-body proposal retains the existing `ScriptBlockAst` path and adds a typed `FunctionDefinitionAst` path with exact function name, parent/body identity, authenticated file origin, full definition/body text and offset comparisons. Existing provider graph, PSHOME/path, decoder, held hashes, exports, source and closing checks remain. The original full native scenario and G/I/current/C `1/1/0/11` outcomes are still mandatory; exact-C missing Get-FileHash/exit 11 is the intentional negative control, not a newly claimed defect.

The prospective ordinary parser routine embeds the exact 266-byte old L guard (SHA `c67bdb81bd3553827c69ed29bf0f6bba4c5025928083a1ba9b74a3dc28aec86d`, line 265 of native source `86c71bec00a939539d80add9d5a89cdb8c304bd79c30af9b2dd2b44a5533b963`). It holds its own real source and sibling producer, authenticates inline fixture/control bytes, and imports a genuine typed function without invoking its harmless body. The actual private cohort closed on Python 3.12.15 and 3.14.3: the preserved old guard returned 1 and the current resolver returned 0 for the same genuine imported-function scenario; each common-positive unittest produced exactly one assertion failure and zero errors on the old guard, then one pass on the current resolver. The legacy-body positive and all eleven AST/type/name/cardinality/text/offset/origin/wrapped-root refusals passed on both versions. Root collected the original cohort naturally with exit 0. Independent retained-data qualification is `/Users/karapsin_de/projects/vpn_control/.runtime/mcp-L-source-body-real-engine-measurement-v1/routine-proposal-v1/independent-cohort-data-closing-v1/closing-v2.json` (SHA `be41d5aad5410a5eb2382887fd2417ca81eff25f2b4cea2ea5811de83846a2e8`, 30433 bytes): 49 readers closed, FD 4 to 4, both outer Python children naturally reaped with full pipe EOF, and saved engine/copy opening and closing tables equal. The inner PowerShell outcomes are retained CompletedProcess/raw evidence; no separate inner PID receipts or deleted temporary fixture files are claimed. This genuine local Core 7.5.4 component proof does not identify the unprinted original Windows operands or replace the required Windows native scenario.

The finite metadata proposal appends only the reviewed current producer/test hashes to their two existing rows. The parser's exact seven scopes already include self and sibling producer, so no new scope or loader bypass is needed for `_bootstrap_source(Path(__file__))`. All 177 loader declarations, 16 resource channels, old hashes, scopes, reasons and unknown-mapping refusals remain; no committed fixture, byte attribute, workflow or broad table refresh is introduced. Root's normal version update follows final content. Fresh focused/lifecycle/audit/prepush checks, reviewed push and all five exact-SHA workflows including original Windows native acceptance remain required. No VM/SSH restoration or deferred product/parity/H14/visual claim is made.

### Exact-SHA Windows causal enrollment after M (2026-10-17)

All five required workflows succeeded for `bba6fd39c01f2e86bfc1e94c10a0a48c9877d20d`, but its stricter retained-evidence validation remains failed. The original private verifier first refused `sources:finite-file-cap-accounting`: its expected 37,276,203-byte sum was stale against the authenticated current source-derived 37,283,378 bytes. A separately pinned one-literal correction preserves the 40 MiB root bound, every file cap and all other guards. The original collector exit 1 and report remain unchanged under `.runtime/mcp-ci-bba6fd39c01f2e86bfc1e94c10a0a48c9877d20d-readonly-M-2026-10-17/`.

The corrected retained-data diagnostic qualified the current four-role provider/source-body components, including the existing 102 causal identities plus the source-body routine. Its full Windows predicate still failed: nine wire-evidence methods, the setup held-handle method and four ordinary HTTPS deadline methods had no outcomes. Their three modules appeared in the printed workflow commands but were absent from both actual `selectedTestIds` sets. The exact M source archive confirms all 14 methods still exist. The selector intentionally intersects `--include` with affected modules; successful 81- and 566-test summaries therefore did not establish these missing scenarios. Diagnostic `fcf551e368afccf54025adbb3528e554791a87601b9cf0e981ee9357e05219c0` and independent resource closing `73cc5a4b331b64e44e8daec154bb2da6aa87f6b1af11a36464604ff1835971be` preserve this failure. The six additional invalid-data controls and final conjunction were not reached.

This bucket adds explicit `--audit --baseline HEAD` to the two Windows causal gates, retaining their complete ordered 10- and 73-selector lists and existing native capability, evidence upload and failure policies. The same include filter and serial runner execute those explicit lists; ordinary MCP and Fast affected selection retain their existing semantics. A byte-pinned complete M workflow beforeimage and real tiny-Git selector/runner regressions cover the unchanged-module omission and corrected enrollment. Those portable controls establish enrollment policy; the next exact-SHA Windows run must supply the actual native outcomes.

The actual common positive on the preserved M workflow produced two designated assertion failures and zero errors on each of Python 3.12.15 and 3.14.3: only the changed inert control ran, while the unchanged explicit control was absent. The corrected three new routines and three unchanged include controls passed on both versions, twelve current passes with no errors or skips. The 32 retained raw files and both naturally closed original handles are joined in `.runtime/mcp-next-N-native-coverage-v1/dependency-owner-v1/final-focused-summary.json` (SHA `647b11a331b8a605e58410a866147bf8f53f9c6ddf90ed5dca2b0df71152c7c3`). An initial test-authoring failure is separately retained: inserting CR before LF constructed valid CRLF, so the lone-CR refusal correctly did not occur. Its source and failed result remain unchanged; the corrected invalid-input constructor normalizes CRLF before replacing LF with a lone CR. No selector or parser guard was relaxed. Literal dependency discovery covers the exact workflow and beforeimage; all 177 loader declarations and 16 resource channels remain unchanged.

Final-source focused checks, all twelve MCP tools, the intentional full audit, normal version metadata, a fresh complete managed prepush and all five workflows for the next pushed SHA remain required. Historical VMs and SSH connections stay closed, unknown jobs and leases stay preserved, and product parity, caller acceptance, H14 and product-native/visual work remain deferred. No release is authorized.

### Receipt collection test oracle after N (2026-10-17)

Fast Checks for `d8edfc54e2eb7ade6c566d20818f4c25b3d89283` failed because the interrupted-admission receipt test compared complete `os.stat_result` values. The original Linux log records only an access-time change; modification and change times stayed equal. Its full log remains in `.runtime/mcp-next-N-ci-failure-2026-10-17/job117315921199-v1/`, and complete unfixed sources are retained under `.runtime/mcp-next-O-atime-failure-v1/preservation-v2/`. The test now uses the existing recovery reader's SHA and generation pin, retaining content, inode, owner, mode, link-count, size and modification/change-time checks plus the once-only write assertion. Production code is unchanged.

One ordinary regression executes the same receipt-collection test with an access-time-only observation, changed content and a same-byte inode replacement. Both real metadata APIs retain their own no-follow semantics. The authentic N target produced exactly one assertion failure at its original line 57 and zero errors on each of Python 3.12.15 and 3.14.3; the corrected full ten-test module passed on both versions without errors or skips. Initial fixture compatibility failures are preserved separately, including Python 3.14's constructor rejection and its different `Path.lstat` dispatch. The constructor counterfactual is an expected compatibility error, not the access-time RED. All five final children closed naturally with ten complete pipe streams and FD 4 to 4. Closing `.runtime/mcp-next-O-atime-failure-v1/actual-causal-v3/closing.json` has SHA `4190700cc57f10ed00769411cf4b340d76764b682c3ff482837faf05af394859`; Root separately verified every final child report, terminal and raw stream.

All four N package workflows succeeded, but N remains failed. Its private verifier also stopped before Linux qualification; retained-source inspection found a stale 99-case companion check against the sealed 102-case plan. The original top-level `ValueError` did not print its operand, and Windows qualification was not reached. That original report and its outcome-neutral resource closure remain unchanged; no native acceptance is inferred. The successor must preserve all prior obligations and explicitly include the original receipt test and its new regression.

This test-only bucket includes the existing test module, this work record and the normal changelog note. The completed 7,568-test/584-module N audit remains evidence for its original source. The follow-up requires fresh affected checks through the complete managed prepush tier and all five workflows for its own exact pushed SHA; it does not relabel the N audit or require a duplicate intentional audit. Historical VMs and SSH connections remain closed. Product parity, caller acceptance, H14 and product-native/visual work remain deferred; no release is authorized.

### Automatic readiness and recovery delivery buckets (2026-10-24)

This delivery comes from the separate recovery clone and intentionally spans several
dirty buckets, which are committed together because the tests of each depend on the
others' sources:

- the shared readiness coordinator, its SSH transport migration and the callers it
  moved, with their causal fixtures and reviewed-loader pins;
- the CP117 historical re-pin cascade that the transport migration required;
- exact literal action routes and pure request fences before readiness, with the
  AST contract test;
- test-isolation fixes, the managed-runner stdin fix and the shared-worker umask and
  socket-root fixes found by the TEST-006 full audit, and the durable program status
  race, the gateway fixture cleanup wait, the runner's Darwin zombie-group cleanup
  and the test-timing flakes found by the managed pre-push and its load sweep, and
  the Windows, Linux and Python 3.12 portability fixes, six hosted agent shards and
  the re-pinned creator listener identity fix found by exact-SHA CI;
- the Android staged update substitution and the stage-1 Windows creator pre-VM
  closure with its Fast Checks root-census enrollment;
- the `TEST-006` managed checks: every failure in one pass, failed-first reruns, and
  the agent stage planned as the SSH-close gate then the two hosted CI shards, with
  one non-recursive failed-level regrouping and a SIGTERM-first launcher timeout;
- the infrastructure ledger, resume guide and this record.

The remote Claude Code project configuration commit is merged before the managed
pre-push tier. No native step is part of this delivery: the creator closure runbook
and the remaining provider lanes start only after the exact pushed SHA passes all
five required workflows. Windows product parity stays paused and no release is
authorized.


### Recovery check fixture isolation (2026-12-14)

An isolated candidate based on `998e8f7a368a4f9940584756b5e6860667e89469` carries two test-only repairs. The original 410-module run found a cached observed footprint overlapping the red-gate test's static-beforeimage assumption; the test now isolates that assumption while its new causal control preserves conservative production footprint behavior. Fast Checks run `49183694788`, job `151302340102`, found an empty stdout prefix in the 150 ms macOS capture fixture; the test now arms its observation clock only after both real pipe prefixes arrive. Production capture deadlines, output retention, cancellation and RED-selection policy are unchanged.

Complete original tests and failure provenance accompany both routine regressions in `agent_tools/tests/fixtures/red_gate_cached_footprints/` and `agent_tools/tests/fixtures/macos_timeout_prefix/`. The isolated 34-test run passed, and the two focused causal routines each exercised the authentic old test's assertion failure before passing the repaired test. Full streams and both RED tracebacks remain under `.runtime/recovery-20261213/native-resume-20261214/harness-fix-preparation/`. The clone's managed failed tier reported no local failure ledger; it did not replace the preserved original failures. Exact candidate CI is required before development-branch integration. These harness proofs do not replace native Windows acceptance, and the ongoing ordinary guest and original source worktree are unchanged.

### Hosted native integration caller repairs (2026-12-14)

The original `9027eedc` hosted run `49213501610` found two failure types:
public CLI parsing intercepted the internal Linux TUN probe on Ubuntu, Arch and
Mint, and the Windows integration workflow omitted its pinned .NET SDK before
native helper tests. The first-token dispatch fix preserves legal public literal
values and opt-in/configuration refusals; actual startup RED/GREEN and the
23-test JVM union are retained. The SDK workflow's actual positive method is RED
on its authentic beforeimage and GREEN on the fix, with four routine controls.
Both repairs reached `dev` through the exact-green `b000c477` successor; the
separate cancellation fix followed through `e2efca7c`.

Exact `063fff20` native rerun `49225212354` passed all three Linux
install/relaunch/full-TUN rows, Android, and Windows package install/relaunch.
Windows full TUN then exposed a separate caller omission: its standalone runtime
manager retained the default disabled scoped-broker flag. This bucket adds only
the same broker eligibility argument used by the normal service factory, plus
the causal fixture, routine CI/pre-push check and authenticated fixture byte rule.
The whole original/current Kotlin producer is compiled with inert peers: the
eligible constructor oracle is RED before the fix, while eligible/ineligible,
missing-opt-in and malformed-input controls are GREEN with no network/native
actions. The existing 23 JVM tests pass. Original source and raw failures remain
under the private `native-resume-20261214/hosted-native-{linux-failure-9027,windows-tun-063fff20}/`
directories. Fresh fixed packages, original hosted Windows TUN proof, the final
Windows DIRECT/MCP matrix and visual/document gates remain required.

The first probe checkpoint `a08eb619` exposed an enrollment omission in Fast
Checks: the independent workflow-step and managed-command inventories still
expected their old lists, and the computed dispatch catalog lacked the newly
referenced check script. The same four positive assertions reproduce RED on
the preserved checkpoint; the corrected full inventory/catalog modules pass
22 tests. Exact step bodies, order, timeout, missing/duplicate/disabled-check
refusals and all previous requirements remain enforced. Official catalog
regeneration adds only the check script to 423 of 435 action closures; action
modules, handlers and host proofs are unchanged. This correction changes tests
and enrollment metadata only. The original hosted native rerun continues
against its published source, with no replay or native outcome inferred here.

## Native storage regressions and nested fixture cleanup

The original private pool refusal `4fd0f9f3` and first current-device
observation refusal remain preserved. The separate `b73ddf76` preflight
and read-only host and Pi observation passed at the time. Later storage
operations need fresh checks. Two routine modules cover those predicates.
The affected run exposed a nested test fixture cleanup leak after a source
refusal. A third module covers the leaked provider path and mocked sleep.
No original UNKNOWN operation was retried. Windows acceptance, final
pre-push validation and exact-SHA delivery remain open.

## Windows updater discovery on 012e7e0b (2026-12-18)

The fresh Arch guest `cf26613a` passed denial, disconnected success and
download wait-client loss discovery. Each verified 209 installed files.
The successful transitions used the paired 2.3.10 and 2.3.11 packages.
These results do not close earlier unknown jobs or the final sweep.

Installer wait-client loss `b4643b6e` stalled with a suspended descendant.
After targeted orphan retirement, status returned CANCELLED and the
owner parked. The host job ended with exit 3. The temporary credential
view was removed and the original retained. Keep the guest and original
evidence isolated. The launcher regression is recorded in the failure
index. Both loss variants need fresh native validation on the fixed
fixture. Remaining updater, lifecycle, direct, MCP and visual coverage
and final delivery gates remain open.

## Arch Windows discovery on 2026-12-19

Guest `8df40ad8` passed installer denial and eight further updater
cases on the 2.3.10 to 2.3.11 package pair. Both wait-client loss cases
passed. Reconnect passed eight traffic checks before and eight after
the update. Explicit off stayed off for 51 reads over 186 seconds.
The first nine ordinary cases passed, including 1,800 traffic checks
across GUI lifecycle changes and both Find Best success and verification
failure. These results leave earlier unknown jobs isolated.

Find Best cancellation `23862bb3` closed with a CLI conflict. The failure
index records the preserved input and regression. Requalify the changed
driver and packages, reset the owned guest and run a fresh cancellation
case before continuing discovery. The remaining ordinary scenarios,
specialized Windows runs, frozen sweep, MCP checks, visual reviews and
final delivery remain open.

## Active tunnel replacement on Arch (2026-12-19)

Discovery on `59c63490` closed the Windows Find Best cancellation case
with CANCELLED, the original active location and 42 child streams at EOF.
The second administrator approved the 2.3.11 to 2.3.12 upgrade. All 209
installed files matched. Eight direct scoped tunnel cases passed on
`8df40ad8`, covering preparation and commit failures, denial, generated,
custom, large and SSH configurations and Find Best from a disconnected state.

Keep `0204fb95-5e68-49d3-91bb-9926de0c9dba` UNKNOWN. The first broker
prompt closed after approval. The host recorded exit 3 at the seed
collector deadline with the fence still anchored. The last ordinary
event was 212. No replacement answer was submitted. The controller
revoked its temporary credential mount and retained the original.
Preserve the VM, original jobs and receipts. Never replay that request.
The two harness fixes need a fresh owned deployment, two independent
prompt reviews and full proof of seed retirement, replacement traffic
and final shutdown before claiming the case.

## Windows reboot and autostart discovery on Arch (2026-12-20)

The fresh denial and all six scoped tunnel cases passed on ec81fb0e.
On f7f36bbd, fixture `14da92d1` passed direct and MCP reboot qualification,
signed-out login, desktop readiness and the 209-file installation check.
Migration `5ee4267f` failed before the product reboot. The
[failure index](parity-failure-regressions.md) records the omitted
RunLevel regression. Observation `2bd32426` found the migrated task.
The separate idle check `45339e12` found no blockers. The guest was
stopped, its RAM released and the stopped image verified and archived
before disk retirement. The original failure and prior unknowns stand.

Use a fresh qualified build and guest for migration, explicit off and
reconnect, including each post-reboot check. The infrastructure reboots
give no product acceptance credit. Preserve the earlier unknowns.

## Windows discovery on Arch (2026-12-20)

The 7fbe3515 review matched 53 distinct non-reboot discovery procedures
to earlier passing direct receipts. They include all 14 update scenarios
and the eight procedures that map to 16 Windows document clauses.
Keep them as discovery only. The three product reboot pairs still need
their own paired receipts. No historical unknown was resubmitted.

The first guest booted but its initial resource inventory was inconclusive.
Original status, fresh measurements, host boot identity and the original
writer confirmed the running instance before the next deployment.
The transient observation has no proven cause. Keep the original record.

Hosted Windows run 50667499968 returned 57 scenes. Eleven passed comparison.
Seven native surfaces changed from desktop frames to window crops. The
remaining 39 changes cover the rendered status details, palette, validation
and text. No baseline was replaced. Direct consent capture 77d51e39 closed
without a trusted crop. See the [regression index](parity-failure-regressions.md)
for the system executable check. Recapture all scenes on the corrected SHA
before recording reviewed baselines.

Windows desktop discovery bc8ac767 on 7fbe3515 finished with 1,483
passes, 84 skips and no failures across 293 XML reports. The direct
run and cleanup are retained. The frozen suite and MCP run remain due.

Hosted run 50673017304 matched the 57 earlier images. Visual operations
a82c5b66 and 671e7d47 closed without approval. The latter identified
multiple windows before any region could be retained. Preserve both
operations and use a new prompt for the updated bounds reader.

## Windows visual discovery on Arch (2026-12-21)

Hosted run 50678787038 and native consent operation 495e99e9 on e82ef9a9
covered all 58 Windows scenes. The 57 hosted images, differences and
contact sheets matched the reviewed set. The consent image isolates
the verified PowerShell prompt, including the focused No button. The
full desktop is retained for diagnosis. The capture and closure proof
are in the [regression index](parity-failure-regressions.md).

The lifecycle guest closed the initial SearchHost foreground refusal
before any prompt. After the stock desktop settle and a new verified
installation, review 6735ef4f confirmed the account and broker. The
unanswered prompt expired with no task, broker or runtime changes.
Its unverified collection counts only as setup. Direct updater denial
dfd266bc passed on the dual-administrator guest.

The b5fd832d checkpoint committed 47 reviewed Windows Git LFS changes.
Hosted run 50682929578 and local operation e9d27da3 reproduced all 58
screenshots byte for byte. All comparisons and all individual reviews
passed. The Windows-only receipt starts with c68747bc. Repeat the
capture, review and registry checks on the final frozen source.

## Windows reboot discovery on Arch (2026-12-21)

On 7fbe3515 the first-boot CloudExperienceHostBroker cleared naturally.
Reboot d3b89a38 and protected login 69edd006 established the direct
route. Real MCP checks 5959027b and cb62f4c9 verified the later boot and
ordinary desktop. No qualification run replaces a product reboot.

Reset 31e89812 installed all 209 target files. Migration 1c687eae
preserved the ordinary principal, permissions, executable and arguments.
Idle observation 8ac8234b timed out after PID acknowledgement. Original
status through 9115ffb9 confirmed exit zero and matching actors. The
exact cause of the delay is unknown. Read-only recovery remains covered
by the original PID test in test_windows_idle_receipt_classes.
Power operation c616a124 had no shutdown acknowledgement. Its completed
journal and changed boot established the outcome. Post 8109ef8d
verified the migrated controller, default run level and cleanup. No
power action or guest program was resubmitted.

Explicit OFF used reset 4440bd38, preparation ae711e0b, reboot f5d7971e
and post 28946ec4. The new controller remained disconnected. Both
original archives and startup cleanup were verified.

The dual-administrator fixture retained four navigation steps and
separate verified installer profiles for each account. Review ed2dd8e5
reached the second account with an empty focused field. The ten sealed
files and all six review records matched. The transfer controls rejected
changed account images and route keys. The unanswered reviews qualify
the fixture only.

Reconnect used reset 40feb611, preparation 5cb9acc7, reboot 6eab50d1
and post fe4217df. The intended proxy location returned with eight
traffic samples on each side of the reboot. All three pairs had
distinct verified installations and later boot times. In each case
the shutdown acknowledgement was absent. The original power journal,
signed-in recovery and matching post-reboot archive confirmed the
outcome without retry. Final idle check 12e10fbe found no blockers.

The 53 prior procedures and these six reboot procedures cover discovery
only. Use a fresh eligible package pair for all 59 direct runs, measured
MCP twins, remaining admissions and the separate desktop and visual
checks. Keep the final verdicts in the acceptance registry. Windows
covers 16 document clauses. The Android heap case remains outside this
sweep.

## Windows picker failure on Arch (2026-12-21)

The c0d4602e sweep stopped at GUI picker job 54d06938 on 8196572f.
Import and export matched. Quit and GUI exited successfully. The
original endpoint remained after 30 seconds and still existed five
minutes later with no matching process. Preserve failed document
receipt 978effae3c457866dc70761c71bce046 and all earlier results.
The endpoint cleanup repair requires a new package, picker discovery
and a complete new sweep. The previous three reboot pairs, desktop
suite, 58 visual verdicts and other direct passes remain historical.

## Windows picker recovery on Arch (2026-12-21)

The interrupted c0d4602e sweep closed with 42 distinct direct passes,
one failed picker and 16 unrun rows. Keep the protected-storage
precondition refusal 54a767fc separate from the successful pristine
guest case 85d72c37. Run this case before any installer grant on its
own qualified guest. Both disposable visual and pristine guests were
retired after archiving their evidence and releasing their reservations.

All five workflows passed on 7215e527. The first hosted Fast Checks
attempt timed out during Ubuntu package download before shard six
ran. Attempt two supplied all eight receipts. Windows discovery pair
f32addd7 passed both 209-file checks. Picker 67959edf passed on the
repaired target and released its endpoint. Keep the earlier failed
receipt and this discovery result separate from the new acceptance
registry. Use a fresh pair and repeat all 59 procedures.

The documentation candidate 8713d029 stopped at Windows native
tray observation in run 50748759082. Preserve the failed workflow
and its source. The correction covers the timing of the tray test
only. Repeat the native job and the full Windows desktop suite.

The 452634e5 Windows sweep passed all three reboot pairs, both
desktop suites (1,486 executed and 84 expected skips each), all 58
visuals and the secure desktop checks. It stopped after a2f4bd75
lost the TUN collector handshake following elevation. Preserve both
unknown observations 977a1d18 and 1d58dd3e and the original deployment
8196572f evidence, including the verified cold disk and firmware.
The host job exited 3. Do not replay the operation or reuse its VM.
The handshake repair needs a new eligible package pair and all 59
direct procedures, followed by measured MCP coverage.

## Windows cancellation sweep interruption (2026-12-21)

8876c216 reached 49 direct passes. Installer cancellation
6e865ab7-c3a8-486c-8595-6e9acb01148a remains unknown and must never be
replayed. The Windows CLI and installer records preserve that outcome.
The refusal and beforeimages are under the private accept-544658 archive
in d4/final3 and caret. The assessment of the blinking caret and the
enrollment regression are in the [failure index](parity-failure-regressions.md).
Require a new qualified package pair and complete frozen sweep, including
independent cancellation after both account reviews. Existing passes remain
historical. This change affects Windows test setup only.

## Localization and v2.3.18 release verification (2026-12-27)

The first pass at `f7472ca28121` found 3,622 untranslated entries. Four
Android routing captures also showed instructions for the former Ignore Rules
switch. The localization commit covers the 66 UI and status catalog pairs,
Kurmanji text direction and the regression checks for these findings.

The next review found that 19 languages described both positions of Use Rules
as disabled on the domains-only screen. Check the rendered descriptions in
both positions across all three routing views. Also exercise the empty profile
and selection labels, count labels, import recovery instructions, file errors,
source resolution and runtime mode changes. German and Arabic stress scenes
now render a typed language status through the same catalogs as the app.

The approved v2.3.18 scope in VISUAL-001 requires fresh Android, Linux and
Windows captures, including the Windows elevation prompt on the isolated
Windows 11 client. Keep the original failures as evidence. The macOS package
remains required.

## Arch upgrade recovery and v2.3.19 verification (2026-12-27)

The v2.0.18 to v2.3.18 upgrade installed the expected files. The old Linux
frontend left a decimal port behind after exiting, and a fresh launch refused
the incompatible endpoint. Preserve the old marker before migrating it and
verify owner, lock and file identity. Exercise live owners and ambiguous
metadata as well as a real cold start. The updater also reproduced SIGPIPE
when its parent closed the output pipe after a successful install. Check
the closed pipe and a genuine copy failure with rollback independently.

The user approved the same macOS visual exception specifically for v2.3.19.
Require fresh Android, Linux and Windows evidence, local Windows UAC and all
hosted builds. Resume four-platform review after v2.3.19, including the missing
Add Location and Edit location baselines and local Gatekeeper and installation
confirmation dialogs.

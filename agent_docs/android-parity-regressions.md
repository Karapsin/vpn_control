# Android failure and regression ledger

This ledger covers discovery starting at `d1c20de797f8`. Each procedure ID
refers to the [Android inventory](android-acceptance.md). Retain the original
failure, unfixed files and test outputs under the private
`.runtime/android-parity-1224/` directories. The coordinator and product
indexes use `defect-index.json`. The installer uses `regression-index.json`
and `regression-selectors.json`. The runtime index uses
`regression-evidence-5.json`. Each index identifies the matching original,
failed regression and passing rerun. Some selectors cover several related
failures. Avoid adding overlapping counts.

The five Android parity Python suites run in release hygiene. Product tests
run under Android unit tests, shared and desktop tests, or assigned native
instrumentation. The complete agent test pass includes the Android runner,
guest, dispatch, artifact, visual and reporting tests. Follow the
[test matrix](test-matrix.md) and TEST-001 for any new failure. Reopen the
original operation when its outcome is unknown. Preserve both attempts if a
verified terminal result permits a new trial.

## Directory checks in the Temurin test fixture

On `f16232c3062e`, an ownership check in
`test_temurin_artifact_continuity` reported `census_ancestry_changed`
before it could reject a simulated foreign owner. The original worker
trace did not identify the changed directory or its writer. Creating
a neighbor under a temporary root reproduced the error both before
the owner check and before the existing-name check.

The three original `OwnedParentTransitionTests` now use private
directories under the user's home. The saved guard still checks every
ancestor and the production code is unchanged. The affected agent
suite runs `test_transition_during_unrelated_temporary_directory_changes`.
It failed on the previous allocation and passed after the change.

In six controlled trials the original fixture stopped on unrelated
activity. The repair reached the intended refusal in all six and
the guard detected all three changes inside the test's own directory.
The private campaign retains the original trace, both source versions
and the control results in `coordinator/worker-18/`.

## SSH deadline test setup during Android verification

On `aa724b70a022`, the saved deadline caller stopped with
`route_parent_changed` during its first directory check. It should
have reached the missing `readiness_nested_membership.py` import.
The trace identified neither the changed directory nor the writer.
Creating a sibling directory at that check reproduced the failure
with the archived caller and the current caller.

The deadline tests now put their transport fixtures in private
temporary directories under the user's home. Other transport tests
keep their original temporary parent. The archived caller, production
guards and timeout behavior are unchanged.

The affected agent suite runs
`test_copied_caller_checks_its_own_directory_during_import` in
`test_ssh_absolute_deadline`. Both cases failed on the original fixture
and passed on the repair. Across three repetitions, all six imports
tolerated neighboring activity and all six rejected internal changes.
The archived caller still reported the exact missing file and the
complete caller opened its test transport. The private campaign
retains the logs and paired results under `coordinator/worker-17/`.

The first version of this change put the default parent on the
transport test class. All 16 cases of `VmDispatchTests` call that
setup directly without inheriting the class, as does the archived
caller in `test_vm_dispatch_context_test_seam`. All 17 failed with
`AttributeError` before reaching VM dispatch. The setup now supplies
its own default when a caller has no override. Both modules cover
this path in the affected suite.
The original trace and both runs remain in `coordinator/worker-17/compat/`.

## Direct source imports during Android verification

On `1013d2802e32`, the lazy dependency test stopped before the worker
or its stderr relay started. The first parent check during import of
the saved source raised `route_parent_changed`. The trace did not
identify which directory changed or who changed it.

Creating a sibling in the shared temporary directory at that check
reproduced the failure in both versions of the test with and without
colored tracebacks. Both now keep the saved source under a private
temporary directory in the user's home. The archived bytes, worker,
stderr checks and production directory guards are unchanged.

`test_direct_source_pins_isolate_workspace_changes` in
`test_ssh_program_lazy_dependency_stderr_completion` failed on both
original copies and passed on both repairs. The affected agent suite
runs this test. In three controlled repetitions of the original case,
all 12 imports tolerated the external sibling and all 12 rejected a
change inside the source directory. The private campaign retains the
original traces and paired results under `coordinator/worker-16/`.

## Concurrent Android test fixtures

Three tests failed during the complete agent suite on `bbc786aa89f9`.
The files, original worker reports and paired tests are under
`coordinator/worker-15/` in the private campaign directory.

The SDK alias test rejected a changed ancestor before it reached the
replaced target. The streaming test rejected an ancestor before the
closed descriptor check. Creating a sibling under the shared temporary
parent reproduced both failures. The fixtures now use the collector's
existing view of external directory metadata. They continue to observe
directory identities, permission changes and all changes under their
own roots. The two new tests create both an external sibling and an
entry inside the fixture. Only the external change is tolerated.

The simulated installer returned `worker_identity_unreadable` on its
first status check. The original log did not identify the PID or system
error. Reading a Linux process record across worker exit reproduced
the same refusal in three trials. The fixture now checks its recorded
identity, waits for the completion file and confirms that the worker
has exited before asking for status. All three controlled repeats
passed. A permission error still stops the test before status or
finalization. Production dispatch and its refusal to replay an unknown
operation are unchanged.

The complete agent suite runs all three regression tests. Each failed
on the saved fixture and passed on the repair. The focused repeat
passed all 35 tests in the three modules.

## Android framebuffer transfer and recovered guest leases

On `8b86ec45bcf8` the host had saved the share chooser frame and the
instrumented tests had finished. ADB disconnected while the driver was
downloading a second image that it would immediately replace. The guest
daemon logged a write failure. The cause of the disconnect remains unknown.
The incomplete capture received no review credit.

The shell test below for native capture now breaks the pull after a
confirmed share frame or a successful QR retry. It also breaks a required
system bars transfer. All three checks failed on the original driver.
They pass when the driver rechecks readiness before keeping a local frame
and reports the scene and original exit code on a required pull failure.
The API 35 repeat covers the actual image bytes and handshake.

The same disconnect interrupted the temporary keep-awake setting.
Recovery restored its original value, but guest retirement rejected the
verified `restored` outcome. The original status failed both the recorded
lease readback and
`OwnershipTests.test_retirement_requires_both_terminal_jobs_after_adb_recovery`.
Both now pass. Six incomplete or contradictory status variants still
block retirement. Release hygiene runs both regressions. The original
images, operation records, beforeimages and test results are under
`coordinator/pull-13/` in the private campaign directory.

## Hosted Android capture under macOS Bash

On `8b86ec45bcf8`, macOS release hygiene stopped at ten missing ADB
event logs. GNU Bash 3.2.57 reproduced all ten errors. With `nounset`
enabled it rejected the empty server argument array before the first
hosted serial check. Keeping the serial in both argument lists exposed
a separate failure. Filtering ADB output in a pipeline hid failed reads
and could allow a second QR attempt.

`scripts/test_visual_platform.py` runs the hosted serial and native
handshake tests with the system Bash on macOS. The original driver
failed all 14 cases. The intermediate fix still failed five cases
covering the emulator name, display geometry, package list, readiness
and window focus. The driver now checks ADB exit status before using
any response. All cases passed on Bash 3.2 and 5.3 with inert local
commands. The macOS job log, traces, sources and paired checks are
under `coordinator/pull-13/ci-mac-2/` in the private campaign.

## Inert gateway cleanup in Fast Checks

On `8b86ec45bcf8`, Fast Checks shard 5 reported
`session_member_changed` while cleaning up the foreground master test.
The process observer detected inconsistent identity information. The CI
log does not establish which field changed. The fixture now rechecks the
registered manager and pane within its existing deadline. It still needs a
matching terminal record and evidence that both original processes have
exited. A persistent mismatch leaves cleanup unresolved. Other visibility
errors propagate immediately.

Two `FixtureReleaseGateTests` reproduced the interrupted read and the
deadline case against the original fixture. Both pass with the fix, as
does `test_foreground_master_ready_after_client_subprocess_ends`. The
tests run in the affected agent suite and use local inert processes and
sockets. They inject the identity error at the observer boundary. They
do not exercise a live gateway. The original step log, paired tests and
checksums are under `coordinator/pull-13/` in the private campaign.

## Android notification shade and capture transport

On `355cfab4ca44`, the Pixel shade showed `Fri, Sep 4` in place of
`Sep 4` and shifted the clock. The full comparison counted 3,461 changed
pixels. Setting the same calendar date again still produced the weekday.
On API 35, returning from Quick Settings at 1.5 font scale selected the
short date. Closing the shade before resetting the scale kept that choice.

Two new `VisualSystemUiTest` cases failed on the original fixture. They
exercise the transition at the frozen date and the loss of focus before
Back. All nine tests pass with the change. The isolated Pixel run checks
the actual panel, clock and date, the full screenshot and the original
font and clock after capture. The unit tests check ordering and recovery.

During a separate diagnostic the ADB connection dropped after installation.
The Android test runner reported EOF before the first test and failed to
remove both debug packages. The daemon reported a write failure. The
underlying transport cause remains unknown. After the same guest returned,
the operator verified its boot, package paths, UIDs and signed APK hashes
before removing the two temporary packages.

`VisualPlatformTest.test_android_native_failure_waits_for_gradle_and_retries_only_clean_qr`
reproduced nine failure cases in the original shell driver. The driver
could leave its polling loop before waiting for Gradle, hide a focus query
failure or retry QR capture after an uncertain cleanup. It also gave no
warning when notification capture left packages behind. All nine cases
and a clean retry control pass with the new driver. Release hygiene runs
this test with the real shell wrapper and local stand-ins for Gradle and
ADB. Native verification covers the actual handshake and guest cleanup.

## SSH sessions after Android network handoff

On `057c3470aece`, both R14 procedures passed collection. When the
emulators retired, an SSH session on each host fixture appended three
disconnect lines to its private log. The listener had exited, but a
session in another process group still held the log. Recomputing the
observation hashes in memory without those 132 trailing bytes reproduced
the original receipts. Both results were disqualified and retained.

`SshTeardownTests` exercises a detached writer during a normal shutdown
and a startup receipt failure. A separate process remains live during
both checks. The original fixture left the writer running in both tests.
`FrozenRuntimeProofTests.test_frozen_ssh_rejects_a_disconnect_appended_after_exit`
also reproduced acceptance of a changed log by the SSH verifier.

A dedicated Linux child subreaper now owns each disposable server.
After the listener exits it closes and reaps the remaining sessions,
including any adopted on a later exit. Only a waitable child can receive
a signal through its process descriptor. The final receipt binds the log
digest after all children have exited. Release hygiene runs all three
regressions in `scripts/test_android_parity_runtime.py`.

The private `coordinator/repair-12/evidence-drift/` directory preserves
the original evidence. The `relay/` directory under the same repair
contains the failing and passing tests and a separate authenticated
loopback trial. The original trial appended 126 bytes after collection.
The corrected trial left no live writer and the digest stayed unchanged.
Both native routes must also pass the R13 and R14 replay checks after
guest retirement on both APIs.

## Final heap check on the API 29 auxiliary emulator

During C02 setup on `057c3470aece`, the launcher confirmed the new
zygote, PackageManager readiness, both 48 MiB limits and shell UID 2000.
The final process lookup returned that same PID alongside a second one.
The additional process was never identified. The launcher stopped before
installing the product or submitting a case.

`AdmissionFailures.test_final_heap_check_waits_only_for_the_same_restarted_zygote`
reproduced the last two observations on the original launcher and failed.
It passed after bounding the recheck to five additional observations.
Each one verifies both properties, the guest identity and the PID again.
Only a list of distinct valid PIDs that retains the new PID and excludes
the original PID can trigger another observation. A changed heap, lost
identity, replacement process or persistent ambiguity blocks admission.
The test checks that neither the restart nor the property writes repeat.

Release hygiene runs the environment suite. The private
`coordinator/repair-12/` directory contains `red-01`, `green-01` and
a separate playback of the 48 recorded commands with a simulated settling
sample. The original secondary startup and empty retirements remain in
`reconcile-29-control-01` under the first frozen campaign. A fresh pair
must independently demonstrate both ordinary app memory limits on each
guest and run the public CLI selection and protocol checks.

## API 29 probe startup before user unlock

On `818b60acfb90` the C02 auxiliary emulator reported a working package
manager after the heap restart. Both probe APKs installed. Android tried
to start the first probe activity 443 ms before user 0 unlocked. The shell
returned zero with an activity lookup error on stderr. The broadcast
returned result zero without a measurement. The launcher stopped before
any product request.

The environment suite in release hygiene covers this admission decision.
`AdmissionFailures.test_api29_probe_admission_waits_for_user_unlock_after_heap_restart`
reproduces early readiness and checks that a locked observation resets
the count. `test_api29_persistent_lock_never_admits_probes` checks the
60-observation limit. Both tests failed on the original launcher and
passed after it required two consecutive unlocked readings. Only the
user state query repeats. The heap setup runs once.

The private `coordinator/repair-19/` records retain the original logs,
both test runs and a playback of all 74 boot commands. The five added
user state responses in the playback are simulated. Each fresh pair must
prove both 48 MiB heap readings per device, CLI selection and
protocol refusal on Android.

## D03 when diagnostics finish before the first reply

On API 29 at `818b60acfb90`, the owner returned a completed export to
`--async`. The driver required a pending reply and stopped before the
routing change. Readback using the original operation ID confirmed the
same report and metadata-only status. The interrupted procedure remains
unknown and earns no acceptance credit. The original streams, unfixed
source and readbacks are under `coordinator/d03-19/`.

Both `RetainedDiagnosticsTest.test_driver_verifies_an_immediately_completed_async_export`
and `test_reader_verifies_an_immediately_completed_async_export` failed
on the original implementation and passed after the driver and evidence
reader accepted either legal first reply. Release hygiene runs both
tests. They require an immediate result to match the first wait apart
from the request ID. Negative cases cover owner, operation, revision,
response status, report bytes and exposure of report text in status.

## R05 when Android 10 replaces the tunnel address

At `818b60acfb90`, automatic DNS reached the selected peer. The next
connection from the included app failed with `ConnectException` before
the peer saw TCP traffic. The system log recorded a socket destroyed
on the tunnel address shortly after startup. The tunnel remained up,
but the TCP listener was missing. The log identifies neither the
destroyed descriptor nor the original socket error number. The
original request was never retried.

For a mixed tunnel with the protected owner rule on Android 10,
`openTun` waits for a new connected VPN network with the expected
interface, address and prefix. The interface index must still match at
handoff. Keep the descriptor and link available for cleanup during
startup. Do not use the default network as proof.

`AndroidTunnelPublicationTest` models address removal after an early
listener bind. It also covers an already connected tunnel, stale
networks, a changed link, revocation, unreadable state and timeout. The
Android unit suite runs these checks. Require fresh R05 peer receipts
for automatic DNS, DoH and DoT. Keep the original device trace, source
and failing and passing test results under `coordinator/r05-19/`.

## P04 when Wi-Fi has no effective route to the test server

On API 35 at `afba78bedc26`, the location test stopped at the first
subscription refresh. The app recorded a direct IPv4 connection failure
with `ENETUNREACH`. No HTTP request reached the local server. The
original operation and its status both reported failure at revision 7.
Two later kernel lookups still found no route. Android reported Wi-Fi
as connected, but the selected routing table contained only IPv6 routes.
The cause of the missing IPv4 routes remains unknown.

Check the test gateway on the prepared guest and again before reserving
a procedure that uses it. Match the boot, shell identity, source address
and interface. Keep the Wi-Fi start and cellular checks for R14 within
the existing time limit. The app's refresh policy and traffic checks
remain unchanged.

The agent suite runs `agent_tools/tests/test_android_sweep.py`. With the
recorded failure, the preserved code would submit a direct P04 after
P03, submit an MCP runtime case and start instrumentation installation.
The three regressions now verify refusal before those effects. They also
check that the original MCP dispatch survives. Additional tests cover
all procedure selections, invalid routes, identity changes and normal
collection. Preserve the original evidence under `coordinator/p04-21/`.
That P04 result remains unknown. Fresh native runs must still prove
the refresh and subsequent location actions on both APIs.

## R14 with no cellular data network

The API 35 guest at `818b60acfb90` reported a loaded SIM and enabled
mobile data. It had no selected data subscription or connected cellular
Internet network. Wi-Fi removal lost the route. The test restored Wi-Fi
but could not prove handoff.

`CellularAdmissionTests` and `agent_tools/tests/test_android_sweep.py`
cover both states and verify rejection before a direct or MCP sweep
claim. Preserve the original capture and the independent connected
guest under `coordinator/r14-19/`. Release hygiene and the agent tests
run these regressions. The native case must still prove relay loss,
no fallback, recovery and final SSH session cleanup.

## I11 when the Linux launcher writes a warning before JSON

During inspection of the API 35 installer on `818b60acfb90`, a HotSpot
performance file lock warning preceded a complete operations reply.
The process exited successfully but strict JSON parsing correctly
failed. The earlier installation, controller, settings and receipt
were unchanged. No I11 uninstall or install was requested.

The Linux package smoke test holds the new child process's own
performance file lock across launcher startup. The original launcher
produced the warning. With private JVM counters the same invalid
command returns one JSON line, the expected failure exit code and no
stderr. `LinuxPerfLockTest` checks the lock and cleanup safeguards in
release hygiene. Retain both streams, package identities and source
in `coordinator/i11-19/`, and rerun the signed installer case on Android.

## R12 when focus returns before the activity resumes

The API 35 scheduling procedure at `818b60acfb90` stopped during
its initial VPN consent. The system granted permission. Window focus
returned before the activity received its result and resumed. The
check in `onPostResume` could still see the AndroidX lifecycle in
`STARTED`. With no further focus change, the request expired. The CLI
timed out and the same owner's status and wait replies later confirmed
`INTERACTION_REQUIRED`. No scheduled refresh ran on that deployment.

After attaching the session, observe AndroidX `ON_RESUME` as well as
window focus. Recheck eligibility each time. Keep the permission,
device lock, foreground, cancellation and single-use session checks.

The activity replay under `coordinator/r12-19/` uses the original
activity, AndroidX callbacks and interaction state with simulated OS
inputs and time. Three of eight tests failed before the change. All
eight passed afterward. `AndroidControlInteractionLifecycleTest` runs
in the Android unit suite and covers the order of the focus, result
and resume events. The native case must also demonstrate the two real
scheduled refreshes, including after process loss.

## R12 and unrelated traffic from the emulator

On API 35 at `60e29fc9516a`, the ordinary app timed out while
connecting to the local test server. No scheduled job had started.
The same controller confirmed all six setup actions, a running VPN
and the expected selection. The connection never reached the peer.
An unrelated app had produced a burst of connections through the
test VPN, including 967 rejected requests. The original procedure
left every app eligible to use the tunnel. The exact cause of the
socket timeout remains uncertain.

Before connecting, select the included test app through the public
CLI and check the saved package list. Confirm that its traffic reaches
the selected peer and the second app stays on the direct network.
Check the owner, revision and ordering again when collecting evidence.
Keep the original timeout and both real WorkManager deliveries.

On the preserved source, all three `ScheduledRoutingTests` and the
archived activation check failed. The repaired fixture passed those
four checks and both controls. The release hygiene suite runs
`scripts.test_android_parity_runtime`. The quick tests cover selection,
readback and evidence validation. Native R04 and R12 runs must still
prove package routing, scheduled refresh and recovery after process
loss. The original R12 remains unknown and has no acceptance credit.

## R15 with concurrent Android control uploads

During R15 on Android 10 at `818b60acfb90`, status and statistics
each delivered 39 frames. The log follower returned a single terminal
`UNAVAILABLE` response. The procedure mistook it for a live stream
and waited for more output after the proxy restarted. All eight
product actions and the separate cleanup were confirmed. The original
procedure remains unknown.

The provider reported a conflict when the three uploads overlapped.
Android 10 can reuse the same proxy I/O buffer across descriptors
handled on one thread. Staging another write before the first callback
runs can replace the first upload's bytes. Replaying this order with
the original provider reproduced a seal conflict and a mixed read and
write failure. The device trace does not identify the exact failed
frame.

Each open descriptor now has a separate worker. The shared limit
remains eight. Registration failure, early release and repeated close
must free each slot once. The replay under `coordinator/r15-19/repair/`
uses the original provider with simulated Android callbacks. Seven of
nine checks failed before the change. All nine passed after it.
`AndroidControlDescriptorsTest` in the Android unit suite replays the
three overlapping writes and checks capacity and release. Its upload
check also failed on the callback workers selected by the original
provider and passed on the revised provider.

The procedure now checks that all three clients are live and return
nonterminal frames from the same controller before starting the proxy.
Three observer tests failed on the original code. All five passed with
the change, including a replay of the recorded first frames. Release
hygiene runs `scripts.test_android_parity_runtime.ObserverTests`. Retain
the native checks of concurrent clients, traffic, detachment and cleanup.

## Rebuilding the Android acceptance packages

After the API 29 launcher correction, a second build produced a signed
instrumentation APK identical to the one for `057c3470aece`. The artifact
registry already associated that digest with the first source and path.
A private copy of the original registry entries reproduced the rejection
when the new build tried to register its copy.

`AndroidInputsTest.test_tooling_only_rebuild_keeps_both_apk_registrations_verifiable`
failed on the original freeze procedure. It passed after the build added a
deterministic source record to each of its five APKs before signing. The
test changes only a launcher script between commits, fixes the ZIP entry
times and verifies both sets through the real registry. The companion
test checks that an existing source record cannot be overwritten and that
every package rejects missing, altered and duplicate records.

The agent test suite runs both tests in
`agent_tools/tests/test_android_acceptance.py`. The private
`coordinator/repair-12/rebuild/` directory holds the beforeimages and
`red-02` and `green-02` logs. The two isolated builds under
`coordinator/repair-12/` exercise signing and registration against the
earlier family. Only a fresh published build can supply acceptance results.

## PowerShell startup during Linux pre-push checks

During the Android review of `14ff5ad6ff36`, PowerShell aborted before the
installer admission probe ran. A standalone invocation reproduced the same
invalid assembly name with a copy of the generated startup cache and passed
with an empty cache. The original cause of the malformed entry is unknown.

The version probe, concurrent role checks and admission probe now use
separate cache directories. The PowerShell children check their paths in
`test_system_and_enabled_administrator_both_run_the_same_protected_operation`
and `test_ready_and_commit_publication_reopen_only_at_their_expected_stage`.
Both tests failed with the inherited path and passed with isolated paths.
They run in the existing managed pre-push and Fast Checks suites.

The private `coordinator/host-pwsh-9/` directory retains the failure in
`original/`, the beforeimages in `before/` and the paired results in
`red-01/` and `green-02/`. Both full suites passed in `repeat-02/` with the
damaged inherited cache intact. These checks exercise the Linux test
fixtures. They do not establish Windows installer acceptance.

## Windows native receipt test timing

The Windows job for `dc6129825455` exceeded the receipt test's 30-second
wait. The job passed on a fresh runner with the same source. Its original
delay is unexplained. The test also waited for exit before it read the
merged output, so a full pipe could prevent exit.

`WindowsPowerShellTestScriptTest` now covers a 31-second completion using
a simulated clock and a real child writing 176 KB. A separate Linux probe
ran PowerShell with a real 31-second delay. All three hit the original
timeout. All three passed with concurrent output collection and a
90-second limit for this fixture. Stalled children, excess output, nonzero
exits and missing success markers still fail.

The private `coordinator/ci-win-10/` directory holds the original job log,
source, matched `red-02/` and `green-01/` runs and the hosted retry. The
portable tests run in `:desktopApp:test`. Windows CI still exercises the
real atomic replacement and retained reader in
`DesktopWindowsInstallReceiptNativeTest`.

## Settings and routing accessibility

Manual review of `7b1b33389626` blocked 17 scenes despite passing pixel
comparisons. The two UI-005 defects, P08 selector and Enter handling have
separate beforeimages and regressions. Keep the original visual verdicts,
`runtime/accessibility-7/index.json` and `installer/domain-input-7/index.json`.
The following evidence paths are relative to `coordinator/repair-7/`.

| Failure | Repair and routine regression | RED → GREEN |
|---|---|---|
| Seven switches and three radio groups exposed unnamed actions. Measuring an outer card or reading a sibling caption missed them. | Name the switches, make each menu or radio row a single action and examine the merged choices during capture. Android runs `settingsExposeNamedSwitchesAndRadioChoices`. Desktop runs `quicSwitchHasItsLocalizedNameAndAction` and `languageChoiceExposesSelectionOnTheNamedRow`. | 3 → 3 in `red-02` and `green-01` |
| The direct-domain field contained Cancel. A tap at its center hit Cancel on both Android versions. | Give the editor and button separate targets. Android runs `directDomainInputAndCancelHaveSeparateTouchTargets` and desktop runs `directDomainInputDoesNotShareItsTargetWithCancel` with empty, short and long drafts. | 2 → 2 in the same XML sets |
| The first P08 center-tap check looked only at the focused field. Android exposed its description on a passive child with the same bounds. | Resolve this description for both the driver and independent verifier. `NativeProductTest.test_focused_editor_owns_its_passive_compose_description_only` rejects other packages, actionable children and different bounds. | 1 → 1 in `harness/red` and `harness/green`. Raw replay located the editor in 0 then 18 of 18 frames. |
| Enter down committed the domain and removed the editor. On API 29 the release opened Import. The CLI confirmed the saved domain while the picker obscured it. | Consume the press in the field and commit on release. Android runs `directDomainHardwareEnterDoesNotOpenTheImportMenu`. Desktop runs `directDomainEnterCommitsOnceOnReleaseAndImeDoneStillWorks`. | 2 → 2 in `enter/red-02` and `enter/green-01`. Both tests reproduced early removal. The popup is recorded in `enter/before` and the API 29 screenshot. |

On `c3cf858b39d7`, the Pixel recorded a 32 dp layout height for five
named switches in six scenes. Android already exposed a 48 dp touch
region for the QUIC switch in both P08 hierarchies. Profile Source,
Block QUIC, Home SSH, Proxy Only and Find Best now reserve 48 dp in the
layout itself. The Android settings test checks each action’s size and
covers both refresh states. The desktop QUIC test checks both dimensions.
Both tests failed on the preserved source and passed with the layout
change. The evidence is in `coordinator/repair-8/` under `capture/`,
`red-01/` and `green-01/`.

The three Android methods run in the ordinary instrumentation group. The
desktop checks run in `:desktopApp:test` and the Python check in release
hygiene. Repeat P01, P06, P07 and P08 through the public app and CLI on
both APIs. P08 must tap the focused editor, commit and read back the
domain. Its independent verifier requires the chip in a native hierarchy
between Enter and the next tap. Inspect all 75 Android scenes again on the delivered revision.
These checks establish accessible names, actions, bounds and state.
Spoken output from a screen reader is outside this evidence.

## Saved location and refresh colors

The Pixel baselines at `b7de9b1635d0` also used amber for a normal selection.
All 75 comparisons passed, but review found the warning tint on the location
state and action in eight scenes, including beneath dialogs and menus.
Scrolling to a successful subscription refresh exposed the same tint on a
history line that can contain any outcome.

| UI-003 failure | Repair and routine rendering test | RED → GREEN |
|---|---|---|
| Selected and active location text and play or stop icon used warning amber. | Use the theme accent. `selectedAndActiveLocationsPaintTheStateAndToggleInAccent` checks both elements in both states on Android and desktop. | 2 → 2 |
| A successful refresh looked like a warning. | Use secondary text for freeform refresh history. Android runs `successfulSubscriptionRefreshUsesNormalStatusText` after scrolling to the actual message. Explicit source preview warnings retain their warning style. | 1 → 1 |

The three tests inspect rendered pixels. Both Android methods run with
ordinary instrumentation and the desktop method runs in `:desktopApp:test`.
The private `coordinator/repair-9/` directory holds the original Pixel
evidence in `capture/` and the same test methods in `red-01/` and
`green-01/`. Repeat the Profile and Locations scenes on the canonical Pixel
and review the entire Android set before recording intentional changes.

## Historical operations and process identity

The original API 35 installer operation `0dd55704` reached the check step.
The lifecycle failure and subsequent readback cannot reconstruct the lost
reply. Cleanup `7310f227` stopped before release. Neither the absence of the
original process nor an unchanged base APK establishes a terminal result.
Preserve the two device holds, associated fixture leases, APKs and journals.
See the [original custody record](archive/parity/2026-10-14/work-in-progress-through-3944739.md).
All current emulators use separate deployments and reservations.

The original process identity fixture reproduced four failures and passed
all 13 checks with the fixed actor projection. Preserve PID, start ticks,
boot, executable and UID. Retain the existing original actor, collector
ancestry and historical writer suites. The current `AndroidGuestTests` and
`AndroidJournalTest` exercise changed paths and generations, unresolved
claims, the original exception traceback and single-use handles. Use
`AndroidMcpClaimsTest` to check live request identity, the separate
source journal and refusal of an incomplete direct set.

## Control, storage, environment and visual checks

The last column identifies the routine test or mandatory native check.
The counts show failing assertions in the original focused reproduction.
Both APIs repeated the control and storage procedures. The dedicated Pixel
6 repeated the visual cases. Instrumentation groups use the assigned debug
and test pair separately from the nondebuggable public client.

| Case | Failure | Repair | RED | Regression |
| --- | --- | --- | ---: | --- |
| R07 Android 15 | After Home, the third VPN check timed out. The local peer rejected 314 unrelated requests during that check. The exact cause of the timeout remains unknown. | Limit the test VPN to the included probe. Verify the assignment before ON and both app routes before checking activity recreation. | 3 | `LifecycleRoutingTests` checks the live procedure and its recorded evidence. Native R07 still requires all five arrivals through A, including the background check. |
| R07 Android 10 | After force-stop, a system connection binding briefly named the VPN even though its service record and process were gone. The fixture failed before cold OFF. | Wait only for that binding with no process. Require an empty service inventory and check notifications. Keep the immediate check after relaunch. | 4 | `ServiceBindingTests` replays the binding and checks six cases. Native R07 verifies actual process shutdown, cold OFF and relaunch on both APIs. |
| API 35 instrumentation | Three editor tests timed out after cold launch. WindowManager named Home even though the input dispatcher had no focused window. Android Settings also lacked focus. The initial cause remains unknown. | Wait for matching input focus. Only a persistently invisible Home on the unlocked test guest permits one sleep and wake cycle. Require focus before submission. The same three tests passed on the original guest after recovery. | 4 | `InstrumentationDisplayTest` passed all five cases. Only native `LiteralEditorInstrumentedTest` exercises the Android keyboard connection. |
| D05 | A failed preferences read could hide storage damage and allow writes against defaults. | Preserve original bytes, block dependent operations and show a localized retry warning. | 4 | `AndroidUnavailableSettingsTest` |
| D05 | The scheduler could crash startup before an unreadable store was reported. | Leave existing work in place while storage is unavailable. | 1 | `AndroidUnavailableSettingsTest` |
| C02 | An incompatible control request lost its typed refusal or retained its input. | Reject unsupported versions before dispatch and release transfer inputs. | 3 | `AndroidControlReaderTest` |
| P08 | Clipboard, file and QR export could use an incomplete domain list after a commit. | Read the full committed projection and check its encoded QR size. | 2 | `AndroidRoutingPresentationExportTest` |
| main-connected | Small white text on the active action measured 4.27 to 1. | Darken the background and require normal text contrast for the caption. | 2 | `ActiveActionContrastTest` |
| android-vpn-notification | The first network icon, setup notices and notification date varied across captures. | Warm up the demo session, fix the emulator date and restore clock settings after capture. | 4 | `VisualSystemUiTest` |
| C01 | The probe expected enum order instead of descriptor order. | Compare every ID in the declared registry sequence. | 1 | `PublicRegistryTest` |
| C02 | The fixture assumed the wrong process exit for no available device. | Require the public exit code and inspect the error stream. | 1 | `DeviceSelectionTest` |
| D03 | The observer expected an export body on a status query. | Check metadata separately from the retained wait response. | 2 | `RetainedDiagnosticsTest` |
| D04 | A refreshed timestamp obscured the comparison of equal-length edits. | Exclude only the export timestamp and require the exact changed projection. | 1 | `LegacyCompatibilityTest` |
| D04 | A previous fixture identity could remain after storage migration. | Require retirement of the original UID before a fresh installation. | 1 | `LegacyCompatibilityTest` |
| D08 | A revision precondition made a read-only transfer invalid. | Separate inspection context from mutation guards. | 1 | `DocumentInspectionTest` |
| C04 | A second client could receive BUSY before evaluating its stale revision. | Check the winning admission and separately submit a stale revision after settlement. | 2 | `ConcurrentAdmissionTest` |
| D01 | An ADB disconnect interrupted a chunk of an already completed routing response. | Recheck the guest and read only the missing immutable chunk after an empty transport failure. | 1 | `InterruptedResponseTest` |
| C01 | Long expanded classpaths could exhaust the Linux launcher pipe. | Check the expanded configuration against the actual pipe limit and use a short private image path. | 1 | `AppImageTest` |
| C01 | The host launcher aborted during the JVM preflight. | Test the packager before use and qualify the isolated Temurin build. | 1 | `Builder` / `verify_image` |
| D01 | A disconnected ADB transport ended a read of a large routing result. | Wait briefly for the same serial and fetch only the exact sealed chunk after an empty transport closure. Validate all frame and result identities. | 2 | `DesktopAndroidDocumentClientTest` |
| android-vpn-notification | Android shell argument parsing kept the literal quotes around each notification ID. | Defer only the two setup notifications and check that both have left the shade. | 2 | `VisualSystemUiTest` |
| android-vpn-notification | The status bar used inconsistent cutout insets, and the clock overlapped landscape controls after rotation. | Refresh SystemUI configuration, restore the captured scale and wait for the activity to settle before demo mode. | 2 | `VisualSystemUiTest` |
| instrumentation | The test key was rejected before reaching atomic storage. | Use a valid local key and run all four publication and rollback checks. | 4 | `AndroidSshCredentialVersionsInstrumentedTest` |
| instrumentation | Tests checked stale drafts while asynchronous clipboard, picker and QR operations were pending. | Wait for the specific draft or export result before opening the next control. | 7 | `ImportExportActionsInstrumentedTest` |
| instrumentation | An export callback in the test bridge used an obsolete signature. | Pass the supported action arguments and compile every instrumented selector. | 1 | `MainActivityTestBridge` / `assembleDebugAndroidTest` |
| instrumentation | The fixture queried ambiguous menu labels and intermediate error states. | Use the actual control semantics and wait for terminal errors. | 3 | `ImportExportMenuVisibilityInstrumentedTest` / `ImportExportErrorInstrumentedTest` |
| D01 | ADB could exit 255 after printing a bundle and make the next document read fail. | Discard the unacknowledged bundle, recheck the transport and re-read that exact sealed chunk within its deadline. | 1 | `DesktopAndroidDocumentClientTest` |
| D01 | A retained document witness could accept bytes from a lost connection. | Require a successful transport and reconfirm the guest before reading the same immutable offset. | 1 | `InterruptedResponseTest` |
| instrumentation | The standalone TLS probe missed the Conscrypt root location on newer Android versions. | Provide the populated Android trust directory to standalone validation and subscription children. | 1 | `SingBoxInstallerTest` |
| instrumentation | A second transient zygote during guest startup made initial admission fail. | Wait for one unambiguous initial system process before assigning the heap. | 1 | `AdmissionFailures` |
| environment | An unclassified emulator process persisted for three observations during disposable storage cleanup. | Take fresh complete censuses for up to five seconds and refuse unresolved owners. | 1 | `OwnershipTests` |
| D01 | A lost ADB response with partial or complete output was rejected even after a verified reconnect. | Discard all bytes from the lost response, validate the reconnect and use only the successful retry. | 1 | `InterruptedResponseTest` |
| visual | The empty and stopped scenarios had identical histories with the last stop before the last start. | Render an empty history and a separate completed session with consistent counts and times. | 1 | `VisualCaptureInstrumentedTest` |
| visual | The label used plural wording after a count of one. | Put the count in parentheses after the English label. | 1 | `CatalogCopyRegressionTest` |
| visual | A completed visual lease appeared unknown when inspected in the directory above its machine-specific job. | Resolve and validate the original admission, machine binding and job root generation before checking restoration. | 1 | `OwnershipTests` |
| environment | Android 35 reclaimed the idle app despite a completed boot signal. | Wait through the first 75 seconds and require three consecutive normal memory observations before installation. | 1 | `AdmissionFailures` |
| C04, D01–13 | Offline inspection missed some extra writes, missing history and unconfirmed submissions. | Check the exact action sequence, count ledger snapshots and link provider receipts to uploads and owner histories. | 6 | `ControlHistoryTest` |
| C01–04, P01–10, R01–16, D01–13, I01–12 | A preparation trace could precede its worker or refer to an unrelated correlation ID. | Bind the original worker, host boot and execution time to the submitted operation and every preparation command. | 3 | `AndroidReadbackTest` |
| Matrix | Only the parent knew the synthetic requirement, so a fresh CLI process rejected its receipt. | Stage the same test inventory beside the child loader and exercise the public route. | 1 | `EquivalenceMcpRouteTest.test_actual_committed_docs_link_through_public_route` |
| Build | The workflow JDK check lacked classifications for the APK builder and launcher test. | Require the pinned JDK for the builder and classify the launcher-only import separately. | 1 | `WorkflowJdkOrderTests` |

Independent review changed one command at a time in copies of the raw
streams. All 34 control and document originals passed. The checker refused
all 240 altered streams. Separately, it refused 336 installer alterations
across 24 original cases, 1,032 runtime alterations across 32 cases and
410 product alterations across 20 cases. All 110 original procedures passed
the combined review.
These exercises cover deleted and repeated writes, changed request IDs,
unexpected actions, incomplete transfers and missing operation histories.
The checks preserve the original native evidence and issue no new device
commands.

## Review and CI for `61451d102242`

The first Pixel review covered 75 scenes. Reviewers identified 40 intentional
differences, 33 passes and two problems that also appeared in the old
screenshots. Keep the old review and its screenshots. Capture all scenes
again before changing any baseline. The versioned regression evidence is
separate from the raw results in the private coordinator directory.

| Check | Observed failure | Reproduction and repair |
| --- | --- | --- |
| Main screen in Arabic | The subtitle named the translation key. Five more languages had the same problem. | `CatalogCopyRegressionTest` failed for Arabic, Bengali, Indonesian, Korean, Persian and Thai. Both descriptions now name the localized Find Best control and explain their source. The saved mode names the Locations tab. All five tests passed. |
| Connection log | The only event said connected, the last start followed the last stop and the sample still showed Stopped. | `connectionLogShowsTheCurrentSessionStart` failed on the Pixel. The active sample now shares the event timestamp with the session start and has one more start than stop. The same Pixel check passed. |
| Report browser | The Ubuntu Chromium launcher aborted. The original runner did not record its stderr. | `AndroidAcceptanceReportTest` reproduced the abort and exercised a second sandboxed browser. Check startup separately, report bounded diagnostics and fail any rendering or geometry error. All 15 tests passed locally. |
| Windows historical checkout | Adding 179 files exceeded the 20-second Git timeout. The underlying delay is unknown. | A 21-second delayed add timed out on the original checkout. `HistoricalFixtureCheckoutBytesTest` allows 90 seconds for that full add alone. All 21 tests passed with the same byte checks. |
| Launcher | The fixture assumed every host could report the Linux page size. | `AppImageTest` reproduced the missing system call and now supplies a 4096-byte page. It still tests the long path and reduced pipe capacity. |
| Guest setup | Fixtures assumed Unix path strings, ownership, mode bits and no-follow opens on Windows. | The host simulation reproduced 24 failures. `AdmissionFailures` checks host paths, portable port validation and independent receipt contents. The 19 tests exercising actual POSIX process or file controls run on POSIX hosts. All 29 environment tests passed on Linux. |
| Installer setup | The D8 double expected a slash and simulated device operations used POSIX journals and directory handles. | Seven tests failed with Windows paths and absent host flags. Exercise both path formats and verify registration and restoration order with isolated records on unsupported hosts. All 42 installer checks passed in simulation and on Linux. |
| Runtime setup | Recorded SDK paths, file append flags and account lookup depended on a Unix host. Some sockets also reject wait-all reads. | Ten failures reproduced. Two endpoint checks also failed under each incompatible socket behavior. Use native paths, defer the account lookup until relay startup, and retain real loopback traffic in portable tests. All 47 checks passed in each host simulation and on Linux. |

The original hosted jobs are `159621677146`, `159631740998` and
`159621664879`. The coverage step rejected the failed second shard.
Linux job `159621674927` received HTTP 429 during dependency resolution.
An isolated local run of its package step passed all three CLI checks,
both extracted package probes and the Arch bundle check. The exact
candidate still requires every hosted job, including the Windows controls.

The macOS hygiene step in job `159621662800` rejected the temporary
home in all five disposal tests. Giving the unmodified fixture a symlinked
temporary parent reproduced each refusal. `DisposalTests` now creates
that layout deliberately and binds the disposable guest to the resolved
directory. All five tests passed under the aliased temporary parent.
The production guard still rejects all indirect guest homes and roots.

## Review and CI for `991f92e0deca`

The second Pixel capture reproduced every reviewed image and all 67
geometry records, including both corrected screens. Reviewers accepted
33 comparisons and identified 42 intentional differences across 13 batches.
Only those 42 scenes qualify for new baselines. The delivery commit needs
its own capture and passing review.

All 597 selected tooling modules ran locally. Two of 7,448 tests failed.
Hosted job `159638422746` also lost both Chromium launchers before opening
the report. Coverage job `159647508481` rejected that failed shard.
The three affected modules passed together after the fixes with 56 passes
and ten macOS account and boot checks skipped on Linux. All 39 coverage
checks also passed locally. The following regressions run with the agent suite.

| Fixture | Original failure and reproduction | Check after repair |
| --- | --- | --- |
| Closed transport input | A child exited before the selector delivered a write event. Delivering output EOF first reproduced an incomplete transfer with no pipe exception. | `BoundedTransportTests` closes stdin with the child still alive to exercise the pipe error. A separate exited child checks refusal even when both output streams reach EOF before the first write. |
| SSH import snapshot | Creating a sibling below the busy temporary parent after acquiring the directory pins caused `route_parent_changed` during import. | `FreshFixtureCustodyTests` isolates the source copy in a private temporary directory under the user's home. The same sibling creation leaves the source pins intact. Socket paths, replacement checks and production directory guards are unchanged. |
| Report viewport | Both browser startup probes timed out on Ubuntu. Replaying both timeouts on the original test exhausted the launchers before any layout measurement. | `AndroidAcceptanceReportTest` uses sandboxed Firefox on Linux if Chromium cannot start. Firefox accepts the same six measured widths and rejects a deliberately displaced dropdown. A failed render or measurement still ends the check. |

The earlier macOS path fix let four cleanup cases reach the Linux mount
table read. Hosted job `159638421504` failed because macOS has no
`/proc/self/mountinfo`. Refusing every procfs read reproduced all four
errors with the original `DisposalTests`. A private table now supplies the
guest host's mount data. All six disposal tests passed without procfs.
The added case checks both an unavailable table and a nested mount with
an escaped space. Both preserve the key and prevent a purge intent. Live
cleanup still reads the real mount table and verifies the whole tree.

## Report startup and concurrent polling on `d0e6afed54ad`

In hosted job `159654970097` the real report rendered in Chrome. Both
dedicated Firefox checks stopped at startup. Firefox requested the region
service from a new profile and its nonlocal connection guard refused it.
The original launcher also failed the new offline-state assertion locally.
Keep the network guard, disable the profile's automatic region and
connectivity checks and start Firefox with `--offline`. Require the browser
to confirm offline mode along with all six viewport results. All 17 report
tests passed locally, including rejection of the misplaced filter.

A repeated run of all 597 affected modules exposed one intermittent
`QuietS3CallerTests` failure. In the test server a QMP status request could
read an empty JSON file while the QGA thread was publishing a suspend
request. Holding the write open for 75 ms reproduced the original failure
at line 40 of the saved caller over the two real Unix sockets. The fixture
now writes a sibling file and replaces the previous state atomically. Ten
overlapping runs passed. The guest protocol and both saved callers are
unchanged.

The new polling regression reads the file after opening the writer and
before it writes. The original statement exposed zero bytes. The fixed
writer exposes the previous complete JSON until it publishes the next
complete state. Both tests run in the agent suite without a VM.

## Relay test timing on `0c59003ae5eb`

Fast Checks job `159669127732` read a missing end reason on the third
rejected session. The relay sends the disconnect before its worker records
the outcome. The client can receive that reply first. The session test now
joins each worker with a ten-second bound and checks it exited before
reading the three records. The relay and its authentication policy are unchanged.

`test_disconnect_can_reach_the_client_before_the_relay_records_its_end`
holds back the final record on a real socket pair. The original test read
two rejection reasons and a null third entry. The repaired test read three
rejections in 100 consecutive runs. All 22 relay tests and 63 shard and
coverage tests passed locally. Job `159676492230` correctly refused coverage
because the first shard failed. Both jobs remain part of Fast Checks.

## Simulated VM cleanup during Android baseline validation

The managed pre-push run on `71f1d563aa64` with the reviewed images failed
in `test_observation_failure_leaves_unknown_child_running`. The synthetic
Tart child was still writing its heartbeat when Python tried to remove its
directory. The original failure left a live writer and no traceback from
the child. Holding its first heartbeat file open reproduced the same error.
A signal handler wrote an exit marker, then its `SystemExit` was ignored
inside the file finalizer. The child continued writing.

The test now requests shutdown through the fake child's private stop file.
The child acknowledges after its last write. The real VM monitor is unchanged.
`test_cleanup_waits_for_a_heartbeat_file_being_closed` failed on the saved
fixture and passed after the fix. The forced original case, all 16 monitor
tests and 20 repetitions of both affected cases passed. The normal release
hygiene check runs this module and passed on the managed failed-check rerun.

## Saved worker import during Android verification

The local affected-test run on `ddf27b408688` reached `route_parent_changed`
while importing a saved program under `/tmp`. The worker had yet to start.
The trace identifies the second parent check in `file_pin`. It does not
identify the writer. Creating a sibling directory at that check reproduced
the same failure in the original `NO_COLOR` case.

The fixture now keeps the source copy in a private temporary directory under
the user's home. The worker still uses its original short working paths. The
production checks and the archived input bytes are unchanged.
`test_saved_source_pins_survive_unrelated_workspace_changes` in
`test_ssh_program_route_stderr_completion` exercises the real file check
for both copies. Both failed before the fix and passed afterwards. The
original scenario passed ten consecutive runs with a sibling created
during import. The affected-test selector includes this module.

## Android GUI action and evidence regressions

Each row links the original discovery procedure to a routine test or suite. RED reproduced the failure on the preserved implementation. GREEN reran the affected check on the repair. Related cases share setup and suite counts overlap. The discovery runs used several engineering APKs. Frozen direct and MCP passes remain separate gates.

| Procedure | Original failure and verified correction | Routine regression |
|---|---|---|
| P01 | A source switch could bypass the owner or appear saved after rejection. Saved, remembered, explicit and All selections now use the source command and expose committed state. | AndroidProfileActionsServiceTest |
| P01–02 | A rendered subscription could be replaced before selection or deletion. All could include newly added rows. Recheck the displayed IDs, URLs and opening revision, including duplicate URLs under distinct IDs. Recovery of a pending previous request remains possible. | AndroidProfileActionsServiceTest.guardedProfileRow… |
| P02–04 | Shared input could replace an edit target. A repeated add or delete could mutate a newer subscription. The original source, revision, edit target and pending request now survive failures. | AndroidProfileActionsServiceTest |
| P04–05 | Late picker results could submit cancelled input or erase an edited draft. Exports could differ from the CLI snapshot. Bind each result to the opening and capture the same private bytes before launching the picker. | AndroidGuiLocationActionsTest, AndroidLocationExportDocumentTest |
| P04 | Duplicate errors omitted the row. Read-only edits could reach destructive work. Report the one-based matching row without a name and reject read-only mutations before any stop or write. | AndroidLocationOwnerTest, AndroidLocationDestructiveControlTest |
| P06–07 | Language or mode appeared changed after failure. Stale edits could adopt revision zero of a new process. Commit only after a matching reply and distinguish an old opening from recovery of an uncertain request. The live-mode fixture now uses the committed projection. | AndroidSettingsActionsServiceTest, AndroidGuardedDraftRepliesTest |
| P08 | Failed routing commits left a checked switch or blocked retry. Revert the switch, retain unsaved edits and preserve the original revision. | AndroidRoutingDraftControlTest |
| P09 | Refresh could fetch a replacement URL under the displayed ID. Guard the URL, membership and revision. Only the original request may recover after a lost reply. | AndroidProfileActionsServiceTest, EvidenceTest.test_manual_refresh_proves_changed_url_conflict_retained_draft_and_only_current_fetch |
| R02 | Delayed VPN and Find Best grants could run changed settings or start twice. Capture the action, owner, mode, revision and activation, consume once on resume and check again at dispatch. Stop uses the active mode. | AndroidConnectionActionsServiceTest, AndroidConnectionPresentationTest |
| R08–09 | Cancel could interrupt a newer job. Bind each progress dialog and cancellation to its original operation. R08 confirms GUI cancellation of the CLI search. | AndroidGuiCancellationTest |
| R13–14 | A delayed SSH save or key picker could replace newer input. Keep the opening and request identity without retaining private key bytes. A delayed restart now requires the matching commit and live activation through service admission, including after OFF. | AndroidSettingsActionsServiceTest, AndroidSshDraftControlTest, AndroidConnectionControlTest |
| P03, P07–08 | Decorative labels obscured QR actions. The keyboard could correct app IDs, domains and DNS endpoints. Use visible labels and verify literal input on the actual Android editor connection. | ImportExportMenuVisibilityInstrumentedTest, LiteralEditorInstrumentedTest |

### Discovery drivers and evidence review

| Procedure | Original failure and verified correction | Routine regression |
|---|---|---|
| P01–02, P05, P08 | Below-fold controls, stale coordinates, missing focus, partial URL replacement and picker rotation changed the action or filename. Match enabled native nodes, wait for focus and exact field contents, and verify picker recreation. | scripts.test_android_parity_product.NativeProductTest, EvidenceTest, RecreatedEditorTest |
| P02, P09, R07 | Large parallel reads lost transport. Concurrent incidental reads could stall Android 10. A stopped receipt could precede actual kernel release. Serialize the large inventory and incidental Android 10 inspections. Require no active interface, VPN service or installer session before reset. | scripts.test_android_parity_product.ResetTest |
| P01, P04, P09–10 | Missing identity checks, serial clients, incorrect read-only flags and a chooser screenshot could pass incomplete checks. Verify signed APK and guest at entry and exit, TLS owner transitions, overlapping clients, owner-only diagnostics and actual dismissal. | EvidenceTest, NativeProductTest, AndroidInputsTest |
| P01–10 | An unguarded CLI mutation or altered intermediate operation ledger could escape review. Check every read and match the entire retained history in order. All 410 altered traces across 20 real procedures now fail validation, including the 60 previously accepted. | EvidenceTest.test_unguarded_mutations_cannot_be_counted_as_independent_reads, EvidenceTest.test_every_operation_snapshot_retains_the_same_ordered_terminal_prefix |
| D06, D11 | Missing CLI requests or changed ownership could leave a plausible rollback or cancellation summary. Confirm both proxy inputs and all 2,600 rows, the initial and cancelled refreshes, the subscription ID, and every terminal owner receipt in order. All 244 modified observations now fail validation, including 196 previously accepted. | DocumentActionProofTest |
| C02, P02, I07 | Omitting an uninstall, reset guard or predecessor receipt could escape offline review. Reopen the original public controls and OS observations. Require one acknowledged transition and verify its result. | agent_tools.tests.test_android_preparation.PreparationTest |
| Guest admission, C02 | Unrelated executables or two broadcasts without the installation and removal evidence could qualify. Compare original process generations, SDK executables, image configuration, probe signer, installed bytes, UID, 48 MiB results and removal. All 168 single-command omissions across four real API 29 admissions were rejected. | AndroidLaunchProofTests, AndroidGuestTests |
| SDK freeze | Changed system images escaped the tooling inventory. Pin both image trees and recheck unchanged generations between hashes. Cover the actual API 35 data directory layout without requiring a separate userdata image. | AndroidImageProofTests |
| Report | A valid hash could accompany unrelated metadata. Narrow filters overlapped and the medium-width table overflowed. Match evidence location, environment and artifacts, then verify browser layouts from 320 to 900 CSS pixels. | AndroidAcceptanceReportTest |
| Preparation tests | The original five tests still called the verifier before its guest and package proof parameters were added. Supply independent signed family, installed package, shell and memory observations. Every protected action remains subject to an omission test. | PreparationTest |
| Report identity | The first limited Linux receipt could hide the full equivalent evidence. Evaluate all exact receipts and report verified equivalence separately. Distinguish workflow run IDs, fixture certificates and production signing verification. | AndroidAcceptanceReportTest.test_linux_credit_requires_full_coverage_independent_of_receipt_order, test_full_report_reopens_inputs_and_drops_paths_operations_and_private_fields |

## Android updates, guest admission and storage

Engineering discovery covered I01–I12 on both APIs. Each I09 ran two upgrades around 41 cancellations. Three product defects, 24 tooling failures and 12 additional guard checks yielded 54 distinct named tests failing before correction and 75 passing afterward. A separate 160 alterations to real observations were accepted before correction and refused afterward. Counts below give failing tests followed by the focused passing set.

| Original scenario | Failure and verified repair | Regression suites | RED → GREEN |
| --- | --- | --- | --- |
| I08 replacement | Replacement left an active VPN disconnected. Recovery now requires the exact saved active generation. Both APIs proved authenticated A traffic. I07 kept explicit OFF. | `AndroidUpdateReplacementManifestTest`, `AndroidUpdateReplacementTest` | 1 → 3 |
| I06 owner loss | Retry launched a second installer. The CLI awaits its token, and operation and task checks resume one original confirmation. | `DesktopAndroidAdbClientTest`, `AndroidUpdateInstallControlTest`, `AndroidInstallReceiptRecoveryTest` | 2 → 5 |
| I01, I07 dialog | Stale GUI commands could dismiss or install a replacement transfer. Admission and reservation check the displayed generation and session. | `AndroidUpdateOwnerTest`, `AndroidUpdateInstallControlTest` | 2 → 5 |
| Guest launch | Wrong ADB binding and stranded markers led to explicit localhost binding and rollback of only confirmed new markers. | `AdmissionFailures` | 2 → 2 |
| API 29 startup | Android ignored the heap flag and PackageManager returned 20. Wait for a new ready zygote and prove 48 MiB in two ordinary UIDs. | `AdmissionFailures` | 2 → 2 |
| C02 disposal | A transient incomplete process entry blocked disposal. A fresh full census is required. The actor remained unidentified. | `OwnershipTests` | 1 → 2 |
| I09 networking | Proxy companion rows, different Binder exclusions and stale dynamic reverse aliases required exact row checks, two getters and explicit owned ports. | `ProxyTest`, `Android29Test` | 4 → 4 |
| I09 and R11 trust cleanup | Missing shell binary and closed restart reply now use a shell builtin and same-guest UID reconciliation without replay. | `Android29Test`, `EvidenceTest` | 2 → 3 |
| I05, I08, I09 inventories | Mixed active and final sessions, interrupted shell and pull, and stalled Android 10 AppFuse reads required strict parsing, verified compressed transfer and serial reads. | `SessionTest` | 4 → 4 |
| I03 recreation | Rotation support, auto-rotate, hidden focus and fixed orientation required verified HOME focus, three Activity instances and exact policy and display restoration. | `Android29Test`, `InstallerFocusTest` | 4 → 4 |
| I05 and I06 recovery | HOME trimmed the task differently on each API. Ordered OS events prove the trim, and terminal proof rejects leftover dialogs. | `InstallerFocusTest` | 3 → 3 |
| D04 legacy settings | Tuple and JSON readback disagreed. The same two distinct UIDs now validate before and after serialization. | `LegacyCompatibilityTest` | 1 → 1 |
| D06 storage | Toybox reported `ext3/4`. Recognizing this exact spelling preserved all limits. The repeat restored A with B pending at 1,368,064 bytes available, then replaced 2,600 rows. | `StoragePressureTest` | 1 → 1 |
| Provisioning guards | Unproven replacements and ambiguous AppOps now require unchanged package, owner, settings and permission proof. | `ProvisionTest`, `SessionTest` | 3 → 3 |
| Admission guards | Closed Q restart, uncertain reservation writes and changed homes now preserve every uncertain hold. | `AdmissionFailures`, `OwnershipTests`, `DisposalTests` | 3 → 5 |
| Worker and C02 | Stale actors, SDK overrides, replaced markers and reused transports fail exact generation, assignment and probe checks. | `AndroidGuestTests` | 6 → 9 |
| Installer evidence | Missing PID, session, signing, traffic, settings or receipts now invalidate recovery proof. | `EvidenceTest` | 3 → 9 plus 12 altered traces |
| D06 evidence | Missing allocation and readback, incorrect timing, changed transfer or failure receipts now invalidate rollback proof. Both original API traces passed. | `StoragePressureTest` | 1 → 1 plus 6 altered traces |
| Frozen runner | Different actor attributes, compiler, storage seed, signature or family path could be accepted. The original CLI, SDK, proxy DEX and installed package must agree with the sealed family and observed phase. | `AndroidReadbackTest` | 5 → 5 plus 14 altered traces |
| Installer history | Missing writes, omitted opening inventories and extra mutations were accepted. The exact owner, request and operation must now agree across GUI, CLI, lost-client and terminal history. All 336 mutation controls were rejected. | `EvidenceTest` | 3 → 3 plus 124 altered traces |
| Installer boundaries | Unrelated app paths, a different boot or an out-of-band install could pass during observations. Match prepared and final installed bytes and paths to their guest on both sides. | `AndroidReadbackTest` | 1 → 1 plus 4 altered traces |

Python suites are in `scripts.test_android_parity_environment`, `scripts.test_android_parity_installer`, `scripts.test_android_parity`, `agent_tools.tests.test_android_acceptance_guest` and `agent_tools.tests.test_android_acceptance_runner`. The earlier actor identity repair separately reproduced four failing and four passing PID and start-time checks. Historical operations `0dd55704` and `7310f227` remain held without replay. Frozen direct, MCP and visual verdicts require the delivered SHA.

## Android runtime regressions

Each row gives the original failure, repair, regression selector and native repeat. The two cold launcher rows represent one cause on two API levels. Numbers match the private defect-index-5.json records, which include receipt hashes and full run counts. RED lists failed tests over tests run. GREEN gives passed tests in the corresponding focused batch. Some batches overlap.

The role used dedicated emulator processes, a local test peer and independent ordinary Android UIDs. Production acceptance requires the later frozen direct and MCP sweeps.

### Product

| ID and discovery | Before | After | Regression | RED → GREEN | Native repeat |
|---|---|---|---|---|---|
| 1. Cold OFF and sticky startup admission | A cold OFF left durable intent and an orphaned config could trigger startup. | Clear intent durably before acknowledging OFF. Restore only an identified saved activation. | `AndroidOffControlTest.offOnColdOwnerClearsReconnectIntentWithoutStartingAService`<br>`AndroidRuntimeCommandsTest.anOrphanedStagingFileCannotAuthorizeAnUnticketedServiceRestart` | 3/16 → 34 | R07-04 |
| 2. R07-02 crashes the owner | Android retained a detached service record without a scheduled restart. | Let a permitted launcher and package replacement claim the same saved activation at most once. | `AndroidRuntimeRecoveryTest.aLauncherAndReplacementDeliveryMayOnlyRequestOneServiceForTheSameActivation` | 1/7 → 23 | R07-04 |
| 3. R07-03 and cold launch on 29 | First resume preceded the owner’s foreground observer. | Register lifecycle tracking in Application before any initial launcher resume. | `AndroidColdLauncherInstrumentedTest.firstVisibleLauncherHasForegroundAdmissionWithoutAnEarlierProviderRead` | 1/1 → 1 | cold-owner-green29 and R07-04 |
| 4. R07-03 and cold launch on 35 | Reproduced the same first-resume defect. | Same Application registration. Repeat the opt-in cold launch on both Android versions. | `AndroidColdLauncherInstrumentedTest` | 1/1 → 1 | cold-owner-green35 and R07-04 |
| 5. R06-01 explicit VLESS security | Explicit `none` attempted TLS. | Treat `none` like absent security. Preserve TLS and Reality. | `SingBoxOutboundBuilderTest.vlessExplicitNoneUsesTheSameTransportAsOmittedSecurity` | 1/12 → 12 | R06-03 |
| 6. R07-01 and API 35 full VPN | The kernel link survived closing both app descriptors on gVisor. | Use mixed TCP on API 35. Verify real ingress and kernel retirement. | `SingBoxConfigFactoryParityTest.androidMixedReleasesTheTunnelOnBothApiLevels` | 1/12 → 12 | tun-instrument-4 and R07-04 |
| 7. API 29 full VPN and tun29-timing-2 | OFF completed before the original interface index vanished. | Wait for that index to retire. Preserve unknown for unmeasurable release. | `AndroidVpnServiceCleanupTest.lingeringKernelLinkKeepsCleanupUnknownWithinTheNativeStopDeadline`<br>`AndroidVpnServiceCleanupTest.missingIdentityAndFailedProbesDoNotProveRelease` | 3/9 → 9 | tun29-default-6-1 |
| 8. R09-29-01 candidate replacement | A fixed 8 s wait expired despite a 12.88 s release within the original operation budget. | Use the remaining admitted command and caller deadline with time for publication. | `AndroidVpnServiceCleanupTest.retainedVpnReplacementCanObserveLateKernelReleaseWithinItsOwnReceiptDeadline`<br>`AndroidRuntimeCommandsTest.nativeCloseBudgetRequiresAnAdmittedUnexpiredCommandAndLeavesRoomForPublication` | 3/21 → 21 | R09-29-02 |
| 20. R02-29-02 active OS revocation | A retired TCP reader retained a DOWN tunnel indefinitely. | Use mixed TCP plus a service-only tun-in bypass on older Android while honoring package filters. | `AndroidTunnelApplicationsTest.legacyMixedAddsTheListenerOnlyAfterARealInstalledAssignment`<br>`SingBoxConfigFactoryParityTest.ownerBypassPrecedesUserRulesAndNeverAppliesToManagementOrOtherApps` | 4/17 → 35 | R02-29-03 and R04-29-02 |
| 21. R14-29-01 relay loss and bootstrap | Validation bypassed the blocked relay and standalone refresh failed unprivileged binding. | Pin country, TCP and HTTP validation to SSH. Use Android socket selection for bootstrap and preserve desktop defaults. | `AndroidSshValidationRouteTest.candidateHttpValidationRequiresThePinnedRelay`<br>`AndroidSshValidationRouteTest.unavailableRelayCannotReachAnOtherwiseOpenCandidateDirectly` | 4/7 → 35 | R14-29-03 and R14-35-03 |
| 22. R14-29-02 active handshake | VPN becoming default looked like a Wi-Fi loss and interrupted SSH. | Prefer the existing usable physical link until withdrawal or a genuine switch. | `DefaultNetworkMonitorTest.vpnBecomingDefaultDoesNotInterruptAnExistingWifiHandshake` | 2/2 → 2 | R14-29-03 |
| 23. R12-35-02 cold WorkManager | The new process cancelled the very job that started it. | Use KEEP for startup reconciliation and REPLACE for policy changes and successor scheduling. | `SubscriptionRefreshSchedulerTest.openingTheAppForADueWorkerDoesNotReplaceThatWorker` | 1/12 → 12 | R12-35-03 and R12-29-02 |
| 30. R14 physical link removal | Capabilities could outlive a withdrawn network when VPN was the app default. | Observe physical losses, retire stale callbacks and require membership in the current network list. | `DefaultNetworkMonitorTest.cachedCapabilitiesCannotAuthorizeAWithdrawnUnderlay` | 1/3 → 5 | R14-29-05 and R14-35-03 |

### Fixture and verifier

Python selectors are in `scripts/test_android_parity_runtime.py`. The SSH credential suite runs on Android.

| ID and discovery | Before | After | Regression | RED → GREEN | Native repeat |
|---|---|---|---|---|---|
| 9. SSH credential instrumentation | Four synthetic keys failed validation before storage. | Use a fresh P-256 key per label, encoded as PKCS#8 PEM. | `AndroidSshCredentialVersionsInstrumentedTest (four methods)` | 4/4 → 4 | instrument-recheck3 |
| 10. API 29 memory-observe-1 | Fresh probe UIDs were in standby without usable networking. | Start both launchers, observe actual networks and read memory independently. | `test_both_launch_before_their_first_network_probe_and_confirm_connectivity`<br>`test_memory_observation_is_independent_of_connectivity` | 3/3 → 3 | memory-observe-4 |
| 11. R03-01 CLI selection | Short name A failed to resolve. | Pass the observed visible index of the saved profile. | `test_saved_location_is_selected_by_its_observed_visible_index` | 1/1 → 1 | R03-29-01 and early direct R03-03 |
| 12. R03-02 active label | CLI source prefix differed from the GUI label. | Verify the unprefixed active name on screen. | `test_pending_active_name_is_the_gui_label_without_cli_source_prefix` | 1/2 → 5 | R03-29-01 and early direct R03-03 |
| 13. R04-01 cached ordinary UID | A cached receiver had no active network. | Require observed connectivity immediately before each socket. | `test_api35_cached_receivers_reacquire_network_before_every_traffic_attempt` | 1/4 → 9 | R04-03 |
| 14. I08 post-replacement OFF | Owner had stopped before the UID switched from VPN. | Poll the expected transport before one fresh request. | `test_api29_published_off_can_precede_the_default_network_transition` | 1/1 → 10 | I08-29-resolved-1798120378513209992 |
| 15. R07-01 rotation | The script assumed automatic rotation was disabled. | Preserve and restore the actual policy, including failure paths. | `test_device_with_automatic_rotation_is_restored_even_if_recreation_fails` | 1/1 → 21 | R07-04 |
| 16. R07-02 detached foreground service | A retained foreground flag looked live after process death. | Verify PID and service owner separately and prove foreground recovery. | `test_system_can_keep_a_dead_foreground_record_without_scheduling_a_restart` | 1/2 → 23 | R07-04 |
| 17. D06 failed persistence | The verifier rejected a correct failed write receipt. | Accept `PERSISTENCE_FAILED` only with failed phase and exit 1. | `test_failed_persistence_is_a_known_terminal_failure_only` | 1/1 → 22 | D06-29-suite-1798124832704314746 |
| 18. R08-29-01 all candidates fail | The last unsuccessful candidate was already stopped. | Require unchanged recovery, stopped owner and direct request. | `test_disconnected_candidates_already_stopped_before_recovery_leave_original_state_unchanged` | 1/1 → 26 | R08-29-02 |
| 24. R10-29-01 second benchmark | New rankings changed B’s visible index. | Resolve B again after each ranking and compare committed IDs. | `test_next_benchmark_resolves_b_again_after_measurement_reorders_the_rows` | 1/1 → 1 | R10-29-02 |
| 25. R16-29-01 interrupted client | The matcher missed the read-only document status observer. | Scope interruption to the pinned process and exact observation UUID and method. | `test_only_the_exact_public_status_poll_can_be_interrupted` | 1/1 → 28 | R16-29-02 |
| 26. R02-29-01 OS permission retention | App data reset retained system VPN approval. | Read permission, then remove an existing grant in Settings before the scenario. | `test_clean_app_data_can_retain_system_vpn_consent_across_scenarios` | 1/1 → 28 | R02-29-03 |
| 27. R02-29-02 revocation proof | The Settings row disappeared before the kernel retired the tunnel. | Verify no service or TUN remains, followed by direct traffic. | `test_forget_does_not_assume_permission_removal_has_released_the_tunnel` | 1/1 → 30 | R02-29-03 |
| 28. R12-35-01 Android job identity | The job parser missed an API 35 namespace. | Read both scheduler formats and match the exact app service. | `test_workmanager_job_is_scoped_to_the_app_and_android_scheduler_namespace` | 1/1 → 29 | R12-35-03 |
| 29. R14-29-01 validation leak guard | Benchmark traffic escaped the relay-outage assertion. | Reject validation, subscription or user successes during outage. Recheck rollback separately. | `test_ssh_relay_outage_must_block_benchmark_as_well_as_management_and_user_traffic` | 1/1 → 31 | R14-29-03 |
| 31. R16-35-01 client detachment | A held response exceeded Android’s 10 s idle read timeout. | Keep one original response moving with progressive bytes until both waiters finish. | `test_disconnected_observer_keeps_the_original_download_moving_until_release` | 1/1 → 33 | R16-35-02 and R16-29-03 |
| 32. R14-29-05 cold PID read | An empty preflight was counted as an owner replacement. | Verify the empty preflight exit and all three equal live PIDs in time order. | `test_underlay_process_evidence_includes_preflight_before_the_first_start` | 1/1 → 36 | R14-29-05 |
| 33. R14-35-02 Wi-Fi restoration | The country proxy blocked Android validation of restored Wi-Fi. | Finish physical handoff before installing the temporary country proxy for search. | `test_country_proxy_cannot_block_android_wifi_validation_during_ssh_handoff` | 1/1 → 37 | R14-35-03 |

### Private diagnostic

The private diagnostic reproduced the original shadowing on its preserved script. The shipped driver writes separate `runtime-before.json` and `runtime-after.json` files around all traffic and link samples. `Trace.__init__` requires identical device and artifact records and checks both against the deployment. Routine `AndroidReadbackTest.test_postcheck_reopens_ordinary_guest_identity_and_every_installed_byte_witness` reopens the raw guest and package commands and rejects 14 mutations, including boot, serial, ABI, SDK, heap, UID, package, signer and build changes.

| ID and discovery | Before | After | Regression | RED → GREEN | Native repeat |
|---|---|---|---|---|---|
| 19. Private tun29-route-1 diagnostic | A local variable replaced the original deployment proof. | Keep it separate from the link sample and compare both endpoint proofs. | `debug29-traffic-preflight.py` | 1/1 → 1 | tun29-route-2 |

### Evidence notes

The tunnel trials reran `FullVpnLifecycleInstrumentedTest.routesTcpTrafficThroughVpnAndStopsCleanly`. Trial 6 initially used `androidVpnConfigKeepsLegacyTcpAndReleasesTheApi35Tunnel`. Extending mixed TCP to API 29 in trial 20 replaced that selector with the current both-API test above. Trial 30 included a separate mobile handoff discovery in `underlay-29-01`. Both R14 repeats observed a second SSH authentication after Wi-Fi departure, retained the same VPN and owner and restored Wi-Fi.

Private `regression-evidence-5.json` maps each row to the exact original capture, beforeimage, RED and GREEN files. Discovery inputs and operation IDs remain in the custody manifests. Host launcher and guest adbd transport fixes are indexed by their respective owners.

### Tooling qualification

These additional defects affect the acceptance evidence and build inputs. The method counts below aggregate failing subtests once per method. The private logs retain individual failures.

| ID and discovery | Before | After | Regression | RED → GREEN | Repeat |
|---|---|---|---|---|---|
| 34. Frozen inputs | Six changes to ordinary APKs, executable paths or manifest hashes passed replay of R01, R06 and R13. | Verify exact signed APKs, source, family paths, SDK and Java tools, OpenSSH executables and protocol peer against the freeze. | `FrozenRuntimeProofTests`<br>`AndroidGuestTests.test_q_memory_proof_requires_the_enrolled_probe_family_and_source`<br>`AndroidGuestTests.test_sdk_inventory_includes_fixture_compiler_and_packager` | 6/6 → 6 | frozen-real-green-2.log |
| 35. Cold OFF history | R07 discarded the cold OFF owner before reading the terminal operation. | Read the owner ledger before the final cold launch. | `LifecycleTests.test_system_can_keep_a_dead_foreground_record_without_scheduling_a_restart` | 1/1 → 41 | R07-29-02 and R07-35-01 |
| 36. Owner transcript | Removed or repeated actions, changed requests and partial histories could pass. | Correlate every submission, rejection, async result, native action and owner ledger in order. | `RuntimeTranscriptTests.test_every_admission_has_one_matching_action_and_request`<br>`test_a_clean_successor_never_substitutes_for_the_original_ledger`<br>`test_async_completion_is_bound_to_an_independent_terminal_wait`<br>`test_permission_refusals_leave_no_operation_and_retain_the_original_stream` | 4/4 → 45 | recheck-17c.json and owner-mutations-final.log |
| 37. Worker and export receipts | A missing initial cold WorkManager receipt on both APIs or a repeated diagnostics export could pass. | Require discovery before status and a distinct terminal operation per export. | `RuntimeTranscriptTests.test_cold_worker_identity_must_come_from_the_first_post_wake_inventory`<br>`test_every_diagnostic_export_has_its_own_owner_receipt` | 2/6 → 47 | R12 and R14 both APIs in recheck-17c.json |
| 38. Staged fixture builds | The builders consulted the checkout for fixture sources and excluded zipalign and keytool from host tool verification. | Build from staged Android sources and verify storage manifest and tool digests. | `AndroidGuestTests.test_fixture_builders_use_the_staged_sources`<br>`test_frozen_storage_manifest_is_independent_of_a_later_checkout`<br>`test_host_java_and_signing_tools_share_a_jdk_and_ssh_is_pinned`<br>`test_sdk_inventory_includes_fixture_compiler_and_packager` | 4/4 → 4 | staged-real-green/outputs.json, five checked APKs |
| 39. SDK image fixture | The synthetic SDK omitted newly enrolled build tools. | Add the four exact paths and retain every image replacement assertion. | `AndroidImageProofTests` | 3/3 → 3 | sdk-inventory-green.log |

With the final verifier, all 32 native engineering records passed. All 1,032 altered records failed, including 434 omitted writes, 428 changed requests, 88 partial histories, 30 duplicate and 30 unexpected actions, and 22 missing terminal entries. The independent record is `product/report/runtime-review/mutations-attempts17-1798132053444111597.jsonl`. The selected 115 tests passed in `final-focused-3.log`. These engineering repeats are separate from candidate-specific acceptance.

# Changelog

Release notes for VPN Control. New non-documentation changes accumulate under
`Unreleased` until the repository version policy rolls them into a release section.

## 2.4.0 - 2026-12-27

- Use `vpn-control tui` on Linux with a keyboard, mouse or both. Manage connections, profiles, routing, QR transfers, operations and updates from the terminal or desktop window.
- Keep the right location selected after subscription refreshes, edit locations and subscriptions from QR images, and reopen Linux workspaces with Unicode names after updates.
- Keep terminal input out of the shell after exit, preserve custom refresh intervals, and verify the selected update before installation.
- Clarify subscription editing in the desktop app and terminal, and show the direct domain count once.
- Keep downloaded updates when closing the desktop dialog, show accurate connection times during restarts, and save earlier diagnostics from the terminal.
- Name the subscription being refreshed in the desktop app and clarify source selection and controller errors in the terminal.
- Restore the Linux terminal promptly when the session hangs up or receives an interrupt or termination signal.
- Inspect long fields by mouse in the Linux terminal and prevent hidden actions or a change of source during export.
- Add installed Linux terminal checks for upgrades, shared sessions and updates on Ubuntu, Fedora and Arch.
- Add reviewed Windows screenshots and improve error reports for installed Linux terminal checks.
- Make Linux terminal tests wait for refreshed subscription counts and distinguish keyboard navigation from screen updates.
- Harden Linux terminal package checks against short-lived host processes and report the exact check that failed.
- Keep Linux terminal tests reliable when a background service wakes up or an SSH check finishes during a status poll.
- Keep Linux test input in xterm when the desktop window opens and wait for test controllers to start.
- Account for rejected UDP associations separately from verified HTTPS probes in installed Linux terminal checks.
- Allow disposable Linux test machines to use an approved proxy for package downloads.
- Synchronize disposable Arch test guests with the KVM host clock before package setup.
- Recognize a completed Arch test boot when SSH is already running or the cloud-init log arrives after systemd.
- Accept the final cloud-init socket confirmation during Arch installer tests while checking every required boot record.
- Give Windows release checks time to build both installers and verify VPN traffic after a cold start.
- Check immediate and pending replies in Linux terminal benchmarks and command-line subscription tests.

### Visual verification

- The macOS visual review was skipped for v2.4.0.
- Pause installed Linux terminal checks briefly when a privileged system monitor blocks guest verification.

## 2.3.19 - 2026-12-27

- Fix false installation errors on Arch Linux and restore automatic relaunch after updates from older versions.
- Read complete GitHub workflow and visual status results during release checks, even when the diagnostic log is shortened.

### Visual verification

- The macOS visual review was skipped for v2.3.19.

## 2.3.18 - 2026-12-27

### Highlights since v2.0.18

- See which location is in use, which one you selected and when a change needs a restart. The app explains why some subscription locations are read-only.
- Manage locations, subscriptions and routing rules from the command line. Follow operations through JSON output on desktop or connect to an authorized Android device over ADB.
- On Android, larger switches, clearer labels and higher contrast make settings easier to use. The app also recovers connection and update state after a restart.
- On Windows, enable startup at sign-in for your own account without an administrator prompt.
- On Linux, launch the app again to reopen its window while the controller runs in the background. Routing edits survive subscription refreshes.
- On macOS, the app reopens through Launch Services after an update and cleans up temporary files after a cancelled installation.
- On desktop, see your installed version as soon as the update dialog opens. The app keeps the current connection during download and briefly disconnects it when installation begins.
- The Use Rules description now matches the switch. Refresh and location test settings show which subscriptions they cover. File errors identify the affected location list, rules file or export destination.

### Localization

- Finish translations for updates, secure DNS and connection checks, clarify routing rules, and show Latin-script Kurdish left to right.
- Clarify empty profile and location selections in 12 languages and verify localized status text in German and Arabic.
- Correct routing switch descriptions in 19 languages and clarify location counts, import help and file errors across translations.

### Android testing

- Isolate Android scheduled refresh tests from unrelated emulator traffic and verify both app routes.
- Check emulator routes to local test servers before starting Android network tests.
- Wait for Android 15 emulator input focus before starting editor tests.
- Isolate Android lifecycle test traffic and wait for Android 10 to release stopped VPN services.

### Visual verification

- Clarify subscription scope in desktop settings and correct session history and restart prompts in visual tests.
- Refresh reviewed Android, Linux and Windows visual references for routing, localization and connection states.
- The macOS visual review was skipped for v2.3.18.

## 2.3.17 - 2026-12-26

- Isolate PowerShell test caches and drain installer receipt output while the fixture runs.
- Stabilize Android 10 test startup, bind signed test APKs to their source and close SSH sessions before collecting logs.
- Stabilize the Android notification screenshot and stop capture retries when emulator cleanup is uncertain.
- Check Android capture replies on macOS Bash and recheck changing process identities during local SSH test cleanup.
- Preserve acknowledged Android screenshots and verify restored emulator settings before cleanup.
- Isolate Android file tests from neighboring directories and wait for the simulated installer to exit before checking its status.
- Keep saved SSH import tests independent of changes to shared temporary directories.
- Keep SSH deadline tests isolated while preserving the default setup for VM checks.
- Keep temporary directory activity from interrupting JDK ownership tests.
- Fix Android VPN startup, consent and concurrent CLI uploads, keep Linux CLI output clean and improve Android test reliability.

## 2.3.16 - 2026-12-25

- Check Android report layouts in Firefox when Chromium cannot start.
- Keep Firefox offline during Android report checks and prevent partial reads during suspend tests.
- Wait for the Windows relay to finish recording disconnects before checking test results.
- Improve Android text and switch contrast and clarify connection history and settings recovery.
- Finish simulated macOS VM heartbeat writes before removing test files.
- Isolate saved SSH test sources from unrelated temporary file changes.
- Label Android settings controls and keep domain entry separate from Cancel and Import.
- Keep profile, routing and settings switches at least 48 dp high.
- Use blue for selected locations and neutral text for subscription refresh history.
- Update Android visual references for saved locations and subscription refresh history.

## 2.3.15 - 2026-12-24

- Keep the Linux window accessible until the desktop confirms the tray icon and retry a missing registration once.
- Keep the desktop connected through slow update downloads so completed transfers show the install dialog without a false unknown outcome.
- Show the installed desktop version as soon as the update dialog opens, even while the first update check is pending.
- Verify Fedora background refresh, Japanese text on Ubuntu, Linux update connections and interrupted source checks.
- Check the Ubuntu update connection against the exact DEB manifest served to the installed app.
- Wait for a stable Ubuntu file picker before testing imports and exports during a focus change.
- Explain why subscription locations are read-only and how to delete saved locations on desktop.
- Explain read-only edits and imports, empty exports and duplicate saved locations on desktop.
- Keep Android GUI and CLI actions in sync, preserve unreadable settings, and recover VPN connections and updates after app restarts.
- Explain how Find Best updates subscriptions or checks saved locations in Arabic, Bengali, Indonesian, Korean, Persian and Thai.

## 2.3.14 - 2026-12-23

- Verify the visible caret when enrolling Windows installer test accounts.
- Refresh reviewed Linux visual baselines and add the location editor dialogs.
- Refresh the Arch test image and support larger Linux package source inventories.
- Prevent premature pipe closure when Linux package checks extract an RPM.
- Preserve Linux routing edits, keep scheduled refreshes from switching active routes, and reopen the window on a second launch.
- Keep Linux desktop and installer checks portable across build hosts.
- Verify full location titles, routing domains and SSH ports in Ubuntu desktop checks.
- Check missing replies and relay shutdown separately in MCP timeout tests.
- Verify installed Arch traffic, target Ubuntu window close requests and identify failed Linux source checks.
- Check explicit Linux window closes and retain Arch update evidence while the new controller starts.

## 2.3.13 - 2026-12-21

- Verify the original Windows VPN broker during active-tunnel Find Best tests.
- Recognize completed Windows desktop probes during reboot readiness checks.
- Recognize Windows autostart when Task Scheduler omits the default privilege level.
- Support Windows consent capture when the signed PowerShell executable has multiple hard links.
- Identify the failed Windows consent window check when visual capture cannot verify bounds.
- Capture a Windows consent dialog above its verified full-screen backdrop.
- Refresh reviewed Windows visual baselines for updated statuses, dialogs and native window crops.
- Retry desktop endpoint cleanup after temporary file contention and preserve replacement credentials.
- Check Windows tray availability after the asynchronous test backend finishes starting.
- Recover a silent Windows test VM handshake before sending a file write.

## 2.3.12 - 2026-12-19

- Keep Windows account IDs valid during installation checks, private exports and control transfers.
- Verify the Windows installer worker result against the same job’s protected status in failure tests.
- Recognize Windows updates blocked by an open copy at either installer lock check during native testing.
- Retry Windows installer readiness and status checks when receipt files are being replaced.
- Keep Windows updater wait-client tests from stalling when the packaged launcher restarts.
- Select the Windows update test location by name and verify its identity before connecting.
- Check Windows update cancellation using the public location name and returned ID.
- Verify Windows update locations within each controller and enforce reconnect timing.
- Reopen a Windows update commit once if its publisher is still closing the file.
- Keep Windows Find Best cancellation tests active until the CLI acknowledges cancellation.

## 2.3.11 - 2026-12-18

- Verify unused Windows fixture capacity after a blocked start and refresh hosted test timings.
- Recheck missing Windows test VM listeners without replaying guest commands.
- Honor update cancellation before shutdown and settle failed Windows installs without deleting staged files.
- Test Windows updates from the matched older installer built with the same fixes.
- Wait for Windows to display the installer prompt before testing cancellation.
- Check each Windows collector file pin once per guard pass.
- Check only declared Windows TCP listeners when verifying updater recovery.
- Make the lease timeout test expire after dispatch even on busy CI runners.
- Allow a newly opened Windows consent dialog to draw before saving the review frame.
- Verify that Windows consent review changes leave decision commands byte-for-byte unchanged.

## 2.3.10 - 2026-12-16

- Run hosted Windows VPN traffic checks from the installed app before MSI cleanup.
- Cover native storage preflight checks and isolate failed SSH test setup.
- Test Windows fixture storage reservations, service isolation and artifact identity across reads.
- Wait for concurrent guest job publication before reading an admission record.
- Check the Windows MSI build and installed VPN probe in release hygiene.
- Fix English count labels for subscriptions with one location.
- Keep detached VM disk reservations on their original filesystem.
- Verify Windows CLI location transfers across workspaces with independent location IDs.
- Verify private Windows VPN resource scopes under the ordinary test account before SYSTEM collection.
- Keep Windows update test processes alive until protected storage checks finish.

## 2.3.9 - 2026-12-14

- Run Windows native test scripts through owned files while preserving their original assertions and timeouts.
- Restore guarded desktop VPN probes and provision the locked Windows SDK for native integration tests.
- Correct active-TUN UAC review identity while preserving parent operation custody.
- Close a known cancelled active-TUN seed as a failed case after scoped cleanup, preserving unknown outcomes and collector holds.
- Reuse bounded original-process exit checks in native fixture tooling.
- Preserve historical deployment pins across the reviewed bounded process-wait extraction.
- Use the packaged Windows VPN broker in disposable integration probes.
- Enroll the disposable VPN broker check in workflow, pre-push and source-closure contracts.
- Recover fixture security setup after a verified pre-effect host resource refusal.
- Preserve the original clone context during fixture security recovery.

## 2.3.8 - 2026-12-14

- Preserve exact Gradle failure logs through hash-bound whitespace exceptions while rejecting changed evidence.
- Join owned ADB and privileged SSH fixture listener threads before cleanup.
- Release automatic SSH receiver and execution fallback snapshots on every terminal path.
- Keep Windows template generalization pending when polling backoff exhausts its collection deadline.
- Recognize guest-generalized Windows fixtures as stopped before releasing their exact reservation.
- Isolate regression fixtures from cached dependency footprints and child startup latency.
- Repair original Windows login observer imports and cover exact profile re-enrollment.
- Preserve canonical blocked Windows continuation replies without granting retry authority.
- Isolate historical gate footprint caches in causal regression fixtures.
- Add Windows native coverage for Find Best while TUN is active, with separate approvals and a routing witness.

## 2.3.7 - 2026-12-13

- Validate managed worker source bindings before starting validation.
- Guard managed post-update validation with a fresh pinned source-loader scope.
- Fix recovery test source bindings and failed-check evidence collection.
- Repair recovered validation fixtures and allow the explicit Windows host-epoch recovery start.
- Prove recovered tmux cleanup and display receipt serialization with causal regressions.
- Create the forensic test index privately under every process umask.
- Keep receiver completion tests independent of diagnostic timeouts and arm timeout probes after progress.
- Isolate creator closure fixtures from unrelated host process-census changes while retaining real-process coverage.
- Validate recovered namespace SDK mounts against existing base packages and license files.
- Materialize borrowed Git objects before isolated validation snapshots and verify their exact refs.

## 2.3.6 - 2026-12-04

- Stabilize Windows visual and owned-helper regression fixtures.
- Preserve qualified SSH routes and completed saved-program replies.
- Cover private validation receipt permissions and collision refusals.
- Release completed SSH probe fallback resources and cover validation harness failures.
- Cover SDK mount ancestor permissions in native validation.
- Preserve verified working-tree permissions in validation source copies.
- Synchronize SSH close source custody and isolate storage admission regression fixtures.
- Release completed SSH probe resources while preserving evidence and cover managed fixture portability.
- Recover owned Windows fixtures after a host reboot with current actor, account and source custody.
- Preserve pre-submission validation refusals without querying an uncreated worker.

## 2.3.5 - 2026-12-03

- Keep Windows causal fixtures and historical SSH controls bound to their authentic source cohorts.
- Fix Windows wake recovery, native capture and caller ownership regressions.
- Verify GUI lease cleanup when its owner exits during observation.
- Stabilize Windows checkout and local SSH fixture validation.
- Stabilize retained-output timeout tests under CI load.
- Fix Windows native validation, readiness preflight, and bounded source staging.
- Balance managed agent checks and preserve deterministic local transport validation.
- Preserve Python fixture semantics and synchronize managed source and recovery checks.
- Record original durable-test failures alongside serialized source-custody validation.
- Bind Windows visual evidence to its original source and complete scoped VPN MCP coverage.

## 2.3.4 - 2026-11-30

- Keep authenticated SSH keeper bundles within the argument limit and preserve frozen controller test pins.
- Harden Windows parity fixture status, UAC capture and exact VPN child cleanup.
- Recover SSH channel ends across gateway reboots and validate fresh-channel socket tables before launch.
- Observe legacy SSH channel ends with authenticated original trust and bounded status reads.
- Improve Windows capture and preserve original recovery diagnostics.
- Fix Windows capture configuration and controlled transport checks.
- Improve Windows tray capture identity and regression coverage.
- Improve Windows tray capture continuity and preserve UAC review diagnostics.
- Fix Windows qualification and protected test fixtures; expose location inspection IDs.
- Harden Windows fixture ownership, VPN audit cleanup, and reboot/update acceptance.

## 2.3.3 - 2026-11-20

- Windows UAC decisions reach a second administrator's credential through a reviewed, step-gated keyboard route, re-confirming the same consent before the secret.
- Custom configurations: the injected direct-probe outbound resolves domains through the configuration's own default DNS server, so configs with two or more DNS servers (or SSH Routing) are no longer rejected by sing-box before the VPN or proxy starts.
- Windows reboot rows resolve task account names to SIDs, plant the legacy task in its creator-owned any-user shape, and refuse before any public toggle when the ordinary user could not change it.
- Windows autostart treats a logon trigger whose Enabled element Task Scheduler omitted as enabled, so enabled tasks are no longer reported as conflicts when autostart is turned on or off.
- Windows protected-storage update rows settle the product's process-admission refusal of a squatted install root as a known failure, removing the counterfeit before any further CLI call.
- Windows VM instance identity no longer compares the QEMU or swtpm binary's link count and ctime, so running clones stay admissible after a host package upgrade replaces the binary on disk; the replacement is recorded.
- Windows scoped-TUN and update-install rows that expect a UAC prompt now refuse before any change while the Start menu, search, a shell flyout or a foreign console holds the ordinary desktop's foreground, instead of parking on a prompt Windows deferred to the taskbar; the holder is recorded, a UAC review or decision that finds such a refusal stops before any pointer move or key, and the explicit `windows-desktop-settle` action dismisses a Start, Search or shell-flyout foreground on an owned clone with at most two Esc keys; its session probe always writes a typed result, and each probe keeps the task's LastTaskResult and the probe's stderr.
- Windows start on login is now a per-user task registered from the app's own XML, so a standard user can enable it and a legacy elevated task migrates without elevation or a password prompt; every autostart command also ends in bounded time instead of hanging the serve.
- Windows scoped-TUN and update-install rows that expect a UAC prompt now refuse before any change while the Start menu, search, a shell flyout or a foreign console holds the ordinary desktop's foreground, instead of parking on a prompt Windows deferred to the taskbar; the holder is recorded, a UAC review or decision that finds such a refusal stops before any pointer move or key, and the explicit `windows-desktop-settle` action dismisses a Start, Search or shell-flyout foreground on an owned clone with at most two Esc keys.
- Keep a returned SSH reply when its readiness re-check is slow under load, and repeat declared Windows reads instead of aborting.

## 2.3.2 - 2026-11-17

- Windows update grant rows read the SYSTEM collector worker's session from its retained handle while it runs, and a proof without a session fails on its own code.
- Windows native runs accept a raced host cache copy, record a submit that provably never left the host as not_submitted, and keep the guest agent's own error for a lost file push.
- Windows reboot rows read the Run key's owner, group and DACL only, without the SACL an ordinary user cannot read.
- Windows update grant rows keep the host's status copy current through every SYSTEM collector program, so the install-helper prompt is reviewed before it expires.
- Windows reboot rows plant the legacy HighestAvailable autostart task from the SYSTEM run before the owner starts, as the elevated legacy app created it, so a planting failure never holds a clone.
- Windows TUN collector release accepts its own published file's protected form, reports a park at once, takes its deadline from measured work, and the row's evidence is zipped before the release starts.
- Windows failing-MSI collector chain takes the native protected forms and reads its worker's session while it runs.
- Windows native collection gives collect, the decision read and the evidence pull separate transport budgets, and collects a refused-before-input approval on TUN and update grants as approval-unanswered with its evidence.
- Windows scenario admission archives the closed journals of ended jobs out of the VM root, so a long-lived clone no longer hits the VM-root entry bound.
- Windows native collection gives read-only admissions a readiness-sized budget and keeps a refused read of a terminal job pending with bounded retries instead of collector_unavailable.

## 2.3.1 - 2026-11-17

- Windows GUI picker: a failed pointer park now names each failed check with observed values and keeps a diagnostic frame.
- Windows native rows: the collector root accepts the protected owner-only ACL Windows actually reads back, and the reserved-stage squat reads its own operation status while it waits for the product journal.
- Windows UAC decisions find the reviewed prompt at the height Windows drew it, keep a refused frame, and collect a grant whose approval was refused.
- Windows GUI picker: all five steps (routing-nav, export-menu, export-file, import-menu, import-file) are reviewed from their native frames.
- Windows scoped-TUN rows collect the product's logs, diagnostics export and broker-start timeline on an unexpected terminal, and a failure before the commit closes as a known failure instead of parking.
- Windows GUI picker types the export path into the Save dialog's real file name box (1148).
- Windows reboot rows report an absent startup task as absent instead of failing the autostart snapshot.
- Windows VPN starts approved by another administrator work: the scoped broker opens the standard user's app with a thread-scoped debug privilege only after a plain open is denied, and a failed broker start names its step in the runtime log and diagnostics.
- Build: trust the Gradle Plugin Portal's generated marker POMs for the Kotlin plugins, which name the same single plugin dependency as Maven Central's.
- Windows scoped-TUN diagnostics read the product's report as a raw stdout export, without the JSON envelope the CLI refuses for it.

## 2.3.0 - 2026-11-17

- Desktop transfers refuse a sealed document whose bytes changed after it was sealed, checking its size and digest before anything is parsed.
- CI: the Compose Gradle plugin marker is trusted under both its Maven Central and Plugin Portal checksums, and two hosted-runner test races (macOS VM monitor child, SSH argument-size fixture) are closed.
- Windows test harness: an undecodable SYSTEM run reply names its exact reason and, when the run's own durable result shows it finished, ends as a named failure instead of blocking the test clone.
- Windows test clones: the guest agent installs only after a real user has signed in past first-boot setup, and qualification names a clone stuck in first-boot setup within about 15 minutes so it is replaced instead of watched.
- Development process: faster CI with parallel Windows jobs, agent test shards balanced by measured duration and release hygiene once per OS; a ci/* branch gate that runs every required workflow before dev moves and deletes its branch afterwards; precise local agent test selection; self-attesting source pins retired in favour of computed closures and committed-source checks; native evidence scoped to the inputs a scenario runs; MCP twins only for representative routes; faster native Windows rows; and heavy local checks escaping macOS background priority.
- Development process review fixes: the ci/* gate's own red or pending runs always decide, failed ci/* branches stay for re-runs, release builds never reuse the dev Gradle cache, native dispatch runs only from a clean published tool tree, native evidence links end when any tool a scenario ran changes, and heavy local checks run as one-shot launchd jobs with the caller's limits.
- CI: the Gradle restore-policy step is named as setup, footprint recording stays in the shard worker and creates its folder, and Windows and macOS hygiene fixtures keep their bytes and bash compatibility.
- Desktop keeps the notice about saved settings it could not read in the status line even when the previous VPN session is restored at launch, and the Stats log shows typed statuses in the chosen language instead of raw keys.
- Translations: wrong, garbled or placeholder status texts were corrected in many languages, and the SSH Routing settings are translated in every language.
- Windows scenario tools: a cache row that corrupts the closed workspace three ways, a GUI file-picker transfer row, the windows-visual matrix producer, and a separate failed-harness class for test-tool failures.

## 2.2.19 - 2026-11-16

- Windows agent tools: UAC review capture and visual prompt route, region capture of OS-owned visual scenes, no-tray close and SSH relay transfer rows, document holder census, query-owner process-tree fixes, and two hosted-runner test races closed.
- Windows: closing the GUI no longer hides it when the notification area has no usable tray icon; tray detection follows the real notification area and waits for one that appears late after sign-in.
- Windows: SSH-routed subscription refreshes no longer leave home-ssh-bootstrap files behind, and orphaned sing-box helper processes from an interrupted bootstrap are cleaned up.
- Windows: the native helper programs now pin folders the same way as the app, denying only rename and deletion of the pinned folders, and refuse a pinned path that was swapped for a junction.
- A workspace file that cannot be read is kept aside as a separate copy with a translated status, instead of being overwritten by the next save.
- Windows agent tools: in-guest desktop test runner, countable update rows with cancelled, reconnect, explicit-off, copy-lock and second-administrator variants, the document cache row, sign-in readiness fixes, UAC call timing inside the 90 s prompt rule, scoped-TUN grant, Find Best and configuration/fault variants, and CI setup fixes for the ubuntu-26.04 runners.
- Windows agent tools: the update fault rows (deliberately failing installer, counterfeit protected storage) now produce and settle, the reserved scoped-TUN resource and race cases are admitted, and five Windows-only CI tests use premises the hosted runner keeps.
- CI and fixtures no longer drift silently: runner images, actions, the Gradle distribution and dependencies, Python tool packages and Linux validator containers are pinned by exact version or hash, every module builds with a JDK 17 toolchain, new Windows test clones refuse an unpinned base image, and a weekly non-blocking canary plus Dependabot surface upgrades as reviewable changes.
- Windows build relay: a rejected request's already-sent bytes are drained before the connection closes, so the 403 reply is no longer lost to a reset; the macOS upload-step check accepts actions pinned to an exact commit.
- Windows: turning a connection off now waits for sing-box to fully exit and retries removing its runtime folder, so the SSH key copy and location credentials no longer stay on disk; leftovers are named and removed on the next start or stop.

## 2.2.18 - 2026-11-13

- Add the Windows document, cold-document, responsive, scoped-TUN deny and SSH import scenario rows and the matrix observation that records them.
- Bind every desktop free-port probe and port check to the loopback, so starting a connection, Find Best, validation and SSH-routed subscription downloads no longer trigger a Windows Defender Firewall prompt for VPN Control.
- Keep OneDrive from updating itself on Windows test fixtures: the fixture update policy sets OneDrive's PreventNetworkTrafficPreUserSignIn before the first logon and disables every OneDrive update task.
- Attach a desktop GUI reopened right after a GUI crash or exit at once, instead of exiting without a window until the dead GUI's lease expires.
- Windows test clones that were stopped or ended by a host reboot can give their host-memory reservation back with windows-vm-deploy-release, so a new clone's start is no longer refused for memory no VM uses.
- Windows document rows close a test fixture the OS refused as a named known failure instead of blocking the clone, and owner parks name the failing line and Windows error.
- Add the Windows scheduled-refresh owner row, which proves a scheduled subscription refresh in the owner with no GUI attached.
- Admit the Windows update deny and grant rows (uac-denied, success-off, wait-client-loss, installer-wait-client-loss) with SYSTEM collectors that find the installer's actors and read the owner-only disposition through a journaled backup-privilege open.
- Windows: other programs can again rename and link files into folders VPN Control keeps open (its installation, the home folder, AppData, %TEMP%) while the app runs, transfers data or keeps VPN mode connected, for example git config --global.
- Menus and dialogs now use the app's navy surfaces, settings-menu subtitles are readable, and the VPN / Proxy Mode dialog says the current session continues until you restart the connection, with corrected translations and a fixed Direct Domains example.

## 2.2.17 - 2026-11-09

- Add the first Windows scenario family (Python and MSI setup, packaged CLI smoke, disconnected CLI and streaming rows) and the closed Windows UAC decision action.
- Fix the Windows scenario MSI property and registration readers found on first native contact, and name each failed receipt check.
- Recover the Windows CLI's original arguments after the jpackage launcher restart, so JSON values and empty values among other arguments pass unchanged.
- Smoke-test JSON and empty arguments through the packaged Windows CLI launcher, and accept a restart parent created at the same instant as its child.
- Add the Windows reboot, proxy-lifecycle and public-update scenario rows with an exact idle allowance for declared product processes, and close known CLI row failures instead of parking.
- Read the installed Windows package code from its cached package, name a failed publisher's own refusal code, and run the Windows idle census tests as production composes the census.
- Publish socks:// proxy locations, close a proxy row whose start failed, and judge Windows guest file reads on the handle.
- Recognize the Web Experience widget service, the CBS app actions server and OneDrive's sync helper in the Windows idle census.
- Expect the second serve's already-running line on stderr, as the product writes it, in the Windows proxy lifecycle rows.
- Recognize an open Windows Defender Firewall prompt's dialog server in the Windows idle census.

## 2.2.16 - 2026-11-08

- Publish complete gateway fixture terminal markers atomically before observation.
- Clone generalized Windows fixture images, recover agent SSH transport after reboots and name the cause of unverified Windows deploy replies.
- Checkpoint in-progress Android, macOS and Windows sign-in, idle and sleep agent tool recovery work.
- Windows fixtures gain a typed sleep capability route, protected sign-in readiness, complete idle receipts and roles, and a no-unexpected-updates policy.
- Fix public subscription-mode CLI selection and recognize unrelated Arch VM-preflight advisories.
- Bring in the Windows parity tools: hardened test transfers, ordinary-task policy, private program diagnostics and portable acceptance regressions.
- Record Windows-only document results as partial on shared acceptance rows, and fix hosted Windows visual capture and the update check on visual clones.
- Move the Windows native helpers to .NET 10.0.14 for its Brotli security fix, and correct packaged CLI smoke and platform test assumptions found by the first full CI run.
- Add the Windows scenario adapter and durable host job behind scenario-start, with a harmless qualification row.
- End a nested reconnect whose candidate channel ended, so Windows deploy status recovers after a host outage.

## 2.2.15 - 2026-10-27

- Establish agent tool readiness before dispatch and recover transport, guests and durable jobs without replaying uncertain work.
- Report every managed check failure in one pass, rerun failures first and bound agent checks by CI shard.
- Report a durable SSH program as finished when its owner exits during a status check.
- Keep agent tool tests stable on directory-bound hosts and while worker errors are still being written.
- Finish agent test cleanup on macOS when a process group holds only zombies.
- Recognize the Windows creator's credential listener on Linux and keep reviewed source digests stable across Python versions.
- Run hosted agent tests in six shards and keep agent tests portable to Windows and Linux runners.
- Keep agent descriptor, traceback and capability tests deterministic across CI platforms and Python versions.
- Add VM host storage ledger enrollment, name stale fixture registrations and close the relay when a follow deadline lands mid-call.
- Stabilize concurrent guest-job test phases and verify Windows storage-host test capabilities.

## 2.2.14 - 2026-10-23

- Make MCP PowerShell checks reproducible across native module layouts.
- Make MCP SSH readiness fixtures reproducible and keep dependency selection complete.
- Match PowerShell provider encoding and retain native MCP failure inputs.
- Normalize native test paths and enforce Linux cleanup CI coverage.
- Validate PowerShell provider identity and read buffered guest commands reliably.
- Keep MCP input test fixtures independent of caller temporary paths.
- Validate genuine PowerShell function bodies across runtime AST forms.
- Run every explicit Windows causal CI check even when its module is unchanged.
- Ignore access-time changes in the Android remaining-stage admission test oracle.
- Added shared Claude Code project configuration that uses the repository MCP workflow, instructions, and delivery tools.

## 2.2.13 - 2026-10-16

- Retain observed process births in MCP QEMU preparation fixtures.
- Make MCP safety fixtures independent of restrictive permissions and cold Python caches.
- Make MCP fixture source contexts and native checks reproducible, preserving timed-out worker evidence.
- Make Windows MCP fixture source reads, checkout bytes and complete task extraction reproducible.
- Make inert MCP fixtures use explicit coordinator capabilities and complete source contexts.
- Make copied MCP fixture flows self-contained and close only owned fixture resources.
- Bind archived MCP fixtures explicitly and preserve full Gradle probe failures.
- Fix MCP fixture contexts, bounded caller evidence and required cleanup-test enrollment.
- Make Gradle packaging fixtures reproducible with inherited relative Python bytecode cache settings.
- Add bounded native PowerShell provider diagnostics for reproducible MCP CI.

## 2.2.12 - 2026-10-15

- Preserve source generations across Windows core-policy capture APIs.
- Reserve bounded CI time for affected agent tests and all following validation.
- Make native MCP fixture clocks and timeout dispatch deterministic.
- Make MCP startup and tooling fixtures reproducible across Python runtimes.
- Declare complete MCP startup inputs in isolated runner checks.
- Make historical source refusal tests supply their producer explicitly.
- Make agent CI reproducible with isolated shards and bounded evidence.
- Keep sharded agent CI clean under repository whitespace checks.
- Update agent CI fixtures for isolated workflow jobs.
- Make MCP test fixtures reproducible across Windows and Linux hosts.

## 2.2.11 - 2026-10-15

- Prefer current agent guidance while retaining explicit historical evidence retrieval.
- Run the CI whitespace regression without a platform shell dependency.
- Isolate the Windows PowerShell CI oracle from inherited PowerShell Core module paths.
- Correct the Windows original-user fixture admission-check expectation after completed-input cleanup.
- Reuse agent-test inventory, source analysis and dependency traversal with unchanged selection safety.
- Preserve byte-authenticated Python tools in Windows checkouts and validate attribute changes.
- Verify fingerprint receipts only with supported private retention and preserve unsupported-platform refusal.
- Make MCP source loading, input-driven fixtures and automatic SSH transfers reproducible.
- Validate explicit SSH wire events separately from their authority evidence.
- Keep SSH evidence fixtures portable and verify their causal controls in Windows CI.

## 2.2.10 - 2026-10-14

- Keep Windows fixture dispatch inputs compatible with the existing update workflow checks.
- Keep agent-test temporary roots short and private with generation-safe cleanup.
- Keep deep test sockets within bounds and verify selective import roots.
- Improve guarded native result capture and Linux host resource observations.
- Retain complete bounded Android installer observations and validate framed result identities.
- Harden retained Android JSON and actor regression coverage, and isolate frozen test package imports.
- Bind isolated checks to loaded runner sources and owned fixtures; derive Android owner admission from verified bundles.
- Update the physical-batch regression to the verified Android owner source.
- Preserve authenticated historical source fixtures in CI whitespace checks.
- Decode CI comparison events as UTF-8 on Windows.

## 2.2.9 - 2026-10-13

- Keep MCP checks responsive and recover Linux update clients with guarded cleanup.
- Verify Linux GUI lifecycle with sealed source custody and guarded cleanup.
- Route nested guests through the selected Arch connection and refuse lost selection during setup.
- Catch stale SSH close dependencies before long prepush checks.
- Preserve reviewed ended SSH history, verify original channel termination, and cover native collection import failures.
- Preserve qualified Android observation evidence, validate Linux GUI preparation, and repair portable visual capture fixtures.
- Render unavailable refresh status truthfully and make visual captures deterministic with complete image comparison.
- Preserve authenticated SSH terminal evidence across tool checkpoints and align Linux packaging checks with reviewed current sources.
- Stabilize historical Android test fixtures against unrelated temporary-directory metadata changes while preserving native guards.
- Select affected agent tests, record durations, and preserve frozen native execution and bounded result collection.

## 2.2.8 - 2026-10-12

- Keep local parser recovery fixture bytes portable across Windows newline handling.
- Isolate local SSH parser fixtures and enroll portable build timing checks.
- Make SSH dead-socket and build timing test fixtures independent of host defaults.
- Reap timed-out macOS ACL test helpers before deleting their fixture files.
- Bound Windows acceptance task and preflight commands and validate macOS fixture versions.
- Guard Windows input observers and retain exact historical MCP transition fixtures.
- Size Windows input captures for full prompts and refresh the reviewed SSH close dependency.
- Serialize Windows input source verification and closure while preserving drift refusal.
- Preserve hidden macOS fixture metadata and guard Linux fixture builds and recovered-owner cleanup with causal checks.
- Keep historical tmux test sources pinned and make permission-preservation fixtures independent of caller umask.

## 2.2.7 - 2026-10-11

- Bound Windows return evidence reads and retain causal controls for admitted fixture failures.
- Keep Windows PowerShell sum, progress and manifest-array regressions in routine package checks.
- Clean successful Windows update inputs through protected original-object custody and keep cleanup failures separate from installation results.
- Fix VM census executable identity and Android preparation descriptor cleanup, with causal regression controls.
- Add causal Windows parser and task-root checks and recognize read-only host tooling in artifact equivalence.
- Keep desktop update progress in memory instead of repeatedly rewriting the durable workspace.
- Preserve manifest-pinned Windows acceptance fixtures during native Git checkout.
- Preserve independent Windows held and named file generations in acceptance harness checks.
- Preserve completed DIRECT history across the reviewed closure-source transition and guard source mode handoff.
- Bound local OpenSSH parser timeout retries while preserving original child evidence and semantic failures.

## 2.2.6 - 2026-10-10

- Stabilize external ancestor metadata in the synthetic JDK fixture while preserving owned-source mutation checks.
- Stream Android getter verification without retaining file bodies while preserving failure diagnostics and descriptor cleanup.
- Authenticate each Android device's staged getter source in the installer bundle guard.
- Keep Android getter consumers and generated backend bindings aligned with authenticated device sources while preserving historical receipts.
- Keep the AVD factory regression aligned with the authenticated API35 getter.
- Release the confirmed Windows installer return gate before waiting for the original user app, retaining uncertain outcomes and separate return/cleanup verification.
- Keep historical Windows package inputs exact and refuse managed checks from a stale MCP runner before publishing validation receipts.
- Align desktop GUI input allocation errors with CLI and preserve completed DIRECT connection history custody.
- Preserve Android live connections when saving mode through the settings owner and bind diagnostic deadlines to retained receipts.
- Route Android GUI drafts, connection and diagnostics through guarded owners; preserve exact retries and bounded DIRECT inventory diagnostics.

## 2.2.5 - 2026-10-10

- Preserve installer collection diagnostics, cleanup failures and original transport facts after publication or source-check failures.
- Improve native acceptance batch diagnostics and Windows/Android failure regression coverage.
- Preserve numbered collector evidence and include shared acceptance gates.
- Wait for Windows update admission cleanup before returning the original user app.
- Restore explicit Android installer resume after confirmation or Activity state is lost.
- Cover current Android owner factory source binding with portable causal regressions.
- Make fresh nested SSH channels explicitly selectable and keep POSIX Android evidence tests out of Windows packaging.
- Reuse pinned immutable Android JDK preparation and align SSH close admission with the reviewed transport.
- Join verified Windows owner receipt identities before network probe admission.
- Fix Windows update ready acknowledgement under the installer reservation lock and retain exact denied-input cleanup ownership.

## 2.2.4 - 2026-10-08

- Keep receipt-bound SSH close compatible with the reviewed transport and test production source pins.
- Add routine regressions for enrolled server sources at dispatch and result publication.
- Handle high-descriptor Android asset collection and validate selected channel correlation formats.
- Archive large Android test results in bounded chunks while preserving evidence custody.
- Preserve Windows fixture CONNECT/HTTPS deadlines and verify complete PowerShell cleanup scripts before native execution.
- Keep new Windows parser checks separate from archived test source identities.
- Add receipt-bound SSH keepers with immutable source guards, retained diagnostics, and causal regressions.
- Preserve ended SSH channel compatibility across reviewed tool updates.
- Verify original SSH SDK process ownership and preserve launch, result and delivery custody.
- Restore authenticated Android exports and capture bindings; add portable private diagnostics and SSH closing regressions.

## 2.2.3 - 2026-10-07

- Hardened Windows update fixture ACL admission and recovery diagnostics.
- Preserved exact read-only admission guidance and test discovery.
- Recover Windows update fixtures with protected service journals and exact source-bound admission.
- Verify and preserve historical Windows baseline evidence before source-bound update admission.
- Report finite historical Windows reservation blockers without changing installer admission.
- Harden native acceptance SSH custody and routine update-flow provenance regressions.
- Retain complete check evidence, isolate native regression fixtures, and preserve authenticated source archives in hygiene checks.
- Close reviewed native test custody gaps and preserve original update-flow evidence.
- Harden native evidence and installer custody while separating current and historical acceptance sources.
- Read complete Unix socket tables before admitting native SSH channels.

## 2.2.2 - 2026-09-30

- Allow guarded dev checkpoints with final exact-SHA CI verification.
- Add guarded native acceptance and VM evidence workflows for GUI/CLI parity.
- Fix agent-tool test discovery in managed checks and CI.
- Harden native acceptance workflows and desktop visual fixtures.
- Harden parity acceptance fixtures, recovery, and visual capture guards.
- Close terminal Linux fixture claims safely and reject Windows MSI base-version mismatches before dispatch.
- Add guarded Arch firmware installation and read-only ai_loop observation to MCP.
- Harden the fixed Arch firmware installer with read-only admission and truthful signature verification.
- Add fixed swtpm integrity repair and precise Windows Secure Boot admission diagnostics.
- Add read-only Arch swtpm owner attribution for guarded Windows VM repair.

## 2.2.1 - 2026-09-29

- Align GUI and CLI source selection and harden native parity acceptance workflows.
- Harden native package admission and repair visual acceptance fixtures.
- Harden native update admission and visual parity fixtures.
- Add source-bound update probes and correlated Windows fixtures.
- Guard the approved Fedora owner quit before RPM tests.
- Harden native update fixture admission and visual benchmark capture.
- Harden cross-platform native fixture admission and visual capture.
- Harden guarded native update fixtures and visible DNS validation for parity acceptance.
- Record guarded Android document command phase for native diagnosis.
- Advance GUI/CLI parity acceptance with guarded native workflows and source-bound evidence.

## 2.2.0 - 2026-09-28

- Harden native batch admission and script-mode MCP imports, and retry transient pinned-tool downloads.
- Harden installer recovery and parity fixtures across Android, Linux, Windows, and macOS.
- Load private local JDK paths for managed checks and reject invalid build environments.
- Fail closed on unreadable or unsupported local build-environment ownership checks.
- Reject linked or ACL-granted macOS boot proof during installer recovery.
- Harden parity recovery evidence and serialize managed validation across tasks.
- Make the bounded CONNECT-header fixture handle peer closure consistently across hosts.
- Isolate cross-platform RPM cleanup fixtures and retain causal context in MCP CI failure logs.
- Verify native managed-check locking and validation receipts in Windows package CI.
- Align desktop GUI export safety and native parity admission diagnostics.

## 2.1.19 - 2026-09-25

- Keep Linux credential storage tests platform-scoped while verifying portable admission on Windows.
- Verify credential admission through native invocation and wait for exact fixture owner readiness.
- Harden native fixture restoration and login checks, bound relay rejection draining, and aggregate independent hygiene failures.
- Preserve SSH recovery history across adopted connection expiry without replaying uncertain attempts.
- Preserve Android operation identity after response loss and improve macOS fixture builds and memory monitoring.
- Run macOS memory-monitor unit checks portably on Windows.
- Add reusable native acceptance preflights, batches, artifact reuse and VM baselines; decode native Windows installer receipt phases.
- Keep native orchestration regressions portable and reject unsupported private-journal execution before dispatch.
- Fix native preflight portability, check untracked source whitespace before push, and support verified nested SSH guest routes.
- Validate native fixture settings against the persisted workspace schema and simulate Windows admission in fast regressions.

## 2.1.18 - 2026-09-24

- Add private SSH and VM admission tools with correlated job observation and guarded DMG cleanup.
- Publish verified native fixture helpers with recoverable SSH status and quieter command output.
- Improve private Android observation and redacted refresh diagnostics; preserve macOS cleanup failure evidence.
- Recover interrupted nested SSH access safely and fix Android fixture identity and macOS image cleanup.
- Add verified native MCP workflows, durable recovery evidence, and package-test safeguards.
- Keep successful native preflight evidence free of failure markers and test generated workers portably.
- Account for Android emulator memory in native capacity observations while rejecting ambiguous allocations.
- Harden retained native authentication and credential probes, repair package checks, and add bounded Android network diagnostics.
- Preserve retained terminal ownership after deadlines and verify native probes through the real SSH transport.
- Manage native fixture credentials through verified private MCP recovery and repair stale proxy and installer observations.

## 2.1.17 - 2026-09-24

- Align HTTPS fixture and SOCKS loopback address selection with packaged JVM clients while retaining IPv6 fallback.
- Preserve owned macOS VM monitoring across observer process-group loss and record uncertain stops.
- Report safe localized subscription refresh failures consistently across GUI and CLI.
- Prevent Linux installer fixture setup from creating root-owned user state or losing public trust-store environment.
- Harden native fixture authorization, stage receipts and build connectivity checks across platforms.
- Report established fixture tunnel failures with accurate transfer counters.
- Verify transferred native fixture helpers and support bounded Java dependency tunnels.
- Report missing native fixture helpers consistently across host platforms.
- Reject stale Android fixture proxy components before native setup.
- Validate fixture Git sources and distinguish terminal history from active operations.

## 2.1.16 - 2026-09-23

- Report interrupted Android CLI streams as cancellation without changing uncertain mutation outcomes.
- Preflight Windows fixture batch-logon admission and verify native errors, token cleanup, and HRESULT conversion in package checks.
- Guard native fixture terminal ownership and QMP input admission with causal regressions.
- Harden Android native fixture trust cleanup and add guarded public subscription refresh acceptance.
- Reconcile Android installer fixture receipts after handoff and make fixture tests portable to Windows.
- Harden native parity fixtures with APK-derived architectures, correlated installer handoff, machine receipt authority and Linux capability admission.
- Keep installer flow regressions portable on Windows and detect concurrent native traffic fixture starvation.
- Exercise macOS installer process fixtures with native and Windows path semantics.
- Separate existing Android emulator launch admission from AVD creation while preserving private SDK environment checks.
- Compare full routing evidence without treating generated export timestamps as persisted changes.

## 2.1.15 - 2026-09-23

- Reject stale or changed native authorization prompts before fixture credential input.
- Harden per-user Windows installer admission and verify native installer fixture outcomes.
- Keep native fixture checks portable and launch trusted Windows test scripts consistently.
- Prevent native fixture process misidentification and lost completion receipts with shared observers and causal regressions.
- Clear the inherited jpackage launcher marker before macOS installer relaunch, with a native child-process regression.
- Restore macOS graphical update return through Launch Services and add nondebuggable Android emulator fixtures with native receipt regressions.
- Bound native evidence reads and readiness checks, and validate update fixture staging dependencies.
- Build same-source Windows MSI fixture pairs on demand and cover RPM installation failure receipts.
- Validate workflow expressions and Android SDK paths before native fixture execution.
- Check private QEMU firmware assets before starting native test fixtures.

## 2.1.14 - 2026-09-21

- Preserve new update attempts and dismissed state while retaining historical installation receipts.
- Preserve native stderr and exact child exit codes in Windows verification fixtures.
- Guard Android benchmark fixtures against validation-target mismatches.
- Guard native test fixture inputs and terminal authorization readiness.
- Allow Windows installer helper relaunch from verified per-user installations.
- Keep Android cancellation fixtures connected and cover stable cleanup identities after benchmark reordering.
- Track scheduled refresh operations and preserve uncertain outcomes, with verified cancellation and hardened native test fixtures.
- Retain Android fixture transfer identities across observer interruption and incomplete ledger writes.
- Validate scheduled-refresh traffic evidence with pinned operation identity and complete sample results.
- Keep scheduled-refresh fixture checks portable across Windows and Unix executable permissions.

## 2.1.13 - 2026-09-20

- Reject interactive Android installer drivers without terminal input before fixture setup.
- Preserve rendered benchmark identity and committed operation outcomes; harden installer retries and native fixture build readiness.
- Return promptly when recovered installations cannot be cancelled and preserve Android installer fixture continuation.
- Exercise Windows executable discovery in Android installer fixture tests.
- Validate fixture ADB discoveries by file identity across Windows path aliases.
- Preserve existing desktop owners on serve, recover shutdown after GUI crashes, and clean up cancelled macOS installer inputs.
- Compile macOS installer fault-injection probes during routine checks and preserve terminal-receipt cleanup coverage.
- Reject expired disposable update-fixture certificates before announcing server readiness.
- Recognize real Linux fixture authorization prompts without mistaking JVM diagnostics for credential requests.
- Preserve acknowledged Linux installer handoffs when terminal EOF races client exit.

## 2.1.12 - 2026-09-16

- Preserve uncertain installer handoffs and reject invalid Android visual geometry and Windows CRLF device identifiers.
- Guard Android visual captures against ANR overlays and normalize Windows scene arguments; record installer state baselines.
- Exit desktop frontends after teardown and check memory reservations before managed visual VM starts.
- Isolate visual stop-routing tests from platform-specific reservation locking.
- Add early regression coverage for stale Linux installation fixture metadata.
- Add public Android stream transport coverage for owner replacement, response loss and log cursors.
- Recover GUI reopening immediately after a frontend crash without replaying uncertain visibility actions.
- Keep macOS installer helpers compatible with the packaged application's minimum operating system.
- Run macOS shell fixture checks only on supported POSIX hosts and verify Windows skips them safely.
- Run packaged CLI executables directly in Android installer verification while retaining Python fixture adapters.

## 2.1.11 - 2026-09-14

- Await graphical frontend detach on normal close so immediate reopening reuses the live controller.
- Keep diagnostics export regressions on their fixture owner instead of the host workspace.
- Run frontend cleanup before process exit, keep Windows GUI unelevated, and strengthen native fixture regressions.
- Allow isolated build-only update fixtures on native hosts while preserving guest-only installation and trust gates.
- Reject missing Linux objcopy before building immutable update fixtures.
- Exercise macOS copy-failure receipt preservation through the production staging helper.
- Cover cancelled Android installer sessions in the visual scene inventory.
- Reject missing DEB and RPM packaging tools before immutable fixture builds.
- Migrate owned Windows autostart tasks to ordinary privileges and isolate Android visual captures.
- Select Linux update packages by distribution identity and make visual safety regressions portable to Windows.

## 2.1.10 - 2026-09-14

- Verify retained-operation and location exports against their authenticated controller endpoints.
- Recover delayed installer authorization safely and preserve original-user launch and autostart ownership.
- Exercise validated autostart ownership in GUI and CLI parity checks.
- Preserve pre-install runtime failures through cancellation recovery and validate Windows helper fixture output names.
- Bind the Windows native probe invocation to its checked assembly output.
- Use the packaged native Windows installer coordinator and language-independent autostart inspection.
- Guard Linux GUI lifecycle fixtures against stale windows, reused processes and crashes.
- Preserve Android custom runtime readiness, acknowledge delayed installer exit, and guard native fixture identity and graceful closure.
- Add causal Windows native fixture checks for exact stream reads and public proxy listener selection.
- Reuse guarded Linux GUI observation for empty and multiple window baselines.

## 2.1.9 - 2026-09-13

- Keep completed check failures terminal while retaining uncertain native operation inputs.
- Preserve Android CLI operation waits and benchmark diagnostics, and harden Windows native cleanup and installer input ownership.
- Run Windows installer admission regressions with the pinned compiler and valid private fixtures.
- Retain asynchronous diagnostic exports and harden installer recovery and fixture validation.
- Preserve diagnostic metadata warnings and malformed-export protocol errors.
- Recover Android installation receipts and retain uncertain native installer outcomes with focused regression coverage.
- Preserve Android stream summaries and harden installer admission, recovery, and fixture validation.
- Fix Windows NativeAOT installer compilation and reject invalid Android trust staging and skipped native evidence.
- Stream large desktop file exports through cold startup, preserve published results after acknowledgment loss, and strengthen native installer and fixture regressions.
- Document retained-operation file output in generated CLI help.

## 2.1.8 - 2026-09-09

- Retain partially copied Windows runtime inputs for cleanup retry and require an active GUI session for macOS installer fixtures.
- Close attached desktop frontends during CLI update handoff and verify Android update recovery and private exports.
- Stop idle CLI log followers when their output closes and preflight macOS fixture installations.
- Cancel desktop searches with explicit recovery results and close captured frontends on quit.
- Keep benchmark waiter-disconnect regression aligned with explicit operation cancellation.
- Make Windows observer smoke checks accept interpreter aliases only when they identify the same file.
- Harden native JVM startup and SSH/SOCKS fixture observations with quick regressions.
- Preserve the spawned SSH fixture process when receipt publication fails.
- Snapshot desktop runtime SSH keys and harden native fixture preparation and signaling.
- Preserve desktop recovery inputs and Windows log output, and fix Android VPN TCP handling.

## 2.1.7 - 2026-09-08

- Add Windows native broker packaging and cache handoff validation, with earlier Android instrumentation checks.
- Verify controller credential ownership using native account identities and keep Windows broker compiler fixtures complete.
- Keep Windows private-file ownership regressions compatible with live spool writer locks.
- Preserve large Android routing assets through native startup, meet foreground-service deadlines, and fix Windows native fixture paths.
- Bind Windows broker packages to the bundled runtime and guard Android fixture source inspection.
- Validate packaged Windows VPN helper admission and harden native update fixture recovery checks.
- Keep macOS authorization process-path checks portable across Windows test hosts.
- Recover late macOS authorization rejection and preserve portable native fixture inputs.
- Retain packaged Windows VPN helper ownership through authorization and cleanup, and validate native fixture launch inputs.
- Preserve failed Windows configuration input cleanup for retry and verify Android fixture trust before update probes.

## 2.1.6 - 2026-09-08

- Run generated-source fixture rejection without requiring Windows symlink privileges.
- Close cancelled update manifest responses before joining blocked body readers.
- Allow trusted Windows ancestor owner-rights ACLs during elevated CLI workspace startup.
- Release superseded Android configuration snapshots between DataStore observations.
- Retry busy macOS package-test detach and preserve volumes that remain mounted.
- Preserve bounded CLI failure correlation in packaged smoke diagnostics.
- Validate Arch update fixture paths early and identify verified Windows kernel processes during install admission.
- Preserve cancelled update outcomes and validate fixed installer metadata, helper staging, and native authorization fixtures.
- Build and verify fixed Windows helpers in packaged applications and keep native fixture tests portable.
- Preserve fixed Windows installer outcomes and make native helper builds and Android test-device selection deterministic.

## 2.1.5 - 2026-09-08

- Prevent recursive installer test fixtures on Python 3.12 and cover filesystem resolution differences.
- Close cancelled update responses and make native installer regression fixtures portable and resilient to observation loss.
- Add native-tested Windows launcher diagnostics and reliable Arch update fixtures.
- Keep ordinary Windows startup independent of installer trust while fencing replacement, and add native launcher, update and persistence regressions.
- Exercise Windows startup admission with real native launcher fixtures and require complete native desktop regression coverage.
- Validate both Android routing response shapes so native persistence checks cannot mistake missing fields for empty data.
- Preserve bounded packaged owner startup diagnostics when native CLI readiness fails.
- Accept current-owner Windows workspace ACLs without broadening installer or private export trust.
- Build disposable update fixtures with safe portable archive extraction and optional completed-build cleanup.
- Keep archive rejection tests active when ordinary Windows users cannot create symlinks.

## 2.1.4 - 2026-09-07

- Route Android Find Best through the shared owner with guarded selection commits, cancellation, and consent handling.
- Harden shared CLI streams, large routing persistence and platform installer recovery with native failure regressions.
- Preserve Preferences wire compatibility and verify typed CLI output contracts.
- Make package regression checks portable and resolve Android native tools from the configured SDK.
- Keep native string chunk sizes bounded for GCC and prepare native tools in integration checks.
- Keep macOS admission fixtures portable across desktop test hosts and report complete test failures.
- Preserve POSIX installer wire tests and clarify asynchronous test readiness failures.
- Fix Windows packaging verification task discovery and retain full Android test failure diagnostics.
- Fix large Android routing saves and macOS installer survival; harden native helper validation and package recovery checks.
- Make installer regression fixtures portable across Linux, macOS and Windows without weakening admission checks.

## 2.1.3 - 2026-09-06

- Extend GUI/CLI large-document transport and streaming exports, preserve Android refresh ownership, and fix packaged child startup.
- Retain uncertain installer cancellation identity for retries and keep the frontend open until final handoff.
- Preserve retained CLI operation results, bind Android location benchmarks to their owner, and verify packaged large routing transfers.
- Preserve explicit-owner transport failures and test packaged CLI automatic controller startup and cleanup.
- Fix Windows protected installer receipt replacement and atomic worker records while preserving existing readers and cancellation identity.
- Preserve installer job identity when interrupted cancellation is unconfirmed; add Linux framed-input and terminal authorization groundwork.
- Stream large Android routing requests and reuse verified immutable preference data so low-memory retries and cold-start no-op imports avoid duplicate buffers.
- Stream low-memory Android routing exports and preserve normal CLI startup while allowing bounded pending-installer inspection.
- Create private desktop workspaces under permissive umasks and fix Android installer status and delayed CLI confirmation.
- Install verified Debian updates with required dependencies without removing packages or running global repair.

## 2.1.2 - 2026-09-06

- Acknowledge CLI window actions, add Android consent-wait cancellation, and return normalized routing/import results.
- Extend Android configuration and SSH import parity, fix GUI launch lifecycle, and add protected installer-job storage.
- Add Android SSH/update status, preserve truthful SSH restart warnings, and support TrustedInstaller-owned Windows ancestors.
- Add guarded Android source switching and local configuration/diagnostics exports with private file creation.
- Add guarded Android subscription editing and routing application commands while preserving active source state.
- Reject export destinations with inherited macOS access grants or unenforced Windows permissions before writing private data.
- Add readable Android CLI results with truthful unknown metadata, operation progress and escaped terminal controls.
- Stage Android location edits without restarting active VPN and add tracked update check, download and cancellation commands.
- Add guarded Android location removal and installer handoff, bounded transfer storage, and Windows controller and test portability fixes.
- Build Windows installers from the UTF-8 GUI/CLI app image and validate installer inputs with clear missing-artifact diagnostics.

## 2.1.1 - 2026-09-06

- Add authenticated remote control sessions, JSON file exports and atomic Android configuration revision tracking.
- Keep DNS edits frontend-local, add cursor-based CLI streams and confirm Android settings scheduling outcomes.
- Add guarded Android settings and frontend-local desktop settings with authenticated presentation updates.
- Guard GUI mode and SSH key actions and correlate Android native runtime completion.
- Separate selected and active GUI locations, sanitize source display references and serialize tracked Android mutations.
- Guard subscription editor saves, keep GUI navigation local and admit Android location and refresh mutations.
- Preserve Unicode Windows launcher arguments and guard location saves plus Android routing and SSH mutations.
- Guard location selection and deletion, await Android configuration effects, and verify native CLI streams and Unicode QR paths.
- Attach the GUI to a separate owner, add Android consent-aware connection control, and guard imports and owner shutdown.
- Expose owner-bound CLI revision guards and Android status, and harden desktop update authorization and rollback.

## 2.1.0 - 2026-09-06

- Route GUI connection and benchmark actions through CLI operation tracking and support async connection commands.
- Add JSON CLI reads for session stats, redacted logs, source selection and languages.
- Add JSON configuration inspection for locations, subscriptions, routing, SSH keys and updates.
- Support tracked JSON writes for desktop configuration, imports and source selection.
- Write CLI output as UTF-8 and keep failed selection inputs out of stored status.
- Share Android application dependencies, command lifetimes and update state across frontends.
- Exercise native packaged CLI launchers with disconnected cross-platform smoke checks.
- Bind GUI benchmarks to captured configuration identities instead of numeric selectors.
- Add observable desktop control sessions, UTF-8 QR file exchange and a protected Android read provider.
- Connect Android CLI reads over protected ADB, observe live Android runtime state, and report GUI rejections and normalized settings results.

## 2.0.19 - 2026-09-06

- Preserve desktop CLI operation revisions and pending-restart metadata in retained results.
- Reject stale desktop settings revisions before persistence or autostart effects.
- Bind typed desktop settings requests to controller revisions and deduplicate retries.
- Return consistent typed controller responses for rejected and completed requests.
- Add JSON output for desktop CLI settings reads and writes.
- Support JSON operation control and consistent CLI startup errors.
- Verify controller endpoint ownership and private access rules before use.
- Add client-only response timeouts to JSON CLI commands without cancelling owner work.
- Expose static CLI capability discovery without starting a controller.
- Share the GUI and headless controller session and expose structured connection status.

## 2.0.18 - 2026-09-04

- Make Android QR visual capture converge and retry safely.

## 2.0.17 - 2026-09-04

- Stabilize Android QR scanner fullscreen visual capture.

## 2.0.16 - 2026-09-04

- Keep macOS authorization-sheet capture on real time and dismiss VNC edge tabs without closing secure UI.

## 2.0.15 - 2026-09-04

- Harden macOS secure visual capture against guest-route delays and Python Local Network privacy resets.

## 2.0.14 - 2026-09-04

- Run release metadata validation through Python so the stable publisher works with non-executable script checkouts.

## 2.0.13 - 2026-09-04

- Ignore nondeterministic macOS guest chrome in secure-dialog visual comparisons.

## 2.0.12 - 2026-09-04

- Make Windows VPN preflight and cross-platform visual capture deterministic under cold or variable platform UI state.

## 2.0.11 - 2026-09-04

- Harden visual capture synchronization, native surface cleanup, and VM readiness checks.

## 2.0.10 - 2026-09-04

- Stabilize native visual surfaces and prevent duplicate managed Windows VM starts.

## 2.0.9 - 2026-09-04

- Make visual release capture deterministic across hosted and managed VM environments.

## 2.0.8 - 2026-09-04

- Use the reliable gVisor TUN stack on Windows.

## 2.0.7 - 2026-09-04

- Retry missing macOS secure surfaces and reject upper-edge capture overlays.

## 2.0.6 - 2026-09-04

- Reset cached macOS authorization state before repeatable secure captures.

## 2.0.5 - 2026-09-04

- Stabilize managed macOS packaging and deferred private-window capture consent.

## 2.0.4 - 2026-09-04

- Keep synthetic visual regression fixtures path-portable on Windows.

## 2.0.3 - 2026-09-04

- Make visual capture regression tests independent of Git LFS materialization.

## 2.0.2 - 2026-09-04

- Harden Windows VPN readiness and cross-platform visual capture reliability.

## 2.0.1 - 2026-09-04

- Harden exhaustive VPN probes and keep direct desktop routes outside the TUN.

## 2.0.0 - 2026-09-03

- Keep exhaustive Android and Windows VPN probes routable.
- Keep Android exhaustive VPN fixture arguments intact.
- Added fail-closed SSH Routing through an SSH relay.
- Added repository agent lifecycle tooling and documentation search.
- Renamed SSH Routing settings to SSH Routing.
- Kept exact-SHA CI watcher output compact.
- Added manual location diagnostics, persistent headless serving, and release-gated cross-platform VPN integration.
- Normalized user-facing terminology guard paths across platforms.
- Centralized product contracts and added the fixed navy UI with an automated cross-platform visual release gate.
- Make visual validation agent-owned with isolated local or ephemeral hosted environments and exact-SHA review receipts.
- Made agent visual environment tests portable across native path formats.
- Unified cross-platform versioning, fixed navy UI, and agent-owned visual release validation.
- Hardened hosted visual capture bootstrap for Android, Linux, Windows, and macOS.
- Made macOS package smoke tests enforce the canonical cross-platform product version.
- Prevented hosted Windows runner consoles from obscuring native visual evidence.
- Made Windows update-installer captures retain the visible setup wizard for review.
- Routed hosted Android visual capture through the arm64 macOS emulator when Linux KVM is unavailable.
- Cleared first-run macOS screen-recording consent before native screenshot capture.
- Hardened Android emulator startup in the visual regression capture workflow.
- Finalized deterministic QR scanner chrome and four-platform visual baselines.
- Stabilize deterministic Android visual fixtures and QR export evidence.
- Prevent macOS visual capture onboarding overlays.
- Accept macOS visual screen-recording consent deterministically.
- Capture macOS native dialogs through isolated framebuffer evidence.

## 0.1.7.3 - 2026-08-30

- Established the four-part version baseline corresponding to legacy release `v0.1.143`.

# Test Matrix

## Validation Tiers

Use the smallest tier that gives meaningful coverage for the touched boundary.

For native, package, integration or visual testing, plan the
[readiness checks](project-readiness.md) before the first expensive run.
Rehearse cold paths on discovery builds and compare measured stage times with
job limits. At handoff, include the remaining procedures, dependencies and
[duration-based ETA](project-readiness.md#8-duration-based-eta-reporting).

| Tier | When To Use | Checks |
| --- | --- | --- |
| Minimum local | Documentation-only changes, one-file pure logic changes, or early iteration before a larger check | `git diff --check` plus the mapped check set from Quick Mapping |
| Expanded boundary | A patch crosses shared/platform, status/localization, runtime/config, or packaging boundaries | Run every mapped command for the touched rows and adjacent owner tests named in Common Combined Checks |
| Full fast guardrails | Before pushing broad behavior, localization, runtime, agent lifecycle, or release workflow changes | `git diff --check`, release/docs hygiene, agent tool tests, theme/visual comparator checks, localization/status checks, the Gradle command from CI Shortcut, then `python3 scripts/test_desktop_sdk_independence.py` |
| Manual or risky | Real VPN interruption, emulator/device VPN permission, tray/window-manager behavior, Windows UAC, VM packaging, reboot/autostart | Run only when the touched area requires it; get approval before interrupting VPN and report the closest automated coverage |

If a mapped check cannot run because the environment lacks an Android SDK, emulator, VM, network access, or platform host, run the closest non-risky local check and report the missing prerequisite explicitly.

For every expensive suite, record the planned cases before starting and reconcile them at the end under [TEST-006](contracts.md). If a case fails, preserve its evidence and continue the rest of the queue. If a runner stops early, use the remaining case list to schedule unattempted independent cases on the same frozen inputs. Keep any operation with an unknown outcome out of that queue. Use only supported discovery routes when acceptance is blocked. Report each result, identify any untested cases and their blockers, and group fixes from the complete pass before another full rerun.

Required CI steps continue under `!cancelled()` and multi-task Gradle invocations use `--continue`; `scripts/check_ci_failure_discovery.py` enforces both in release hygiene. To fix while a long pass continues, run that pass from an immutable snapshot copy and edit only the working tree. Each managed `run_checks` pass records its failed checks beside the pre-push receipt. After fixing, run `./agent_tools/mcp_tool.sh run-checks --level failed`, which reruns exactly the recorded failures with agent tests narrowed to their failed modules; only when it passes, run `--level prepush`. The pre-push tier refuses while a recorded failure set is unresolved. After a CI failure, collect every failed step and test from the complete run and fix them together before the same failed-first sequence.

The managed agent stage (prepush, and focused `agent_tools`) runs the SSH-close gate alone first when selected. It partitions the remaining affected modules into up to eight nonempty commands using the same measured-duration table and longest-first, least-loaded assignment as hosted Fast Checks. Hosted Fast Checks does not use the affected selection: its CI gate (`--ci-gate`) runs no agent tests, or the complete agent suite when any non-prose agent input changed (the same input predicate as the local selector; a push without a usable comparison baseline also runs the complete suite). Eight shard jobs (`CI_SHARD_COUNT`), each beside the hygiene and Gradle job, take the suite by measured duration: `agent_ci_evidence.duration_partition` assigns modules longest first to the least-loaded shard from the tracked `agent_tools/agent_ci_module_seconds.json` (refreshed from Fast Checks run 49905430999; unknown modules cost its `defaultSeconds`). `test_agent_ci_shards` keeps every hosted shard's measured share of the complete suite within 16 minutes and the last measured selection within 60% of its 50-minute phase bound. Refresh the table from a recent run's public shard events when shards drift. Each managed command is separate with the 50-minute managed bound, and a failed gate stops everything planned after it at every level. On timeout the launcher sends SIGTERM, so the agent test runner stops its worker sessions before the next command starts. Private POSIX runner commands go through `managed_agent_check`: one SIGTERM, a 10-second cleanup window, then observation to end of output with no SIGKILL, and a real return code with `managedAgent` metadata. Every other check gets SIGKILL only after a 30-second grace and reports only the original timeout, even when the drained text output does not decode. A failed agent command without parsed failed modules (timeout, truncated or unparsed output, or an import failure reported as `unittest.loader._FailedTest`) reruns once at the failed level without its removed modules and is never split recursively: the gate alone if recorded, then the current selection and surviving recorded modules are partitioned with the same weights after removing the gate. Each resulting group retains only surviving members of the recorded row. A row recorded under the same weighted plan reruns unchanged when the selection, duration table, and shard count are unchanged. Legacy rows or changed plan inputs can redistribute a row across shards. A row whose modules were all removed is skipped, a single-module row included, so a removed module cannot wedge failed-first. Regrouping two or more non-gate modules consults the current selection once per pass, so a selector refusal such as a missing comparison baseline blocks that pass with the `agent-test-selection` blocker; rows with at most one remaining non-gate module never consult it. Narrowed rows rerun their recorded failed modules.

## Quick Mapping

### Desktop GUI CLI test selection

Desktop GUI CLI test selection starts with this mapping and [Common Combined Checks](#common-combined-checks).
Use applicable CLI, state and desktop lifecycle contracts for native acceptance limits.

For Linux acceptance drivers run
`python3 -m unittest discover -s agent_tools/tests -p 'test_linux_acceptance*.py'`
and the corresponding `scripts/test_linux_acceptance_*.py` checks in release
hygiene. With the MCP environment installed, run
`.agent_venv/bin/python -m unittest agent_tools.tests.test_linux_acceptance_mcp`
to include the live SDK session check. The [native inventory](linux-acceptance.md)
also requires 64 installed procedures plus S01 and S02 on both routes.
Repeat all Linux visual verdicts in the manifest on the exact candidate.

Linux terminal changes require `TuiParityTest`, `DesktopCliParityTest`,
`DesktopGuiParityTest` and the rest of `:desktopApp:test`. Run
`python3 scripts/test_linux_tui.py`, `python3 scripts/test_linux_tui_package.py`
and `python3 scripts/test_linux_tui_rpm_update.py`.
Run `python3 -m unittest discover -s scripts -p 'test_linux_tui_*.py'`
to check the installed client procedures, input records and failure cases.
Check both the [installed terminal sweep](tools/parity-worker-recipes.md#installed-linux-terminal-acceptance)
and its original SDK boundary with
`.agent_venv/bin/python -B -m unittest agent_tools.tests.test_linux_tui_campaign agent_tools.tests.test_linux_tui_sweep agent_tools.tests.test_linux_acceptance_mcp`.
Run `python3 agent_tools/dispatch_source_closure.py` after driver changes.

The fifteen procedures in `scripts/integration/linux_tui_profiles.py`
cover 420 named outcomes on each route. T01–T03 exercise fresh packages.
T01 also covers native desktop actions, autostart, subscriptions, simultaneous
clients, traffic and interrupted SSH sessions. T04–T06 upgrade the actual
published v2.3.19 packages. T07–T15 use separate test-only pairs built
from one revision for keyboard, mixed and mouse installations. Every
installer run requires all six cancellation and dismissal results before
the protected action. Preserve each guest's original decisions, receipts
and reviewed shutdown separately from the synthetic tests.
Use `scripts/integration/linux_tui_package.py` for fresh and upgrade installs
in disposable guests. Run the installed launcher against
`scripts/linux_tui_acceptance.py --tier full --method all` with both
`--terminal pty` and `--terminal xterm`. The guest tier covers live
traffic, SSH, simultaneous clients and authorization separately.
Keep the original boot, workspace, package and controller identities in
the evidence. Follow TEST-001 for each new failure type.

### Path mapping

| Touched Area | Run |
| --- | --- |
| Native fixture manifests, staging and rollback drivers | Run the corresponding `scripts/test_native_fixture_manifest.py`, `scripts/test_native_fixture_archive.py`, `scripts/test_native_fixture_payload.py`, `scripts/test_macos_rollback_fixture.py`, `scripts/test_macos_fixture_processes.py` and `scripts/test_windows_prompt_observation.py` suites (also in release hygiene). Keep native package acceptance separate from fixture-unit results. |
| Native fixture completion receipts | `scripts/test_native_fixture_run.py` executes real POSIX children, nonzero exits and competing receipt claims in routine hygiene; Windows explicitly skips this POSIX-only runner. |
| QGA fixture observations | `scripts/test_native_fixture_qga.py` uses actual Unix sockets to cover stalled collectors, stale-response synchronization, bounded/fragmented replies, and read-only file operations. Windows skips this Unix transport suite. Keep guest-exec mutations outside this reader and never replay an installer after observation timeout. |
| Windows native output receipts | `scripts/test_windows_native_fixture.py` runs real PowerShell children and checks empty/nonempty output plus direct exit codes; Windows behavioral cases explicitly skip where PowerShell is unavailable. |
| Android nondebuggable x86 fixture | `scripts/test_android_native_fixture_build_type.py` guards release inheritance, ABI replacement and production hook sources in release hygiene. Also build `:app:assembleNativeFixture` and independently inspect APK ABI, debuggable flag, signer and version before native use. |
| Android GUI and ADB acceptance | Run `python3 -m unittest scripts.test_android_parity scripts.test_android_parity_environment scripts.test_android_parity_product scripts.test_android_parity_runtime scripts.test_android_parity_installer` in release hygiene, affected tool tests, Android unit and [assigned instrumentation](android-acceptance.md#frozen-execution). Reproduce any affected native case on both APIs. For final evidence require both complete routes, installed APK and traffic verification, and [visual review](visual-regression.md). |
| Scheduled-refresh native traffic observer | `python3 scripts/test_desktop_scheduled_refresh_fixture.py` (also included in release hygiene); retain the installed-package scheduled refresh with overlapping traffic evidence. A terminal refresh failure is recorded separately from traffic continuity. |
| `shared/model/` | `./gradlew :shared:model:desktopTest` |
| Shared control DTOs, protocol codec, registry or command grammar | `./gradlew :shared:model:desktopTest :shared:core:desktopTest`; add affected desktop/Android adapter tests when wiring dispatch |
| GUI/CLI controller lifecycle, authentication or launchers | Shared control and affected platform tests, then public-CLI tests from each affected native package in disposable environments; see `cli.md` |
| GUI lease restoration observation | `test_readiness_gui_lease` and `test_readiness_lease_reconciliation` through the affected agent suite. Exercise the real restoration owner closing between receipt and process observations, authentic before/fix, and original-only HOLD when its terminal receipt is unavailable. |
| Desktop location list/status identity join | `./gradlew :desktopApp:test` includes `DesktopControlLocationInspectionJoinTest`: actual producer selection/active distinction, same-owner revision join, privacy and read-only behavior. Reboot consumers must compare names across owners and still need native pre/post evidence. |
| Shared typed status helpers or status models | `./scripts/status_catalog_tool.py check` and `./gradlew :shared:model:desktopTest :shared:ui:desktopTest` |
| Status domain facade call-site migration | `./scripts/status_catalog_tool.py check` and `./gradlew :shared:model:desktopTest :shared:core:desktopTest :shared:ui:desktopTest :desktopApp:test :app:testDebugUnitTest` |
| Structured status renderer, dynamic status parser, or benchmark status rendering | `./scripts/status_catalog_tool.py check` and `./gradlew :shared:ui:desktopTest` |
| Shared settings/location mutation status helpers | `./gradlew :shared:model:desktopTest :shared:core:desktopTest :shared:ui:desktopTest` |
| `shared/core/` parsing, refresh, selection, shared config builders, config-independent logic | `./gradlew :shared:core:desktopTest` |
| `shared/ui/` Kotlin or localization catalogs | `./scripts/check_localization.py` and `./gradlew :shared:ui:desktopTest` |
| Shared/platform UI theme | `python3 scripts/check_ui_theme.py`, `python3 scripts/test_check_ui_theme.py`, `python3 scripts/test_visual_regression.py`, `./gradlew :shared:ui:desktopTest` (`VpnControlThemeColorSchemeTest` compares every color role with Material's defaults), and affected platform compile/test; a menu or dialog change also runs `VisualCaptureTest` in `./gradlew :desktopApp:test` |
| Visual manifest, comparator, capture, review, VM bootstrap, or baselines | `python3 scripts/check_ui_theme.py`, `python3 scripts/test_visual_regression.py`, `python3 scripts/test_visual_platform.py`, `python3 scripts/test_visual_target.py`, `python3 scripts/test_visual_review.py`, agent tool tests (including `test_windows_remote_visual_capture`), docs/release hygiene; Windows region capture also runs `./gradlew :desktopApp:test` (`NativeRegionCaptureTest`); run matching agent capture/verify when the platform is in scope |
| Android UI-only code | `./gradlew :app:compileDebugKotlin` |
| Android profile/import action orchestration | `./gradlew :app:testDebugUnitTest :app:compileDebugKotlin` |
| Android connection command/lifecycle orchestration | `./gradlew :app:testDebugUnitTest :app:compileDebugKotlin` |
| Android Find Best command orchestration | `./gradlew :shared:core:desktopTest :app:testDebugUnitTest :app:compileDebugKotlin` |
| Android installed-app loading/effect orchestration | `./gradlew :app:testDebugUnitTest :app:compileDebugKotlin` |
| Android location mutation, selection, import/export, or location benchmark orchestration | `./gradlew :app:testDebugUnitTest :app:compileDebugKotlin` |
| Android routing draft/import/save orchestration | `./gradlew :shared:core:desktopTest :app:testDebugUnitTest :app:compileDebugKotlin` |
| Android manual subscription refresh orchestration | `./gradlew :app:testDebugUnitTest :app:compileDebugKotlin` |
| Android background subscription refresh status mapping | `./gradlew :shared:core:desktopTest :shared:ui:desktopTest :app:testDebugUnitTest :app:compileDebugKotlin` |
| Android settings or diagnostics orchestration | `./gradlew :shared:core:desktopTest :app:testDebugUnitTest :app:compileDebugKotlin` |
| Android application JNI/string storage | `./gradlew :app:testDebugUnitTest` builds the real host JNI library and runs constrained-heap/allocator regressions; install pinned SDK tools from `native-runtime-artifacts.md`, then verify API29/API35 packaged behavior |
| Android VPN/config/runtime code | `./gradlew :app:compileDebugKotlin` and `./gradlew :app:testDebugUnitTest`; add relevant `app/src/androidTest` tests when practical |
| Android instrumentation tests or runner/signature wiring | `./gradlew :app:verifyDebugAndroidTestSignatures` compiles tests and checks actual JUnit bytecode before packaging or connected execution. `python3 scripts/test_android_instrumentation_signatures.py` exercises compiler dependencies and invalid/valid signatures without an emulator. Both run in Fast Checks and pre-push; keep the exact native scenario. |
| Disposable full-VPN integration harness | `python3 scripts/test_vpn_integration_fixture.py`, `./gradlew :desktopApp:test :app:compileDebugAndroidTestKotlin`, then dispatch `VPN Integration` with `profile=all` only on hosted disposable runners |
| S5 lease, original-target fence, SSH deadline, retry, MCP follow, and durable recovery fixtures | `python3 -m unittest agent_tools.tests.test_lease_caller_deadline agent_tools.tests.test_readiness_guest_windows_router agent_tools.tests.test_ssh_absolute_deadline agent_tools.tests.test_ssh_dispatch_retry agent_tools.tests.test_ssh_program_mcp_client agent_tools.tests.test_ssh_program_durable`. Run the SOCKS event-gated half-close and adjacent controls through the existing fixture script. The managed agent checks and Fast Checks cover the Python modules. [Causal evidence](parity-failure-regressions.md#s5-managed-pre-push-fixture-failures-2026-12-03). |
| S5 managed saved-batch and ADB continuity fixtures | `python3 -m unittest agent_tools.tests.test_managed_agent_check agent_tools.tests.test_readiness_adb_jobs`. Check absolute saved-batch slots under the existing command budget, and the original ADB owner through the socket outage and connection generation change. These are managed local and Fast Checks coverage. [Causal evidence](parity-failure-regressions.md#s5-managed-pre-push-fixture-failures-2026-12-03). |
| Root/module Gradle configuration and Android SDK lookup | `python3 scripts/test_desktop_sdk_independence.py` configures the real desktop task graph with an unavailable SDK; also run affected Android compilation/tests. Included after build setup in Fast Checks and pre-push. |
| QMP fixture input admission | `python3 scripts/test_capture_visual_windows_qemu.py` verifies capability negotiation before keys, interleaved events, and error propagation using a bounded fake server; release hygiene runs it. Native account authentication remains separate. |
| Private QEMU fixture assets | `python3 scripts/test_native_fixture_qemu_assets.py` verifies that missing VGA ROMs, changed bytes and escaping symlinks are rejected before VM startup; release hygiene runs it. Native device realization and memory restore remain separate checks. |
| Android SDK/AVD admission | `python3 scripts/test_android_avd_sdk_preflight.py` checks wrong-root symlink rejection for creation, launch-only admission without avdmanager, real wrapper root selection, private AVD environment and exact image metadata. Release hygiene runs it; the executable shell-wrapper scenario explicitly skips on Windows. |
| GitHub workflow parser | `python3 scripts/check_workflow_syntax.py` runs checksum-pinned actionlint over all workflows; `python3 scripts/test_check_workflow_syntax.py` reproduces invalid runner-context placement with the real parser and verifies executable-cache integrity. Both run in release hygiene without an optional installed-tool skip. |
| Pinned JDK before Gradle in hosted jobs | `python3 -m unittest agent_tools.tests.test_workflow_jdk_order` requires every workflow job to set up its pinned Temurin 17 before any step that can start Gradle: a wrapper call, an action that runs the wrapper, release hygiene with its configuration-cache probe, or another shell, PowerShell or Python program that runs one. It reproduces the 450b8764 runner-image JDK drift on the preserved workflows. Release hygiene runs it. |
| CI/build environment pins | `python3 -m unittest agent_tools.tests.test_ci_environment_pins` checks exact runner images (only the advisory weekly canary uses `-latest`), full-SHA action pins with version comments, digest-pinned Linux containers or a reasoned host exception list, `jvmToolchain(17)` in every Gradle module, the wrapper checksum, Gradle dependency verification metadata including every desktop native platform, hashed Python requirements and Dependabot. Release hygiene runs it. Container suitability and cross-OS dependency coverage are proven only by hosted CI. |
| Windows fixture base image hash | `python3 -m unittest agent_tools.tests.test_windows_vm_base_image_pin` (offline) proves a new clone is refused without, or with a different, operator-recorded base image `manifestSha256` before the deployment runs, and that no production code outside `windows_vm_base_image_pin.create_clone`/`start_clone` creates one (`windows_vm_deploy.py` stays source-pinned and untouched); refresh is the explicit `python3 -m agent_tools.windows_vm_base_image_pin refresh --manifest-sha256 <hash>`. The hash lives in ignored `.runtime/windows-vm-base-image-pin.json`; existing instances and images are untouched. A legacy checkout with no pin refuses new clones until refreshed. |
| Windows batch-logon fixture admission | `python scripts/test_windows_task_admission.py` executes the PowerShell helper with injected denied/successful native outcomes and token cleanup. Mandatory in Windows Desktop Package; requires PowerShell and fails if absent. Real account admission and MSI execution remain separate disposable-guest gates. |
| Windows same-source MSI fixtures | `python3 scripts/test_windows_update_fixture_workflow.py` checks the manual dev-only fixture workflow, canonical target version, pinned build setup, the failing-MSI derivation step and restricted artifact/provenance upload; `python3 scripts/test_windows_native_failure_msi.py` checks that derivation's declared change set against the product's real execute sequence through a database-API peer. Release hygiene runs both. Hosted pair creation, the msi.dll derivation itself and native installation remain separate gates. |
| Windows protected installer role authority | After desktop Gradle tests resolve the project toolchain, run `python3 scripts/test_windows_protected_install_role_authority.py` on a POSIX host with JDK 17 and approved PowerShell 7 on PATH. The exact S4 caller must reproduce the ordinary-token owner error. The current caller must pass seven tests including the ordinary and filtered token refusals, the protected fixture admissions and the real timeout. Fast Checks and managed pre-push run this command immediately after Gradle. The script requires the resolved dependencies and installs none. Windows SYSTEM proof separately exercises the strict ACLs. |
| Windows tray notification oracle | After desktop Gradle tests and the protected install role check, run `python3 scripts/test_windows_tray_notification_oracle.py` with JDK 17 and the resolved project Kotlin dependencies. The exact S4 Kotlin oracle must reproduce the three captured Default-desktop omissions and pass the two private-desktop controls. The revised oracle must pass all five captured cases. Fast Checks and managed pre-push require this command. The full native desktop suite still verifies the Windows API behavior on Windows. |
| Hosted Windows TUN launcher | `python3 -m unittest agent_tools.tests.test_windows_integration_sdk` checks SDK provisioning and executes the installed probe lifecycle with PowerShell on POSIX. Rerun the all profile on hosted runners for actual Windows broker and traffic evidence. |
| Disposable Windows VPN broker construction | Run `python3 scripts/test_desktop_vpn_integration_broker.py` after desktop Gradle tests resolve the project Kotlin toolchain. It compiles the entire authentic before/current probe with inert peers: the original caller must fail the eligible broker constructor oracle, and the fix must preserve eligible/ineligible admission, opt-in refusal and malformed-input refusal without network or native actions. Fast Checks and managed pre-push require this check; the original hosted Windows TUN scenario still needs a native pass. |
| Windows installer Gradle graph | `python3 scripts/test_windows_packaging_graph.py` verifies task discovery, prepared-image dependencies, native-helper producer failure, bundled-runtime input invalidation and verified staging before EXE/MSI in a minimal real Gradle fixture. Included after build setup in Fast Checks and pre-push. |
| New Windows capture resources or parity evidence attributes | `python3 -m unittest agent_tools.tests.test_windows_parity_checkout_bytes`; real Git checkout must preserve exact resource/evidence bytes under both autocrlf settings, and the preserved prior attributes must fail the same oracle. |
| Captured broker caller one-use and own-FD acknowledgement | `python3 -m unittest agent_tools.tests.test_operator_broker_one_use` runs the same nine refusal and close-success oracles against authenticated preserved source. Actual POSIX coordinator conditions cover 13 full test cases. Actual CPython descriptor/profile conditions cover five cases. Six portable metadata and integrity cases and the causal wrapper are also discovered. The checkout-byte family tests real Git autocrlf protection for all seven capture inputs. The original native broker scenarios remain mandatory. |
| Windows staged-wake cancellation and retained recovery proof | `python3 -m unittest agent_tools.tests.test_windows_original_fence_kernel agent_tools.tests.test_windows_original_fence_capture agent_tools.tests.test_windows_original_fence_observer agent_tools.tests.test_ordinary_wake_journal_scope`; genuine loader races, bounded immutable callback bytes, source-owned SDK snapshots and actual journal transitions remain distinct from the original DIRECT receipt and published-source settlement. No observation test grants input, power or cancellation authority. |
| Captured updater caller recovery and original ownership | `python3 -m unittest agent_tools.tests.test_windows_native_caller_ownership`; seven authentic before/fixed consumer pairs cover original observation, context, duplicate, source, publication and guarded-return ownership. The ordinary changed-input RED gate and GREEN controls run in affected checks and CI. Native installation, second-administrator approval and worker identity remain separate gates. |
| Windows visual capture bounds and resource custody | `python3 -m unittest agent_tools.tests.test_windows_uac_visual_bounds agent_tools.tests.test_windows_uac_visual_resource_custody agent_tools.tests.test_windows_uac_visual_powershell`; Windows Desktop Package must run all fourteen compiled-controller/Windows PowerShell 5.1 controls without skips, including the suspended compiler image check against exact S4 and the fix, and the inert SYSTEM temp-policy guard and restoration. Actual owned-VM Session-0 bounds, four collector receipts, two equal crops and verified close remain separate native gates. |
| Windows native visual Gradle configuration | `python3 scripts/test_windows_native_visual_gradle_configuration.py`; the authentic beforeimage must fail the real graph with the observed configuration error, and current inputs must pass. Fast Checks and managed pre-push include it. Windows package and capture jobs also run `:desktopApp:nativeVisualCapture --dry-run`; this does not execute native scenes. |
| Physical DIRECT Windows caller initialization | `python3 -m unittest agent_tools.tests.test_parked_observer_initialization`; exercise the actual failed/fixed adapter order without a guard constructor or native dispatch. Keep bootstrap and source-lifetime guards enabled. |
| Required Fast Checks actions or managed pre-push commands | `python3 -m unittest agent_tools.tests.test_fast_workflow_interpreter_order agent_tools.tests.test_mcp_prepush_ssh_close_gate`; preserve every required command/task, cancellation condition, bound, order and complete receipt. New checks require explicit semantic enrollment, not a numeric count change. |
| Windows review-route refusal diagnostics | `python3 -m unittest agent_tools.tests.test_windows_uac_review_route_diagnostics agent_tools.tests.test_windows_uac_decision`; actual preserved producer and consumer fail the same positive diagnostic oracle. Closed route/frame validation and unchanged decision/status sources preserve refusal and privacy. Native phase and actual second-administrator approval remain separate. |
| SSH bootstrap command composition | `python3 -m unittest agent_tools.tests.test_ssh_bootstrap_command_composition`; the actual current public consumer and preserved command projections run the same positive oracle, including an always-run bounded original RED child. Strict control-character refusal, exact inner bytes and configured two-hop quoting stay enforced. Synthetic codec proof grants no live route admission or original host-read acceptance. |
| Windows exact-current epoch admission | `python3 -m unittest agent_tools.tests.test_windows_current_epoch_guard`; authenticates the preserved six-field refusal, actual fresh integer FILETIME binding and privacy-safe evidence before compiling the guard. No tolerance, old-epoch equivalence or clock-adjustment cause is inferred. Native account/session admission remains required. |
| Windows terminal audit runtime and query custody | `python3 -m unittest agent_tools.tests.test_windows_tun_terminal_audit agent_tools.tests.test_windows_tun_terminal_audit_windows agent_tools.tests.test_windows_tun_terminal_audit_hosted_qualification`; routine GREEN uses actual observer/template bytes. Historical qualification is data only, with rollback/corrupt-data controls and real child progress/error causals. Native Windows component proof does not establish SYSTEM stage security, product admission or resources-grant/stage-squat acceptance. |
| Windows Defender core-parent runtime | `python3 -m unittest agent_tools.tests.test_windows_defender_core_parent agent_tools.tests.test_windows_defender_service_roles`; the existing native class compiles actual loaded runtime roles for GREEN, with complete beforeimage RED and 42 mismatch controls. Saved proposed data cannot rescue a production reversion. Service/signature/owner/ancestor positives remain synthetic until the separate full native idle rerun; portable checks and Windows skips are not native acceptance. |
| Source-owned automatic plan snapshots | `python3 -m unittest agent_tools.tests.test_source_saved_plan_lifecycle` executes the finite 26-source stock build/adapter fixture, both original 24-FD-leak RED frontiers and current lifetime/ownership controls. Disposal is restricted to explicitly registered config/key snapshots; no native, original host-read or retirement authority follows. |
| Reboot selection, per-user task and persisted OFF | `python3 -m unittest agent_tools.tests.test_windows_autostart_per_user_trigger agent_tools.tests.test_windows_reboot_actions agent_tools.tests.test_windows_explicit_off_configuration agent_tools.tests.test_windows_persisted_off_intent agent_tools.tests.test_windows_workspace_close_once`; actual consumer beforeimages cover per-user triggers, selection/mode, primary/recovery interpretation, effective flags and one-attempt close. Declared IO peers and private Kotlin loader checks do not replace the ordered native pre/post pairs. |
| Protected installer storage admission | `python3 -m unittest agent_tools.tests.test_windows_update_faults agent_tools.tests.test_windows_protected_storage_admission` plus ordinary `:desktopApp:test` (`DesktopWindowsControlOnlyStartupTest`). Before/while/after interactive-status probes, structured driver proof and no-effects/cleanup gates distinguish verified admission rejection from generic unavailability. A new complete native row remains mandatory. |
| Windows original reboot observation continuation | `python3 -m unittest agent_tools.tests.test_windows_reboot_observation_continuation`; captured initial/status callers use the real readiness journal and owned Unix provider to prove same-original READY with one power effect and refusal of an unadvanced boot. This does not reproduce the unrecorded physical timeout cause. |
| Windows file-dialog and tray capture identity | `./gradlew :desktopApp:test --tests '*WindowsFileDialogCapturePolicyTest' --tests '*NativeRegionCaptureTest' --tests '*WindowsTrayAccessibilityOwnershipTest' --tests '*WindowsTrayUiaPointPolicyTest' --tests '*WindowsTrayHelperProgressTest' --tests '*WindowsTrayBindingDiagnosticsTest' --tests '*WindowsTrayExactButtonAnchorTest' --tests '*WindowsTrayUiaAnchorProjectionTest' --tests '*WindowsTrayFixtureBatchTest' --tests '*WindowsTrayFixtureContinuationHoldTest' --tests '*WindowsTrayProductionMenuUpdateTest' --tests '*WindowsTrayProducerLifecycleReplayTest'`; portable identity/ownership/phase checks do not establish Windows API acceptance. Preserve old/fixed API lineage and run the original native tray producer with explicit capture environment; an env-gated early return or skip is not a pass. Full hosted capture and individual visual review remain required. |
| Windows original collection custody and bound bundle location | `python3 -m unittest agent_tools.tests.test_windows_deny_collection_custody agent_tools.tests.test_windows_bundle_location`; use affected selection for executor, SSH, Windows and registry consumers. Raw custody never grants DENY acceptance, and read-only location admission never submits a native case. |
| Desktop service, tray, runtime, lifecycle, autostart, Windows elevation | `./gradlew :desktopApp:test` |
| Desktop service construction, dependency graph, or testing factory | `./gradlew :desktopApp:test` |
| Desktop workspace restore/sync/persist mapping | `./gradlew :desktopApp:test` |
| Desktop runtime status detail assembly | `./gradlew :desktopApp:test` |
| Desktop diagnostics/export status mapping | `./gradlew :desktopApp:test` |
| Desktop settings/dialog/autostart orchestration | `./gradlew :desktopApp:test` |
| Android or desktop self-update flow | `./gradlew :shared:core:desktopTest :shared:ui:desktopTest :desktopApp:test :app:testDebugUnitTest :app:compileDebugKotlin` |
| Arch update bundle | `./scripts/package_arch_desktop_update.sh` and `./scripts/test_arch_desktop_update.sh <bundle>` |
| Desktop connection command/resume/shutdown orchestration | `./gradlew :desktopApp:test` |
| Desktop active-connection naming, selected-location toggle, or subscription-source validation helpers | `./gradlew :desktopApp:test` |
| Desktop subscription refresh orchestration | `./gradlew :desktopApp:test` |
| Desktop per-location benchmark orchestration | `./gradlew :desktopApp:test` |
| Desktop package metadata or bundled runtime extraction | Relevant package script and package smoke tests |
| Linux packaging | `./scripts/package_linux_desktop.sh` |
| Windows packaging | `./scripts/package_windows_desktop_vm.sh` when a VM is available, or `.\scripts\package_windows_desktop.ps1` on Windows |
| macOS packaging | `./scripts/package_macos_desktop.sh` on macOS |
| Documentation only | `git diff --check` and `./scripts/check_docs_hygiene.sh` |
| `agent_tools/`, `.codex/config.toml`, `.mcp.json`, `.claude/settings.json`, or `.github/required-workflows.json` | `python3 agent_tools/affected_agent_tests.py --run`, `./scripts/check_docs_hygiene.sh`, `./scripts/check_release_hygiene.sh`, and `git diff --check`; the complete managed pre-push tier selects affected agent consumers when lifecycle or CI behavior changes |
| Retained Windows status-caller credential fixture | `python3 -m unittest agent_tools.tests.test_windows_status_caller_credential` includes real child-process umask-022 whole-beforeimage RED/current GREEN and unchanged production rejection of an actual 0777 journal group. These owned POSIX fixtures make no Windows/SSH acceptance claim; hosted Linux must rerun the original failed module. |
| Inert gateway terminal marker publication | `python3 -m unittest agent_tools.tests.test_ssh_gateway_fixture_release_gate agent_tools.tests.test_ssh_gateway_terminal_publication`; run the causal regression on Python 3.12 and the primary interpreter. Its whole-before source must reproduce the original empty JSON read under an explicit writer/reader gate; the fix must publish complete JSON atomically and close every owned helper. The beforeimage provenance links the original prepush failure and both interpreter proofs. Non-POSIX discovery must skip before importing the POSIX fixture. Ordinary affected selection and managed prepush include these tests. |
| Release workflow/package guardrails | `./scripts/check_release_hygiene.sh`, `./scripts/check_docs_hygiene.sh`, agent tool tests, visual comparator tests, and `git diff --check` |
| CI job structure, `dev` exact-SHA reuse of `ci/*` results, publisher run and artifact selection, package-script hygiene flags, Gradle cache warm workflow (stable `main` interface), release restore policy and build cache | `python3 scripts/test_windows_desktop_ci_split.py`, `python3 scripts/test_package_release_hygiene.py`, `python3 scripts/test_gradle_ci_cache.py`, `python3 scripts/test_ci_run_reuse.py` (all in release hygiene) and `python3 -m unittest agent_tools.tests.test_agent_ci_shards agent_tools.tests.test_fast_agent_shards`; only hosted runs confirm the new wall-clock times |

The `VPN Integration` workflow has two profiles and no `dev` push trigger. `core` runs fast deterministic contracts and is an advisory dispatch; `all` additionally runs full traffic on an Android emulator, Windows, Arch Linux, Ubuntu, and Linux Mint, including Linux update install/relaunch. Release readiness accepts only explicit exhaustive VPN success plus a complete exact-SHA agent visual receipt and matching commit status. Never run the full desktop probe on a machine carrying an active VPN connection; its environment opt-in is reserved for disposable runners. Visual capture uses only isolated agent-owned environments or eligible GitHub-hosted ephemeral fallbacks with synthetic fixtures.

`TEST-001` in `contracts.md` applies to every distinct failure type found in VM, emulator, native/package, manual, visual, and integration testing. Preserve original failure evidence and relevant unfixed source/file beforeimages before editing. Workers may first implement and test reversible quick fixes within explicit file and environment ownership without coordinator micro-approval; scope, runtime-interruption authorization, unknown-outcome non-replay, and source/artifact provenance gates remain binding. Once the flow works, report the finite encountered failure types, known or unresolved causes, and proposed regression coverage. Then implement each required causal reproducer, run the same test on an isolated owned copy of preserved unfixed source for actual RED and on the fix for GREEN, and wire it into the relevant routine suite above before integration, push, or completion; proposed coverage alone does not satisfy TEST-001. The agent test runner passes the selection's changed paths to its workers, so a RED half gated by `red_gate.red_required` runs only when its test, beforeimage or import/footprint closure changed, or when no changed set is given (any `--audit`, a hosted run whose comparison baseline could not be established, plain unittest). Hosted Fast Checks passes the changed set of its push comparison (a new `ci/*` branch compares with the `dev` it fast-forwards); every RED decision is recorded in the worker's `red-proofs.jsonl` (and beside CI footprints) with the digests it relied on. GREEN halves always run. Preserve and rerun the original native scenario against the fixed artifact without reverting shared or live native state for RED. Kotlin regressions belong in the ordinary shared/desktop/Android unit-test tasks; constrained-heap regressions must run without a device or privileged runtime. New standalone script regressions must be wired into routine hygiene/pre-push and applicable CI, not left as optional commands. Record failing/passing evidence and the suite mapping alongside the native finding. Keep native verification for OS behavior that a host regression cannot faithfully reproduce; a skipped native test is not early regression coverage. Reproducible infrastructure failures require fixture, script, or workflow-contract regressions too.

## Common Combined Checks

Automatic tool readiness changes additionally run the action-policy exposure audit
(`python3 agent_tools/tool_action_policy.py`) and fixture storage admission tests
(`python3 scripts/test_native_fixture_storage.py`) and VM host ledger enrollment
(`python3 scripts/test_fixture_storage_host.py`, real `/proc` coverage on Linux) through release hygiene. The
affected agent selection includes readiness, provider/registry, durable job,
keep-awake, generated-program and typed-next-action tests. The guest admission
fixture regressions (`test_guest_concurrent_preflight`) exercise both complete
unfixed test generations and the fixed schedule, including partial-inventory
and temporary-hardlink refusals, in routine agent checks. The executable Python
platform-contract probes also retain the Windows storage-host failure and exact
portable/unsupported test split in release hygiene. These local gates do
not replace each provider's DIRECT, fresh MCP and CLI acceptance tracked in
[the recovery ledger](tool-recovery-ledger.md). At the user's direction,
expiry tests use accelerated intervals; real tool calls retain five-hour SSH
persistence. A five-hour test dwell is not a completion gate.

Localization patch:

```bash
./scripts/check_localization.py
./gradlew :shared:ui:desktopTest
./gradlew :app:compileDebugKotlin
```

Shared core behavior patch:

```bash
./gradlew :shared:core:desktopTest
./gradlew :app:compileDebugKotlin
```

Subscription refresh behavior patch:

```bash
./gradlew :shared:core:desktopTest
./gradlew :desktopApp:test
./gradlew :app:testDebugUnitTest
```

Subscription source add/delete/rename/activation patch:

```bash
./gradlew :shared:core:desktopTest
./gradlew :desktopApp:test
./gradlew :shared:ui:desktopTest
```

Selection/remap behavior patch:

```bash
./gradlew :shared:core:desktopTest
./gradlew :desktopApp:test
./gradlew :app:testDebugUnitTest
```

Desktop runtime patch:

```bash
./gradlew :desktopApp:test
```

Desktop service extraction patch:

```bash
./gradlew :desktopApp:test
```

Structured status/localization patch:

```bash
./scripts/status_catalog_tool.py check
./scripts/check_localization.py
./gradlew :shared:model:desktopTest :shared:core:desktopTest :shared:ui:desktopTest
```

Android VPN/config patch:

```bash
./gradlew :app:compileDebugKotlin
./gradlew :app:testDebugUnitTest
```

If the Android patch changes actual generated `sing-box` config shape, also run or update:

```bash
python3 scripts/run_android_instrumented_tests.py --serial emulator-5592 \
  --class com.kardinal.vpncontrol.data.SingBoxConfigFactoryInstrumentedTest
```

If the patch changes shared outbound/TLS/transport generation, also update or inspect:

```text
shared/core/src/commonTest/kotlin/com/kardinal/vpncontrol/data/SingBoxOutboundBuilderTest.kt
app/src/test/java/com/kardinal/vpncontrol/data/SingBoxConfigFactoryParityTest.kt
desktopApp/src/test/kotlin/com/kardinal/vpncontrol/desktop/DesktopProxyConfigFactoryTest.kt
desktopApp/src/test/kotlin/com/kardinal/vpncontrol/desktop/DesktopProxyConfigParityTest.kt
app/src/androidTest/java/com/kardinal/vpncontrol/data/SingBoxConfigFactoryInstrumentedTest.kt
```

If the patch changes shared DNS, route rules, domain bypass, direct CIDRs, or rule-set generation, also update or inspect:

```text
shared/core/src/commonTest/kotlin/com/kardinal/vpncontrol/data/SingBoxRouteDnsBuilderTest.kt
app/src/test/java/com/kardinal/vpncontrol/data/SingBoxConfigFactoryParityTest.kt
desktopApp/src/test/kotlin/com/kardinal/vpncontrol/desktop/DesktopProxyConfigFactoryTest.kt
desktopApp/src/test/kotlin/com/kardinal/vpncontrol/desktop/DesktopProxyConfigParityTest.kt
app/src/androidTest/java/com/kardinal/vpncontrol/data/SingBoxConfigFactoryInstrumentedTest.kt
```

Import/export UI patch:

```bash
python3 scripts/run_android_instrumented_tests.py --serial emulator-5592 \
  --class com.kardinal.vpncontrol.ui.ImportExportActionsInstrumentedTest
python3 scripts/run_android_instrumented_tests.py --serial emulator-5592 \
  --class com.kardinal.vpncontrol.ui.ImportExportErrorInstrumentedTest
python3 scripts/run_android_instrumented_tests.py --serial emulator-5592 \
  --class com.kardinal.vpncontrol.ui.ImportExportMenuVisibilityInstrumentedTest
```

Protocol parser patch:

```bash
python3 scripts/run_android_instrumented_tests.py --serial emulator-5592 \
  --class com.kardinal.vpncontrol.data.ProxyParserInstrumentedTest
./gradlew :shared:core:desktopTest
```

## Focused Check References

Use the touched-path row above first, then the relevant focused note. The notes
retain complete causal records, routine-suite enrollment, platform skips, command
arguments and native acceptance limitations. Recorded passing counts do not
establish current acceptance. [AGENTS.md](../AGENTS.md) governs workflow and
[contracts.md](contracts.md) remains the product-invariant authority.

| Boundary | Focused reference |
| --- | --- |
| Agent runner, affected selector, SSH/DIRECT custody, Android observers, engineering context, GUI/native orchestration | [Agent custody regressions](testing/agent-custody-regressions.md) |
| Desktop/Android owner behavior, frontend and visual capture, platform admission, update/runtime package regressions | [Product and package regressions](testing/product-package-regressions.md) |
| Complete fast CI command set | [CI Shortcut](testing/ci-shortcut.md#ci-shortcut) |
| Android instrumentation, manual/risky checks, installed-package and platform prerequisites | [Native acceptance gates](testing/native-acceptance.md) |
| Native fixture preparation, cancellation, portable/OS-only coverage and MCP workflow regressions | [Native regressions](testing/native-regressions.md) |
| Source custody and historical text | [Migration manifest](testing/migration-manifest.md), [historical source snapshot](archive/parity/2026-10-14/test-matrix-original.md) |

## Previous Section Routes

These fragment redirects retain the original section identities; follow the
linked focused note for the complete requirements and source-bound results.

<a id="runner-self-input-ssh-fixture-custody-and-android-owner-admission"></a>[Runner self-input, SSH fixture custody and Android owner admission](testing/agent-custody-regressions.md#runner-self-input-ssh-fixture-custody-and-android-owner-admission)

<a id="original-actor-identity-and-isolated-package-markers"></a>[Original actor identity and isolated package markers](testing/agent-custody-regressions.md#original-actor-identity-and-isolated-package-markers)

<a id="retained-android-os-and-result-observations"></a>[Retained Android OS and result observations](testing/agent-custody-regressions.md#retained-android-os-and-result-observations)

<a id="refresh-status-and-deterministic-complete-visual-capture"></a>[Refresh-status and deterministic complete visual capture](testing/product-package-regressions.md#refresh-status-and-deterministic-complete-visual-capture)

<a id="launcher-collector-test-fixture-isolation"></a>[Launcher collector test fixture isolation](testing/agent-custody-regressions.md#launcher-collector-test-fixture-isolation)

<a id="frozen-engineering-source-and-first-observation-collection"></a>[Frozen engineering source and first-observation collection](testing/agent-custody-regressions.md#frozen-engineering-source-and-first-observation-collection)

<a id="agent-test-selection-and-measured-execution"></a>[Agent test selection and measured execution](testing/agent-custody-regressions.md#agent-test-selection-and-measured-execution)

<a id="ci-shortcut"></a>[CI Shortcut](testing/ci-shortcut.md#ci-shortcut)

<a id="early-prepush-ssh-dependency-gate"></a>[Early prepush SSH dependency gate](testing/agent-custody-regressions.md#early-prepush-ssh-dependency-gate)

<a id="selected-arch-descendant-routing"></a>[Selected Arch descendant routing](testing/agent-custody-regressions.md#selected-arch-descendant-routing)

<a id="linux-gui-lifecycle-source-custody-and-cleanup"></a>[Linux GUI lifecycle source custody and cleanup](testing/agent-custody-regressions.md#linux-gui-lifecycle-source-custody-and-cleanup)

<a id="mcp-responsiveness-and-linux-download-recovery"></a>[MCP responsiveness and Linux download recovery](testing/agent-custody-regressions.md#mcp-responsiveness-and-linux-download-recovery)

<a id="mac-artifact-selection-and-linux-fixture-admission"></a>[Mac artifact selection and Linux fixture admission](testing/agent-custody-regressions.md#mac-artifact-selection-and-linux-fixture-admission)

<a id="windows-compressed-task-and-inert-preflight"></a>[Windows compressed task and inert preflight](testing/agent-custody-regressions.md#windows-compressed-task-and-inert-preflight)

<a id="android-owner-drafts-and-collector-deadline"></a>[Android owner drafts and collector deadline](testing/agent-custody-regressions.md#android-owner-drafts-and-collector-deadline)

<a id="local-openssh-option-parser-controls"></a>[Local OpenSSH option parser controls](testing/agent-custody-regressions.md#local-openssh-option-parser-controls)

<a id="held-source-mode-handoff-controls"></a>[Held-source mode handoff controls](testing/agent-custody-regressions.md#held-source-mode-handoff-controls)

<a id="local-fixture-isolation-under-full-discovery"></a>[Local fixture isolation under full discovery](testing/agent-custody-regressions.md#local-fixture-isolation-under-full-discovery)

<a id="completed-direct-connection-history-controls"></a>[Completed DIRECT connection history controls](testing/agent-custody-regressions.md#completed-direct-connection-history-controls)

<a id="original-channel-and-readonly-collection-controls"></a>[Original channel and readonly collection controls](testing/agent-custody-regressions.md#original-channel-and-readonly-collection-controls)

<a id="current-ssh-close-dependency-controls"></a>[Current SSH close dependency controls](testing/agent-custody-regressions.md#current-ssh-close-dependency-controls)

<a id="macos-acl-fixture-command-lifecycle"></a>[macOS ACL fixture command lifecycle](testing/product-package-regressions.md#macos-acl-fixture-command-lifecycle)

<a id="desktop-input-acquisition-failure-parity"></a>[Desktop input acquisition failure parity](testing/product-package-regressions.md#desktop-input-acquisition-failure-parity)

<a id="windows-update-admission-and-denied-input-controls"></a>[Windows update admission and denied input controls](testing/product-package-regressions.md#windows-update-admission-and-denied-input-controls)

<a id="native-orchestration-regressions"></a>[Native orchestration regressions](testing/agent-custody-regressions.md#native-orchestration-regressions)

<a id="android-instrumentation"></a>[Android Instrumentation](testing/native-acceptance.md#android-instrumentation)

<a id="manual-or-risky-checks"></a>[Manual Or Risky Checks](testing/native-acceptance.md#manual-or-risky-checks)

<a id="cancellation-and-native-fixture-regressions"></a>[Cancellation And Native Fixture Regressions](testing/native-regressions.md#cancellation-and-native-fixture-regressions)

<a id="compose-frontend-process-exit"></a>[Compose frontend process exit](testing/native-regressions.md#compose-frontend-process-exit)

<a id="isolated-native-update-package-builds"></a>[Isolated native update package builds](testing/native-regressions.md#isolated-native-update-package-builds)

<a id="https-fixture-address-family-admission"></a>[HTTPS fixture address-family admission](testing/native-regressions.md#https-fixture-address-family-admission)

<a id="owned-macos-vm-resource-monitor"></a>[Owned macOS VM resource monitor](testing/native-regressions.md#owned-macos-vm-resource-monitor)

<a id="scoped-native-fixture-preparation"></a>[Scoped native fixture preparation](testing/native-regressions.md#scoped-native-fixture-preparation)

<a id="native-mcp-workflow-regressions"></a>[Native MCP workflow regressions](testing/native-regressions.md#native-mcp-workflow-regressions)

<a id="retained-direct-wrapper-transition-controls"></a>[Retained DIRECT wrapper transition controls](testing/agent-custody-regressions.md#retained-direct-wrapper-transition-controls)

<a id="direct-local-refusal-reason-controls"></a>[DIRECT local refusal reason controls](testing/agent-custody-regressions.md#direct-local-refusal-reason-controls)

<a id="original-android-host-status-capture-and-linux-holder-parsing"></a>[Original Android host-status capture and Linux holder parsing](testing/agent-custody-regressions.md#original-android-host-status-capture-and-linux-holder-parsing)

<a id="api35-current-cli-process-epoch"></a>[API35 current CLI process epoch](testing/agent-custody-regressions.md#api35-current-cli-process-epoch)

<a id="protected-rich-linux-resource-consumer"></a>[Protected rich Linux resource consumer](testing/agent-custody-regressions.md#protected-rich-linux-resource-consumer)

### Windows fixtures after a host reboot

Changes to `agent_tools/windows_vm_epoch_recovery.py` and its two fixed
source leaves select `agent_tools.tests.test_windows_vm_epoch_recovery`.
The routine executes the old clean-stop admission against ended-epoch evidence,
checks the existing-disk successor and refusal controls, and preserves the
unchanged stock capacity freshness limit. Native proof separately includes the
same original durable owner, current privileged census and storage owner,
and a fresh read-only Windows session observation.

The owned SSH program stage also selects the dedicated owner-observation
module. It exercises a real inert child through the caller deadline and
stock reaper, and verifies that observe-only reconciliation never enters
the submit branch.

The normal agent suite includes `test_nbd_device_census` on Linux and
`test_nbd_pool_observer_identity` where POSIX device-number APIs exist.
They run authenticated source predicates with real local process peers or
captured device metadata. `test_ssh_provider_setup_cleanup` covers nested
provider setup on eligible POSIX hosts. Each regression runs the same
oracle on the preserved beforeimage through `red_gate` and on the fixed
implementation. These checks require no SSH transport, mount, block-device
access or VM and confer no native acceptance.

# Agent Visual Validation

Authoritative behavior is `UI-001` through `UI-008` and `VISUAL-001` through `VISUAL-009` in `contracts.md`. This guide covers environment selection, capture, automated verification, agent inspection, receipts, and diagnosis.

## Components

| Path | Purpose |
| --- | --- |
| `visual-tests/scenes.json` | Required scene, stable-element, capability, and review-batch inventory. |
| `visual-tests/environments.json` | Pinned local and hosted providers plus capability boundaries. |
| `visual-tests/baselines/<platform>/` | Canonical Git LFS PNG objects. |
| `scripts/visual_platform.py` | Local probe/bootstrap/start/stop, provider plan, hosted dispatch, capture, and report ingestion. |
| `scripts/capture_visual_windows_qemu.py` | QMP-controlled UAC launch plus headless VNC capture in the managed Windows client VM. |
| `scripts/capture_visual_windows_remote.py` | Collects the native-window frame pair and verified prompt closure from an owned remote deployment through the capture-only `deployment:<id>` target. |
| `scripts/capture_visual_macos_tart.py` | Headless VNC capture of Gatekeeper and authorization surfaces in the managed macOS Tart VM. |
| `scripts/visual_regression.py` | Pixel comparator, geometry validator, diffs, reports, and contact sheets. |
| `scripts/visual_region.py` | Windows region evidence: validates scene image, diagnostic frame and region record; crops retained full VM frames for `windows-uac`. |
| `scripts/visual_review.py` | Exact-SHA review queue, scene verdicts, evidence receipt, and GitHub status. |
| `.github/workflows/visual-regression.yml` | Agent-dispatched hosted fallback capture on ephemeral GitHub runners. |

Generated VM state stays in `.runtime/visual-vms/`. Screenshots and reports stay under `build/`. Review sessions and receipts stay under `.rag_index/`. None are committed; only intentional Git LFS baselines are tracked.

## Scope

A targeted development review may name one or more affected platforms. A release review starts with every platform. For the versions listed in VISUAL-001 only, the tool omits macOS when the current versioned changelog section discloses it. The hosted macOS package and DMG checks still run. App-owned scenes require PNG and geometry JSON; OS-owned scenes require a full-screen PNG, except Windows OS-owned scenes, which require the target region's PNG plus `<scene>.frame.png` and `<scene>.region.json` ([Windows region capture](#windows-region-capture)). The agent opens every image, normally in six-scene batches, and records a verdict for every individual scene.

Synthetic fixtures freeze time, traffic, progress, data, locale, animations, window position, display scaling, and font selection. Capture must never use the operator's real workspace, credentials, subscriptions, or active VPN/runtime. Every local or hosted subset writes `capture-<provider>.json`, binding its environment fingerprint, scene files, manifest, and checked-out target SHA; comparison refuses a missing, stale, modified, or incomplete provenance set. JSON provenance hashes use canonical parsed content so Windows CRLF checkout rules cannot invalidate otherwise identical evidence.

Every scene compares its complete scene image under `VISUAL-004`, including the OS-owned chrome inside it; a Windows diagnostic frame is never compared. Dynamic values inside a compared image, such as clocks, dates, and status icons, must be frozen in the isolated capture environment; Windows region captures leave the taskbar clock, desktop icons and other windows outside the image by construction. Nonempty `ignore_regions` or `ignore_regions_by_platform` declarations are rejected during manifest admission, and direct comparator calls also reject masks. Agent review accompanies the full-image comparison.

Linux app captures include the `terminal-*` scenes. The capture test runs the
terminal frontend on synthetic owner data and interprets its ANSI stream in
a fixed-size cell grid. Geometry comes from the actual hit targets and each
visible fragment is checked for bounds, overlap and text contrast. Separate
native emulator tests exercise mouse input and tty restoration.

## Provider Selection

Inspect the local-first plan:

```bash
python3 scripts/visual_platform.py plan --platform android
python3 scripts/visual_platform.py plan --platform linux
python3 scripts/visual_platform.py plan --platform windows
python3 scripts/visual_platform.py plan --platform macos
```

The planner routes each scene by required capability. Android is local-only:
the agent bootstraps and starts its isolated API 35 emulator because hosted
macOS workers do not expose the nested Hypervisor framework required for it.

- `app`: deterministic Compose application UI;
- `native`: repeatable platform-owned dialog, window, tray/menu, notification, or installer UI;
- `secure_desktop`: Windows UAC and macOS Gatekeeper/install confirmation.

Local capture is preferred. If the local provider is absent, bootstrap and start it:

```bash
python3 scripts/visual_platform.py bootstrap --platform <platform> --target <provider>:<configured-name>
python3 scripts/visual_platform.py start --platform <platform> --target <provider>:<configured-name>
```

Local mutation and capture require an explicit target: `android:<configured-AVD>`,
`tart:<configured-VM>`, `libvirt:<configured-domain>` or
`qemu:<absolute-configured-disk>`. Existing native host capture uses
`native:<platform>`. `deployment:<deployment-id>` is capture-only and Windows-only:
its allowlist is that deployment's own retained `windowsUacVisual` intent, and
`bootstrap`, `start`, `stop` and `local_probe` refuse it. The operator names the
deployment twice (`--target` and `--deployment-id`), so a mismatch stops with no
output. `python3 scripts/visual_platform.py capture-local --platform windows
--target deployment:<id> --driver "python3 scripts/capture_visual_windows_remote.py
--deployment-id <id> --visual-operation-id <visual-op>" --output
build/visual-actual/windows --scene windows-uac`. The closed setup route
`vm_workflow windows-uac-visual` raises the prompt and retains two consecutive
matching crops with their full frames. Each frame is bracketed by native census
reads of the same signed consent process and window. Schema-1 region evidence
binds the active secure desktop, session, DWM bounds and occlusion observations.
`cancel` proves that the same operation's prompt closed before local collection
writes the crop, diagnostic frame and region record. Missing trusted native bounds
hold the scene. The operator sequence, direct first, is in
[the tool reference](tools/visual-and-platform-evidence.md#windows-uac-visual-prompt).
The selector must match the configured provider and current
owned instance; a missing or conflicting selector blocks before recovery or
input. There is no fallback to another provider. A QMP mutation additionally
verifies the connected local peer and its held selected disk. Historical
operation inspection uses its original retained target.

Android uses an isolated Pixel 6/API 35 AVD. Linux and macOS use an isolated native session or pinned Tart VM. Windows uses an isolated Windows 11 client session, the existing `vpn-control-win11` libvirt guest, or the QEMU disk managed by `bootstrap_windows_visual_vm.sh`. A QEMU disk alone is never treated as ready: after the agent has completed Windows setup and verified the fixed display/capture prerequisites, it records that check with `scripts/mark_windows_visual_vm_ready.sh --agent-confirmed`. Windows media and license acceptance remain vendor-controlled; set `VPN_CONTROL_WINDOWS_ISO` to an official local ISO and `VPN_CONTROL_WINDOWS_DRIVER_ISO` to the UTM Windows guest-tools ISO when first creating an ARM64 guest. The agent must verify the Windows image against Microsoft's published digest before use.

The Android QR scanner visual fixture converges on its fullscreen contract through modern window
insets, legacy flags, and bounded reassertions after resume or focus. Its instrumentation guard
rejects any status-bar pixels in the scanner's top band before the host framebuffer handshake
proceeds. The host starts each QR attempt from a force-stopped app and exited demo mode, then gives
only that fail-closed scene one clean retry. This prevents a preceding native scene's asynchronous
SystemUI transition from either leaking status chrome into `android-camera-qr` or aborting the
complete release capture.

The Android notification scene uses the isolated emulator’s clock. On
API 35 the weekday can persist after a date change. Before posting the
notification the fixture returns from Quick Settings at 1.5 font scale,
closes the shade, restores the normal scale and reapplies the demo icons.
It checks the focused panel before pressing Back and requires the visible
`12:00` and `Sep 4` header before either screenshot. The complete image
remains subject to the normal comparison.

For native scenes that wait for a framebuffer, the driver waits for the
original Gradle process even if ADB fails during polling. A failed
handshake blocks another attempt. For other failed captures, only the
QR scene may retry, after a complete response confirms both packages
are absent and setup succeeds. If package state is uncertain or either
package remains, inspect the original guest and establish ownership
before cleanup.

For an acknowledged native frame, the host rechecks readiness after
Gradle exits successfully and keeps the original local screenshot. App
scenes and system bars still require a successful download. If that
transfer fails, preserve the incomplete directory and inspect the original
guest and lease before a fresh run. A lease restored after ADB recovery
allows retirement only when the original and recovery jobs are terminal,
the setting is verified restored and no further action is pending.

After an owned visual operation has retained two matching native crops and
verified that its prompt closed, collect it from the same published checkout:

```bash
python3 scripts/visual_platform.py capture-local \
  --platform windows \
  --target deployment:<deployment-id> \
  --driver "python3 scripts/capture_visual_windows_remote.py --deployment-id <deployment-id> --visual-operation-id <visual-op>" \
  --output build/visual-actual/windows \
  --scene windows-uac
```

The UAC proof binds its published source, selected deployment, original operation,
native bounds receipts, stable frames and verified close. A generic QEMU/VNC
framebuffer or legacy full-frame output remains diagnostic and cannot stamp this
scene. The macOS Tart VM keeps its built-in UI closed and uses the guest's VNC service through `vncdotool` from `agent_tools/requirements-mcp.txt`:

```bash
python3 scripts/visual_platform.py capture-local \
  --platform macos \
  --target tart:<configured-vm-name> \
  --driver "python3 scripts/capture_visual_macos_tart.py" \
  --output build/visual-actual/macos \
  --scene macos-gatekeeper \
  --scene macos-install-confirmation
```

Neither secure-surface driver activates Screen Sharing, a VM display window, or another host workspace.
On macOS, the Python VNC client connects only to a loopback relay; Apple-signed `/usr/bin/nc` owns the
guest-network connection. This keeps capture independent of Local Network privacy grants that can be
invalidated when Homebrew Python is upgraded. The driver waits for the guest VNC route after every
managed reboot and refreshes Tart's reported IP before retrying a failed VNC action.
The install-confirmation scene leaves guest wall time current because moving time backward can suppress
Authorization Services sheets. Its menu-bar and Dock pixels remain part of the full-image comparison;
any dynamic values require a deterministic capture fixture before this scene can satisfy `VISUAL-004`. If a Screen Sharing edge tab appears, the driver dismisses it and captures in the
same VNC session so it neither recreates the tab nor clicks outside the secure sheet.
The macOS driver builds from a cached guest-local checkout pinned to the requested SHA, so Gradle never
writes into the host's shared worktree while another platform is capturing. Before every secure scene it
verifies the Tart helper's Screen Recording and Finder Automation grants, clears stale authorization,
notification, Finder, application, and Dock residue, resolves permission requests queued before TCC
repair, and compares the unobscured framebuffer perimeter with the canonical guest before proceeding.
Its isolated package build opts into Compose's documented Homebrew-JDK override so a managed JDK update
cannot strand the secure capture before the Gatekeeper scene is launched.
Before secure capture, it performs a managed-guest reboot and verifies the boot timestamp changed. This
clears macOS's short-lived administrator authorization cache so consecutive captures still show the sheet.
It captures Gatekeeper before install confirmation so the
Dock state is reproducible, verifies that each secure dialog actually appeared, waits for the guest-local
dialog process to exit, and retries a missing secure surface from another verified clean boot. It rejects
or clears and retries blank VNC framebuffers and transient overlays
instead of stamping unusable evidence, including narrow upper-right Screen Sharing or sidebar tabs.
Hosted macOS capture resolves both the initial Java Screen Recording consent and macOS 15's deferred
private-window capture consent after the empty Finder dialog is visible, before writing native evidence.
File dialogs and menu-bar popups use the same external framebuffer handshake in the managed Tart VM.
The tray fixture pins the popup anchor and extends its visual-only auto-hide timeout, then refuses to
capture unless the named popup window is visible; dialog teardown is likewise verified before the next scene.

The agent may dispatch hosted fallback for non-blocked scenes:

```bash
python3 scripts/visual_platform.py dispatch-hosted \
  --platform <platform> \
  --target-sha <full-sha>

python3 scripts/visual_platform.py download-hosted \
  --platform <platform> \
  --target-sha <full-sha> \
  --output build/visual-hosted/<platform>
```

`dispatch-hosted` passes only the scenes that the provider plan routed to the hosted capability. Download those files into the platform's combined `build/visual-actual/<platform>/` directory alongside any local secure-desktop captures, then run comparison and ingestion once over the complete platform set. Hosted jobs never compare or attest by themselves.

When a new baseline set is needed before the capture workflow has reached `main`, push an exact candidate commit only to a temporary `visual-preflight/**` branch. That branch trigger captures every hosted-capable scene on all four platforms and still excludes secure-desktop scenes. The agent reviews and records the downloaded evidence on `dev`, then removes the temporary branch; it is not a release or publishing path.

Hosted jobs use pinned Ubuntu 24.04, Windows 2025, and macOS 15 images. Windows hosted runners cannot satisfy `secure_desktop`, so `windows-uac` remains blocked until a local Windows client VM is available. A provider plan with any `blocked` scene is not release-capable.

After capture, stop only an environment recorded as started by the agent:

```bash
python3 scripts/visual_platform.py stop --platform <platform> --target <provider>:<configured-name>
```

The stop command refuses to touch pre-existing environments and does not stop VPN Control or `sing-box`.

## Windows Region Capture

`DesktopNativeVisualCaptureTest` captures every in-session Windows OS-owned scene as the target
surface's own region (`VISUAL-002`). The decisions live in `NativeRegionCapture.kt` and
`NativeRegionCaptureEngine.kt`, covered on every host by `NativeRegionCaptureTest`;
`WindowsRegionDesktop.kt` only reads native state and applies the plans.

| Scene | Target, located by native identity | Image | Canonical placement |
| --- | --- | --- | --- |
| `windows-window-frame` | The app's own top-level window (its AWT handle, this process), frame included | DWM extended frame bounds | Visible frame 1000x720 at 140,16 |
| `windows-open-dialog`, `windows-save-dialog` | The exact native peer of the test's `FileDialog`, whose Java owner is the app window; same process, `#32770` class and fixture title | DWM extended frame bounds | Visible frame 640x460 at 160,60 |
| `windows-msi`, `windows-update-installer` | The visible top-level `... Setup` window of the `msiexec` process the test started, once its page offers an enabled Next (not WixUI's PrepareDlg) | DWM extended frame bounds | Moved to 160,60; intrinsic size |
| `windows-tray-disconnected`, `windows-tray-connected` | The AWT tray popup window, then the notification icon from `Shell_NotifyIconGetRect` (AWT message window and `TrayIcon.id`) | Menu region, 8 px gap, icon rectangle, stacked left-aligned on black | Menu moved to 320,160; exact owned icon verified in the visible notification area, promoted from overflow when necessary, shell-placed |
| `windows-uac` | The consent window on the secure desktop, located in the guest by the prompt route | Crop of the retained full VM frame | Placed by Windows |

The tray image is two parts, not their union: the union would take in the taskbar between them,
other notification icons and possibly the clock.

File-dialog selection retains the constructed `FileDialog` and waits for that object's native
peer handle. Its Java owner must be the Compose app window, while its native owner may be the
JDK's hidden AWT toolkit window. Process, native class, fixture title and required controls are
still checked on the exact peer. Another same-title dialog cannot substitute for it.

An already visible tray icon can qualify without a registry write. The exact AWT message-window
handle, icon UID and process generation must agree with `Shell_NotifyIconGetRect`. A read-only
UIA point observation retains the actual Button/Image element and its bounded ancestor path,
with the exact tooltip under the same Explorer taskbar generation. An Image smaller than the
Shell rectangle qualifies only when it lies inside an observed Button whose bounds exactly
match Shell and the Shell center hits that Button. The raw Image bounds remain distinct from
the selected Button anchor; a merely larger ancestor cannot authorize that smaller Image.
A chevron, unavailable ancestry or uncertain helper cleanup holds the scene. The fixed-purpose
helper runs in one owned JVM with a finite deadline; an unresolved exit or pipe close retains
that original helper and blocks a replacement. Phase receipts distinguish dispatch, API return,
EOF and owned-process close. Transient unavailable evidence is re-observed only within the
existing deadline.

The disconnected and connected tray scenes share one production tray owner. Each state waits
for Compose application and its current menu before reading the actual icon identity again.
Each popup closes and every promotion write restores before another scene; final owner disposal
also runs after partial setup or capture refusal. Scene order or a requested subset cannot leave
a tray owner running into another scene group.

When promotion is needed, only this executable's exact UID entry in `NotifyIconSettings` may be
written. `IsPromoted` 1 must read back, and every written value is restored in every outcome.
A missing matching entry cannot authorize a different entry or guessed overflow click. Registry
readiness is bounded by 20 reads 250 ms apart. The icon rectangle must remain stable, visible,
off any chevron and outside an open overflow flyout (`NotifyIconOverflowWindow`,
`TopLevelWindowForOverflowXamlIsland`). Native ownership, accessibility visibility and occlusion
are checked around every captured frame and before publication. Rejected native-window,
registry and accessibility observations remain in the refusal diagnostics.

Before the first scene the capture turns caret blink, window, menu, tooltip, combo box, list box,
selection and client-area animations and transparency off, keyboard cues on and the light theme on,
reads each value back, and restores all of them in reverse order afterwards. If a setting cannot be
applied or does not read back, the values already applied are restored and no scene runs: every
requested scene gets `<scene>.refusal.json` with `session-setting-failed`, all naming one full frame
of that moment, `capture-session.frame.png`, and the task fails. Every window part gets
an opaque `#404040` backdrop stacked directly beneath it: Windows blends a window's 1 px border and
any translucent pixel with whatever lies behind it, which in the full-screen baselines was the
runner wallpaper. The cursor is parked in a work-area corner clear of every region. The target, or the tray
fixture's helper window, is made foreground with keyboard focus inside it, and focus rectangles and
access keys are shown on the target.

A scene is refused when a visible, uncloaked, non-minimized top-level window above the part's
backdrop, or above the target where there is none, intersects the region, or when the target is not
stacked above its own backdrop (the image would be the flat backdrop). The census is taken before
the first capture, after every capture and after the last one, so a window shown only while the
published pair was taken is refused as well. The hosted paging-file `System Properties` warning is still dismissed first and refuses a
scene only where it overlaps a region. The image is published once two consecutive captures of the
region are identical and painted, within 20 captures 250 ms apart; no fixed sleep is the readiness signal.

A quiet frame is not a ready target. Before the stable-frame loop (up to 12 checks 250 ms apart)
and again before publishing, every part's window must answer: `IsHungAppWindow` is false and a
`WM_NULL` `SendMessageTimeout` with `SMTO_ABORTIFHUNG` returns within 2 s (`target-not-responding`;
for the notification icon this is the taskbar). File dialogs must show their `IDOK` and `IDCANCEL`
buttons, and the installer wizard its Next and Cancel buttons with Next enabled (`IsWindowEnabled`),
in the native child-window census (`target-controls-missing`, whose detail lists that census and
marks hidden and disabled controls). WixUI first shows PrepareDlg under the same `... Setup` title,
with the same buttons but Next disabled while the installer costs, and then replaces it with the
Welcome page as a new window. A window that lacks its role's controls is therefore not located at
all: the wait for the target continues until the page that shows them replaces it, and ends in
`target-controls-missing` if the last census still shows such a page. A pair in which a part's region, or a
window's client area, is one flat colour (for example only the `#404040` backdrop) has not painted:
the loop keeps capturing and refuses `target-not-painted` if it ends on such a pair.

Each scene writes `<scene>.png` (compared), `<scene>.frame.png` (the full screen of the same moment,
never compared) and `<scene>.region.json` (target identity, rectangle, image offset, canonical
placement, backdrop, stable-frame attempts, occlusion checks, readiness checks, cursor, foreground
and focus, session settings). `capture-local` checks the record, the fixed stacked layout, and that every part equals
its rectangle in the frame, then stamps both files' hashes and the record into
`capture-<provider>.json`; `verify` refuses a
Windows OS-owned scene without that evidence. A refused scene keeps `<scene>.frame.png`, the full
screen at the moment of refusal taken before the scene closes its surfaces, and
`<scene>.refusal.json` with its named reason: `non-canonical-display`, `target-missing`,
`target-ambiguous`, `placement-not-converged`, `outside-work-area`, `target-not-foreground`,
`cursor-not-parked`, `occluded`, `target-moved`, `unstable-frame`, `target-not-responding`,
`target-not-painted`, `target-controls-missing`, `tray-icon-unavailable`, `tray-icon-not-promoted`,
`session-setting-failed` (its records name the shared `capture-session.frame.png`) or
`secure-desktop-not-capturable`. A refusal is an
`infrastructure_failure` unless its kept frame shows a product defect, for example an installer
error dialog where the wizard should be (`target-missing`). Before a requested scene runs, or is
refused with its session, the capture removes that scene's four files left in the output by an
earlier run, so a rerun never shows an earlier image, frame, record or refusal beside its own
outcome; the files of scenes the run does not request stay.

`windows-uac` cannot be captured from the user session. Its route reports the consent window's
rectangle in framebuffer pixels with the census identity of its `consent.exe` (region input, schema 1),
and the crop step turns two or more consecutive full VM frames into the same evidence, publishing the
first frame whose crop equals the previous one:

```bash
python3 scripts/visual_region.py crop --platform windows --scene windows-uac \
  --frame <full-frame-1.png> --frame <full-frame-2.png> --region <region-input.json> \
  --output build/visual-actual/windows
```

Until the route supplies trusted bounds and the original source-bound operation,
the scene cannot be stamped. Historical evidence can be inspected without
relabelling it as a capture from the current checkout.
Region capture changes the dimensions of every Windows OS-owned baseline; re-record them only from a
complete reviewed capture.

## Exact-SHA Review

Start a targeted review through `visual_workflow` or the CLI:

```bash
python3 scripts/visual_review.py start \
  --target-sha <full-sha> \
  --platform android
```

For a release, use all platforms and post the pending status:

```bash
python3 scripts/visual_review.py start \
  --target-sha <full-sha> \
  --platform android --platform linux --platform windows --platform macos \
  --release --post-status
```

Use the same full start command for v2.3.18, v2.3.19 and v2.4.0. Under VISUAL-001 the release tool checks
the version and disclosure in the latest changelog section, then records macOS as
skipped in the session, receipt and commit status. Review every Android, Linux and Windows scene listed for that SHA. A targeted session cannot qualify for release.

Verify and ingest each captured platform:

```bash
python3 scripts/visual_platform.py verify \
  --platform <platform> \
  --target-sha <full-sha> \
  --actual-dir build/visual-actual/<platform>
```

Call `visual_workflow(action="status")` to get the next contact-sheet batch. Open every returned image and record every scene through `visual_review`, using exactly one of:

- `pass`;
- `product_defect` with the visible defect;
- `expected_change` with the intended change;
- `infrastructure_failure` with the failed provider or capture condition.

Non-pass verdicts require notes. Completion succeeds only when every automated result and every agent verdict is `pass`:

```bash
python3 scripts/visual_review.py complete \
  --target-sha <full-sha> \
  --post-status
```

The receipt hashes screenshots, geometry, reports, environment and manifest definitions, and all verdicts. The posted `vpn-control/agent-visual` status includes the receipt digest prefix. A partial review never posts release success.

## Failure Handling

- `product_defect`: add the fastest deterministic regression, fix the product on `dev`, and repeat normal validation.
- `expected_change`: inspect the complete platform set, update only intentional Git LFS baselines on `dev`, and rerun for the new SHA.
- `infrastructure_failure`: retry the owned environment, bootstrap it, or use a capability-compatible hosted fallback.
- Automated false positive: correct the comparator, geometry contract, frozen fixture, or baseline on `dev`; it is not waivable for the current SHA.

If a release candidate fails after `main` was fast-forwarded, return to `dev`, make and validate the correction, push it, and repeat the explicit release sequence. Do not patch `main` directly.

Read `build/visual-reports/<platform>/report.json` first. Each compared scene includes a full-resolution diff and baseline/actual/diff contact sheet. Geometry errors identify clipped, missing, overlapping, undersized, unlabeled, or low-contrast elements.

## Baselines

Install Git LFS before recording. Baselines may be changed only during development, from a reviewed capture of the checked-out SHA (`VISUAL-007`). It is an operator step, never run by a check or a test against the repository:

1. With HEAD at the SHA `S` to record from and a clean worktree, start the review for `S`, capture every scene of the platform into one folder, and `verify` it (above), which ingests the comparison.
2. Open every image and contact sheet and record a verdict for every scene: `expected_change` with the intended change for each scene whose baseline must change (every scene whose comparison failed), `pass` for the rest. A scene still pending, a `product_defect` or an `infrastructure_failure` refuses the re-record: fix or recapture, re-ingest and review again.
3. Record:

```bash
python3 scripts/visual_regression.py record \
  --platform <platform> \
  --target-sha <S> \
  --actual-dir build/visual-actual/<platform>
```

`record` refuses unless HEAD is `S`, the folder holds exactly the capture provenance files the review of `S` ingested, unchanged and all naming `S`, and every scene's verdict is on the exact bytes in the folder (`reviewed_actual_sha256`); a `pass` over a failed comparison must be `expected_change`. It writes only the `expected_change` scenes and prints them; every other baseline is left untouched.

4. Commit the changed LFS pointers alone, run the full pre-push tier and push `dev`. The commit is a new SHA: capture, compare and review it again from step 1, where every scene must now pass. Release mode has no record or waiver operation.

## Windows matrix record

The native acceptance requirement `windows-visual` (`scene-capture`, `geometry-contrast`, `agent-verdict`) is recorded from the visual evidence of one exact SHA by `agent_tools/windows_visual_matrix.py`, not from scenario rows (`VISUAL-009`):

- `scene-capture`: every Windows scene of the SHA's own `scenes.json` in exactly one capture provenance of that SHA, the `windows-uac` scene (secure desktop) from a `local` capture of an owned clone and the others from any provider, each provenance file registered as a Windows artifact of that SHA;
- `geometry-contrast`: the comparison report the review ingested passed every scene, and each scene's `baseline_sha256` is the Git LFS object committed at that SHA;
- `agent-verdict`: the complete review receipt of that SHA (a targeted Windows review or a release review), every Windows scene `pass`, each verdict bound to the screenshot and contact sheet bytes it was given on (`reviewed_actual_sha256`, `reviewed_contact_sha256`).

It refuses, by name, a missing or extra scene (`windows_visual_scene_missing:<id>`), an unreviewed image or a verdict on other bytes (`windows_visual_unreviewed:<id>`), a product defect (`windows_visual_product_defect:<id>`) or any other non-pass verdict, another SHA in the receipt, manifest, a capture or an artifact (`windows_visual_mixed_sha:<what>`), a comparison without its baseline identity (`windows_visual_comparison_unbound:<id>`), a baseline other than the SHA's (`windows_visual_baseline_stale:<id>`), evidence changed since (`windows_visual_evidence_changed:<what>`) and unregistered captures (`windows_visual_capture_unregistered:<file>`). From a clone whose HEAD reaches the SHA, after `visual_review.py complete --target-sha <S>`:

```bash
python3 -m agent_tools.windows_visual_matrix register-captures --target-sha <S>
python3 -m agent_tools.windows_visual_matrix observation --target-sha <S> \
  --reviewer-attestation "<what the coordinator reviewed>"
```

`observation` writes its create-only evidence document under `.rag_index/native-acceptance-evidence/windows-visual-<sha12>.json` and prints the `matrix-record` input; `review` prints the document without writing it. `matrix-record` refuses a passed `windows-visual` record whose evidence is not that document, re-derives the document from the current receipt, report, captures, baselines and registry, and refuses any difference.

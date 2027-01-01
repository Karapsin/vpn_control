# Developer Release Checklist

Authoritative release and artifact invariants are `RELEASE-001` through `RELEASE-007`, `ARTIFACT-001` through `ARTIFACT-004`, and `VISUAL-001` through `VISUAL-009` in `contracts.md`. This document owns developer packaging and explicit-release procedures. User-facing install instructions stay in `../README.md`.

## Branch And Release Routine

Normal work follows the development exact-SHA procedure in `AGENTS.md`. `VPN Integration` no longer runs on `dev` pushes; dispatch its advisory `core` profile when a change needs it.

Start the [nine project readiness checks](project-readiness.md) during development.
Qualify hosts, storage and visual providers early. Rehearse slow integration
paths on discovery builds and resolve timeout risks before final acceptance.
These preparations grant no authority to merge or publish.

For an explicitly requested release:

1. Confirm the intended work passed the development gate. If `## Unreleased` still contains notes, run `version_bump(change_type="release", force_release=true)` without a summary, then gate the resulting SHA into `dev` with `git_workflow(action="commit", ..., exact=True)`. Verify all five required workflows for the exact `origin/dev` SHA even if no roll was needed. Use `git_workflow(action="push", exact=True)` if development used documentation-only reuse.
2. Recheck the [final acceptance plan](project-readiness.md#before-and-during-final-acceptance) against that SHA. Complete the applicable frozen native sweeps and resolve any invalidated evidence before merging. Confirm capacity for the remaining review, publication and cleanup.
3. Run `release_workflow(action="merge-dev")`. It fast-forwards `main` from the exact `origin/dev` SHA, dispatches exhaustive VPN integration, and starts a pending full agent visual review for that SHA.
4. While integration runs, use `visual_platform` to start owned environments or dispatch eligible hosted fallback. Ingest automated reports, open every returned screenshot/contact sheet and record every scene with `visual_review`.
5. Complete the review to write its local receipt and successful exact-SHA commit status, then run `release_workflow(action="status")` after exhaustive integration and all package workflows complete.
6. Run `release_workflow(action="publish")`. This dispatches `.github/workflows/release-publish.yml`; the workflow independently rechecks exact SHAs, metadata, packages, exhaustive integration, and the visual receipt digest before creating the GitHub Release.
7. Follow the original publisher run to completion. Verify the public tag and commit, release assets, checksums and update manifest against the approved packages. Record actual timings and [retire authorized scratch](project-readiness.md#9-automatic-cleanup-and-disposable-artifact-retention) while retaining evidence.

Do not invoke the publisher workflow directly unless repairing the release tool itself under explicit user direction. Never replace an existing tag or release.

## Version Metadata

The canonical version is `vpnControlVersion` in `gradle.properties`. It has three base-20 components: a major in `1..19` and two remaining components in `0..19`. It is the exact product version used by every platform package and UI. `scripts/version_metadata.py` derives only the non-displayed Android/update build ID by appending an internal zero component. README and the latest versioned changelog heading must agree with the canonical version at release time.

Ordinary non-documentation work uses `version_bump` to append one concise `Unreleased` bullet. The version rolls automatically only when the 10th unreleased bullet is added. A forced early roll is reserved for an explicit release.

## Prerequisites

All platforms:

- JDK 17 is available on `PATH`.
- The repository can run the Gradle wrapper.
- Generated artifacts under `build/`, `dist/`, and `.runtime/` are ignored and should not be committed.
- `sing-box` runtime downloads are allowed when packaging scripts prepare bundled runtime files.

Android:

- Android SDK and build tools are installed.
- `local.properties` points to the Android SDK when needed.
- Local release APKs use the configured stable signing key when the `VPN_CONTROL_ANDROID_*` environment variables are present; otherwise local builds retain the debug-signing fallback for development only.

Linux desktop:

- Package build must run on Linux.
- `jpackage` requirements for `.deb`/`.rpm` are available through the JDK and host packaging tools.
- VPN mode after install needs `/dev/net/tun` and `CAP_NET_ADMIN` on the installed `sing-box`.
- Tray smoke after install needs a desktop tray/status-notifier host. Minimal desktops may need AppIndicator/Ayatana libraries or an XEmbed tray plugin; GNOME commonly needs an AppIndicator extension. i3/polybar-style XEmbed sessions should exercise the AWT-first Linux tray path; `VPN_CONTROL_LINUX_TRAY_BACKEND=native` or `awt` can force either backend for comparison.

Windows desktop from a Windows host:

- PowerShell is available.
- Git Bash or another Bash-compatible shell is available as `bash`.
- Python 3 is available as `python3` for documentation hygiene and launcher manifest preparation.
- JDK 17 is available.
- WiX is downloaded by the Compose packaging task when needed.
- Package regression scripts validate MSI/EXE payloads and extracted launcher smoke behavior.
- Windows `createDistributable` depends on `prepareWindowsNativeHelpers`, which uses
  the SDK pinned in `desktopApp/native/windows/toolchain.lock.json` and stages the
  verified helper into `app/native/windows-amd64`. CI installs that SDK; local
  packaging needs it and the compatible native C++ toolchain. Override executable
  locations with Gradle properties `vpnControlWindowsDotnet` and
  `vpnControlWindowsPython` when needed. Compilation and graph inspection do not
  invoke the native builder. Extracted/installed MSI checks verify the helper bytes
  and run its nonmutating probe; this does not prove privileged installation roles.
- MSI-extracted GUI/CLI launchers also pass read-only `windows_launcher_utf8.py
  --verify-only`; verification is safe after signing and must not repair test inputs.
- The Windows app-image task runs `scripts/windows_launcher_utf8.py` on both generated
  launchers before installers consume them. It sets the per-process UTF-8 code page,
  preserves non-elevated execution/DPI/compatibility, and refuses already signed
  binaries. Sign only after this step. It does not change the system locale.
  [The manifest facility requires Windows 10 1903+](https://learn.microsoft.com/en-us/windows/apps/design/globalizing/use-utf8-code-page); earlier Windows Unicode argument
  handling remains unverified and must not be inferred from modern Windows tests.

For disposable Windows update acceptance, dispatch the existing Windows Desktop
Package workflow on `dev` with `fixture_base_version` set to the intended base
(for example `2.1.13`). It calls the reusable Windows Update Fixture Pair workflow
at the same commit and derives the target from canonical metadata. The artifact
contains both test-only MSI packages, app images, hashes, source fingerprints and
build logs. No publisher is invoked. Ordinary pushes and manual runs without the
input retain normal packaging. Failed fixture builds upload diagnostic logs;
only a successful pair receipt establishes matched artifacts. Native replacement,
UAC and recovery must still run in the owned disposable Windows guest.

Windows desktop from Linux VM:

- libvirt VM `vpn-control-win11` exists, or pass `--vm-name`.
- QEMU guest agent is installed and running inside the VM.
- The host can reach the VM file bridge address, usually `virbr0` or `192.168.122.1`.
- `VPN_CONTROL_SUDO_PASSWORD` can be set for non-interactive VM control if sudo is required.

macOS:

- DMG packaging must run on macOS.
- Unsigned DMG builds work without Apple secrets.
- Signing and notarization require the secrets described in `agent_docs/macos-release.md`.
- Full desktop VPN mode is not implemented yet; package smoke should use proxy-only assumptions.

Agent visual validation:

- Git LFS is installed and all canonical baselines are hydrated.
- `agent_tools/requirements-mcp.txt` is installed so the headless secure-surface drivers can use `vncdotool` without opening a host VNC application.
- `visual_platform.py plan` identifies a release-capable local or hosted route for every scene.
- Local Android/Linux/Windows/macOS environments can be bootstrapped and started by the agent; Windows UAC and macOS secure surfaces remain mandatory local capabilities.
- See `visual-regression.md` for provider selection, VM ownership, capture, agent inspection, and first-baseline bootstrap.

## One-Command Release Check

Run the full local release pass from the repository root:

```bash
./scripts/release_checklist.sh
```

The script first runs `scripts/check_release_hygiene.sh` to fail fast if generated release/runtime artifacts are tracked by Git. It then runs standalone regression tests, builds Android, Linux, macOS when on macOS, and Windows through the local VM, then prints candidate artifacts and SHA-256 checksums.

GitHub Actions run release hygiene exactly once per operating system and push: Fast Checks on Ubuntu (which also covers the Linux and Android package jobs on the same image), the Windows `Hygiene and Native Guards` job, and the macOS package job. CI therefore calls the package scripts with `--skip-release-hygiene` (`-SkipReleaseHygiene` on Windows); local runs without the flag keep the check. The Linux package job also passes `--skip-tests`, because Fast Checks runs the same `:desktopApp:test` on the same image. Windows splits into parallel jobs: `Build EXE and MSI` packages with `-SkipTests -SkipReleaseHygiene`, `Desktop Native Tests` and `Desktop Tests` run the complementary `*NativeTest` and remaining `:desktopApp:test` partitions (`-TestsOnly -DesktopTestPartition Native|Portable`), and `Hygiene and Native Guards` runs hygiene and the native causal guards. Each Windows job installs the pinned native-helper SDK so hygiene can evaluate actual MSBuild output paths. The workflow fails when any job fails, and the publisher only takes artifacts from a run whose overall conclusion is `success`.

Exact-SHA reuse on `dev`: each required push workflow starts with a `Reuse ci/* result` job (`scripts/ci_run_reuse.py`). On a `dev` push it asks the Actions API for the newest `ci/*` push run of the same workflow for this exact SHA; only if that run succeeded is every other job skipped and the run green, because the identical source already passed the identical workflow. An older green run never stands in for a newer red, cancelled or unfinished one. Any other event or ref, no such run, or a failed lookup runs every job. The publisher likewise requires the newest exact-SHA push run of each required workflow to have succeeded. A reused `dev` run has no artifacts, so it takes each package from the newest run in the unbroken sequence of successes from there down that still holds that artifact, normally the `ci/*` run.

Gradle build cache (S7): only the `Gradle Cache Warm` workflow (`.github/workflows/gradle-cache-warm.yml`) writes the hosted Gradle cache. GitHub lets a run restore caches from its own branch and from the default branch only, and the default branch is `main`, so the warm workflow runs on the `main` ref: weekly on its schedule, and dispatched after each `dev` fast-forward with `gh workflow run gradle-cache-warm.yml --ref main -f dev_sha=<sha>` (an empty `dev_sha` builds the current `dev` tip). It refuses any other ref and any commit not contained in `dev` (inline, without a repository script), checks out that `dev` commit (never `main`'s tree), compiles the Gradle tasks behind the CI jobs on Ubuntu, macOS and Windows without running tests (`scripts/gradle_cache_warm.py`, which also installs the Android native tools on Linux and applies the build-cache policy), and saves one fresh `setup-gradle` entry per runner OS. `main`'s copy of the workflow runs newer `dev` commits, so `scripts/gradle_cache_warm.py` (called without arguments) and the Windows SDK pin are its only repository interface; `scripts/test_gradle_ci_cache.py` refuses any other path in it, and renaming either needs a release. Every other workflow sets `cache-read-only: true`; `setup-gradle` falls back to the newest entry for the runner OS, so `ci/*`, `dev` and dispatched runs read the warm entries. Workflow dispatch and schedules use the copy of the warm workflow on `main`, so it takes effect only after a release has merged it there; until then the `dev` gate records `cacheWarm.notOnMain` and does not dispatch. Before every other `Set up Gradle` step, `scripts/gradle_ci_cache.py --restore-policy` sets `restore=true` only for a development source, and `setup-gradle` gets `cache-disabled: ${{ steps.gradle-restore.outputs.restore != 'true' }}`, so a release-ready source never restores the Gradle User Home that `dev` warm runs wrote. `scripts/gradle_ci_cache.py` runs after `Set up Gradle` in each Gradle job and enables task-output caching only for the product build steps of non-release sources; it never caches `Test` tasks, so every test still executes. A source whose changelog and version pass `scripts/check_release_metadata.py --require-release-ready`, which every publishable SHA must, builds without task-output reuse in every workflow, the warm workflow included, so release packages never contain cached task outputs.

Only the [explicit release routine](#branch-and-release-routine) promotes verified packages to a stable GitHub Release. A successful package build leaves publication pending.

Stable Android releases require these repository secrets: `ANDROID_SIGNING_KEYSTORE_BASE64`, `ANDROID_SIGNING_STORE_PASSWORD`, `ANDROID_SIGNING_KEY_ALIAS`, `ANDROID_SIGNING_KEY_PASSWORD`, and `ANDROID_SIGNING_CERT_SHA256`. The Android workflow rejects a release whose signer fingerprint does not match the configured certificate.

Useful skip flags:

| Flag | Effect |
| --- | --- |
| `--skip-tests` | Skip the standalone Gradle regression pass. |
| `--skip-android` | Skip `:app:assembleRelease`. |
| `--skip-linux` | Skip Linux desktop packaging. |
| `--skip-macos` | Skip macOS desktop packaging. |
| `--skip-windows-vm` | Skip Windows EXE/MSI packaging in the local VM. |

Windows VM packaging uses `scripts/package_windows_desktop_vm.sh`. If sudo is required non-interactively, set `VPN_CONTROL_SUDO_PASSWORD` in the environment.

## Expected Local Outputs

Android:

```text
app/build/outputs/apk/release/*.apk
```

Linux:

```text
desktopApp/build/compose/binaries/main/**/*.deb
desktopApp/build/compose/binaries/main/**/*.rpm
dist/arch/vpn-control-arch-*.tar.gz
dist/arch/SHA256SUMS.txt
```

Windows from a Windows host:

```text
dist/windows/*.exe
dist/windows/*.msi
dist/windows/SHA256SUMS.txt
```

Windows from the local VM:

```text
dist/windows-vm/*.exe
dist/windows-vm/*.msi
dist/windows-vm/SHA256SUMS.txt
```

macOS from a Mac:

```text
dist/macos/*.dmg
dist/macos/SHA256SUMS.txt
```

Compose also writes platform package intermediates under:

```text
desktopApp/build/compose/binaries/main/
```

## Platform Notes

- Published Android release APKs use the stable repository signing key so the package installer can update an existing installation without clearing app data. A local fallback-signed APK is not eligible for publication.
- Windows VPN mode requires Administrator privileges. Proxy-only mode does not.
- Linux VPN mode requires `/dev/net/tun` and `CAP_NET_ADMIN` on the installed `sing-box` binary.
- Linux tray visibility depends on a tray/status-notifier host and optional AppIndicator/Ayatana or XEmbed support packages on minimal desktop installs. On i3/polybar-style XEmbed sessions, verify the AWT-first menu path as well as the native path when forcing `VPN_CONTROL_LINUX_TRAY_BACKEND=native`.
- macOS DMG packaging exists, but full desktop VPN mode still needs a privileged helper.

## Release Validation

Run localization validation for all catalogs before packaging if UI/status text changed:

```bash
./scripts/check_localization.py
```

Run release hygiene directly before packaging if a previous build or VM package run created local artifacts:

```bash
./scripts/check_release_hygiene.sh
```

Run targeted package scripts when only one platform changed:

```bash
./scripts/package_linux_desktop.sh
./scripts/package_windows_desktop_vm.sh
./scripts/package_macos_desktop.sh
```

Each platform package script has skip flags for tests or extracted package smoke checks. Linux, macOS, Windows-host, and Windows-VM package scripts all run release hygiene before building. Use skip flags only when the omitted check is unrelated to the change and record that decision in the handoff.

The exhaustive hosted integration profile adds disposable full-TUN traffic checks on Android emulator, Windows, Arch Linux, Ubuntu, and Linux Mint. Linux matrices also install the portable update bundle and relaunch it. These checks must never be run on a host carrying the coding session's active VPN; the app-side probe requires `VPN_CONTROL_ALLOW_DISPOSABLE_INTEGRATION=1` and is intended only for disposable runners.

## Common Failure Modes

- `Filename too long` on Windows checkout usually means generated `build/` outputs were committed. Remove generated artifacts from Git instead of changing source names.
- `Generated release/runtime artifacts are tracked by Git` means `build/`, `dist/`, `.runtime/`, or desktop bundled runtime outputs were accidentally added to the index. Remove them from Git before packaging.
- `Windows app image was not produced` usually means the packaging script expects an output layout that changed. Inspect `desktopApp/build/compose/binaries/main/`.
- `MSI payload is missing bundled runtime` usually means the package validation script and current Compose runtime layout disagree.
- `Timed out waiting for QEMU guest agent` means the Windows VM is off, locked too early, or the guest agent service is not running.
- macOS signing failures usually mean one of the Developer ID or notarization secrets is missing or malformed.
- Linux VPN package installs can build successfully but still fail at runtime if TUN or `CAP_NET_ADMIN` is missing on the installed machine.

## Repository Hygiene

- Do not commit generated artifacts from `build/`, `dist/`, `.runtime/`, or downloaded `sing-box` binaries.
- Do not add default subscriptions, default routing rules, or demo data.
- Do not document ignored local `dist/` paths in user install docs. Local paths belong in developer docs only.
- Do not kill a currently running VPN/runtime during validation unless the user explicitly approves the interruption.

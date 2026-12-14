# Lifecycle and API reference

This focused reference retains the full startup, validation, transport and API
procedures from the 2026-10-14 tool-guide source. Start at
[the tool entry point](../../agent_tools/README.md) and [the task router](../README.md).
Current delivery and custody facts belong in
[work-in-progress.md](../work-in-progress.md); source-bounded counts,
predecessor pins and acceptance statements below describe their recorded scope.
They do not certify current native acceptance or authorize original-job replay.

# VPN Control Agent Tools

This directory contains the repository-local MCP workflow server and its documentation RAG indexer. These tools are for coding agents and maintainers; they are not part of the VPN Control application or its user setup.

## Automatic MCP Setup

Codex and Claude Code start the same STDIO server, tools, and safety boundaries.

### Codex

Run `python3 agent_tools/configure_codex.py` once in a new checkout before opening its Codex session. The tracked `agent_tools/codex-config.toml.in` template generates ignored `.codex/config.toml`, deriving absolute launcher and working-directory paths from the checkout. Existing local settings are preserved; `--replace` makes a private ignored backup before regeneration. Rerun after moving the checkout. The generated configuration starts `agent_tools/mcp_server.sh` for trusted checkouts. The launcher:

1. Locates Python 3.
2. Creates the ignored `.agent_venv/` environment when needed.
3. Installs `requirements-mcp.txt` only when the requirements hash changes or `mcp` is missing.
4. Starts the STDIO server with all operational logging on stderr so the protocol on stdout remains clean.

Do not commit `.agent_venv/` or `.rag_index/`. Restart the Codex session after changing project MCP configuration because a running session does not reload its MCP inventory.

### Claude Code

The tracked `.mcp.json` defines the `vpn_control` STDIO server and `CLAUDE.md` imports `AGENTS.md` with a literal `@AGENTS.md` line. Claude Code sets `CLAUDE_PROJECT_DIR` in the server process; the inline guard reads that runtime value, requires an absolute checkout root containing `.mcp.json` and `agent_tools/mcp_server.sh`, and then runs that launcher. It never falls back to the working directory or another checkout, and it fails with a `[vpn-control MCP] CLAUDE_PROJECT_DIR` message on stderr otherwise. Claude does not expand `${CLAUDE_PROJECT_DIR}` in project `args`, so the guard must not use brace syntax.

The tracked `.claude/settings.json` approves only `vpn_control` (`enabledMcpjsonServers`), allows only `mcp__vpn_control__*`, and sets `MCP_TIMEOUT=300000` (300-second startup). `.mcp.json` sets a 3,600,000 ms per-tool `timeout` and `alwaysLoad: true`, so the tools are not deferred behind tool search. Claude waits at most about five seconds for `alwaysLoad` tools before the first turn; a warm launcher answers in under a second, while a cold `.agent_venv/` bootstrap finishes in the background within the startup timeout. Project settings apply only after the workspace trust prompt; no hooks or permission bypass are configured, so startup never fetches, switches branches, or runs checks.

Check the connection with `/mcp` and loaded instructions with `/context` or `/memory`. Restart the session after changing `.mcp.json`, `.claude/settings.json`, or the launcher. Personal overrides belong in ignored `.claude/settings.local.json` and a root CLAUDE.local.md file.

If the desktop app does not export a toolchain path, put it in ignored
`.codex/build-env.local.json`, for example `{"JAVA_HOME":"/absolute/path/to/jdk"}`.
`ANDROID_HOME` is also accepted. The file must be a regular, owner-only file
(mode `0600` on POSIX); values must name existing absolute directories, and
`JAVA_HOME` must contain executable `bin/java`. Managed MCP child commands
read this file for each invocation, so a running server picks up changes
without a restart. The file is parsed as JSON and is never executed as shell
code. On Windows, an existing local file is rejected until an ACL-aware reader
is available. Keep machine-specific paths out of tracked MCP configuration.

## Mandatory Lifecycle

For implementation, testing, release, or commit work:

1. Call `prepare_start(task, area)` before normal repository inspection, edits, or tests. It fetches `origin/dev` and `origin/main`, selects and safely fast-forwards the `dev` development branch only when the worktree is clean, and rebuilds the local docs index.
2. Read the returned instruction files. Use `docs` and `change_impact` instead of broad exploratory searches when repository documentation can answer the question.
3. Use `workflow_status` while working to re-check routing, dirty paths, index freshness, and validation requirements.
4. Run `version_bump` once after the final non-documentation content change. The complete `run_checks(level="prepush")` tier is optional; a successful pass writes a content fingerprint to `.rag_index/prepush_receipt.json`, but delivery does not require it.
5. Use `git_workflow(action="commit"|"push")` to gate work into `dev`: it pushes the exact SHA to `origin/ci/<sha12>`, waits until every development workflow in `.github/required-workflows.json` has finished for that SHA, fast-forwards `origin/dev` to it only when all succeeded and `dev` is still its ancestor (otherwise it reports that a rebase is needed), records the result in `.rag_index/ci-gate/`, and deletes a merged `ci/*` branch on origin and locally at once; a red, rebase-needed or pending branch is kept so failed jobs can be re-run and resumed with `action="push"`. After a fast-forward it dispatches `gradle-cache-warm.yml` on `main` for the new `dev` SHA, best effort (`cacheWarm` in the result and ledger; `notOnMain: true`, without a dispatch, until a release puts the workflow on `main`). A candidate with no runs of its own whose difference from a SHA with successful exact runs is documentation only reuses that result after the docs checks; `exact=True` (always for a release) never does. `action="checkpoint"` pushes the `ci/*` branch without waiting and returns `requiredWorkflowsVerified: false`; gate it later with `action="push"`. `action="checks"` queries only runs attached to a full SHA and returns at the first failure. `action="abandon"` cancels unfinished runs of a candidate and records it, keeping its branch; `action="cleanup"` deletes `ci/*` branches that `dev` contains or whose finished runs are older than `max_age_days` (default 7), never one with an unfinished run, and ages a branch without runs from the first cleanup that saw it. The [pre-merge CI gate](../development.md#pre-merge-ci-gate) lists every rule.
   Failed-log excerpts select error context and the final summary from the complete
   command output, then enforce an 8,000-character response bound. If more context
   is needed, use the returned exact run ID to inspect its failed log.
   Windows package CI also runs the native check-lease and receipt-fingerprint
   tests; Linux agent-tool discovery alone cannot verify Windows ACL/lock behavior.
6. Use `release_workflow` only after an explicit user release command. It fast-forwards `main` from verified `dev`, starts agent-owned visual review, gates on exhaustive VPN integration plus the exact-SHA visual receipt/status, and dispatches the manual publisher.

Managed checks hold an exclusive checkout lease for execution and receipt
publication. A concurrent caller returns busy before running checks; observe the
existing run rather than deleting the persistent lock file. Dry runs do not
acquire a lease. Direct Gradle commands still require a single coordinator.
If a check runner exits while its child survives, reobserve that child before
starting another build; the lease cannot establish an orphan's terminal outcome.
Pre-push captures source content before and after checks and refuses to publish
a new receipt when content changes during validation. Freeze edits, wait for the
current run to exit, then run a fresh pre-push tier.

Managed checks also compare the loaded runner, build-environment, checkout-lease
and output-retention source digests with current files before inspection or a
dry-run plan, between commands and before receipt construction. Changed or
unreadable source refuses the check with a finite `check-source` blocker. Use
`./agent_tools/mcp_tool.sh run-checks --level prepush` or restart MCP. An older
daemon cannot acquire this guard retroactively. The hashes assume trusted fresh
startup; they detect changes and do not make receipt publication atomic.

The actual OpenSSH option-parser unit tests use `openssh_option_probe` for
config-free local `ssh -G` queries only. It keeps the five-second per-attempt
deadline, permits two attempts only on `TimeoutExpired`, retains the original
exceptions/partial streams, and waits for the original owned parser to be reaped
before a successor. Exhausted timeouts and nonzero/semantic failures still fail.
The helper rejects connections, remote payloads and executable configuration
hooks. It is not used to retry SSH transport or native mutations. Qualified
macOS stacks locate one Session parser stall in default service-name lookup
awaiting Directory Services; the host latency trigger remains unknown. Actual
parser fixtures use documentation numeric endpoints before real argv constructors
and explicit original ports, retaining assertions and real `ssh -G` execution.
The declared service-boundary regression does not claim remote SSH/auth repaired.

`prepare_start` deliberately blocks when a fetch fails, branches diverge, a dirty branch other than `dev` would need switching, or a dirty behind-`dev` worktree would need pulling. Resolve the reported condition explicitly and rerun it.

## MCP Tools

New work takes its environment and connection context explicitly. An original
operation identity can address its own status, diagnostics or closure; it cannot
select a default guest, account, home, boot session or source for new work.
Retired attempt-specific starts fail before dispatch. The current repair's closed
VMs and connections must stay closed; a status query never restores them.

`macos-fixture-stage-start` prepares only the modes of an already supplied,
verified fixture pair in an already running Tart guest. It takes schema version 1,
canonical `correlationId`, full `sourceSha`, `fixtureReceiptArtifactId`, `guestRoot`,
`baseVersion`, `targetVersion`, and each package's `Sha256` and `SizeBytes` fields
prefixed with `base` or `target`. Its exact `environmentContext` is
`provider: "tart"`, `vmName`, `guestUser`, `guestUid`, `guestHome` and
`guestBootSessionUuid`. There are no previous-guest or account defaults.
The registered fixture receipt supplies authoritative versions and package
metadata; both registered DMGs and the receipt remain held through closing.
The saved helper reobserves the account, home and boot session before accessing
the owned root, verifies both files before changing either mode, and retains a
create-only effect intent. `macos-fixture-stage-status` and
`macos-fixture-stage-collect` take only the original `correlationId`; status may
inspect the original intent but never repeats the mutation. The historical
`macos-fixture-guest-stage-start` is retired and its original status/collection
routes remain. No stage action starts or restores a VM or establishes product
acceptance. Programme transfer uses stdin in bounded chunks and executes a saved,
hash-checked filename; the outer command stays within 60,000 bytes.

A Linux VM host's creator, libvirt lifecycle and creator pre-VM proof refuse
unless `~/.cache/vpn-control-fixture-storage` is enrolled and every writable disk of
every running VM there is claimed; no writer creates that state. Set it up once with
`python3 scripts/fixture_storage_host.py --host <host> enroll`, inspect gaps with
`coverage` (read-only) and claim running fixtures with
`register --fixture <linux|windows>:<deploymentId>`, which binds each claim to the
fixture's exact QEMU process and never changes a VM.

### Generated SSH programs

`ssh_workflow` accepts generated Python programs through four actions:

| Action | Inputs | Behavior |
| --- | --- | --- |
| `program-start` | Explicit `host`, structured `transfer` below | Admit one immutable request and start its retained owner. |
| `program-status` | Same host, `identity={"operationId":"<original UUID>"}` | Observe the original operation without submitting another program. |
| `program-collect` | Same original identity | Return retained output evidence and terminal or pending state. |
| `program-reconcile` | Same original identity | Observe the original remote owner, restoring transport if needed; never submits another program. |

The start payload is:

```json
{
  "operationId": "<new canonical UUID>",
  "program": {
    "language": "python3",
    "source": "print('hello')\n",
    "args": [],
    "cwd": "/absolute/observed/target/directory",
    "targetContext": {
      "kind": "ssh",
      "uid": 1000,
      "principal": "<observed configured user>",
      "home": "/absolute/observed/home",
      "bootId": "<observed current host boot UUID>"
    }
  }
}
```

Every context value must come from current qualified evidence. The explicit
configured route must be live; an unavailable old selected connection is refused,
never renewed or replaced implicitly. Prepare a fresh connection with a new
identity when required. Keep credentials in their existing private-file inputs,
outside supplied program text.

New independent nested test connections use a five-hour idle persistence limit
(`ControlPersist=18000`). This changes neither connection-attempt nor program
deadlines. Historical connections retain their original policy and identity.

The owner measures the complete configured SSH command. Oversized Python source
uses the existing verified saved-file transport before execution; the 60,000-byte
command bound is unchanged. If an inline launch instead receives the operating
system's `E2BIG` error before creating any child, the owner records that refusal
and selects one saved-file plan for the same immutable program and arguments.
Error text, SSH exit 255, timeouts and disconnected or uncertain outcomes never
trigger this fallback. Both source text and its rendered carrier have an
8 MiB limit. Execution preserves Python `-c` semantics, including `sys.argv[0]`,
an empty stdin and the supplied argument boundaries; it does not promise a
`__file__` value. The target reobserves its principal, home and boot before user
code, and opens the explicit working-directory chain without following symlinks.

Repeated matching starts reconcile the original operation. A conflicting request
under its UUID refuses. Observation deadlines return pending state; disconnected
or unproved results remain unknown. Neither status, collection, stderr text nor
SSH exit 255 authorizes another execution. A terminal result requires the original
process, both raw stream EOFs and source closing checks. Results retain transport
choice, source and command sizes, output counts and hashes, and the original exit
code. An interrupted or failed collector keeps its original resources until their
closure is established. New jobs run under a durable remote owner that outlives an
SSH disconnection, and `program-reconcile` observes it afterwards. Legacy foreground
jobs cannot acquire that ownership retroactively, and reconnecting does not resume
them. An idle master timeout applies only when no client session is active and does
not interrupt an active command.

Worker failures retain bounded private phase, exception message, structured
traceback and typed admission details. The collector captures the same existing
status observation without querying again. Public results expose only evidence
size, hash and overflow metadata. A diagnostic capture or write failure preserves
the primary error and ownership; it does not authorize a retry. Initial admission
inside the validated operation directory is covered; earlier bootstrap, import
and intent-read failures are outside this diagnostic scope.

The public path currently supports Python on configured SSH hosts from a POSIX
coordinator. Other coordinator platforms refuse before importing the POSIX owner;
they do not submit a program. Windows
PowerShell has a separately tested saved-source planner; it is not yet a public
execution target. Its ScriptBlock semantics and inner QGA process custody require
their own direct and matching MCP qualification.

The current desktop MCP connection does not hot-reload server code. A fresh
STDIO MCP server and retaining SDK relay can qualify these actions without
restarting the old server or disturbing its operations. The dedicated
`agent_tools/ssh_program_mcp_client.py` client records real initialize/list/tool
protocol traffic; CLI function calls alone are not equivalent to that proof.

`vm_workflow` provides argument-driven Windows VM actions:

| Action | Exact inputs | Result scope |
| --- | --- | --- |
| `windows-vm-deploy-preflight` | `spec` | Read-only media, dependency, port, disk and KVM checks; no reservation or VM. |
| `windows-vm-deploy-media` | `spec` | Read the exact ISO's image names, editions, architectures and languages; no VM required. |
| `windows-vm-deploy-resources` | `spec`, `credentialFile` | Explicit privileged host resource census; no VM effect. |
| `windows-vm-deploy-start` | `spec`, `setup`, `credentialFile` | Create-only blank VM with capacity reservation and immutable original intent. |
| `windows-vm-deploy-status` | `deploymentId`, `credentialFile` | Observe the original instance or positive original-actor absence after stop. |
| `windows-vm-deploy-stop` | `deploymentId`, `credentialFile` | Consume one stop intent after exact original actor reidentification; never replay. |
| `windows-vm-deploy-release` | `deploymentId`, `credentialFile` | Release this deployment's own running reservation on fresh proof that its VM cannot run; never stops, never replays. |
| `windows-vm-deploy-qualify` | `deploymentId`, `operationId`, `credentialFile` | One fixed read-only guest setup/account query, with a retained guest PID. |
| `windows-vm-deploy-qualify-status` | Same qualification inputs | Collect that original PID/terminal; never submit another query. |
| `windows-vm-deploy-secure` | `deploymentId`, `operationId`, `credentialFile` | After qualification, rotate the setup administrator secret, disable automatic logon/task and remove credential-bearing setup media/caches. |
| `windows-vm-deploy-secure-status` | Same secure-operation inputs | Collect the original guest operation and finish only its proven post-success media cleanup; never change the password again. |
| `windows-vm-deploy-frame` | `deploymentId`, `operationId` | Capture one owned console PNG and return a verified private coordinator file. |
| `windows-vm-deploy-frame-collect` | Same frame inputs | Return that exact saved frame again, without another capture. |
| `windows-desktop-test-start` | `deploymentId`, `operationId`, `sourceCommit` | One complete `:desktopApp:test` of that 40-hex local commit in the owned fixture, as its ordinary user; one durable job, never replayed. See [In-guest desktop tests](#in-guest-desktop-tests). |
| `windows-desktop-test-status` | `deploymentId`, `operationId` | Observe that original job; once it ends, copy back its XML results, console log and summary. Never submits. |
| `windows-desktop-settle` | `deploymentId`, `operationId` | Settle the fixture user's unlocked desktop before a UAC review: probe the foreground in that session (a one-shot InteractiveToken pythonw task running the owner's own read), send one burned `Esc` only while Start, Search or a shell flyout holds it, probe again, at most two `Esc` in all; any other holder is refused by name with no key. Every probe writes a typed result, a probe error included (`desktop_probe_failed`), and returns the task's `LastTaskResult` and the probe's stderr. Keeps a frame before and after (`.runtime/windows-desktop-settles/<operationId>/`). A repeat only reads the original's terminal. Prompting rows never call it: they still refuse an unsettled desktop. |

Reusable generalized images (Python API in `agent_tools/windows_vm_deploy.py`;
no MCP action yet). `create(root, spec, setup, credentialFile)` lists the
published images on the spec's host (`images`, read-only) and starts a
copy-on-write clone of the newest image younger than 30 days whose installer,
driver and firmware asset pins, disk size, edition and locale all match;
otherwise it performs a blank start with a restricted network (QEMU user
networking with `restrict=on`, so the future template never reaches update or
store services) and returns
`nextAction: generalize-and-capture-after-qualification`. A qualified original
becomes the template with `generalize(root, deploymentId, operationId,
credentialFile[, status_only])`: the guest (SYSTEM, through the guest agent)
blocks automatic device encryption and decrypts, removes the fixture accounts,
Windows' temporary OOBE accounts (`defaultuserN`), profiles, autologon, setup
task and state and cached answer files, arms one automatic logon of the
built-in Administrator with a random password made in the guest, and restarts.
Sysprep is never run as SYSTEM: Microsoft does not support it, and on Windows
11 24H2/25H2 it skips XAML package registration so clones crash Explorer at
their first sign-in. In that Administrator's elevated interactive session the
final step clears the logon and replaces the password, removes any remaining
temporary account, waits for the XAML packages, removes the guest agent and
serial driver, asserts a built-in-only account and profile baseline and runs
`sysprep /generalize /oobe /shutdown /mode:vm`. Status-only calls never
resubmit and report `generalize-running`,
`generalize-failed` (read-only probe once the restored agent answers) or
`generalized-stopped` after positive actor absence. A new generalize operation
retires an earlier attempt only when that guest refused before its first
modification (`PRE_EFFECT_REFUSALS`); the refused records are kept.
`capture_image(root, deploymentId, operationId, credentialFile)` refuses a
template whose recorded QEMU network was not restricted, whose recorded
generalize result did not arm the Administrator-session sysprep, that a host
stop ended, or whose guest reported a failure (a probe-reported failure stays
`generalize-failed`). Before capture, take `disk_logs` of the stopped template
and require `windows_vm_image.template_evidence_ok`: Sysprep's success tag, no
failure record, and the final step's context and transcript showing the
built-in Administrator's elevated interactive session with no fixture or
temporary profile (capture itself runs without root and cannot mount the disk).
Capture then moves the
stopped disk and copies the firmware variables and TPM state into
`<root parent>/vpn-control-windows-images/<operationId>/` (directory 0500,
files 0400, `manifest.json` with asset pins, OS facts, template network and
file identities) and publishes it atomically. Windows does not read a clone's
removable-media answer file after generalization, so sysprep receives one
fixed, secret-free image answer file (manifest schema 6, which also records
the sysprep principal) whose specialize step
only runs the clone's own seed `clone-specialize.ps1`. That script embeds the
clone's seed `Autounattend.xml` at `%WINDIR%\Panther\Unattend\Unattend.xml`,
which Setup discovers at the beginning of the oobeSystem pass, and stages the
unchanged `initialize.ps1` for `%WINDIR%\Setup\Scripts\SetupComplete.cmd`,
because Task Scheduler is not running in the specialize pass after
generalization. `SetupComplete.cmd` runs it as SYSTEM after Setup, then deletes
the clone answer. It never touches Setup's annotated cached answer in
`%WINDIR%\Panther` or the `UnattendFile` registry pointer. Every
`RunSynchronousCommand` `Path` stays within Windows' 259-character limit; a
longer one makes Setup reject the whole answer file. Older image schemas are
never listed or cloned. Clones thereby rerun the unchanged blank answer file,
fixture script and guest-agent installation, so qualification and secure are
unchanged; a clone start verifies the manifest digest and file identities (no
per-clone rehash), receives the image's TPM state and firmware variables, and
boots its disk with normal networking and without the installer key press.
Images never auto-encrypt. Release a template's own claim only after its
`generalized-stopped` absence.

A new clone may carry a second Administrators account, the approving
administrator of `windows-public-update.different-admin`: its setup adds
`secondAdministrator`, a name distinct from `user` and `administrator`, and no
`purpose`. `start` makes its own `second-administrator.secret` beside the other
credential files and sends it with them only on stdin. The clone's answer file
creates it in Administrators before the fixture administrator, and it never
signs in. The Windows 11 credential prompt still offers the fixture
administrator first (native NE3, run `62eec3c9`), so `windows-uac-decision`
reaches the second one through its reviewed keyboard route
(`visual-and-platform-evidence.md`, Windows UAC decision). A setup without it keeps its exact answer file, credentials and
scripts. A
blank install refuses it (`deployment_second_administrator_clone_only`), because a
blank install becomes the next image template, and `generalize` of such a clone
refuses it too (`generalize_second_administrator`). Existing clones and images are
unchanged. Qualification reads the account like the fixture administrator, and
`setupReady` also needs it enabled, in Administrators and distinct from both
fixture accounts. Secure rotates the fixture administrator's secret alone: the
second account has no automatic logon, and its setup secret leaves the seed media
and answer caches with the rest. Its secret stays `second-administrator.secret`,
which only `windows-uac-decision` reads.

The guest-agent install waits for the end of Windows' first boot, not only its
machine phase. Windows sets `OOBEInProgress` 0 and `IMAGE_STATE_COMPLETE` before
the user OOBE runs in the temporary `defaultuserN` session, and that phase can
still fail, reseal the machine to OOBE and restart it. Clones `db6df990` and
`23824f97` had their agent install in flight then and stayed in OOBE for good.
`install-agent.ps1` therefore starts Windows Installer only once an account that
is not a temporary OOBE account owns the console
(`Win32_ComputerSystem.UserName`). If the machine phase is still incomplete when
its 15-minute wait ends, it installs the agent only to make that state
observable: `ready.json` records `setup-incomplete` and the task ends 75. A
complete machine phase without such a console user ends 73 as before, and the
fixture's next logon runs the task again. Qualification names a machine phase
that is incomplete after the task ended 73 or 75 `setupFailure:
first_boot_oobe_stuck` (`windows_vm_guest.setup_failure`), with the next action
`replace-fixture`: stop the clone with its disk kept, release its reservation
and create a new clone. Nothing types into the OOBE page or forces setup state;
a stopped first-boot OOBE never completes by itself.

Fixtures take no unexpected updates. `windows_vm_unattend.UPDATE_POLICY` runs
in the fixture's first-boot initialize script and sets the machine policies for
Windows Update (`NoAutoUpdate=1`, `NoAutoRebootWithLoggedOnUsers=1`) and the
Store (`AutoDownload=2`), sets OneDrive's `PreventNetworkTrafficPreUserSignIn=1`,
then disables the Edge updater tasks, every OneDrive update task (per user, per
machine, v2) and the Edge updater services. It does not touch Defender. OneDrive
has no supported switch that stops its updates: the running sync app updates
itself and registers its update task again afterwards. The fixture user never
signs in to OneDrive, so that policy, read before the first logon, keeps the
unconfigured app from starting and checking for updates. A failure there prints
`FIXTURE_UPDATE_POLICY_UNAPPLIED` to the transcript and does not stop setup.
`windows-vm-deploy-qualify` requires only the `NoAutoUpdate` and `AutoDownload`
values. Edge registers its update tasks after first setup, so
`windows-vm-deploy-secure` reapplies the whole policy before its one-shot credential
effect, and a failure there stops secure with no credential change.

A running raw Windows fixture reaches the readiness routes through a private
alias from `readiness_windows_registration` (no public route). `register` writes
one immutable descriptor bound to the current source pins, so any pinned source
change needs a new alias and old aliases are never rewritten. Each capability has
a qualification file naming its direct native evidence; the writer stamps the
current pins and does not check that evidence, so running it on those pins is the
operator's duty (TEST-002).
A fixture with `reboot` runs the full idle census on every observation, about 50 s
each, so a desktop alias (`transport`, `wake_display`, `login`) and a lifecycle
alias (`transport`, `reboot`, with the host credential) stay separate. `login`
needs reviewed screen crops per console state: `login_enrollment_packet` submits
the private `login-screen-pin`, `login-lock-fixture`, `login-field-capture` and
`login-original-screens` modes, and `reviewed_profile` builds the crops from a
reviewed lock frame and field frame. Crops are the account name and password box,
never the avatar, which rerenders one level differently across boots. The gate
allows no difference, so another rerender refuses safely with nothing typed.

After the first real sign-in on a clone, an edit to the remote packet, instance,
guest session or embedded login source refuses every later sign-in on that clone,
by design: `windows_login_prior_source_untrusted` directly, and
`recovery_dispatch_attempts_exhausted` from `readiness-ensure`. Finish those edits
before the first submit; afterwards use a new clone.

Host image maintenance uses the same Python API. `images(root, spec)` lists the
published images read-only. `retire_images(root, spec, imageIds)` deletes exact
superseded images and refuses, per image, the current schema or an image whose
files a running process holds open. `vm_inventory(root, spec)` reports home and
disk-file sizes and the visible VM processes read-only. Instances execute QEMU
and swtpm through a pinned `/proc/self/fd/N`, so processes are recognised by
their executable (`/proc/<pid>/exe`) as well as `argv[0]`.
`vm_cleanup(root, spec, paths, keep)` deletes an exact approved list of absolute
paths strictly inside the fixture home, never a kept path. It refuses everything
while any QEMU, swtpm or emulator process runs, including a descriptor-executed
process whose executable cannot be read, and refuses each path that a process
holds open. `libvirtd` alone does not block; `virtqemud` matches `qemu` and
does. `disk_logs(root, deploymentId,
credentialFile)` reads Windows setup logs from a stopped original's disk
read-only.

A deploy reply that the credential-bearing gateway cannot verify stays UNKNOWN
(exit 3, `source_stage_native_unverified`); nothing is replayed. The private
`.runtime/windows-vm-deploy/<correlationId>/native-stdout.private` then names one
closed `reason` token (or `unclassified`) and the custody's closed `capture`
facts (`complete`, `returnCode`, `timeout`, `refusal`), never stream content.
Recover with a read-only status of the original and, when it booted, the
canonical `_mark_running`.

`spec` contains `deploymentId`, configured `host`, absolute new `root`,
`memoryMiB`, `cpus`, `diskGiB`, `vncPort`, `headroomMiB` and `assets`.
Assets are exactly `installer`, `drivers`, `firmwareCode`, `firmwareVars`, each
with an absolute host `path`, exact `bytes` and lowercase `sha256`.
`setup` contains exact `imageName`, `locale`, ordinary `user` and a distinct
`administrator`. `credentialFile` is an explicit absolute coordinator path to
an owner-only single-link credential file; its contents are not MCP arguments.
Host alias, principal, media paths and VM identity have no prior-attempt defaults.
Image name and language must both exist in the installer. Start checks them
before credentials/reservations and again on the held installer before creating
the root. The coordinator captures all 16 verified source files of pinned
`pycdlib` 1.14.0 in the saved programme. The Arch host needs no reader package
installation. The ISO/WIM read uses seeks, with bounded uncompressed XML metadata;
unsupported or ambiguous formats refuse. A single-image ISO cannot silently
override the requested edition.
The host must provide the qualified Arch/KVM dependency profile. Root paths must
fit Unix socket limits and cannot contain QEMU's comma delimiter.

Complete source is saved before transport, transferred as bounded chunks and
invoked by its hash-checked filename. Pending/unknown claims remain counted,
including positively bound host aliases. Reservation consumers of an MCP result
use `windows_vm_resources.mcp_measurement(value, deploymentId)` to validate the
explicit envelope and strict native facts separately. That conversion grants no
freshness or host-action authority. Source beforeimages and original start
custody are retained before VM effects. A duplicate or uncertain start is never
replayed. `booted-observed` reports host process facts, not completed Windows
installation or product acceptance; `productReady` remains false. Native VM
and product qualification are recorded separately in the current WIP.

Status, stop, scenario host setup and every other caller of the instance
`process()` check identify a running QEMU or swtpm by its start record: the same
PID and process start ticks, the same command line and digest, the same owner,
and a `/proc/<pid>/exe` inode with the recorded device, inode, mode, owner,
size and mtime. A package upgrade that replaces the binary on disk unlinks the
inode the process still runs, which changes only its link count and ctime, so
those two fields are evidence, not identity. Then `booted-observed` (status or
start) and a stop's `stopped-observed` add
`executableReplacedOnDisk: {qemu|swtpm: {nlink, ctimeNs}}` for each admitted
actor whose recorded executable was replaced. Any other change still refuses
with `instance_process_changed`. New starts pin and record whatever binary is
installed at start time. A lifecycle restart lineage pins the on-disk binary
and its digest, so it still refuses with `instance_lifecycle_executable` for an
instance whose binary was replaced, because that binary can no longer be
relaunched.

Qualification reports actual OS, setup, account groups, profile and service
facts. `setupReady` also requires the requested image/locale and an observed
ordinary session. The fixed noninteractive PowerShell source suppresses progress
records; other stderr and truncated/failed output still refuse. Security setup
passes the final generated administrator credential through guest stdin, verifies
it with a native logon, and retains acknowledgement before waiting. Its original
intent fences all password/media effects. Missing acknowledgement never permits
replay. It preserves the current ordinary session; a later sign-in uses the
private generated user credential. These facts do not attest a product token,
package, GUI/CLI scenario or visual scene.

The secure recovery route also accepts an authenticated original resource-phase
`ValueError` with no effect check token. The complete original producer and
terminal transport must match; resolution proves the same original actors and
absence of secure and qualification effect records before fencing a distinct
continuation. Other unknowns remain refused. An observer failure never permits
replaying the original secure call.

The recovery producer preserves the original optional image identity or
restricted-network setting. Both are validated with the normal deployment
validators and remain mutually exclusive.

Frame return has a separate bounded output budget. The command limit stays
60,000 bytes: only a short filename/hash invocation crosses the command boundary.
PNG length/hash and source custody must close before the coordinator returns its
file path. Frame operation IDs are create-only; collection reads the original
receipt. No arbitrary guest command, source body, remote file path or readiness
override is accepted by these actions.

`stopped-observed` requires positive absence of both original actor identities.
Stop preserves the VM root, disk, evidence and reservation. Release the exact own
reservation only after fresh closure evidence; archive/purge is separate. A lost
quit response stays recorded as such. Status never repeats quit or a signal.
UNKNOWN diagnostics contain bounded phase/class/check identifiers, with no raw
exception text. Reservation admission refusal reports BLOCKED with
`vmSubmitted=false`, retains preparation evidence and never discards claims.
Specialize stages a protected SYSTEM task; guest-agent MSI waits for completed
Windows setup. Installed-OS locale and ordinary autologon are explicit answer-file
settings; a running QEMU alone does not establish that they completed.

`windows-vm-deploy-release` releases a stopped or rebooted-away deployment's exact
own reservation. It lives in its own module, `windows_vm_reservation_release`, which
only reads and calls `windows_vm_deploy`, `native_environment` and
`windows_vm_resources`, whose bytes the Windows readiness source pins and frozen
sign-in packets bind. It reads the deployment's own start
intent and private `reservation.private.json`, `running-reservation.private.json`
and `boot-result.private.json`, and touches only the inventory row with exactly
that identity. It needs one of two fresh proofs that the VM cannot run.
(a) Clean absence on the reservation's own host boot: a fresh resource census of
that boot lists no original QEMU, and the read-only status (never a stop) reports
`stopped-observed` with `positiveAbsence` for the bound original QEMU and swtpm;
status itself refuses any other boot with `instance_host_epoch`.
(b) Ended host epoch: a fresh census reports another `hostBootId` than the
reservation's and no original QEMU. A reboot ends every VM of the old epoch and a
deployment is create-only, so (b) neither needs nor replays a stop, including one
that ended UNKNOWN. Anything else is BLOCKED with a finite `release_*` reason and
releases nothing: an unknown or unreachable observation, a running instance, a
foreign or mismatched identity, a pending row, an inventory that changed after
its pre-observation digest, or another release of the same deployment in
progress. With the digest unchanged under the inventory lock, it retains
`.rag_index/windows-vm-deploy-releases/<deploymentId>.authorized.<correlation>.json`,
marks the row's job absent with a correlated terminal receipt and releases it
through `native_environment.release_environment`; the terminal is
`<deploymentId>.released.json`. Each attempt's request, census, status and result
are under `.runtime/windows-vm-deploy-releases/<correlation>/`. A repeat returns
the retained terminal (`idempotent: true`). After a lost reply it reconciles by
reading: a row gone after this action's own authorization is `released` with
`reconciled: true`. It never releases twice and never replays. Start is unchanged:
a start that admission refused before any VM effect may run again after a
release, with its original setup and credential file.

The 36 old Windows VM setup/preflight actions listed in
`agent_tools/windows_vm_setup_policy.py` return
`historical_windows_vm_setup_retired`; their original status/collection routes
remain available. CP117-only `forward-open` and the old boot-pinned
`environment-status(privilegedHost=true)` shortcut are also retired. Use the
new resource API with explicit inputs. Fixed historical diagnostics retain their
original scope and cannot supply admission for a fresh deployment. Fixed historical
CP117/MSI/fixture new-start and rebase actions also refuse, including
`windows-msi-base-start-from-transfer`. The two historical HTTP transfer
multiplexers reject their prepare/stage/listener/download/create/extract submission
phases; their original status, collection, diagnostics and cleanup remain available.
A phase argument cannot bypass the new-work fence.
The hosted `windows-msi-fixture-dispatch` builds packages solely from explicit source,
base version and correlation inputs. It does not inspect a guest; installation
admission separately verifies the selected deployment and installed version.

Named Windows input profiles take an explicit validated profile root and
session ID (1..16383); installed/task roots stay beneath that profile. The
supported token policies are explicit: `ordinaryFilteredAdmin` requires elevation0,
elevationType3, administrator membership present but disabled;
`ordinaryStandardUser` requires elevation0, elevationType1 and no administrator
membership. All fields retain strict types; mixed or elevated tokens refuse.
The renderer and every role/console/impersonation check use the selected policy.
Connected QMP/QGA sockets must have the expected kernel PID/UID and full current
process identity before any send. Choosing a profile proves neither native
admission nor completion of a UAC/product operation.

Native adapters now compile captured source bytes into a private package per
request, including local script dependencies. They bypass cached modules and
`.pyc` files, keep imported source under physical custody through calls, and
isolate import-path changes. A changed server requires the fresh-process route;
ordinary dotted stdlib imports load their requested submodule before the scoped
`importlib` view is refreshed, while repository imports keep their source custody.
The custody primitive itself is authenticated before its top-level code executes:
POSIX holds bounded nofollow file and ancestor descriptors; Windows holds native
source handles. The bootstrap remains held until the full request takes custody.
No current file hash is treated as proof of an old executing implementation.
New v2 nested channel intents retain source capsules for read-only verification
of positively ended records across revisions. Their authenticated peer identity
is observed at first readiness and must remain identical; old unknowns never
become launch authority. Original v1 readers remain scoped to their old evidence.

`ssh_workflow(action="windows-caller-file-stage", host="archlinux",
timeout_seconds=60, transfer={"sourceFile":"<absolute .runtime file>",
"sourceSha256":"<SHA256>", "correlationId":"<32 lowercase hex>"})` saves
and compiles the complete caller and stage-only gateway programme locally before
submission. It streams bounded chunks through stdin into an exclusive private
file on Arch, then checks the physical file's size, hash, ownership and generation.
Both outer commands remain below 60,000 bytes. The existing 8 MiB file ceiling
also bounds the rendered gateway programme; escaping can make a large caller
refuse locally. Each phase has a fixed 60-second observation budget. No supplied
caller is executed and no timed server, application operation or VM is started.
Partial transfers and unknown outcomes remain under their original correlations;
no overwrite, replay or selected-channel adoption is offered.

`windows-caller-file-receipt` takes its original configured host alias and only
`identity={"correlationId":"<original 32 lowercase hex>"}`. It reads preserved
local custody without connecting. An authentic closing record is required;
missing closure or retained UNKNOWN cannot become a successful stage. Even a
recorded stage returns `remoteReadiness: false` and `nativeActionAllowed: false`.
A separately reviewed short filename invocation must freshly verify the saved
source, hold it through the original child, retain both complete streams, and
close its scenario and scoped cleanup before native acceptance is claimed.
While MCP caches predecessor code, use the fresh-process `mcp_tool.sh
ssh-workflow` adapter with `--transfer-file` or `--identity-file`. These are two
narrow actions on the existing SSH tool, not a general remote executor.

Existing operation owners also handle oversized generated Python carriers
automatically. The SSH builder measures the fully quoted configured route before
submission. Up to 60,000 bytes uses the existing command path; a larger supported
`python3 -c` carrier becomes an immutable transfer plan. At the actual submission
boundary, the owner saves the complete source locally, streams it in chunks of
at most 65,536 bytes to an exclusive private remote file, and invokes a short
filename/hash loader. Source size remains limited to 8 MiB. Original arguments,
stdin, streams, exit status and operation admission remain with the same owner.
The transfer binds the current configured principal and observed account/home/boot
session, and revalidates the saved source and connection context through closing.
Local and remote execution intents are create-only. A partial transfer, timeout,
disconnect or uncertain execution is retained under the original identity and
cannot trigger another submission. No stderr phrase, including a command-size
error, authorizes retry of a possibly submitted operation. Unsupported oversized
shell, module or privilege forms refuse before transport. This automatic path
adds no public command executor and starts no VM or historical connection.

`ssh_workflow(action="connection-channel-prepare", host="<configured alias>",
identity={"correlationId":"<canonical UUID>"})` creates one isolated configured
two-hop connection channel. `connection-channel-status` accepts the same host and
identity and only observes it. `connection-channel-ensure` accepts that identity
plus an optional exact `receiptSha256` and selects only an admitted route.
The direct prepare/status actions use the same host and correlation schema;
`connection-direct-channel-select` additionally requires the actual returned
`receiptSha256`. Timeout is an exact integer in `1..60`. These connection-only
actions accept no command, path, transfer, device or extra identity fields.
Host aliases match `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}` and must resolve to a valid
exactly-two-hop nested peer in the captured configuration. Account, UID and boot
identity are observed from that authenticated peer. No literal host alias or
historical UID/boot selects the new operation.

New prepares, including `archlinux`, use host-scoped journals under
`.rag_index/ssh-fresh-nested-channel/hosts/<host>` or
`.rag_index/ssh-direct-nested-channel/hosts/<host>`. Selections are also host-scoped
under `.rag_index/ssh-channel-selection/hosts/<host>`. Correlations must remain
unique across both providers, hosts and legacy journals. Cross-host/provider
collisions and duplicate legacy/scoped records refuse. Exact original identifiers
can read their legacy records only without a scoped conflict; new work never
adopts or rewrites them. UNKNOWN remains observation-only and cannot authorize
another launch. Explicit unavailable or malformed selections refuse without a
fallback connection. Snapshot refusal is not an authentication failure. Use the
fresh `mcp_tool.sh ssh-workflow <action> --host <configured-alias>
--identity-file <local JSON>` fallback while the server has cached predecessor
code. Native connection acceptance remains separate from local fixture tests.

`connection-direct-channel-prepare` explicitly creates a fresh configured gateway
connection and one owned inner channel when historical outer-session authority
cannot be reused. It uses a separate create-only journal and never adopts or
rewrites old session history. Its identity is the same canonical UUID shape;
`connection-direct-channel-status` observes that original correlation, and
`connection-direct-channel-select` additionally requires the actual returned
`receiptSha256`. Selection binds current complete inventory, credentials, keys
and source, then lets normal managed workflows reuse only that owned inner socket.
These POSIX coordinator actions accept no arbitrary command, transfer or device.
Unsupported coordinators return finite UNKNOWN before private admission.

The following historical bridges are original-record compatibility only; they do
not migrate global history into new host-scoped admission. Completed DIRECT
history retains its original source and receipts. A finite
reviewed predecessor bridge permits the known provider/MCP transition only after
authentic terminal intent and READY custody checks; all other source pins and
typed intent fields must match. Missing, live, unknown or altered history refuses
before a new intent or SSH child. A terminal record cannot erase its READY receipt
reference. Historical files are never rewritten. Other future source transitions
remain refused pending separately reviewed coverage; this is not a general
source migration or native connection acceptance result.

The closure-source bridge permits only the reviewed2a384a to0fac47 bounds
extension, with the actual current closure image hash checked. Its b1a provider
predecessor may change only provider self-source plus that closure pin; it cannot
combine the older MCP transition. The prior b957/f569 bridges retain their existing
reviewed deltas. All other source, typed intent and terminal/READY custody checks
remain required. Public historical source fixtures and complete private-TempFS
provider regressions run through ordinary agent-tool discovery.

Set final source-leaf modes before any retained reader opens them. Finish full
hash, descriptor generation and named-path closure and close all readers before
immutable handoff. Changing permissions while readers remain held is source
drift even when bytes and SHA are unchanged. Fresh owned output directories
must retain the writable mode required by their schema; do not seal them early.

DIRECT status forwards the existing private inventory diagnostic callback without
changing the public result, raw capture or route options. Retained consumers may
record the bounded sanitized inventory classification separately; publication
failure does not promote UNKNOWN to readiness. An observed local inventory refusal
does not establish an SSH authentication or network fault. Historical91655 retains
its unobserved underlying cause even though later local acquisition succeeded.
The finite reviewed predecessor bridge covers the exact callback-only DIRECT
source transition and preceding provider; all other pins and terminal/READY custody
checks remain required. New routine tests guard POSIX fixture imports before Windows
discovery skips and retain the actual unsupported-module discovery regression.

Prepare, select and the admitted workflow must execute promptly: the existing
inner master expires after60 idle seconds. Preauthor the complete flow before
preparing it. A lost or UNKNOWN observation requires status on the same original
correlation; it does not authorize a second producer. After positively observed
end, a new explicit correlation may create a new channel. Selection and builders
refuse expired channels without automatic fallback. Native MCP equivalence remains
a separate acceptance gate; local fixture and Windows-like import checks do not
prove actual Windows installation or connection recovery.

### In-guest desktop tests

`agent_tools/windows_desktop_test.py` runs one complete `./gradlew
:desktopApp:test` of an exact local commit inside an owned Windows fixture and
keeps every XML result and skip. Its only inputs are `deploymentId`,
`operationId` and a 40-hex `sourceCommit`. The tool makes the source archive
itself with `git archive`: no working tree, filter or line-ending conversion,
so LFS files stay pointers. No command, argument, path or toolchain choice is
accepted.

1. `prepare` (direct only; coordinator network, no VM):
   `.agent_venv/bin/python -m agent_tools.windows_desktop_test prepare
   --source-commit <sha>`. It downloads the CI toolchain: Temurin 17.0.21+9
   Windows x64, Gradle 8.10.2 and the .NET SDK 10.0.403 win-x64 zip that
   `desktopApp/native/windows/toolchain.lock.json` names. It also downloads
   the one package the desktop tests restore from nuget.org with that SDK:
   `Microsoft.NET.ILLink.Tasks` 10.0.14, the SDK's ILLink pack that
   `EnableAotAnalyzer` adds. Each download is used only after its pinned size
   and digests match: sha256, plus the publisher's own SHA-512 for the SDK
   (the lock's) and the package (nuget.org's catalog `packageHash`). The SDK
   zip must be one the runner can extract and must hold its muxer, the SDK
   and the runtime it ships (`desktop_test_dotnet_archive_refused:<code>`).
   The package becomes the NuGet seed: a deterministic zip of one flat local
   folder. A commit whose own lock or `global.json` pins another SDK is
   refused (`desktop_test_dotnet_sdk_unpinned`). It then archives the commit.
   Once per build-definition digest, it exports the offline dependency
   repository: the commit's own wrapper runs
   `:desktopApp:vcdtExportResolution` in a fresh private Gradle home, with the
   Compose and Skiko natives replaced by their Windows x64 variants, and the
   download cache becomes a deterministic Maven-layout zip. The init script
   registers that task as `:desktopApp` itself is evaluated, because the
   build's configure-on-demand looks a requested task up before
   `projectsEvaluated`. The repository has no Gradle dependency verification,
   so the guest never downloads anything; the export is pinned only to what
   the coordinator received, the same trust as CI's own resolution. A cache
   built for macOS would lack the Windows natives. A failed export keeps its
   console log in `.runtime/windows-desktop-test/export-failures/`.
2. `start` (`vm_workflow windows-desktop-test-start`, or the direct `start
   --deployment-id --operation-id --source-commit`) refuses before any
   journal: a foreign deployment (a `windowsUacVisual` clone or an image
   template), an existing operation, an unknown commit and an unprepared one.
   It stages the six archives (source, JDK, Gradle, dependency repository,
   SDK and NuGet seed) into the VM host's content-addressed cache.
   Then it submits one durable host job under `ScenarioExecutor`, journaled
   in `.rag_index/windows-desktop-test-executions`. A lost reply is recovered
   with status on the same operation; a start is never sent twice.
3. In the guest, the host job (`windows_desktop_test_host_job` over the
   scenario host job) first checks the profile drive's free space (the six
   archives plus 11 GiB), then lists the scenario Python and checks the
   worker request's pin bound, all before
   anything is pushed. It publishes the archives as pinned endpoints and runs
   the pinned runner (`windows_desktop_test_guest`) through the ordinary task's
   `qualification` worker action; the worker request pins the interpreter and
   the worker's own source, which the worker requires. The runner works as the
   fixture user in their interactive session and is never elevated. It
   verifies each archive and extracts into
   `%USERPROFILE%\vcdt-<first 8 of operationId>`. The wrapper's own
   distribution folder is seeded and marked installed. The source's
   `gradle-wrapper.jar` runs with `--offline --no-daemon` and an init script
   that replaces every repository with the extracted one, inside a
   kill-on-close job object, at normal priority. `ANDROID_HOME` names a missing
   folder and the test JVMs get `user.home` inside the work folder.
   CI's .NET SDK is extracted into the work folder and run once before Gradle
   (`dotnet --version` from the folder of the source's own `global.json`, which
   the tests copy into every probe). `VPN_CONTROL_TEST_DOTNET` names its
   `dotnet.exe`, `DOTNET_ROOT` its folder, and it follows the JDK at the front
   of `PATH`, as in CI. MSBuild reads every environment variable as a
   property, so `RestoreConfigFile` makes NuGet load only the runner's
   `NuGet.Config`: one local folder holding the seed, with the packages folder
   in the work folder. The probes' own `NuGet.Config`, which adds nuget.org
   for two tests, is not read, and a package the seed lacks fails that
   restore (NU1101) instead of being downloaded. The SDK's first run makes no
   development certificate and adds nothing to the user's `PATH`, telemetry is
   off, and certificate revocation is read offline. `HTTP_PROXY`, `HTTPS_PROXY`
   and `ALL_PROXY` name a refused loopback port: one desktop test sets
   `DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=1`, which the SDK does not read
   as true, and its CLI would otherwise look for workload manifest updates on
   nuget.org. An SDK archive without its pinned layout, a seed that is not the
   requested packages and an SDK that does not report the source's pinned
   version fail their own stages: `extract-dotnet`, `extract-nuget` and
   `dotnet-check`. The runner compares the product processes, the product
   state folders, the user's own NuGet folders and the names in the profile
   before and after: NuGet records a once-per-user migration under
   `%LOCALAPPDATA%\NuGet\Migrations`, which no variable moves without moving
   `LOCALAPPDATA` for every test. It zips
   `desktopApp/build/test-results/test` with the console log and deletes its
   work folder. Once the exit is known and nothing can hold them (the owner
   exited, or no task was launched after the push), one identity-checked
   SYSTEM program deletes the pushed archives; one whose push or verification
   did not complete goes by its endpoint's volume and file index. An UNKNOWN
   exit keeps them. Nothing touches Windows Update or the Store.
   Gradle gets 2.5 hours and the whole task 3.5 hours. The ordinary task's
   owner writes a pending event every 30 seconds and the run collector
   refuses a 512th, so an ordinary task that runs past about 4 h 15 min ends
   UNKNOWN.
4. `status` observes the original job. While the job runs, the reason is
   `desktop_test_running:<stage>:<seconds>s`. Once the job ends, status copies
   the receipt, runner summary, results zip and evidence zip to
   `.runtime/windows-desktop-test/operations/<operationId>/` and writes
   `summary.json`. The summary holds:
   - `toolOutcome`, with `failedStage` naming the stage of a tool failure;
   - `testOutcome`: `passed`, `failed`, `build-failed`, `timed-out` or
     `not-run`;
   - totals, per-class counts, skipped tests, and failed tests, a failure the
     seed caused marked `toolCause: dotnet-packages`;
   - the JDK release, the Gradle version, the SDK version and the version the
     SDK reported, the commit and the archive digests;
   - hygiene: work folder and archive cleanup, guest disk space, any new
     name the run left in the profile, and any of the user's NuGet folders the
     run changed.

A failing test is a completed tool run with `testOutcome: failed`; no failure
is excluded. A test whose probe restore names the seed's source in a NuGet
resolution error (NU1101 to NU1103) is the tool's failure, not the source's:
`failedStage: dotnet-packages`, and the tests' own outcome is kept. A
dependency the offline repository lacks is the tool's failure too
(`failedStage: gradle-dependencies`), even though Gradle names
`:desktopApp:test` for it. An UNKNOWN job exit is still copied back, resuming
any partial copy, and summarized as `toolOutcome: unknown` in
`summary-unknown.json`, but only once every file its receipt names is here and
verified; until then each status reports `copyBack: incomplete` and tries
again. One copy-back or summary of an operation runs at a time; a concurrent
status reports `copyBack: busy`.

### Receipt-bound channel keeper

The historical keeper actions use `host="archlinux"` and reject command, path,
transfer, device and extra identity fields. New `connection-channel-keeper-source`
and `connection-channel-keep` requests are blocked with
`historical_channel_keeper_new_work_retired`. Their fixed historical peer is not
reusable construction input. `connection-channel-keep-status` retains only the
original reader described below; it never prepares or renews a channel, starts a
master, or replays an application job.

| Action | Exact identity and timeout | Result |
| --- | --- | --- |
| `connection-channel-keeper-source` | `{correlationId}`; `timeout_seconds` in `1..60` | Retired new-work refusal before dispatch. |
| `connection-channel-keep` | `{correlationId, receiptSha256, sourceManifestSha256}`; `timeout_seconds=1800` | Retired new-work refusal before dispatch. |
| `connection-channel-keep-status` | The same three identity fields; `timeout_seconds` in `1..60` | Observe only the original keeper intent, process identity and protected terminal result; never start or replay it. |

`receiptSha256` is the exact admitted READY receipt, not a branch, artifact or
remaining-time claim. Supply identity through the CLI `--identity-file` when
using `mcp_tool.sh ssh-workflow <action> --host archlinux`; the keep action also
requires `--timeout-seconds 1800`.

The historical fixed keeper observed the same channel every 15 seconds, for at most 1800
seconds and 120 queries. A gap over 20 seconds stops it, and the final 35 seconds
are reserved rather than starting another query. It retains the original local
PID, birth and session identity, each query's raw evidence before parsing, and
its terminal result. A durably classified nonblocking configuration-lock busy
observation may continue within this same deadline; it remains UNKNOWN until a
later actual READY observation. Other UNKNOWN outcomes stop the keeper.
Borrowers still need their freshest actual READY; keeper completion, a previous
READY or remaining lifetime does not authorize a native action.

The MCP call is synchronous. Its existing child supervision has an 1845-second
timeout around the fixed 1800-second loop. This allowance does not prove survival
of an MCP disconnect or server death, or bound kernel scheduling and I/O. A lost
response, timeout or missing terminal record remains UNKNOWN: preserve the
original identity and use `connection-channel-keep-status`. A consumed keeper
intent cannot launch again. Neither observing nor completed status grants replay,
channel admission or native acceptance authority.

### Shared keeper helpers and routine promotion

The owning child collector, SDK
process/receipt custody, SDK client, byte delivery accounting and stdio relay
use five shared modules: `ssh_keeper_process_owner`, `ssh_keeper_sdk_custody`,
`ssh_keeper_mcp_client`, `ssh_keeper_mcp_delivery` and `ssh_keeper_mcp_relay`.
The owning caller and positive controls must use these same implementations.
These helpers add no MCP action or channel authority.

The routine suite contains 17 controls: three real harmless-child custody
regressions, five SDK accounting/forwarding controls and five controlled SDK
process-topology cases, plus four independent consumer actor checks. Consumer
checks verify each original process separately; they do not require the SDK and
keeper to share a birth or session and do not grant channel admission.
Authenticated historical source specimens preserve the
original REDs; they are test fixtures, never production source or native receipt
adoption. The tests require no ignored source loader or private capture. Missing
SDK or required journal/process capabilities have explicit skips; the three
pure delivery-accounting controls remain portable.

Planned requests, attempted SDK calls, fully forwarded frames and actual server
execution are separate facts. A topology control or source-local GREEN does not
complete direct or MCP app-update acceptance, prove current source/artifact
equivalence, or establish CI success. Retain the original process, raw evidence,
unknown-outcome non-replay and fresh borrower admission requirements above.

### Other MCP tools

`vm_workflow(action="android-api35-remaining-proxy-status", inputs={})` performs
only a fresh read of the fixed completed API35 cleanup0670. It verifies the
original terminal bytes and current stopped owner, settings and Binder state.
Its finite public result grants no installer, replay or product acceptance
authority. Any input field is rejected; full transport evidence stays private.

`vm_workflow(action="android-coldboot-product-api29-observe", inputs={})`
reads the explicitly admitted original API29 emulator generation, installed APK,
full staged CLI manifest, current controller, operations and routing. It requires
stable stopped runtime and preserves old unknown operations. Detailed envelopes
remain in owner-only observation receipts; public output reports bounded fields
and the receipt digest. `productAdmitted` covers these current getters only;
`acceptanceComplete` remains false. It cannot launch, install, reboot, replay or
stop a guest runtime. Source or owner drift yields a diagnostic-only result.

`vm_workflow(action="android-api35-large-routing-observe", inputs={})`
performs two fixed read-only routing reads against the admitted API35 generation.
Each read allows300 seconds publicly,330 seconds for collection and32MiB of
output; the whole transport allows1200 seconds. All routing data must match,
excluding only generated `exported_at`. Owner/revision, stopped runtime,
operations, APK and full CLI-stage generations must remain stable. Private
chunk receipts retain full replies and partial failures. Public success proves
`currentRoutingVerified` only; product and acceptance completion remain false.

The fixed Linux packaging actions `linux-package-tmux-availability`, `-resource-prepare`,
`-preflight`, `-start`, `-status` and `-collect` use a dedicated source-bound tmux worker and
immutable result spool. See [ssh-tmux-sessions.md](../ssh-tmux-sessions.md)
for input schemas, one-submit fences and verified collection. A generic command,
interactive attach or public session release is not exposed. Original86 direct
build/collection and equivalent MCP collection are proven; new-job resource
admission and deliberate disconnect acceptance remain separate gates.


`vm_workflow(action="android-obsolete-consent-denial-collect",
inputs={"denialId": "<denial UUID>"})` verifies and collects one completed,
negative-only obsolete dialog cleanup. It accepts no commands or paths, does
not repeat the Cancel action, and releases only its own proved local claims.
The finite proof retains the original unknown outcome and requires UI absence,
absent VPN permission and stopped runtime. Raw evidence remains private. The
direct native flow is proved before this MCP route is retested.

`vm_workflow(action="android-endpoint-mount-diagnostic-collect", inputs={"correlationId": "<endpoint UUID>", "diagnosticCorrelationId": "<diagnostic UUID>"})`
collects one fixed retained mount diagnostic using8KiB chunks through the
unchanged16KiB transport limit. Original intent, mount plan, stage, failure and
diagnostic generations remain pinned throughout. It preserves private partial
copies without overwriting. The finite result exposes only verified SHA256 and
byte count; it grants no mount, cleanup, installer or replay action. Direct native
collection has succeeded; fresh native MCP collection remains a verification gate.

`vm_workflow(action="android-consent-grant-prompt-collect", inputs={"correlationId": "<original UUID>", "observationId": "<diagnostic UUID>"})`
collects only the four fixed private prompt diagnostic artifacts through8KiB
chunks and the unchanged16KiB transport limit. It pins original record and
artifact generations before/after each chunk, writes create-only local600 files,
and preserves partial copies on unknown outcomes. Its finite MCP result exposes
completion and artifact count, never raw UI, operation payloads or private paths.
It cannot capture a new prompt, tap, replay ON, release claims or overwrite a
previous collection. Native MCP collection verification remains an acceptance
gate; the direct collector's success is recorded separately.

| Tool | Purpose |
| --- | --- |
| `ssh_workflow(action="connection-master-status", host="archlinux")` | Check the configured nested socket through the currently verified outer session, retaining bounded binary output. `socketState` distinguishes ready, absent, refused and unknown; refused leaves `nestedState` unknown and does not imply authentication failure. Finite `failurePhase` identifies an unproved boundary. No launch, replay, configuration change or native acceptance authority is granted. |
| `ssh_workflow(action="gateway-tmux-status-diagnostic", host="archlinux", identity={"correlationId":"…"})` | Read the exact existing gateway status with a finite failure phase. Original source and authority guards remain mandatory; unknown state grants no recovery. Raw errors and control paths stay private. |
| `ssh_workflow(action="connection-session-prepare", host="archlinux")` | Prepare or observe one private, source/config-bound outer gateway master for a configured nested route. A consumed unknown intent cannot launch another master. Existing native commands reuse the admitted socket with network fallback disabled. |
| `ssh_workflow(action="connection-session-status", host="archlinux", identity={"receiptSha256":"…"})` | Revalidate the exact existing master receipt without launching or sending a guest command. Use the digest returned by preparation; arbitrary identity fields are rejected. |
| `ssh_workflow(action="connection-session-close", host="archlinux", identity={"receiptSha256":"…"})` | Send one graceful control exit to the exact owned outer master. A durable intent fences the effect; unknown outcomes cannot replay. No guest command, signal, or VPN action is exposed. |
| `ssh_workflow(action="connection-session-close-status", host="archlinux", identity={"receiptSha256":"…"})` | Observe the original close history and require positive process and socket absence before reporting closed. Retirement remains a separate action. |
| `ssh_workflow(action="tmux-disconnect-probe", host="archlinux", identity={"hop":"gateway", "correlationId":"<new UUID>"})` | Run one fixed20-second inert job in a private tmux server, disconnect only its original local SSH client, and observe the same job from fresh clients. Hop is gateway or archlinux. No commands/paths/credentials, master control, package work, product acceptance or automatic replay. Unknown correlations remain consumed. |
| `ssh_workflow(action="gateway-tmux-reconciliation-status", host="archlinux")` | Read only the fixed original d606 publication and separate adoption records. No inputs, writes or remote queries; finite historical state only. Use the configured probe separately for current connectivity. |
| `ssh_workflow(action="gateway-tmux-availability", host="archlinux")` | Read tmux availability on the configured gateway. Availability does not grant launch or product acceptance authority. |
| `ssh_workflow(action="gateway-tmux-prepare" | "gateway-tmux-release" | "gateway-tmux-status", host="archlinux", identity={"correlationId":"…"})` | Prepare one dedicated foreground nested master, release its original anchored gate once, or observe it. Require a canonical UUID. Source/config/profile/process/socket authority is retained; unknown outcomes cannot replay. No command, credential or path overrides are exposed. Canonical recovery publication and inventory adoption remain separate coordinator steps. |
| `ssh_workflow(action="connection-session-retire", host="archlinux", identity={"receiptSha256":"…"})` | Archive the exact previously completed outer session only after positive process and socket absence. Preserve its full history; consumed retirement is status-only. Live, ambiguous and unknown startup sessions cannot retire. No signals or guest commands are sent. |
| `ssh_workflow(action="connection-session-retirement-status", host="archlinux", identity={"receiptSha256":"…"})` | Read the exact archived retirement receipt without probing a reused PID or modifying a new session. |
| `ssh_workflow(action="connection-nested-orphan-archive-status", host="archlinux", identity={"observationId":"0fb841fc-2f24-4eca-ae2b-6cc16f772f28","observationSha256":"522ffc5f5f1a9cb6160ffe5b1989c86837b5662ba6fed3fa869b4d9dd1f27069"})` | Read the immutable owned orphan archive receipt. This historical result does not revalidate current remote state. The corresponding archive action uses the same fixed proof and preserves the consumed one-shot fence; no signals or replay. |
| `ssh_workflow(action="android-availability", host="archlinux", device="api29")` | Classify configured ADB visibility, including a positively missing or offline device. `api35` is also supported. Optional identity `{"expectedBootId":"…"}` compares an explicitly known host boot. Availability never grants product or lifecycle admission. |
| `ssh_workflow(action="inventory", host=None, timeout_seconds=15)` | List private host aliases or run a bounded authenticated connectivity probe. |
| `ssh_workflow(action="forward-open" | "forward-status" | "forward-close", host="archlinux", identity=None)` | Opening is retired; observe or close only the original fixed CP117 forward. |
| `vm_workflow(action, inputs)` | Verify fixture bytes/preflight, maintain native artifact evidence, create fixed scenario bundles, or manage non-authorizing environment reservations. |
| `prepare_start(task, area=None)` | Safe fetch/sync, branch verification, RAG rebuild, and task routing. |
| `docs(query, mode="search", top_k=3)` | Search or produce a grounded extractive answer with file-and-line citations. |
| `change_impact(task, area=None, paths=None)` | Combine task routing, changed paths, RAG references, safety constraints, and checks. |
| `workflow_status(task=None, area=None, instructions_read=False)` | Show worktree state, required reading, RAG freshness, and check receipt state. |
| `run_checks(area="auto", level="focused", dry_run=False)` | Run focused checks or the repository's complete pre-push tier. |
| `version_bump(summary=None, change_type="code", dry_run=False, force_release=False, target_version=None)` | Add the required changelog note and atomically roll unified three-part version metadata at 10 notes or an explicit forced/targeted release. |
| `git_workflow(action, message=None, paths=None, sha=None, exact=False, max_age_days=7)` | Commit explicit safe paths and gate them through `ci/<sha12>` into `dev`; `checkpoint` starts the `ci/*` runs without waiting; `checks`, `abandon` and `cleanup` verify, stop or delete `ci/*` candidates. |
| `release_workflow(action="status")` | Explicit-release-only `merge-dev`, readiness, and publisher dispatch gate. |
| `visual_workflow(action, target_sha=None, platforms=None, release=False, post_status=False)` | Start, inspect, or complete an exact-SHA agent visual review. |
| `visual_review(target_sha, platform, scene_id, verdict, notes=None)` | Record the agent's verdict after opening a captured scene. |

The MCP server has no root parameter: all operations are fixed to this checkout. Commit paths reject absolute paths, traversal, pathspec magic, globs, generated output, agent state, runtime state, and native runtime binaries. A commit path list must cover every current change, preventing accidental partial staging of unknown work.

For the CP117 Windows update fixture, call
`vm_workflow(action="windows-fixture-server-acl-preflight", inputs=<exact server-start request>)`
before a fresh server start. It compares the staged fixture script hash with the
frozen Git source and requires the Windows-safe probe-directory creation and
exact ACL verifier. `blocked` or `unknown` prevents server reservation, lease
claim, and task creation. The fixed
`windows-fixture-server-probe-events-acl-diagnostic` observes the failed
`316e6189-5be0-4ea0-bca1-a3905816d815` attempt without returning raw SIDs.
The isolated `windows-fixture-acl-preflight` scratch exercise is scoped to QGA
SYSTEM and cannot establish original-user acceptance; use the source-bound
server gate for admission.

### Windows update collector stages

The scenario job (`agent_tools/windows_scenario_host_job.py`) serves the SYSTEM
collector stages of `windows-public-update.uac-denied`, `install-cancelled` and
`participating-copy-lock`, and of the grant rows `success-off`, `success-reconnect`,
`success-explicit-off`, `wait-client-loss` and `installer-wait-client-loss`, inside
its run.
`visual-and-platform-evidence.md` lists the rows, their refusals and the receipt's
`update.installer` and `update.backupReads` fields. The only privilege these tools
use is `SeBackupPrivilege`, for the product's owner-only not-started disposition:
the publisher's `Read-BackupPin` and `native_collector.backup_open` enable it on
their own thread's impersonation token for one read-only backup-semantics open,
then disable and revert it before reading, and journal every open. No tool changes
a product ACL. The job names a grant's coordinator, worker and returned owner from
a SYSTEM census of the installed images and the case's own records, never from
caller input.

## Command-Line Fallback

The same operations are available without MCP through `agent_tools/mcp_tool.sh`:

```bash
./agent_tools/mcp_tool.sh prepare-start "update settings copy" --area localization
./agent_tools/mcp_tool.sh docs "which checks cover localization?" --mode ask
./agent_tools/mcp_tool.sh change-impact "update settings copy" --area localization
./agent_tools/mcp_tool.sh workflow-status --task "update settings copy" --instructions-read
./agent_tools/mcp_tool.sh version-bump --summary "Clarified settings copy" --change-type code
./agent_tools/mcp_tool.sh run-checks --level prepush
./agent_tools/mcp_tool.sh git-workflow checks --sha <full-commit-sha>
./agent_tools/mcp_tool.sh release-workflow status
./agent_tools/mcp_tool.sh visual-workflow status --target-sha <full-commit-sha>
./agent_tools/mcp_tool.sh visual-review <sha> <platform> <scene-id> pass
```

Use the CLI fallback only when the MCP transport is unavailable. It returns the same structured JSON and a nonzero status for blockers or failed checks.

## Documentation RAG

`docs_assistant.py` indexes `AGENTS.md`, the public `README.md` and `docs/`, all `agent_docs/`, and this file. Markdown is split under its heading hierarchy and stored with source type, relative path, and line metadata. Search uses a local BM25-style scorer plus small path/source boosts; no document content leaves the machine and no embedding service or API key is needed.

The index is rebuilt when its source hash manifest is missing or stale:

```bash
python3 agent_tools/docs_assistant.py index
python3 agent_tools/docs_assistant.py search "desktop lifecycle"
python3 agent_tools/docs_assistant.py ask "what must happen after push?"
```

The index is a navigation aid. `AGENTS.md` remains the agent hard-rule layer, `agent_docs/contracts.md` owns product invariants, and focused subsystem docs own procedures and implementation maps.

## Tests

Run affected agent-tool tests with:

```bash
python3 agent_tools/affected_agent_tests.py --run
```

The selector compares Git changes with the applicable baseline and includes the
consumers of both previous and current source. Product or prose-only changes run
no agent tests. Its graph joins precise static edges (imports, literal module
loads, literal repository paths in tests and fixtures, and declared scopes) with
the per-test footprints CI records: each managed CI worker run with
`AGENT_TEST_FOOTPRINT_DIR` writes which repository files every test module and
every imported module opened, compiled, listed or launched. The worker creates
that directory and removes the variable from its own environment before any test
runs (serial mode removes it too), so fixture runners a test launches never
inherit it.
`python3 agent_tools/agent_test_footprints.py fetch` merges the footprints of the
newest successful Fast Checks run that uploaded `agent-test-footprints-*` and whose
head is an ancestor of HEAD (normally a `ci/*` gate run: a `dev` run that reused
its `ci/*` result runs no shards) into `.rag_index/agent-test-footprints.json`; a listed
directory selects its lister only when a child is added or removed. Local
selection is precise, not complete: changed agent files no selected test reaches
are reported as `unconsumedPaths`, and CI runs the complete agent suite on every
agent-input change. A missing comparison baseline is a failure. Use
`--baseline <commit>` for an explicit comparison and `--audit --baseline HEAD
--run` only for an intentional complete agent-suite audit.

`affected_agent_test_dependencies.json` declares extra edges by path, without
source digests. Whole-tree scopes (`agent_tools/`, `scripts/`) and the server's
adapter and keeper registries are refused as hubs (`HUB_SCOPES`); what a test
actually loads through them comes from its footprint.

The runner retains each test's duration and outcome privately, with aggregate
counts in its result. Only reviewed source-bound independent groups run concurrently,
with at most two local workers and separate immutable fixture copies. All other
modules of one runner command run in one serialized group. Fixture/import errors,
skips, subtests and incomplete children remain visible. Windows named checks use
serial stdout timing. This bounds local test execution; it does not change remote
agent concurrency.

Managed `run_checks` (prepush, and focused `agent_tools`) runs the SSH-close gate
alone first when selected. It then partitions the remaining affected modules
into up to eight nonempty groups with the tracked duration table and
longest-first, least-loaded assignment. Hosted Fast Checks uses the same
assignment for its eight complete-suite shards when its CI gate opens. Every
command has the 50-minute managed bound, and a failed gate stops the commands
planned after it. On timeout `_run` sends SIGTERM,
so the runner's cancellation handler stops its worker sessions before the next
command starts. Private POSIX runner commands go through `managed_agent_check`: one
SIGTERM, a 10-second cleanup window, then observation to end of output with no
SIGKILL, and a real return code with `managedAgent` metadata. For every other
command `_run` keeps draining output and sends SIGKILL only after a 30-second grace
(or the command's shorter bound), and the result reports no return code and only the
original timeout, even when drained text output does not decode. A timed-out,
unparsed or import-failed command
(`unittest.loader._FailedTest`) records no failed modules;
`run_checks(level="failed")` reruns it once without removed modules and never
splits it recursively. The gate runs alone if recorded. For the remaining
modules, partition the current selection and surviving recorded modules by
the same weights. Each resulting group retains only surviving members of the
recorded row. A row recorded under the same weighted plan reruns unchanged
when the selection, duration table, and shard count are unchanged. Legacy rows
or changed plan inputs can redistribute a row across shards. A row whose modules
were all removed, including a single-module row, is skipped. Regrouping two or
more non-gate modules runs the selector once per pass, so a selector refusal
blocks that pass with the `agent-test-selection` blocker.

The complete local pre-push tier is documented in `agent_docs/test-matrix.md` and is also encoded by `run_checks(level="prepush")`.

On supported POSIX hosts, each completed managed check retains exact stdout and
stderr under ignored `.rag_index/check-runs/<runId>/` before displaying bounded
excerpts. `completionOutput` reports byte counts, SHA256, receipt identity and
finite unittest failure identities; it does not expose raw bodies. Capsules are
private, create-once files with descriptor and named-generation custody. Retention
failure blocks check success even when the child exits0. Unsupported platforms
refuse private retention; there is no weak ACL fallback. Timeout/incomplete-child
results remain outside this completed-output guarantee. Focused capsules identify
the runner source; prepush capsules identify the complete repository fingerprint,
which is rechecked before the validation receipt is written.


Return to [the tool entry point](../../agent_tools/README.md) for current task routing.

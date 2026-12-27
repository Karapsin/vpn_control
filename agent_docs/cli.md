# GUI, CLI and Linux Terminal Control Development

Authoritative requirements: `CLI-001` through `CLI-008`, `STATE-001` through
`STATE-005`, and `DESKTOP-001` through `DESKTOP-010` in `contracts.md`.
Read `state-ownership.md` before moving actions and `desktop-lifecycle.md` before
moving process ownership. Implementation progress is in `work-in-progress.md`;
this implementation specification is not a claim of packaged availability.

## Linux terminal interface

Dispatch `tui` after workspace and process admission and before graphical
startup. [Terminal usage](../docs/linux-terminal.md) covers controls and
compatibility. The signed `control-terminal` message pins the controller
without restoring reconnect intent. A public `serve` retains its distinct
startup behavior. Stop on ambiguous attachment or a changed controller.
Never retry an uncertain write. Keep file paths and QR encoding on the client.

`TuiParityTest` compares the Linux registry and actual probes in
`DesktopCliParityTest`, `DesktopGuiParityTest` and the terminal driver.
The six Android application-routing commands stay in the ADB adapter.
Of the 51 Linux commands, 47 are shared, including confirmed shutdown.
The CLI and terminal can also show and hide the graphical window. Starting
a supervised service and the correlated update transport probe are CLI
service commands. The probe belongs to installer acceptance. They are
separate from user-facing operations. Presentation reads prove the same
displayed data when the owner already publishes it in a snapshot.

The desktop editors reject blank, fractional and overflowing validation
counts before submission and preserve the draft. The owner normalizes
valid integers to the field limits. GUI and terminal log views request all
200 retained entries. The default CLI limit stays at 100.

The desktop confirmation captures the prepared package identity as well
as the workspace revision. The GUI and terminal send the internal
`if-prepared` argument. The owner verifies it under the update lock before
handing off to the native installer. The CLI command `updates install`
continues to install the currently prepared package with no arguments.
Read installation history from the typed `updates status` response.
Only validated operation or job identifiers and known outcomes are shown.

## Command Inventory

The target executable is `vpn-control` on Linux/macOS and
`vpn-control-cli.exe` on Windows. Android is selected with `--android`; optional
`--serial SERIAL` chooses an authorized ADB device. A sole authorized device is
selected automatically; multiple devices require an explicit serial.

```text
on
off
status [--watch]
restart
select <name|visible-index>
find-best
source show
source set current-locations
source set subscription [id]
source set all
subscriptions list
subscriptions show <id>
subscriptions add --source URL [--name NAME]
subscriptions add --input PATH|- [--name NAME]
subscriptions add --qr-image PATH [--name NAME]
subscriptions update <id> [--source URL | --input PATH|- | --qr-image PATH] [--name NAME]
subscriptions delete <id>
subscriptions refresh <id|active|all>
locations list
locations show <selector>
locations add --input PATH|-
locations add --qr-image PATH
locations update <selector> --input PATH|-
locations update <selector> --qr-image PATH
locations delete <selector>
locations select <selector>
locations benchmark <selector>
locations import --input PATH|-
locations import --qr-image PATH
locations export --output PATH|- [--format json|qr-png]
routing show
routing set ignore-rules true|false
routing set direct-domains JSON_ARRAY
routing set block-quic-udp443 true|false
routing import --input PATH|-
routing import --qr-image PATH
routing export --output PATH|- [--format json|qr-png]
routing apps list [--search TEXT]                # Android only
routing apps set --input PATH|-                  # Android only
routing apps add <package>                      # Android only
routing apps remove <package>                   # Android only
routing apps select-all [--search TEXT]         # Android only
routing apps clear [--search TEXT]              # Android only
settings show [key]
settings set <key> <value>
settings apply --input PATH|-
settings languages
ssh key status
ssh key import --input PATH|-
stats [--watch]
logs [--follow] [--limit N]
diagnostics export --output PATH|-
--async diagnostics export
operations list
operations status <id>
operations wait <id> [--output PATH|-]
operations cancel <id>
updates status
updates check
updates download
updates install
updates cancel
updates dismiss
serve
gui show
gui hide
quit
capabilities
```

`source set subscription` without an ID selects the GUI's subscription mode,
preserving the remembered subscription selection (including an empty selection
in a new workspace). Supplying an ID selects that subscription. Both forms use
the same committed source action and revision semantics as the GUI.

Global options: `--help`, `--version`, `--json`, desktop-only `--state-dir PATH`,
`--android`, `--async`,
`--timeout-seconds N` (default 600, zero unlimited), `--controller-id ID`, `--if-revision N`.
Android additionally supports `--serial SERIAL` and `--interactive`. Desktop
`updates install` uses native authorization without Android's `--interactive` flag.
Revision guards require the `controllerId` from the same observed JSON snapshot:
`--controller-id ID --if-revision N`. A bare numeric revision is rejected before
dispatch because the same number can recur after owner replacement. Desktop pinned
requests never bootstrap a missing owner. The authenticated transport preserves an
explicit epoch rather than replacing it with the newly discovered owner's identity.

Desktop `locations list` JSON rows include the existing owner-local `id` alongside
`index` and `name`. Join it to status only within the same controller and revision,
requiring exactly one match; null or ambiguous IDs do not establish selection.
Compare location names across owner replacement because these private IDs change.
The ID is observational; selection commands retain their name/index grammar.
Desktop `revisionGuardOperations` lists the currently supported guarded writes:
settings, SSH-key import, subscription/location edits and selection, source changes,
routing set/import, bulk location import, location benchmarks, update installation,
and quit. Runtime/job guards outside that
list remain unsupported. Android forwards both guards to its implemented owner
handlers; this does not make its remaining domain commands implemented.
Human and JSON desktop commands share the timeout option. Synchronous commands
that support asynchronous execution obtain acceptance and inspect the operation
through one authenticated endpoint under a single client deadline. This preserves
the original request and accepted operation IDs when waiting times out. Installer
authorization retains its platform-specific client path; direct reads and other
commands bound response-frame waiting. Owner startup has its own bounded lifecycle.
Timeout and synchronous/asynchronous observation mode do not change deduplication
identity. A timed-out operation wait reports exit 2, `TIMEOUT`, `final=false` and
the known operation ID; it does not cancel owner work or replay a mutation against
a replacement owner. A zero timeout permits unbounded observation.
Preserve existing GUI-only `--autostart`, `--tray`, and `--minimized`. Unknown
flags fail before startup rather than falling through to GUI initialization.
Resolve file paths relative to the invoking client's working directory.

The registry must describe actual command argument schemas, aliases,
mutability, required capabilities, asynchronous support, contract/coverage IDs,
and actual GUI bindings (or explicit service/presentation classification).
Registry presence alone is not evidence that an action is implemented.

Desktop `capabilities [--json]` is static and does not contact/start an owner or
create a workspace. Its `jsonOperations` covers the full registry but marks only
implemented JSON handlers as supported; this is not an inventory of legacy CLI
support. It reports async/cancellation support and platform-level capabilities
separately. `runtimeReadinessChecked=false` means it has not checked binaries,
privileges, connectivity, installation state or consent. Public revision guards
list supported operations separately; acknowledged GUI show/hide is now reported
as implemented, but native packaged coverage is pending. A typed capabilities
request sent directly to an owner returns the same implementation inventory with
that owner's metadata, not a runtime readiness probe.

## Settings Schema

Writable keys and input types:

| Key | Value |
| --- | --- |
| `mode` | `vpn` or `proxy-only` |
| `language` | generated catalog code or `system` |
| `dns.mode` | `automatic`, `custom-doh`, `custom-dot` |
| `dns.endpoint` | string, validated with proposed DNS mode |
| `ssh.enabled` | boolean |
| `ssh.host`, `ssh.user` | string |
| `ssh.port`, `ssh.relay-port` | integer from 1 through 65535, including while SSH is off |
| `ssh.host-keys` | JSON string array |
| `refresh.policy` | `off`, `every-hour`, `custom` |
| `refresh.custom-hours` | finite number of hours, normalized to at least five minutes |
| `refresh.find-best-after-refresh` | boolean |
| `validation.test-url` | string |
| `validation.batch-size` | integer |
| `validation.subscription-refresh-concurrency` | integer |
| `validation.retry-count` | integer |
| `validation.active-verification-window-size` | integer |
| `autostart` | boolean; Linux/Windows only, separate OS transaction |

`settings apply` accepts a partial flat JSON object using those dotted keys.
Reject unknown keys and wrong types; validate the complete proposed state before
persisting atomically and return normalized values. Do not include autostart in
a mixed configuration patch. Private-key import is separate; key bytes and
credential internals never become readable settings. Persisted legacy/internal
fields and dormant UI setters are not automatically public writable settings.

Current desktop JSON entry points: `--json settings show [key]`, `--json settings
set <key> <value>` and `--json settings apply --input PATH|-`. Show returns the
settings in `data` with metadata captured under the same commit monitor. On Linux
and Windows, `settings show autostart` reads the owner’s current login registration
state. Unkeyed `settings show` keeps the portable settings separate from this OS
transaction so callers can reapply them without changing login behavior. Settings
writes return the normalized public patch in `data`, with their own commit
metadata captured before releasing that monitor. Retried accepted requests retain
the original result even after subsequent commits. Other mutation result data is
still incomplete. JSON also
supports on/off/restart, Find Best, location benchmark, subscription refresh, update check/download
and operation list/status/wait/cancel. Long commands accept `--async` with `--json`;
operation inspection does not create a replacement owner. Its `data` contains the
observed operation summary, or `data.operations` for list. The outer envelope
describes the inspection request; wait propagates the observed terminal exit code.
Desktop Find Best and location benchmarks accept cancellation by operation ID.
Search cancellation awaits cleanup and restoration of the captured actual runtime;
pending selection is not a recovery target. A known failed restoration reports
`RUNTIME_FAILED` with `data.recoveryCode=ROLLBACK_FAILED`. An unresolved runtime
outcome stays nonterminal and explicitly unknown. Cancellation does not discard
an already committed result.
Remaining JSON commands are reported by capabilities; guarded writes use the
explicit owner/revision pair described above. Local errors without an
owner snapshot have null `controllerId` and warning `OWNER_METADATA_UNAVAILABLE`;
their required numeric revision field is zero and must not be used as a snapshot.

Desktop JSON also supports `stats`, `logs [--limit N]`, `source show`, and
`settings languages`. Shared pure projections produce the data; the owner captures
the read and revision metadata under its commit monitor. Logs return an `entries`
array of timestamps and redacted messages, including an empty array for limit zero.
An entry whose message is a typed status also carries an additive `status` object
(`key` and `args`, each argument redacted like the GUI presentation's status, failure
arguments as `[redacted]`), so the GUI log renders it in its own language; `message`
is unchanged and plain entries have no `status`.
Stats retain null for unavailable timing and do not invent traffic counters. Source
returns `mode` and nullable `subscriptionId`; languages returns code/name records.
Desktop `status --watch`, `stats --watch` and `logs --follow` now poll an existing
authenticated owner without startup or rebinding. JSON emits NDJSON; human stream
output goes to stderr. Timeout bounds each read, not the entire stream lifetime.
Log records have owner-scoped cursors, including an empty-history/tail cursor for
`--limit 0`; subsequent reads use positive batches and report `LOG_HISTORY_GAP`
when bounded history was lost. Same-timestamp messages remain distinct. Closing or
interrupting the client stops observation, not owner operations. Android exposes
the same watch/follow commands through authenticated provider reads on the selected
ADB device, pinned to the first owner. These reads do not add operations or change
configuration. Current native/package evidence and remaining platform gates are
tracked in [work-in-progress.md](work-in-progress.md).

JSON inspection also covers `locations list/show`, `subscriptions list/show`,
`routing show`, `ssh key status` and `updates status`. Lists return `locations` or
`subscriptions` arrays without raw profiles/source URLs. Location rows have the
same one-based visible indices and names as legacy CLI; show uses the shared
name/index resolver and preserves ambiguous/not-found errors. Location show puts
the existing usable configuration text in `data.configuration`. Subscription show
explicitly returns its source URL; this is intentional configuration inspection.
Routing show returns the existing v7 transfer object in `data.routing` (including
its per-read export timestamp). SSH status returns only `data.present`; private
key bytes and paths are never returned. Update status uses the existing checked
manifest/download state and does not start a check or download.

Android currently shares subscription and routing inspection and exposes location
list/show in the exact localized GUI order. Its owner also accepts SSH key import:
payloads are immutable versions selected by the atomic configuration commit, and
GUI imports use the same guarded operation as ADB. Routine results contain presence,
not key bytes or file paths. Android SSH status resolves only the captured committed
key version. Update status reads the same immutable state as its GUI, without starting
a check/download; unknown availability/compatibility and failed-check verdicts remain
explicitly null. R13 and R14 exercise native SSH loading, replacement, relay
failure and recovery on each assigned emulator.

An unreadable saved settings file stays intact. The GUI shows a localized warning
and a Retry action. The CLI reports `SAVED_SETTINGS_UNREADABLE` and
`CONFIGURATION_REVISION_UNAVAILABLE`. Capabilities and operation history remain
available. Status and settings reads and dependent changes fail with
`PERSISTENCE_FAILED` until the store can be read again. Retrying the read
leaves the existing controller and saved bytes in place.

Without `--json`, Android responses use a readable result summary with owner,
request, revision, completion, operation, pending restart, warnings and nested data.
Unavailable metadata is explicitly unknown rather than a false zero/no verdict;
async acceptance remains pending. Terminal control characters are escaped. JSON
envelopes and raw stdout exports retain their existing formats.

Android also accepts guarded `source set current-locations|subscription ID|all`.
It preserves a running selection and atomically invalidates an out-of-scope stopped
selection's legacy cache, with strict IDs rather than fallback selection. Location,
routing and diagnostics exports use invoking-client destinations (file or raw stdout),
never device-side paths. JSON export envelopes omit report/configuration content and
report success only after the local write. JSON/QR files are created privately without
overwriting existing destinations; raw stdout has no envelope or success suffix.

Android subscription add/update/delete now use guarded atomic commits and return
the exact affected ID. Add/update support async completion; source changes clear
subscription caches while preserving active or unknown runtime selections. Android
routing set/import and apps list/set/add/remove/select-all/clear share GUI domain
normalization and visible-app search semantics. Bulk app changes preserve assignments
outside the filtered catalog; explicit unknown package targets return NOT_FOUND.
Imported routing assignments retain the GUI import behavior for uninstalled apps.
P01–P03, P06–P09 and the D procedures cover the public commands and the
corresponding saved and rendered state on both API levels.

Android location add/update/select now use the same guarded owner path as GUI
editing/selection. Selectors resolve against localized visible order; GUI drafts
pin owner/revision and opaque target identity. Subscription locations remain
read-only but their editor still permits configuration inspection/copy. Manual
selection and selected-row updates stage configuration without reapplying a live
runtime; the GUI distinguishes actual active rows and displays pending restart.
Definite failed clicks may capture fresh state on the next explicit click, while
unknown-outcome retries retain their request identity. Location delete/import use
the same owner operation path: they capture the active runtime, stop it only when
the removed configuration is active, commit under the captured revision, and
restore that exact runtime after a failed commit. D06 verifies the actual route
through an independent application before and after a failed write.

Android update check/download/cancel/dismiss now share application-owned commands
between GUI and ADB. Check fetches only a manifest; download uses its captured
compatible asset and verifies size/checksum/APK identity/version/signature. Safe
update actions remain available with unknown VPN runtime, with truthful warnings.
Async operation status/list expose transfer progress, and both update cancellation
and cancellation by operation ID await cleanup. Cancellation reserves its target
before asynchronous waiting, so a later transfer cannot be cancelled by mistake.
Terminal code/data are captured before releasing the transfer and survive later
dismissal. `updates install --interactive` uses the same owner operation and
protected OS handoff as the GUI. Its result distinguishes acknowledged installer
dispatch from confirmed installation. I01–I12 independently check OS sessions,
package bytes, installer receipts and application state.

JSON writes now also cover source/location selection, subscription add/update/delete,
location add/update/delete/import, routing set/import, SSH-key import and update
dismissal. Typed requests reuse `ControlCommandArguments` and the shared grammar;
option keys omit `--`, and `input` contains client-read content rather than a path.
These dispatch the existing domain actions with owner operation tracking and
request deduplication. Subscription add/update and location delete/import support
async; acceptance is not completion. Routing set/import returns committed public
controls; bulk location import returns the committed manual-location count. Routing
import warns about desktop-unsupported app assignments without retaining package
names in the operation result. JSON-array domain input uses the same normalization
as GUI/plain text. Some other non-settings normalized result data,
runtime/job revision guards, large chunk transfers and other remaining adapter gaps are still
open. Desktop QR image imports and PNG exports are implemented, as are JSON file
exports for locations/routing/diagnostics; content is not echoed in the final
envelope and success follows client file writing. CLI stdout is
explicit UTF-8 on every OS, independent of the JVM/console default encoding.
On desktop and Android, `--json --async diagnostics export` can return
a pending `ACCEPTED` reply or a completed `OK` result if the export has
already finished. In either case, use the returned operation ID with
`operations wait <id> --output PATH|-` to write the retained report.
`operations status <id>` omits the report text. The destination stays
with the invoking client.

## Action Semantics And Existing Owners

- `on` while live reports actual active state and pending next state without
  restarting. `off` is idempotent and clears reconnect intent. `restart` requires
  a live connection and applies committed state, not an open routing/DNS draft.
- Selection uses exact names first, then positive one-based indices in the same
  visible ordering as GUI; duplicate exact names are ambiguous. Do not use
  `DesktopLocationRecord.index` as a displayed position. Selecting the same
  identity is a no-op. Selecting another location while live only stages it.
- Source selection changes visible/search scope, not the running profile.
  Reuse `SubscriptionSourceLogic`, including `__all_subscriptions__` eligibility.
- Keep `DesktopFindBestService` and `AndroidFindBestActionsService` explicit
  evaluate/verify/connect/rollback semantics. Desktop direct probes and CUSTOM
  exclusion remain. Individual benchmarks do not replace the connection.
- Use `LocationMutationLogic` and `LocationConfigs` for real add/edit/import,
  preserving subscription-owned read-only records. Replace desktop sample-node
  and append-`(edited)` callbacks with genuine shared editor actions. Removal and
  remapping distinguish actual active identity from pending selected identity.
- Subscription CRUD/refresh reuse validation, cache invalidation, remapping and
  concurrency limits. Report per-source partial failures, not generic success.
  Refresh outcomes expose nullable `failureReason`: `TLS`, `CONNECTIVITY`, `PARSE`,
  `PREPARATION`, `PERSISTENCE` or `OTHER`. Preparation and persistence failures
  describe the operation; they do not imply a source was fetched or saved.
  Cancellation retains its existing code. Subscription list/show expose bounded
  `refreshStatus` (empty, `OK` or `FAILED`) and nullable `failureReason`; legacy
  unstructured error text must not disclose endpoint credentials. GUI explanations
  use localized status keys, and native exception messages are not public reasons.
- Routing uses current `RoutingRulesTransfer` v7 controls: ignore rules, direct
  domains, QUIC UDP443 block, Android proxy-package assignments. Do not revive
  dormant rule-set or bypass-app editors. Do not strip full CUSTOM JSON's own
  `rule_set` configuration. Warn about compatible imported fields that are not
  functional on the target instead of advertising desktop app routing.
- Session stats/logs match the current `StatsScreen` and session counters;
  unavailable traffic telemetry is not a fabricated zero.
- QR uses a deterministic barcode library and the existing 1600 UTF-8-byte
  export policy extracted from Android UI into shared validation. Bulk imports
  retain their existing supported formats rather than silently reinterpreting
  arbitrary text as a different format.
- Update check and download become separate domain steps; GUI may compose them.
  Preserve manifest trust, size/hash, APK ID/version/signers. Obtain installer
  authorization before stopping runtime. Handoff coordinates GUI, controller,
  and Windows CLI executable replacement. Report installer-started, preserve a
  receipt for next-launch reconciliation, and do not claim installation complete.

## Session And Protocol Ownership

Current desktop `status --json` reports `runtimeRunning`, selected/active opaque
configuration IDs, configured/active mode, runtime ID/start time and pending
restart. Configuration IDs are owner-local, not persistent location row IDs or
selectors; they do not expose profile content. Status does not start an owner.
While the owner's state folder holds an unreadable saved workspace that the store
kept aside at load (`workspace.json.unreadable-*`, `PRODUCT-003`), desktop `status`
adds warning `UNREADABLE_WORKSPACE_KEPT`; every `status` lists the folder again, so the
warning ends once no such file remains, also in a long-running owner.
Normal GUI startup now registers a separate frontend, discovers or starts a
headless owner, and attaches through an authenticated owner-pinned lease. Production
Main no longer constructs a service/controller graph. Heartbeats preserve an idle
owner while the GUI is attached; runtime/jobs survive detach or lease expiry.
First GUI attach initializes reconnect once in owner scope, independent of client
cancellation. Navigation/drafts/pickers stay frontend-local. Complete installer,
Windows privilege and native GUI traffic evidence remain unfinished.
Successful explicit public `quit` captures its attached frontend generation before
stopping the owner runtime. After flushing that exact terminal response, the owner
requests closure through the authenticated frontend endpoint and waits for its
matching acknowledgment or confirmed disappearance. The frontend closes only after
its own acknowledgment is flushed. Generic owner/transport failure does not close
the GUI, and a replacement frontend is never targeted by a retained quit request.
GUI/tray connection toggles, explicit restart, Find Best, per-location benchmark
and subscription refresh now submit through that session. On/off/restart support
JSON and async CLI submission and appear in operation history; they are not yet
cancellable. GUI benchmark callbacks capture the rendered configuration's
owner-local opaque ID and the rendered owner/revision, so numeric names and
reordered lists do not retarget them. The owner rechecks the revision inside its
mutation lane before resolving the benchmark target. Gone/replaced/ambiguous
references conflict; public CLI name/index semantics remain unchanged. Guarded
benchmark failures use the same typed GUI feedback as other location actions.

Shared transport DTOs live in `shared/model/.../model/ControlModels.kt`; manual
JSON codec and `ControlSession` live in `shared/core/.../control/`. Do not serialize
the complete `MainUiState`/persisted model graph. Platform adapters own IO.

Separate four concerns: committed configuration, active runtime configuration,
operation state, and frontend-local drafts/navigation. Configuration revisions
change only for successful committed changes, not telemetry. A GUI draft captures
its opening revision. Save conflicts rather than overwriting newer config. Bind
optimistic revisions and deduplication to a controller epoch, not a bare counter.

Typed settings arguments use `key` and `value` text for `settings.set` (the same
value grammar as the terminal), and `input` text containing the JSON document for
`settings.apply`. `input` is transferred content, never a controller-side path.
The desktop headless adapter now dispatches these requests with epoch validation,
atomic expected-revision checks and retained request deduplication. Public guarded
writes carry `--controller-id` and `--if-revision` from one observed snapshot.
DNS, refresh, validation, language, mode and SSH GUI
settings now use frontend-local drafts and typed guarded saves. Opening reads
coherent owner/revision/settings; conflicts retain input and require explicit
reopen to rebase. Identical retries within one opening recover the original
result. SSH key import captures owner/revision before its frontend picker opens,
then uses a dedicated typed guarded credential commit. A transient redacted action
supports same-request Retry after response loss; closing/reopening or success
discards its content. Key import never silently rebases the open SSH settings draft.
Credential writes check revision before IO and capture their own completion metadata;
rollback tests cover metadata persistence failure. Two-file crash atomicity remains
open and is not implied by these guards.
Subscription add/rename uses local guarded drafts too, opened with stable-ID
explicit reads. Dedicated owner ADD/UPDATE guards precede domain mutation and
return only normalized saved ID plus exact commit metadata; existing async CLI
support is preserved. Tab navigation is frontend-local. Location editor reads and
updates accept internal opaque `id` rather than positional selectors. ADD/UPDATE
save resolves the target and checks revision inside the commit monitor, retains
only normalized location identity and captures its own result metadata. GUI uses
opening owner/revision and stable retry identity. Public CLI selector/async behavior
is unchanged. SELECT/DELETE also use rendered opaque IDs, owner/revision checks and
stable retries. Active deletion rechecks admission after native stop and restores
the prior runtime on failure without restoring an obsolete configuration snapshot.
Success returns the normalized ID and captured commit metadata; failed durable
rollback is not reported as successful deletion. Source selection/subscription
delete, routing set/import and bulk location import now have guarded owner paths.
Bulk import rechecks before effects and commit and uses runtime-only restoration.

`DesktopRemoteControlSession` also supports explicit authenticated presentation
reads and opt-in polling, with last-known data separate from connection failure.
Location rows have a strict typed decoder and shared UI mapping without raw
profiles. Explicit owner-selected/active flags replace profile-content matching;
invalid or unexpected row fields cannot replace the last good remote view.
The presentation projection whitelists routine fields and omits credentials,
private configuration and drafts. Editors require explicit configuration reads;
unstructured legacy details have unavailable flags. Runtime/presentation reads
reject owner replacement and revision rollback. Production Main consumes the typed
frontend presentation/client, uses explicit reads for editors and bounded logs,
and disables mutation when the retained view is unavailable. A separate fixture-only
adapter preserves visual test setup. Deterministic lifecycle/client tests pass;
native GUI crash/detach with uninterrupted traffic still needs evidence.
Source labels/references and mismatch are explicit safe display data rather than
URL-derived frontend logic. Shared location rows can render explicit selected and
active flags; Desktop uses the actual owner IDs so a pending selection is not
mistaken for the running location. Android legacy fallback remains until migrated.

Desktop presentation includes the selected server, the host portion of
the validation URL and the owner's VPN permission indication. The full
URL remains an explicit settings read. An upgraded desktop GUI can also
attach to a running owner that omits all three fields. That view leaves
the server blank and shows `-` for the unavailable host. Native connection
privilege checks still run. A partial combination, extra key or wrong type
is incompatible. No change grants an older frontend new protocol support.

A second desktop launch reports success when the existing frontend
acknowledges showing its window. A lock alone cannot confirm activation.
During tray startup, an ordinary launch can wait for the first owner
binding. A request tied to a different owner returns `CONFLICT`.
An explicit show cancels any remaining startup hide. An unavailable
frontend reports `UNAVAILABLE` on stderr with exit 2. Neither refusal
creates a second controller or repeats the window action.

Mutations await durable persistence. Make every desktop failure observable while
preserving a successfully written recovery file as
durable success. If effects changed runtime before persistence fails, restore
the prior runtime where possible and report rollback failures separately.
Use a mutation lane, not a global socket lock: status, progress, and cancel remain
responsive. Do blocking IO away from state dispatch.

Retain active operations and at most 256 recently completed operations for 30
minutes in memory. Track queued/running/succeeded/failed/cancelling/cancelled/
awaiting-user states. Do not turn this into a persistent generic job queue.
Wait timeout never cancels the job; include its known ID. After connection loss,
look up the original request/operation; do not blindly replay against a new owner.

JSON envelope fields: `schemaVersion`, `controllerId`, `requestId`, `ok`, `code`,
`message`, optional `messageKey`, `messageArgs`, `final`, `operationId`,
`configurationRevision`, `restartRequired`, `data`, `warnings`. Accepted async
results have `code=ACCEPTED`, `final=false`, and an operation ID. Synchronous JSON
emits one envelope; watch/follow emits NDJSON. Human progress belongs on stderr.
Reject `--json` combined with `--output -`; raw exported bytes cannot share stdout
with envelopes. Private keys never leave credential storage. Explicit config
inspection/export is privileged by user intent, not by default log verbosity.

## Desktop Adapter Work

Split controller lock and frontend registration. Only the owner constructs the
default service graph, owns shutdown hooks, persists state, runs reconnect and
scheduled refresh, starts/stops sing-box, and prepares updates. GUI projects
snapshots and owns Compose/tray/pickers/clipboard/local drafts. Remove Swing
dependence and indefinite future waits from command execution.

Use loopback TCP with an ephemeral endpoint descriptor containing protocol,
controller identity, port and a random 256-bit per-owner token. Apply POSIX owner
permissions or Windows owner ACL. Authenticate before any command including
legacy activation. Bound connection, handshake and idle transfer waits. Use
length-prefixed UTF-8 JSON frames up to 1 MiB; larger documents use chunk streams,
not new CLI-only import limits. Authenticate each connection, validate opaque
transfer IDs, clean partial transfers, and never permit arbitrary server paths.
Protocol incompatibility is not a missing controller and does not authorize
killing it or launching a competing owner.

The GUI reads the complete routing document before accepting changes.
A clean editor follows newer controller revisions. Import uses the revision
shown in the editor. Pending domain edits block import and export. Closing
the window without a tray or choosing Quit waits for an accepted edit to
settle. If the result is uncertain, reopen the editor to read the owner
state before editing again. The frontend never retries that write silently.

The first GUI snapshot can include a large retained operation result.
Decode the reassembled document with the same rules as later snapshots.
A failed attachment reports unavailability on stderr and exits with code 2.

Concurrent startup connects to the winning owner. Do not blindly use
`ProcessHandle.command()` as a packaged launcher (it is Java in development).
Propagate resolved state directory through owner, locks, runtime and updates.
Automatic CLI owners have no implicit reconnect and idle out after 30 seconds
only without a GUI, connection, operation or scheduled work. `serve` stays in the
foreground while disconnected and restores intent once; an existing owner
returns exit 2, not a fake supervisor wrapper. `status` with no owner returns 2
without startup. Other config queries may start a transient owner without GUI or
connection; help/version/static capabilities do not mutate a workspace.

GUI startup may restore intent once even if a prior query started the owner.
Detach/GUI crash preserves runtime. Retain tray-confirmed visibility fallback.
Explicit off clears intent; quit/supervisor shutdown stops cleanly but preserves
the previous reconnect setting. Autostart inspection must be pure: existing
`isEnabled` also migrates/writes and needs separation from explicit migration.

Windows packaging adds a jpackage console launcher while keeping GUI and owner
windowless. Remove unconditional GUI elevation; a narrow authenticated helper
performs fixed owned VPN runtime/setup operations, never arbitrary shell commands.
Proxy-only runs in the standard-user owner; UAC denial preserves prior state.
Autostart targets the actual GUI launcher, not Java or the console launcher.
macOS CLI runs the bundled binary directly, not `open`, with no Dock/window for
headless commands; preserve signing and runtime lookup. Linux must run without
DISPLAY/WAYLAND, retaining installed TUN/capability and direct-probe behavior.

On Windows the jpackage launcher restarts itself and re-quotes its arguments
without escaping them (JDK 17.0.10+). `main` first recovers the original
arguments from that waiting parent's command line, so JSON values such as
`routing set direct-domains JSON_ARRAY` and empty values among other arguments
pass unchanged. It uses them only when re-quoting them reproduces exactly what
`main` received. Windows CLI arguments therefore follow `CommandLineToArgvW`
exactly: a quoted value ending in a backslash must double it before the closing
quote (`"C:\VPN State\\"`; in a batch file `"%~dp0."`). Otherwise that quote is
literal and the value stays quoted until the next unescaped quote (to the end of
the line if there is none), taking in the arguments between them. Windows
PowerShell 5.1 neither doubles that backslash nor escapes embedded quotes, so
its `'["x"]'` still arrives as `[x]`: use PowerShell 7.3+, or escape the quotes
there (`'[\"x\"]'`). A command made only of empty values leaves the restarted
line without arguments, so it still reaches `main` as the CLI launcher's
configured `--help`.

## Android Adapter Work

Move authoritative coordination to an application-scoped session shared by GUI,
provider, and refresh work. `MainViewModel` must not own command jobs or create an
independent authoritative repository per caller. Keep Android-specific effects
in focused services with existing `VpnManager`, storage and WorkManager owners.

Current implementation has `AndroidApplicationOwner` for the shared dependency
graph, update state and `AndroidCommandJobs` lifetime/tracked admission. GUI
factories and refresh workers reuse it, while GUI drafts/navigation stay local.
Rendered actions capture their controller, revision and target. Navigation and
unsaved edits stay local. Protected provider reads use committed metadata. Settings
SET/APPLY use application-owned jobs, atomic epoch/revision guards, bounded retry
deduplication and confirmed refresh scheduling. ADB binds an omitted settings
owner to the authenticated transfer-creation response, never replaces an explicit
owner, and never replays writes against a replacement process. Runtime-unknown
admission is refused; runtime uncertainty discovered at the atomic guard reports
an explicit not-committed failure. Failures after durable commit report that
configuration was committed rather than implying rollback.
Settings and tracked GUI/worker jobs share atomic mutation admission; duplicate
requests join existing work, and waiter cancellation does not release an accepted
job's lease. Manual subscription refresh and location save/delete/select/import
also use admission through their persistence/lifecycle completion, without adding
unsafe mid-commit cancellation. Controller-effect settings/source/subscription
writes now execute as sequential awaited batches under that admission, with mode
stop-to-save retaining its original lease. The six legacy statistics/logging/test
preference setters are dormant, not reachable Android GUI controls, and remain
outside configuration revision identity. Keep direct repository helpers behind
the owner. Configuration callbacks await the authoritative result before changing
the displayed committed state. Routing and SSH mutations share admission.
The committed SSH key version selects immutable private bytes. A rejected
write preserves the original credential and settings.

Prepared runtime descriptors have expiring one-use handoffs tied to actual
generated configuration. Unknown legacy/mismatched handoffs and mutable SSH
credentials do not claim a known active configuration. Application initialization
can establish STOPPED because all native service construction is in the same
process and follows owner creation. Standalone observers remain unknown by
default. The application owner also retains pending interaction and update state
through activity recreation.

The runtime adapter now correlates start/stop acknowledgments by application-owned
command IDs, action and generated-config digest. Native action plus required
persistence—not status text changes—completes a receipt. Prepared input is checked
before resetting the old runtime; unknown cleanup blocks replacement. Claimed
receipts survive waiter cancellation until actual completion or bounded expiry,
which reports unknown outcome. Protected OFF is now exposed through provider/ADB
using the same application-owned lease and deduplication ledger. Known STOPPED is
an idempotent no-op without dispatch; known RUNNING awaits correlated cleanup,
even if its prepared configuration is unavailable. Unknown runtime, stale guards
and busy admission fail before native effects. Caller disconnect does not cancel
the owner wait. Receipt expiry retains a failed result with an explicit
RUNTIME_OUTCOME_UNKNOWN warning, never redispatching the same request. ON/RESTART
now share that admission and validate configuration before replacement. The protected
interaction Activity uses expiring owner-bound tokens, resumed/unlocked foreground
checks and normal VPN consent; denial/revocation never starts a runtime. ADB explicitly
launches the Activity then polls the original operation status/wait without replay.
STATUS projects actual runtime and opaque selected and active IDs. Unknown
runtime and prepared inputs are reported explicitly. Operation history includes
accepted owner commands from the GUI, ADB and scheduled refresh. Consent-wait
cancellation competes with approval before preparation and waits for token and
lease cleanup. Native transitions and persistence remain uncancellable.

Add exported `${applicationId}.control` provider protected by
`android.permission.DUMP` plus explicit Binder shell/app UID checks on every call
and stream. Authenticate before clearing Binder identity or launching async work;
disable grants and path traversal. ADB `content read/write` transports content,
requests/results and exports, with only opaque identifiers in extras. Never put
private keys in shell arguments. No TCP listener, root, run-as, or debuggable-only
command interface.

Document uploads and legacy control reads and writes share an eight-descriptor
limit. Give each open descriptor a separate callback thread. Android 10 can
share proxy I/O buffers between descriptors on the same thread, even when the
callbacks run sequentially. Release the worker and slot once on close or
registration failure.

Use a protected interaction activity for foreground/consent/installer requests.
Without `--interactive`, return interaction-required before forbidden effects;
with it, ADB launches an opaque validated request. Always use `VpnService.prepare`
and normal user consent. Handle denial/revocation, locked devices, background FGS
restrictions, process recreation, and disconnected ADB explicitly. Desktop-only
serve/gui/quit operations remain unsupported instead of simulating an Android
background daemon.

## Android location removal

DELETE/IMPORT use the guarded destructive-action executor shared by GUI and ADB.
It captures owner, revision and the actual runtime before planning; stops only a
removed active configuration; commits under that captured revision; and restores
only the captured runtime if the commit fails. The implementation has focused
regressions for deletion/import planning, stop failure, stale runtime, commit
failure and exact recovery. D06 binds a failed operation to its original
revision and configuration, actual runtime, saved location list and route probes.

## Android installation

`updates install --interactive` pins and revalidates a verified private APK, enters
the owner ledger, and uses a protected interaction token for unknown-sources
permission and installer dispatch. ADB transfers only opaque tokens, not paths.
Without interactive opt-in it returns INTERACTION_REQUIRED before launching an OS
surface. The result records acknowledged installer dispatch separately from
installation confirmation; owner death or a disconnected client never becomes
installation success or authorizes replay.

I01–I12 cover permission denial and grant, loss of focus, activity recreation,
client or owner loss, cancellation, changed artifacts and sequential upgrades.
Only the matching installed bytes and package identity, observed with a fresh
process and independently read state, can establish a successful replacement.

## Large-Content Transfer

Logical documents use `ControlDocumentCodec`; individual authenticated wire frames
remain bounded by `ControlProtocolCodec` and their platform envelopes. The desktop
ActivationServer/GUI/CLI adapter and protected Android document provider now use
opaque transfer references to avoid imposing a frame-sized product document limit.
Old-owner small-command compatibility is explicit and cannot authorize an oversized
command or retry against a replacement owner. This is not a claim that all resource,
failure, native-package or platform completion gates have passed; current evidence
and remaining gaps are maintained in [work-in-progress.md](work-in-progress.md).

The transport protocol preserves these requirements:

1. Begin an upload without changing configuration; negotiate bounded chunk size.
2. Append offset-addressed chunks (64KiB raw fits existing framing). Exact duplicate
   retries succeed; conflicting or noncontiguous writes fail.
3. Finish with byte count and SHA256, validate strict incremental UTF8, then seal
   immutable content in private owner/app spool storage.
4. Submit the existing domain operation with the typed blob reference. Apply owner
   and revision guards at serialized commit, not at upload time. Fingerprints use
   immutable content identity, not a temporary path; retained operation retries must
   work after blob cleanup.
5. Capture exports once and return an immutable download manifest with length,
   digest and existing revision metadata. Read bounded offset-addressed chunks.
6. Discard idempotently; inactivity expiry/disconnect never deletes an active
   consumer's blob. Active transfers retain transient desktop owners. Bound transfer
   count, not document size with a new CLI-only cap; report resource failures safely.

Desktop GUI remote import/export must use the same mechanism. Android can carry
small chunk envelopes through its existing authorized ADB provider. No server paths
or private content enter argv. Stream client file exports to private task-owned
partials, verify digest/count, then publish without overwriting existing targets;
raw stdout failure is necessarily partial and must end nonzero with stderr only.
Existing QR/SSH-specific safety limits remain separate. Current domain parsers are
String-based: chunked transport does not establish constant-memory domain parsing.

Required regressions include valid1MiB+/10MiB+ documents, Unicode splits and escaping
overhead, duplicate/conflicting chunks, bad hashes/offset overflow, wrong principal,
owner replacement, revision changes during upload, retry after commit/cleanup,
spool permissions/symlinks, disk failure, expiry with active consumers, interrupted
export/no-overwrite and public desktop/fake/native ADB end-to-end cases.

### Generic Responses And Internal Document Serialization

`ControlTransferStore`/`ControlTransferCodec` and private spools are wired through
`DesktopControlDocuments` and Android's document provider/client. Integration covers
generic results as well as explicit import/export. Keep these owners on logical
document serialization; migrating only import/export leaves large workspaces unusable:

- `DesktopPresentationSnapshot` returns all visible locations/subscriptions in
  routine GUI polling. `ControlSnapshotCodec` includes retained operation results
  (including independently frame-encoded nested results); their accumulation can
  break initial GUI attachment even when each individual result was small.
- Location list/show, routing/app catalogs, subscription lists, operation status/
  wait/retries and long individual log messages can exceed bounded frames.
- `ControlConfigurationInspection` parses logical routing documents. Android request
  fingerprints stream canonical values into a digest rather than constructing another
  complete JSON String/UTF8 array. Desktop normalized result owners include
  `DesktopAppService`, `DesktopConfigurationResultData` and `DesktopOperationRunner`;
  imposing frame caps here could fail after persistence already succeeded.
- Client decoding/re-encoding in `desktopCliJsonResponse`, `DesktopCliStream`,
  `DesktopRemoteControlSession` and Android output validation must keep using logical
  codecs after chunk download, without reintroducing the old frame-sized limit.

Separate document serialization from actual wire-frame validation, preserving
schema, duplicate-key and depth checks. Keep the existing strict limit on every
wire frame; do not merely raise it. Use an adapter-level inline-or-immutable-reference
reply envelope underneath GUI/CLI/ADB, with explicit result/snapshot/presentation
document kinds. Bind references to authenticated principal, owner epoch, original
request and document kind; original Android Binder identity must survive delegation.
Capture once and preserve exact revision/outcome throughout download. Serialization
or spool failure after commit must not discard the committed result or permit a
retry to repeat the mutation. Result-reference retention must match operation retry
retention. Complete lists remain complete; pagination must not silently truncate.

Add end-to-end tests for a large import followed by existing/fresh GUI attachment,
one large custom configuration show/edit/export, large routing commit plus no-op
retry and operation wait, accumulated retained-result snapshots, long log follow
without duplicate cursors, and interrupted result download after commit. The
default private spool has native Windows/macOS proof; adversarial temporary-parent
ancestry/replacement still needs an explicit fail-closed/pinning audit before broad
adapter use. Domain parsers still materialize Strings independently of spool IO.

After ADB loses an immutable result chunk, the client discards the interrupted
chunk even if the printed bundle looks complete. One bounded reconnect may read
the same offset from the original result. The final size, digest and envelope
identity must match before publishing the destination. This recovery never
resubmits the operation.

Android document-response loss preserves the controller authenticated at transfer
creation and the original request identity. A new read-only provider method,
`document-result-status`, returns the input transfer `id` and `state`; a published
result additionally exposes its actual `controllerId`, `requestId`,
`configurationRevision`, and optional `operationId`. Existing transfer envelopes
remain unchanged. Metadata is published atomically with the sealed result and
uses the same caller/transfer authorization as other document reads.

After post-submission transport loss, the CLI makes at most one independently
bounded metadata observation before transport cleanup. It checks the complete
transfer/owner/request binding and retains an operation ID only when authoritative;
a request's already-known operation cannot be replaced by conflicting metadata.
Older providers fall back to known owner/request identity without an invented
operation ID. Unread payloads remain TIMEOUT or OUTCOME_UNKNOWN, never inferred
success. Transport uncertainty does not automatically submit another command;
normal provider-returned wait timeouts retain their established polling behavior.

## Android Typed Refresh

`SUBSCRIPTIONS_REFRESH` is implemented by the application owner. GUI and
`SubscriptionRefreshWorker` call `AndroidApplicationOwner.refreshSubscriptions`,
which submits the typed request to `AndroidSettingsControl` and its shared
operation ledger/mutation lease. `AndroidSubscriptionRefreshControl` captures the
committed target, owner/revision and runtime restore point; it reports ledger
progress, deduplicates matching requests, and permits cancellation only while
fetching. Its non-cancellable commit/recovery boundary returns the final revision,
pending-restart state, opaque per-subscription outcomes, and explicit partial,
failure, cancellation, scheduling, and recovery warnings without source URLs or
exception text.

The refresh commit policy keeps a running or unknown actual runtime's artifacts and
telemetry when a pending selected subscription disappears. Refresh loading uses the
captured actual runtime route and rejects runtime drift; the worker schedules its
successor through the same owner flow. Focused deterministic coverage includes stale
owner/revision rejection, request deduplication, mutual exclusion, fetch versus
commit cancellation, partial and all-source failures, captured route drift,
pending-B versus active-A removal, and scheduling/recovery results. See
`AndroidSubscriptionRefreshControlTest` and `AndroidSettingsControl`.

The [Android procedures](android-acceptance.md) specify the required native
checks. R12 observes WorkManager firing on a connected owner and again after
process loss. The running work schedules a successor without cancelling itself.
R16 tracks detached clients and the final owner result independently.

## Validation And Handoff

Start with `ControlModelsTest` and `ControlProtocolCodecTest`; then add registry,
parser, shared action, persistence-failure/rollback, revision/draft, operation,
transport authentication/framing, and lifecycle regressions. Actual GUI callbacks
and CLI adapters must exercise the same fixture/effects; two wrappers invoking
the same mock are not parity evidence.

Packaged E2E uses an empty temporary workspace and a local proxy fixture: help /
version / invalid options; serve readiness; configure and add; select/on; prove
traffic; stage selection/DNS with unchanged runtime; restart; attach GUI; mutate
from both clients; detach with uninterrupted traffic; query/cancel operations;
export diagnostics; off with serve still alive; quit. Add native Linux package
families, Windows console/UAC/Unicode, macOS proxy/unsupported VPN, and Android
ADB authorized/unauthorized and consent/lifecycle cases on API 29 and 35.

Real TUN, installer and autostart tests require disposable environments; a temp
state directory is insufficient. Add CLI checks to the five existing required
development workflows and path filters, plus disposable integration coverage.
Changed UI requires localization catalogs, scene inventory, deterministic
captures, reviewed baselines and targeted visual evidence. Finish with the
repository's version-bump/prepush/managed-push/exact-SHA CI loop, not a release.

The Linux package sets `-XX:+PerfDisableSharedMem` so a HotSpot
performance file lock warning cannot precede the CLI response. JVM
counters stay private, which can affect discovery by `jps` and `jstat`.
The Linux smoke check holds a lock on a newly created file for the
test child's PID. It requires the original error code, a single JSON
line and empty stderr. It refuses existing entries and checks file
identity before removing its own entry.

The disconnected `scripts/test_packaged_cli.py` harness is invoked by native
DEB/RPM/Arch/MSI/macOS package smoke scripts. It verifies public launcher streams,
exit codes, Unicode workspaces, serve/read/settings isolation and async operation
inspection without connecting. Its JSON array and empty `--name` values fail on
Windows whenever `main` cannot recover the restarted launcher's arguments.
Native macOS app-image execution has passed;
the other native package paths still require execution. This is an additional
safe tier, not a substitute for the traffic/GUI/consent cases above.

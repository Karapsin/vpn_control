# Linux owner and document inventory

These 29 planned procedures cover the 12 clauses of `linux-owner-lifecycle`
and 16 Linux clauses of `document-persistence-transfer` in the
[requirement inventory](../agent_tools/native_acceptance_requirements.json).
D09 also covers an owner clause. Keep the shared result limited, leaving
`android-48m-heap` unclaimed. One row is one procedure on one distribution.
All assertions in a row are required. A paired reboot counts once. Initial
status for each ID is blocked pending fixture admission for discovery, with
direct and MCP acceptance both outstanding.

## Common execution and evidence

Use a new disposable x86_64 guest workspace per case as an ordinary user.
U means Ubuntu 24.04 DEB, A means Arch bundle, F means Fedora 44 RPM.
Use the installed `vpn-control`, verify its path, package ownership or bundle
manifest, runtime and JAR digests before and after. Bind each result to the
source, input hashes, guest, boot, UID, workspace and job correlation.
Capture private original streams, exit codes, monotonic times, controller
epoch, revision, operation IDs, process generations and before/after state.
Keep credentials out of reports. Check endpoint privacy and diagnostic
redaction. Fail on a missing observation. Preserve an unknown outcome and
observe its original handle without repeating a mutation.

Run each row directly first. After proof, run it again through
`vm_workflow` with the same registered inputs and assertions and a fresh
correlation. Route **G** uses `linux-owner-gui-lifecycle-preparation` then
`linux-owner-gui-lifecycle` with
[the GUI driver](../scripts/integration/linux_owner_lifecycle_scenario.py).
Route **S** uses `linux-scheduled-refresh-fixture-ready` and
`linux-scheduled-refresh` with
[the RPM driver](../scripts/integration/linux_scheduled_refresh_scenario.py).
Use [the batch recipes](tools/parity-worker-recipes.md) and retain the original
terminal receipt. These are candidate routes pending fresh admission and
comparison with every assertion. **Gap** denotes a missing matching MCP
procedure. Use the row ID as the planned typed case key. Do not accept
preflight, a nearby driver variant or a component test in its place.

At terminal cleanup, close only identified test clients, issue `off` and
`quit` to the owned controller if still present, and verify no owned listener,
runtime, tunnel, route, frontend, lease, temporary export or spool remains.
Restore fixture permissions, units, tray and startup files. Check protected
processes and unrelated files against their initial generations and hashes.
Keep evidence outside the disposable workspace. If identity becomes uncertain,
quarantine the fixture and record outstanding resources.

## Owner procedures

Apply DESKTOP-001, DESKTOP-004, DESKTOP-008, CLI-003 through CLI-008.
For O04–O07 also apply DESKTOP-002. Start disconnected, connect through a
controlled destination and sample fresh HTTPS exchanges continuously before,
during and after every transition. Verify the expected body and observed
egress, prevent direct bypass, and retain individual timings, failures and
runtime identity. Require zero lost samples and no owner or runtime change.
Record the actual window, tray backend, icon state, lease and process census.
Test a second launch for activation without duplicate frontend ownership.

| ID | Guest / route | Owner clauses | Direct steps and required observations |
| --- | --- | --- | --- |
| O01 | U / Gap | static-discovery-no-workspace, missing-owner-status-no-start | With no display or state, run help, version and capabilities. Check the workspace stays absent. Run status against a missing owner and verify truthful absence with no startup, display, tray, socket or runtime. |
| O02 | U / Gap | transient-query-owner, query-owner-gui-reconnect | Save a working proxy connection, quit gracefully and query settings. Confirm a transient owner with no implicit connection and eventual idle exit. Repeat the query in a fresh epoch and launch the GUI while that owner lives. Verify attachment to that epoch and exactly one restored connection with traffic. |
| O03 | U / Gap | disconnected-serve, explicit-off-intent | In a display-free user session follow the [systemd example](../docs/linux-headless-service.md). Check unit MainPID and controller, idle disconnected survival and truthful second-serve refusal. Connect, attach from a graphical login, detach and verify service survival. Issue off, restart the unit and verify no reconnect. Disable and remove the fixture unit and reload the user manager. |
| O04 | U / G | attach-traffic, hide-show-traffic, close-detach-traffic, gui-crash-traffic | Proxy, X11 with trayer. Attach to serve, hide/show, close to tray and restore. Crash only the verified frontend, remove only the owned tray, observe lease expiry and reopen. Close and verify actual detachment and successful reopening. |
| O05 | U / Gap | attach-traffic, hide-show-traffic | Proxy, native StatusNotifier/AppIndicator watcher. Attach, use CLI hide/show, close to tray, restore through the native icon and verify activation. Withdraw the watcher and verify the window stays accessible or exits cleanly. |
| O06 | U / Gap | attach-traffic, hide-show-traffic, close-detach-traffic, gui-crash-traffic | Repeat O04 over real VPN with TUN and installed capabilities. Verify routed samples and interface identity throughout, including the no-tray phase. |
| O07 | A / Gap | attach-traffic, hide-show-traffic, close-detach-traffic | Proxy under i3 with AWT/XEmbed. Record selection owner and docked icon. Hide, restore, close to tray, restore again, then remove the owned tray. Verify refusal to hide invisibly, graceful detachment and reopen. |
| O08 | U / Gap | scheduled-without-gui | Proxy, unchanged generated configuration. |
| O09 | U / Gap | scheduled-without-gui | Proxy, changed active configuration. |
| O10 | U / Gap | scheduled-without-gui | VPN, unchanged generated configuration. |
| O11 | U / Gap | scheduled-without-gui | VPN, changed active configuration. |
| O12 | U / Gap | supplemental XDG startup | Seed legacy managed systemd startup, enable XDG autostart twice and verify migration and a single launcher entry. Log in without a usable tray after reboot and require a visible GUI. |
| O13 | A / Gap | supplemental i3 startup | Enable under i3, verify one marked fallback and preserved unrelated lines. Reboot and log in. Verify one launch and an accessible window or confirmed working tray. Disable and check both registrations removed. |
| O14 | U / Gap | explicit-off-intent | Connect, confirm traffic and explicitly switch off before reboot with autostart enabled. Verify accessible startup, disconnected state and no runtime after login. |
| O15 | U / Gap | supplemental reconnect | Enable autostart while connected over VPN, record selected location and traffic. Reboot without issuing off. Verify one restored owner, intended location, TUN and routed traffic after login. |
| O16 | U / Gap | supplemental disabled startup | Enable then disable autostart, verify managed registration removal, reboot and log in. Observe absence of owner, GUI and runtime throughout the login window before requesting status. |
| O17 | F / S | scheduled-without-gui | Use refresh-find-best with two eligible fixture locations and proxy traffic. Verify scheduled selection, terminal operation, working traffic and clean RPM verification. |

For O08–O11 and O17 apply DESKTOP-005 and STATE-005. Serve a controlled
subscription, connect to A and detach the GUI. For O08–O11 commit pending B
and wait for the controller's real scheduled refresh. Keep the scheduler's
operation history, fixture request count, generated config hashes and traffic
trace. Unchanged A must stay uninterrupted. Changes to A may cause a controlled
restart only when needed, restoring A with B still pending. For O17 also
apply DESKTOP-006 and record direct benchmark evidence.

For O12–O16 apply DESKTOP-003. Capture the managed entries, login environment,
installed identity, intent and pre-boot ID before a single guest reboot.
Join the reboot receipt to a distinct post-boot ID on the same disk and
package. Check actual login behavior before any manual launch. A new
desktop session alone cannot satisfy a reboot.

## Document procedures

All D rows use U / Gap. Apply PRODUCT-003, PRODUCT-006, STATE-003 and
CLI-001 through CLI-008. Use deterministic synthetic documents with expected
bytes or semantic digests computed independently. Exclude only the defined
volatile export timestamp from semantic comparisons. Retain lengths, hashes,
counts, revisions and terminal outcomes. Use the public CLI and native GUI
for user flows. For transport faults exercise the installed controller with
a fixture client implementing the [document protocol](cli.md#large-content-transfer).
For every refused write check no partial publication or unintended revision,
verify subsequent valid access and inspect owned temporary storage.

| ID | Clauses | Direct steps and required observations |
| --- | --- | --- |
| D01 | large-import-readback, exact-retry-no-op | Import routing and locations larger than one frame via file and stdin. Check complete list, show and export. Retry an identical chunk and reject conflicting or gapped chunks. After known commit and blob cleanup, repeat the same request identity with identical content. Verify one effect and stable revision, then reject changed content under that identity. |
| D02 | retained-result-export | Start asynchronous diagnostics, wait and export by operation ID to file and stdout. Change state and reread the retained result. Verify identical sealed bytes, original owner and revision, redaction and complete retained snapshots. |
| D03 | cold-independent-reopen | Import large rules and a custom profile, read and export, quit and prove owner exit. Start an independent serve on the same state, verify a new epoch and compare full cold payloads to the recipe. |
| D04 | protobuf-newline-compatibility | Import legacy routing lists with LF, CR, tabs and commas. Check normalized ordering and export before and after independent reopen. Record desktop newline compatibility only. Desktop JSON cannot establish Android protobuf behavior. |
| D05 | cache-digest-bytes | Refresh a fixture subscription. Compare ordered entries, newline digest and export warm, closed and cold with the source offline. On separate closed copies introduce invalid UTF-8, truncation and appended garbage. Verify exact unreadable bytes kept aside, fallback and typed warning in CLI and GUI, then reopen the intact copy. |
| D06 | failed-persistence | Deny the owned workspace write at commit and prove the denial occurred. Require a truthful failure, old memory and disk state and no success result. Restore access, commit a fresh change and verify cold readback. |
| D07 | mutable-input-resource-failure | Change the source after sealing and verify immutable submitted bytes. Constrain only the guest fixture spool during upload and response serialization. Check safe resource errors and recover the known committed operation without a second mutation. |
| D08 | wrong-principal-owner-context-kind, expiry-forged-id-hash-length | Verify a second ordinary UID cannot read or use the private endpoint. Against a valid control transfer test wrong epoch, request context and kind, unknown ID, digest and length mismatch, expired idle handle and active consumer retention. Require refusal without disclosure, then idempotent discard. |
| D09 | responsive-status-cancel, linux-owner-lifecycle / cli-disconnect-long-work | Gate an asynchronous subscription refresh with a large response. Lose the waiting CLI while work continues. Query the same owner's operation and status from another client, release and verify one completion. Gate a new job, cancel during progress and verify timely terminal cancellation, no partial state and continued status access. |
| D10 | interruption-response-loss | Disconnect mid-upload, then separately after commit but before receipt and during download. Verify abandoned staging expires, active transfers retain their owner, and known operation lookup or retained download recovers the exact result. Preserve unresolved outcomes without replay. |
| D11 | private-no-overwrite-export, racing-parent-destination | Export under permissive umask and verify private regular file and exact bytes. Precreate a sentinel, then race destination creation and parent replacement on separate exports. Check safe refusal or publication only to the originally authorized directory without overwrite, escaped writes or leaked temporary files. |
| D12 | unicode-surrogate, gui-cli-transfer | Use spaced Unicode names and supplementary characters across chunk boundaries, reject lone surrogates and malformed UTF-8. Attach existing and fresh GUI clients to large CLI imports. Reopen through a GUI-started owner and repeat CLI read/write. Use native pickers to export for CLI import and import a different CLI export, verify both committed payloads and cancel a picker without changes. |

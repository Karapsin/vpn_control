# Linux owner and document inventory

These 17 owner and 12 document procedures exercise the 12 clauses of
`linux-owner-lifecycle` and the 16 Linux clauses of
`document-persistence-transfer` in the
[requirement inventory](../agent_tools/native_acceptance_requirements.json).
Count D09 once even though it contributes to both requirements. O12, O13,
O15 and O16 remain mandatory without adding new clauses.

The [live inventory](linux-acceptance.md) records engineering discovery.
Frozen direct and real MCP evidence remain due. Each pass requires 64
behavioral cases plus S01 (Linux desktop suite) and S02 (two Ubuntu
terminal checks using that route's S01 classpath). Visual review is separate.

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

Use the [case registry](../agent_tools/linux_acceptance_cases.py) and
[clause map](../agent_tools/linux_acceptance_inventory.py). Prove every
variant directly on frozen inputs, then exercise the same case through
`vm_workflow` with identical inputs and assertions on a fresh fixture.
Use a fresh correlation for each case and route. Keep preflight, engineering
runs and component tests separate from the [paired evidence](../agent_tools/linux_acceptance_matrix.py).

Use an admitted KVM guest with an ordinary `vpnfixture` account and
noninteractive sudo for fixture setup. Reserve ports 28081–28083 and
28443–28444 for controlled traffic. Verify the installed runtime digest
before granting `CAP_NET_ADMIN` and `CAP_NET_RAW` for VPN tests. O06, O10,
O11 and O15 require a working `/dev/net/tun`.

- O01–O03, O08–O12, O14–O16 use the U target with the [runtime driver](../scripts/integration/linux_acceptance_runtime.py). Clear `DISPLAY` and `WAYLAND_DISPLAY` for headless probes and serve.
- O04–O06, D01–D12 use the U target with the [desktop driver](../scripts/integration/linux_acceptance_desktop.py). Use the [Ubuntu seat setup](../scripts/integration/linux_acceptance_ubuntu_seat.sh) for LightDM, Openbox on seat0 display `:0`, private X authority and a user bus. Start tray tests without a competing panel or watcher.
- O07, O13 use the A target with the [Arch driver](../scripts/integration/linux_acceptance_arch.py). Use an i3 login with a single i3bar XEmbed selection owner and private i3 config.
- O17 uses the F base with the [RPM scheduled driver](../scripts/integration/linux_acceptance_rpm_scheduled.py). Use the [Fedora prerequisites](linux-install-cases.md#guest-prerequisites).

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

| ID | Guest | Owner clauses | Steps and required observations |
| --- | --- | --- | --- |
| O01 | U | static-discovery-no-workspace, missing-owner-status-no-start | With no display or state, run help, version and capabilities. Check the workspace stays absent. Run status against a missing owner and verify truthful absence with no startup, display, tray, socket or runtime. |
| O02 | U | transient-query-owner, query-owner-gui-reconnect | Save a working proxy connection, quit gracefully and query settings. Confirm a transient owner with no implicit connection and eventual idle exit. Repeat the query in a fresh epoch and launch the GUI while that owner lives. Verify attachment to that epoch and exactly one additional start restoring the connection with traffic. |
| O03 | U | disconnected-serve, explicit-off-intent | In a display-free user session follow the [systemd example](../docs/linux-headless-service.md). Check unit MainPID and controller, idle disconnected survival and duplicate serve behavior. Require exit 0, empty stdout, the already-running notice on stderr and unchanged MainPID and controller epoch. Connect, attach from a graphical login, detach and verify service survival. Issue off, restart the unit and verify no reconnect. Disable and remove the fixture unit and reload the user manager. |
| O04 | U | attach-traffic, hide-show-traffic, close-detach-traffic, gui-crash-traffic | Proxy, X11 with trayer. Attach to serve, hide/show, close to tray and restore. Crash only the verified frontend, remove only the owned tray, observe lease expiry and reopen. Close and verify actual detachment and successful reopening. |
| O05 | U | attach-traffic, hide-show-traffic | Proxy, native StatusNotifier/AppIndicator watcher. Attach, use CLI hide/show, close to tray, restore through the native icon and verify activation. Withdraw the watcher and verify the window stays accessible or exits cleanly. |
| O06 | U | attach-traffic, hide-show-traffic, close-detach-traffic, gui-crash-traffic | Repeat O04 over real VPN with TUN and installed capabilities. Verify routed samples and interface identity throughout, including the no-tray phase. |
| O07 | A | attach-traffic, hide-show-traffic, close-detach-traffic | Proxy under i3 with AWT/XEmbed. Record selection owner and docked icon. Hide, restore, close to tray, restore again, then remove the owned tray. Verify refusal to hide invisibly, graceful detachment and reopen. |
| O08 | U | scheduled-without-gui | Proxy, unchanged generated configuration. |
| O09 | U | scheduled-without-gui | Proxy, changed subscription record for A, pending B. |
| O10 | U | scheduled-without-gui | VPN, unchanged generated configuration. |
| O11 | U | scheduled-without-gui | VPN, changed subscription record for A, pending B. |
| O12 | U | supplemental XDG startup | Seed legacy managed systemd startup, enable XDG autostart twice and verify migration and a single launcher entry. Log in without a usable tray after reboot and require a visible GUI. |
| O13 | A | supplemental i3 startup | Enable under i3, verify one marked fallback and preserved unrelated lines. Reboot and log in. Verify one launch and an accessible window or confirmed working tray. Disable and check both registrations removed. |
| O14 | U | explicit-off-intent | Connect, confirm traffic and explicitly switch off before reboot with autostart enabled. Verify accessible startup, disconnected state and no runtime after login. |
| O15 | U | supplemental reconnect | Enable autostart while connected over VPN, record selected location and traffic. Reboot without issuing off. Verify one restored owner, intended location, TUN and routed traffic after login. |
| O16 | U | supplemental disabled startup | Enable then disable autostart, verify managed registration removal, reboot and log in. Observe absence of owner, GUI and runtime throughout the login window before requesting status. |
| O17 | F | scheduled-without-gui | Use refresh-find-best with two eligible fixture locations and proxy traffic. Verify scheduled selection, terminal operation, working traffic and clean RPM verification. |

For O08–O11 and O17 apply DESKTOP-005 and STATE-005. Use a controlled
subscription and a real scheduled interval of `refresh.custom-hours=0.084`.
Retain operation history, fixture request counts, config hashes and traffic.
For O08–O11 connect to A, select B without restarting, disable Find Best
after refresh and detach the GUI. In O09 and O11 change the subscription
host for A from `127.0.0.1` to `localhost` and verify the new catalog ID.
Require one scheduled refresh and matching request in the first interval.
The active A ID, runtime generation, generated config and traffic must
remain unchanged, with B selected and `restartRequired=true`.

In O08 and O09 enable Find Best for a second scheduled interval. Require
a distinct completed operation, one subscription fetch through A and
measured benchmark traffic through the only eligible endpoint. In O08
offer only B. Keep the selection pending while client traffic stays on A.
In O09 restore the original subscription, select A again, then save VPN
mode while the proxy is running. Rename A without changing its generated
outbound. Both active and selected IDs must now identify the renamed row.
The mode change stays pending. Across both intervals keep the same runtime
ID, start time, process generation, listener ports and configuration hash.

For O17 also apply DESKTOP-006. Benchmark A and run manual Find Best
before establishing the traffic baseline. Arm the schedule. Check that
the original frontend still owns the sole visible, active managed window
on the private display and advertises `WM_DELETE_WINDOW`. Send one normal
close request to that window. Require a zero frontend exit and removal
of `frontend.port` before the scheduled run. If the outcome is uncertain,
preserve the original job and do not send another close request.

For O12–O16 apply DESKTOP-003. Require boot-persistent SSH and graphical
autologin. Capture the managed entries, login environment, installed identity,
intent and boot ID before a single guest reboot. Join `before-reboot`
(`reboot_required`) and `after-reboot` (`passed`) under one correlation
on the same deployment, disk and package with distinct boot IDs. Count
the pair once. Check login behavior before any manual launch.

## Document procedures

All D rows use U and contribute to `linux-native-cli/unicode-space-path`.
Even after all 16 document clauses pass, report `evidenceScope=limited`,
`missingEvidence=["android-48m-heap"]` and
`nextFixedCommand=collect-native-scenario`. D04 exercises desktop newline
handling only. Android protobuf and heap behavior require Android evidence.

The [document driver](../scripts/integration/linux_acceptance_desktop_cases.py)
uses an authenticated isolated Xvfb/Openbox display with GTK pickers,
xdotool, xprop and English OCR for GUI checks. D08 requires a separate
ordinary principal `vpendpoint` (UID 1001) for access probes. Allow time
for real handle expiry in D08 and D10.

Apply PRODUCT-003, PRODUCT-006, STATE-003 and
CLI-001 through CLI-008. Use deterministic synthetic documents with expected
bytes or semantic digests computed independently. Exclude only the defined
volatile export timestamp from semantic comparisons. Retain lengths, hashes,
counts, revisions and terminal outcomes. Use the public CLI and native GUI
for user flows. For transport faults exercise the installed controller with
a fixture client implementing the [document protocol](cli.md#large-content-transfer).
For every refused write check no partial publication or unintended revision,
verify subsequent valid access and inspect owned temporary storage.

| ID | Clauses | Steps and required observations |
| --- | --- | --- |
| D01 | large-import-readback, exact-retry-no-op | Import routing and locations larger than one frame via file and stdin. Check complete list, show and export. Retry an identical chunk and reject conflicting or gapped chunks. After known commit and blob cleanup, repeat the same request identity with identical content. Verify one effect and stable revision, then reject changed content under that identity. |
| D02 | retained-result-export | Start asynchronous diagnostics, wait and export by operation ID to file and stdout. Change state and reread the retained result. Verify identical sealed bytes, original owner and revision, redaction and complete retained snapshots. |
| D03 | cold-independent-reopen | Import large rules and a custom profile, read and export, quit and prove owner exit. Start an independent serve on the same state, verify a new epoch and compare full cold payloads to the recipe. |
| D04 | protobuf-newline-compatibility | Import legacy routing lists with LF, CR, tabs and commas. Check normalized ordering and export before and after independent reopen. Record desktop newline compatibility only. Desktop JSON cannot establish Android protobuf behavior. |
| D05 | cache-digest-bytes | Refresh a fixture subscription. Compare ordered entries, newline digest and export warm, closed and cold with the source offline. On separate closed copies introduce invalid UTF-8, truncation and appended garbage. Verify exact unreadable bytes kept aside, fallback and typed warning in CLI and GUI, then reopen the intact copy. |
| D06 | failed-persistence | Deny the owned workspace write at commit and prove the denial occurred. Require a truthful failure, old memory and disk state and no success result. Restore access, commit a fresh change and verify cold readback. |
| D07 | mutable-input-resource-failure | Change the source after sealing and verify immutable submitted bytes. Occupy all 32 private transfer contexts and verify refusal of a new upload and a large response. Discard the fixture contexts. Check safe resource errors and recover the known committed operation without a second mutation. |
| D08 | wrong-principal-owner-context-kind, expiry-forged-id-hash-length | Verify a second ordinary UID cannot read or use the private endpoint. Against a valid control transfer test wrong epoch, request context and kind, unknown ID, digest and length mismatch, expired idle handle and active consumer retention. Require refusal without disclosure, then idempotent discard. |
| D09 | responsive-status-cancel, linux-owner-lifecycle / cli-disconnect-long-work | Gate an asynchronous subscription refresh with a large response. Lose the waiting CLI while work continues. Query the same owner's operation and status from another client, release and verify one completion. Gate a new job, cancel during progress and verify timely terminal cancellation, no partial state and continued status access. |
| D10 | interruption-response-loss | Disconnect mid-upload, then separately after commit but before receipt and during download. Verify abandoned staging expires, active transfers retain their owner, and known operation lookup or retained download recovers the exact result. Preserve unresolved outcomes without replay. |
| D11 | private-no-overwrite-export, racing-parent-destination | Export under permissive umask and verify private regular file and exact bytes. Precreate a sentinel, then race destination creation and parent replacement on separate exports. Check safe refusal or publication only to the originally authorized directory without overwrite, escaped writes or leaked temporary files. |
| D12 | unicode-surrogate, gui-cli-transfer | Use spaced Unicode names and supplementary characters across chunk boundaries, reject lone surrogates and malformed UTF-8. Attach existing and fresh GUIs to 50,000 imported domains. Reject a transient editable zero. Remove the first and last remaining chips in separate documents and verify all 49,999 and zero retained domains after cold starts. Restore the original, change it through the CLI and check each change in the open editor. Reopen through a GUI-started owner and repeat CLI read/write. Use native pickers to export for CLI import and import a different CLI export, verify both committed payloads and cancel a picker without changes. |

# Linux native acceptance inventory

The campaign has **64 behavioral procedures** per pass. The same IDs apply to
discovery, frozen direct and frozen MCP execution. Each row requires all its
variants. A variant failure fails the row and leaves the remaining variants due.
Infrastructure qualification, quick regressions, one desktop suite per route
and 59 individual visual verdicts are counted separately.

| Inventory | Planned | Discovery passed | Frozen direct passed | Frozen MCP passed |
| --- | ---: | ---: | ---: | ---: |
| Installed commands and runtime C01–C20 | 20 | 20 | 0 | 0 |
| [Owner O01–O17](linux-owner-document-cases.md) | 17 | 17 | 0 | 0 |
| [Documents D01–D12](linux-owner-document-cases.md) | 12 | 12 | 0 | 0 |
| [Installation I01–I15](linux-install-cases.md) | 15 | 15 | 0 | 0 |

These counts describe the initial engineering runs across several builds.
Later additions to a case need their own installed rechecks. In particular,
a local display rehearsal cannot establish package, seat or traffic evidence.
Keep earlier failures alongside recovered flows, including the original I05
installer timeout. Rerun every variant on the frozen set.
The [campaign ledger](work-in-progress.md#four-guest-linux-discovery)
records the builds and outstanding native rechecks.

## Registry and execution rules

Use [the requirements](../agent_tools/native_acceptance_requirements.json) and
[contracts](contracts.md). Under `linux-native-cli`, I01/I05/I13 cover
`package-installer`. All C cases cover `packaged-public-cli`. C01 covers
`stdout-stderr-exit`, C02–C05 and D cases cover `unicode-space-path`,
C02–C09 cover `config-parity`, C10 and C17 cover
`operation-progress-cancellation`, C11–C14 cover `runtime-owner`,
C16–C18 cover `find-best` and C19–C20 cover `ssh-import-routing`.
The owner inventory supplies `headless-serve`, `gui-attach-detach`,
`traffic-continuity` and `scheduled-refresh`. Count shared assertions once.
Only the Android heap clause is outside the Linux document subset.

C cases use an ordinary user on Ubuntu 24.04 amd64 with an installed DEB,
verified launcher, runtime hashes and capability record. Start from a fresh
workspace and controlled endpoints with distinct egress signals. For GUI
changes, observe CLI readback and persistence after cold reopen. Repeat CLI
changes from the same starting state and compare GUI state, validation,
revision, side effects and recovery. Keep desktop drafts separate.
Apply CLI-001 through CLI-008, STATE-001 through STATE-005, PLATFORM-002 and
DESKTOP-001 through DESKTOP-008 as applicable. For traffic use timestamped
client probes and endpoint records before, throughout and after each transition.
Distinguish intentional restarts from presentation changes.

For each C ID use the direct installed commands below and the corresponding
[command grammar](cli.md). The [frozen sweep](tools/parity-worker-recipes.md#linux-frozen-acceptance)
uses the same driver for the direct and MCP passes. Require real start,
status and collection via `vm_workflow` for every MCP case. Eligibility
alone gives no execution credit. Each route needs a new correlation and
independent evidence of installation, action, recovery and cleanup.

| ID | Direct execution and acceptance |
| --- | --- |
| C01 | Run help, version, capabilities, bad command, invalid value, unavailable owner and successful status. Separate human and JSON output, parse NDJSON watch events, compare stderr and exit codes with the registry. End watch and verify owner unchanged. |
| C02 | Add subscriptions by URL, stdin, spaced Unicode path and QR. List, show, rename, replace and delete. Fail a malformed replacement and verify prior content survives. |
| C03 | Select current locations, subscription without ID, explicit subscription and all. Refresh by ID, active and all with valid, malformed and unreachable sources. Compare the GUI and CLI as each source changes. Verify ordering, retained selection, per-source failures, retry and a cold readback. |
| C04 | Add, edit, select by name/index, benchmark and delete locations. Import links, QR and files, export JSON and QR, reopen independently. Compare order across GUI import and CLI export. Prove invalid inputs leave state intact and both frontends reject deleting a subscribed row. |
| C05 | Inspect routing, change ignore rules, direct domains and UDP 443 blocking. Import and export JSON and QR through Unicode paths. Verify direct and proxied destinations, invalid input rollback and cold readback (CONFIG-009–012). |
| C06 | Enumerate languages and settings. Set individual values and apply a batch via stdin. Compare normalization, invalid batch atomicity, stale-revision rejection and successful reread/retry. Keep the GUI draft open during a CLI write, confirm the conflict preserves both states, then reopen and save. |
| C07 | Test automatic DNS against the specified resolver and both custom DoH and DoT with trusted test endpoints. Match actual requests, IPv4 answers, final DNS selection and traffic routes (CONFIG-006–007). |
| C08 | Reject invalid endpoints including credentials, query and wrong protocol without modifying stored values. Open legacy DNS state, verify migration, restart twice and compare effective queries (CONFIG-008). |
| C09 | Inspect stats, logs with limit and follow, status watch and diagnostics while connected. Compare counters with probe bytes and reconcile the Stats tab, diagnostic report and proxy port with the CLI log. Export synchronously and asynchronously, check redaction with synthetic markers and terminate readers. |
| C10 | Delay a refresh, inspect operations list/status/wait, cancel during progress and repeat after settlement. Verify a single terminal result, no late writes and successful subsequent refresh. |
| C11 | Start the proxy from Home. Confirm active A and pending B from both frontends, including after an invalid edit. Restart through the CLI, check Home again and stop from Home. Reconnect and verify runtime generations, listener ownership, egress and final port release. |
| C12 | Start VPN with installed capabilities. Inspect real TUN, routes, DNS and ordinary client egress across restart and reconnect. Stop and compare interfaces, routes and processes with baseline. |
| C13 | In disposable clones independently withhold TUN and runtime capability. Require truthful failed start, no false connected state or leaked routes. Restore trusted installation and demonstrate successful VPN. |
| C14 | Keep A connected with pending B in each mode. Inspect active and pending snapshots, reject invalid edits, apply B by controlled restart, switch modes and verify one runtime and the new egress. In both directions, observe the old runtime and egress until the explicit restart. |
| C15 | Probe the installed owner once. Match its TLS peer, manifest and target DEB to the private server event. Check unchanged revision, idle status, operation history and jobs. Exercise updates check, status, dismiss, delayed download and cancel from both frontends. Lose a waiting client, observe settlement and verify the next download. Require visible Ready without an alert, then GUI dismissal, Home, the new cancellation and idle status before CLI dismissal. Installation continues in I cases. |
| C16 | Run Find Best from both the CLI and Home while disconnected using ranked working and unreachable locations. Confirm selection, connection and traffic. Switch off, repeat with all failing and verify rollback to disconnected. |
| C17 | Run Find Best during proxy traffic, interrupt a delayed benchmark by cancellation and verify selection, active runtime and probes. Repeat to success and check controlled transition. |
| C18 | Run Find Best with an active TUN and a custom profile. Prove direct probes, exclusion of the custom profile from candidates, preserved custom fields, successful connection to an eligible choice and failed-selection rollback without orphan routes (CONFIG-003, DESKTOP-006). |
| C19 | Import a synthetic SSH key from stdin and Unicode path, inspect key status, reject malformed replacement, verify pin success and mismatch rejection. Import a key while an SSH port draft is open. Stale Save must preserve the draft and the separately committed key. Verify the port on reopen. Check logs, results and diagnostics for secret exposure. |
| C20 | Read a CLI port edit from the GUI, save a different port and verify the new value and key after a cold start. Route via pinned SSH in both modes. Verify the proxy chain, direct-domain actions, remote rules and subscription refresh at controlled endpoints. Break the relay and exclude direct fallback, restore and verify recovery (CONFIG-004–005). |

Keep original private streams before projection, operation handles, source and
package digests, launch arguments with synthetic data, guest and boot IDs,
owner/runtime process start identities, request outcomes, probe series and
before/after snapshots. After known settlement remove fixture inputs, stop
only owned clients and guest services, and verify no listeners, routes, locks
or credentials remain. Quarantine unknown operations with original handles.

## Source audit at 330931e0

The [registry](../shared/core/src/commonMain/kotlin/com/kardinal/vpncontrol/control/ControlOperationRegistry.kt)
lists 57 descriptors. Six routing-app operations are Android-only. Of the
51 remaining descriptors, 29 are product actions. The following crosswalk
identifies the desktop paths to observe. A source reference gives no runtime
credit. Check the other 22 inspection, service and presentation operations
with the relevant rows above, including the update transport probe in C15
and the shared language list in C06.

| Product actions | Desktop path | Cases |
| --- | --- | --- |
| On, off, restart, Find Best | DesktopFrontendClient and owner operation runner | C11–C18 |
| Source selection | Main and DesktopGuiCommands | C03 |
| Subscription add, update, delete, refresh | DesktopFrontendSubscriptionDraft, DesktopGuiCommands and DesktopFrontendClient | C02–C03 |
| Location add, update, delete, selection, benchmark, import, export | DesktopFrontendLocationDraft, DesktopGuiCommands, DesktopFrontendClient and Main | C04 |
| Routing set, import, export | DesktopFrontendRoutingDraft and Main | C05 |
| Settings set and apply | Main and DesktopFrontendSettingsDrafts | C06–C08, C14 |
| SSH key import | DesktopFrontendSshKeyImport | C19–C20 |
| Diagnostic export | Main and DesktopHeadlessSession | C09 |
| Operation cancellation | DesktopRemoteControlSession and DesktopControllerOwner | C10, C17 |
| Update check, download, install, cancel, dismiss | Main calls cancel on dialog dismissal. DesktopHeadlessSession waits for cancellation cleanup before dismissal. Compare idle CLI dismissal separately. | C15 and I02–I15 |

## Separate gates

Run `:desktopApp:test` on Linux with all tests enabled and retain XML, reasons
for skips, raw logs, timing and cleanup. S01 runs the full host suite and
the missing-backend controls. S02 uses its bound classpath for the two
Ubuntu terminal authorization cases. Repeat both through MCP.
Follow [visual review](visual-regression.md) for 50 application
and nine Linux scenes on Ubuntu 24.04 X11 at 1280×800 and 100% scale.
The two location dialogs now have reviewed LFS references. Require 59
individual verdicts on the delivered SHA.

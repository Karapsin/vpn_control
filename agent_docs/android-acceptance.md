# Android acceptance procedures

The development campaign has **55 procedures per API level**. Both API 35 and
API 29 execute all 55 in discovery, then on a published frozen build in the
direct pass and again through real MCP. This gives 110 discovery results,
110 direct results and 110 MCP results. The visual inventory contains 67
Compose and eight native scenes, reviewed separately in 13 batches.

[Requirements](../agent_tools/native_acceptance_requirements.json) define
the clauses. The [procedure map](../scripts/android_parity_inventory.py)
binds them to case IDs, both routes and the 57 shared descriptors. The
product registry contains 34 product operations, 18 inspections and five
desktop-only commands. Column three identifies the corresponding public
control operations, including the expected refusal of unsupported commands.
Only the API 29 evidence can establish the constrained-heap clause. The
Android subset of shared documents remains limited across platforms.

## Common requirements

Every row inherits PLATFORM-001, STATE-002, CLI-001 through CLI-008,
PRODUCT-001 through PRODUCT-006, TEST-001, TEST-002 and TEST-005 through
TEST-007. Where applicable, use STATE-004 and STATE-005 for shared decisions
and pending changes, UI-001 through UI-008 for GUI surfaces, and CONFIG-001
through CONFIG-012 for network tests. See [contracts](contracts.md),
[Android smoke tests](smoke-android.md) and [control semantics](cli.md).

Use one freshly reserved emulator per active operator. Verify its API,
AVD name, boot ID, ADB process generation, app UID, authenticated shell UID
2000, x86_64 ABI, signer, nondebuggable manifest, version, installed bytes and
the complete packaged CLI before executing. Establish the API 29 heap class
and Runtime maximum independently from ordinary applications. Use only
controlled synthetic inputs and peers. The normal opening state has an
empty catalog, stopped runtime, no external probes, no active installer
sessions and an idle operation ledger. Each installer row opens on its
specified earlier version. An offline seed or witness may replace the
product only after a terminal check at the fixture boundary.

Run each row directly with the assigned serial, packaged CLI and native UI
automation. The MCP route must use the same case ID and procedure on a
separate deployment. Each execution gets an independent durable operation ID.
Preserve the complete command, input digest, times, exit status, raw stdout,
stderr, Android hierarchy and screenshots, and any peer traffic and system
receipts. Compare actual final owner, revision, runtime, ledger and installed
state against these inputs. Inspect unrelated operations independently.
On lost replies observe the original handle and never submit the request
again. A timeout, missing receipt or unknown outcome holds the deployment.
For an intentional retry, first establish the exact existing transaction.

End every successful procedure with a terminal ledger, stopped test runtime,
settled installer and removal of the case's probes, peers, forwards, temporary
content and guest trust. A verified reset of the dedicated test package
between procedures starts a new owner. Compare the frozen APK again before
the next row. Preserve raw evidence privately. Publish summaries without
credentials, content, server addresses or private paths.

## Packaged control

Use the public CLI and a clean owner. C02 also needs a live ambiguous transport inventory.

| ID | Entry or scenario | CLI operations | Required observation |
| --- | --- | --- | --- |
| C01 | Public client identity, streams and capabilities | `capabilities`, `status`, `settings.languages` | Version, help, language and complete capability list match the signed target. Check human and JSON channels and sole-device selection. |
| C02 | Device selection, invalid arguments and incompatible clients | `status`, `operations.list` | Reject missing and ambiguous devices, malformed CLI input and incompatible wire versions. The owner ledger remains unchanged. |
| C03 | Desktop-only operations refuse Android without side effects | `serve`, `gui.show`, `gui.hide`, `quit`, `updates.transport-probe` | Refuse all five desktop commands with typed errors and unchanged PID, revision and ledger. |
| C04 | Authenticated requests, identical retries and concurrent revision guards | `settings.set`, `routing.set`, `operations.list` | Concurrent identical IDs share one record. A conflicting body fails and only one guarded writer commits. |

## Compose actions

Exercise visible controls and verify the other frontend against the committed value. Open the OS picker for real file transfers.

| ID | Entry or scenario | CLI operations | Required observation |
| --- | --- | --- | --- |
| P01 | Select saved, empty, remembered, explicit and All subscription sources | `source.show`, `source.set`, `subscriptions.add` | Profile source switch and history preserve the selected saved, explicit or All source on reopening. |
| P02 | Add, deduplicate, rename, edit and delete subscriptions in both frontends | `subscriptions.add`, `subscriptions.update`, `subscriptions.show`, `subscriptions.list`, `subscriptions.delete` | Profile editor and history update the exact source. Reject duplicates and verify deletion on the other frontend. |
| P03 | Import subscriptions, reject stale drafts and preserve cancelled input | `settings.set`, `subscriptions.add`, `subscriptions.list`, `subscriptions.show` | Profile import menu, incoming share and real picker retain input on conflict or cancellation. Check clipboard and QR permission denial. |
| P04 | Edit, select and remove saved locations and reject duplicates and read-only writes | `locations.add`, `locations.update`, `locations.delete`, `locations.show`, `locations.select`, `locations.list` | Locations editor, selection and deletion affect only the intended saved row. Protect subscription rows. |
| P05 | Import and export location documents through the system picker across recreation | `locations.import`, `locations.export`, `locations.list` | Locations import and export survive a real activity recreation. Reopen the transferred content independently. |
| P06 | Choose language, normalize validation settings and persist refresh policy | `settings.set`, `settings.show`, `settings.languages`, `settings.apply` | Settings language, refresh and validation editors persist normalized values. Reopen and compare public settings. |
| P07 | Change DNS and connection mode and reject stale saves | `settings.set`, `settings.show`, `settings.apply`, `status` | Settings DNS and mode editors show the current value. Reject invalid or stale edits without a new commit. |
| P08 | Edit routing domains, ignore rules, QUIC and filtered app assignments | `routing.show`, `routing.set`, `routing.apps.list`, `routing.apps.set`, `routing.apps.add`, `routing.apps.remove`, `routing.apps.select-all`, `routing.apps.clear`, `routing.import`, `routing.export` | Routing and installed-app screens preserve exact domains, ignore and QUIC fields, package filters and bulk choices. |
| P09 | Recover operation records, inspect guards and reopen a committed configuration | `subscriptions.add`, `subscriptions.update`, `subscriptions.show`, `subscriptions.refresh`, `settings.set`, `status`, `operations.status`, `operations.list`, `operations.wait`, `settings.show`, `locations.list` | Reject an obsolete subscription URL and verify which server saw the refresh. Reopen from an independent client and confirm request identity, revision, ledger and terminal result. |
| P10 | Inspect statistics and logs and verify private diagnostic export and redaction | `logs`, `stats`, `diagnostics.export` | Statistics and log screens agree with inspection. Ensure exported diagnostics are private and redact synthetic secrets. |

## Runtime and traffic

Use loopback-only peers, separate ordinary UIDs and nonce-bearing requests. Record rolling traffic before, during and after changes. Check direct probes after OFF.

| ID | Entry or scenario | CLI operations | Required observation |
| --- | --- | --- | --- |
| R01 | Reject ordinary app control calls and descriptors | `capabilities`, `status` | Confirm ordinary app UID lacks DUMP. Deny every provider call and descriptor, including streams. |
| R02 | VPN consent, foreground admission, lock, denial, grant and revocation | `on`, `off`, `status` | Connect button and OS dialog enforce explicit consent. Measure denial, grant, lock and revocation with independent probes. |
| R03 | Proxy selection, pending settings, explicit restart and OFF | `on`, `off`, `status`, `restart`, `locations.select`, `settings.set` | Select B during A, retain A through presentation changes, then restart on B and verify OFF. |
| R04 | VPN ingress and package inclusion, exclusion and changes | `on`, `off`, `restart`, `routing.apps.set` | Compare two independent UID routes through the VPN interface. Reverse inclusion and exclusion and confirm each exit. |
| R05 | Automatic DNS, custom DoH and DoT and invalid endpoints | `on`, `off`, `restart`, `settings.show`, `settings.apply` | Match automatic, DoH and DoT DNS requests to peer receipts. Refuse invalid endpoints without replacing live settings. |
| R06 | SOCKS, VLESS, Shadowsocks, VMess, Trojan and custom profiles | `on`, `off`, `locations.add`, `locations.select` | Select each supported protocol and custom configuration. Confirm actual exit and no unrequested protocol change. |
| R07 | Activity, background, notification, process recreation and OFF intent | `on`, `off`, `status` | Before ON, select only the included probe and verify the saved app list. Confirm that the included probe uses VPN location A and the excluded probe goes direct. Check notification, background traffic, recreation and service loss. Only a prior ON intent can reconnect. After force-stop on Android 10, wait up to five seconds for a lone system VPN binding to clear. Check that the process stays absent, the service list empties and the notification disappears before cold OFF. After relaunch reject a remaining VPN service or binding immediately. |
| R08 | Find Best while disconnected, failed search and recovery | `find-best`, `locations.list`, `operations.wait` | Inspect Find Best progress and the measured winner. A failed search leaves the original choice. |
| R09 | Find Best cancellation and recovery on live proxy and VPN | `find-best`, `operations.cancel`, `operations.wait`, `on`, `off` | Cancel Find Best during proxy and VPN operation. Verify terminal cancellation and return to the measured original route. |
| R10 | Measured single-location benchmark without selection changes | `locations.benchmark`, `locations.list` | Benchmark one saved row against controlled throughput. Check results and unchanged selected identity. |
| R11 | Connected refresh, partial failure, cancellation and pending selection | `subscriptions.refresh`, `subscriptions.list`, `operations.cancel` | Refresh subscriptions with valid and broken peers, cancel in flight and verify cached rows, pending state and route. |
| R12 | WorkManager scheduled refresh and process recreation | `subscriptions.refresh`, `settings.set`, `subscriptions.show` | Select only the included probe for the VPN and verify both app routes. Confirm real WorkManager requests through the active proxy and directly after process recreation. Check the saved cache. |
| R13 | SSH key replacement, validation, pin and privacy | `ssh.key.import`, `ssh.key.status`, `settings.apply` | Import and replace a key, verify pin and credential identity and withhold key material from status and logs. |
| R14 | SSH routing, relay loss, no fallback and recovery | `on`, `off`, `restart`, `ssh.key.status` | Move the test guest from Wi-Fi to cellular and back. Interrupt its SSH relay, exclude unintended fallback and prove rollback and recovery with peer traffic. |
| R15 | Live status, statistics and log streams | `status`, `stats`, `logs` | Open all three NDJSON streams concurrently. Require a live frame from each on the same controller before starting the runtime. Check order, contents, privacy, both connections and terminal cleanup. |
| R16 | ADB client loss, timeout, original operation and owner replacement | `operations.list`, `operations.status`, `operations.wait`, `operations.cancel` | Drop a waiting client, observe timeout and query the same operation independently. Reject stale owner requests. |

## Documents and storage

Use public ADB provider transfers and the same packaged client. Hash all input and output bytes. Keep API 29 at its verified 48 MiB limit.

| ID | Entry or scenario | CLI operations | Required observation |
| --- | --- | --- | --- |
| D01 | Large routing, identical retry, conflict and consecutive edits | `routing.import`, `routing.show`, `operations.list` | Import 56,000 domains, retry the same request and conflict on reuse. Compare full readback after add, remove and process death. |
| D02 | Large location import and cold round trip | `locations.import`, `locations.export`, `locations.list` | Import a large Unicode location set with stdin, compare complete exports from a different process and owner. |
| D03 | Retained operation result and repeated independent export | `diagnostics.export`, `operations.status`, `operations.wait`, `routing.set` | Accept pending or completed asynchronous export. Compare the retained report across a routing change, a private file and raw stdout. Keep status metadata-only. |
| D04 | Preferences compatibility and digest invalidation | `settings.show`, `routing.show`, `routing.import` | Load independently encoded AndroidX preferences with duplicate newline domains. Verify normalized values, equal-length changes and cold read. |
| D05 | Unreadable settings and explicit retry | `settings.show`, `settings.set`, `status`, `capabilities`, `operations.list` | Start with truncated preferences. Check localized Retry, typed CLI refusal, an empty mutation ledger and an independent before/after digest. |
| D06 | Failed persistence and recovery of the active runtime | `locations.delete`, `locations.import`, `locations.select`, `status`, `on`, `off` | Delete or replace the active row, induce a persistence failure and verify exact original runtime, edited state and restored traffic. |
| D07 | Mutable input and resource limits | `locations.import`, `routing.import` | Change the source after transfer, exhaust bounded resources, confirm rejection and release capacity without losing earlier data. |
| D08 | Transfer owner, principal, context and kind | `routing.import`, `routing.show` | Separate principal, owner, context and response purpose. Pair with R01. Refuse old capabilities after process death. |
| D09 | Malformed metadata, unknown references and expiration | `routing.import`, `operations.status` | Reject invalid IDs, lengths, hashes and ranges. Wait out the production idle interval, then refuse the original sealed input. |
| D10 | Upload interruption and loss of the submission reply | `routing.import`, `routing.show`, `operations.list` | Interrupt an upload and suppress the submission reply on the guest. Recover by original ID and verify exactly one write. |
| D11 | Responsive reads and cancellation during transfer | `status`, `operations.cancel`, `operations.wait` | Read status during transfer, cancel the original operation and confirm responsive final readback. |
| D12 | Private destination, overwrite refusal and parent race | `diagnostics.export`, `routing.export` | Use private files and a racing destination parent. Refuse overwrites and redirection without stray files. |
| D13 | Unicode and surrogate boundaries across GUI and CLI | `routing.import`, `routing.export`, `locations.import`, `locations.export` | Cross UTF-8 boundaries, emoji and surrogate pairs in documents and paths. Verify strict invalid input handling and GUI readback. |

For D03, require a successful submission with the original controller,
operation ID and saved revision. A nonfinal `ACCEPTED` reply must omit
report text. A final `OK` reply must match the first wait except for its
request ID. Use that operation for every subsequent read. Verify the
report bytes and saved revision again after the routing change. A status
query must expose only the retained metadata.

## PackageInstaller

Use isolated HTTPS fixtures and the appropriate signed APK pair or triple. Correlate each request, receipt, OS session, dialog and new process. Verify the entire installed APK and a working public command after replacement.

| ID | Entry or scenario | CLI operations | Required observation |
| --- | --- | --- | --- |
| I01 | Check, cancel and resume a download, refuse noninteractive installation and dismiss | `updates.check`, `updates.download`, `updates.cancel`, `updates.install`, `updates.dismiss`, `updates.status` | Updates page and CLI expose check, download progress, cancellation, refusal without interaction, retry and dismissal. |
| I02 | Deny unknown sources, grant permission and cancel the OS confirmation | `updates.check`, `updates.download`, `updates.install`, `updates.status` | Unknown-sources Settings and OS confirmation handle denial, grant and user cancellation. Retain installed bytes. |
| I03 | Protect a locked or unfocused installation through activity recreation and cancellation | `updates.check`, `updates.download`, `updates.install`, `updates.status` | Lock or unfocus a pending installer, recreate the activity and cancel the original dialog without another session. |
| I04 | Recover the original staged session after process loss before commit | `updates.check`, `updates.download`, `updates.install`, `updates.status` | Recover the exact earlier staged session after owner loss. Resume or cancel only the matching receipt. |
| I05 | Lose the requesting client and retry a pending confirmation without a duplicate session | `updates.check`, `updates.download`, `updates.install`, `updates.status` | Lose a client at the permission dialog, background confirmation and retry. Require exactly one session. |
| I06 | Recover the original handoff after owner loss and verify installed bytes | `updates.check`, `updates.download`, `updates.install`, `updates.status` | Replace the requesting process after handoff. Independently recover the receipt and confirm there is no stale prompt. |
| I07 | Install from the GUI with saved settings and an explicit OFF intent | `on`, `off`, `status`, `updates.check`, `updates.download`, `updates.install`, `updates.status` | Connect, turn OFF and install via the GUI. Verify the selected profile survives and traffic remains direct. |
| I08 | Replace a connected app and verify active VPN traffic recovery | `on`, `off`, `status`, `updates.check`, `updates.download`, `updates.install`, `updates.status` | Install on an active VPN. Check a new PID, selected profile, working restored VPN route and subsequent explicit OFF. |
| I09 | Upgrade twice across the terminal receipt retention limit | `updates.check`, `updates.download`, `updates.install`, `updates.status` | Exceed retention via 41 cancellations between two upgrades. Preserve required terminal evidence and configuration. |
| I10 | Reject wrong APK signer and package identity | `updates.check`, `updates.download`, `updates.status` | Reject distinct wrong-signer and wrong-package candidates without replacing the installed app. |
| I11 | Reject non-increasing and mismatched build versions | `updates.check`, `updates.download`, `updates.status` | Reject stale and mismatched builds and preserve the previous signed version. |
| I12 | Reject unreadable APK metadata and mismatched file checksum | `updates.check`, `updates.download`, `updates.status` | Reject damaged metadata and checksum mismatches. Confirm no pending session or changed installation. |

## Frozen execution

Use a clean, published development SHA after native discovery, regression
checks and CI. Work in the repository root. Keep the private build, emulator
and sweep directories under `.rag_index/`. Use the checked SDK with both
Google APIs x86_64 images, build tools 35.0.0, platform tools, emulator,
command line tools, NDK and CMake. Keep Java 17 on the Android build path
and supply the full desktop JDK separately. Supply the verified Linux
x86_64 protocol peer. The build checks its pinned digest and keeps the
bundled production runtimes unchanged.

```sh
python3 -m agent_tools.android_acceptance_freeze \
  --sdk "$ANDROID_HOME" --jdk "$DESKTOP_JDK" --peer "$PROTOCOL_PEER"
```

Keep the printed build UUID. Its manifest binds the committed files, three
same-signer package versions, debug app and test APK, launcher, guest probes,
storage fixtures and local tools. Inspect the manifest and retain all
registered files, including the staged Kotlin and probe sources.

The freeze step writes `assets/vpn-control-acceptance-source.json` only in
the staged native fixture, debug and Android test source sets. This signed
asset identifies the Git commit and the fingerprint of the committed input
inventory. The build verifies the derived files and exactly one matching
asset in each of the five APKs before registration and on reload. This
keeps the APKs distinct even if a launcher change leaves the compiled app
unchanged. Earlier builds without the asset remain available for historical
inspection only. The production release build is unaffected.

For R13 and R14, keep each loopback SSH listener and its sessions under
a dedicated Linux child subreaper. A network handoff can leave a session
alive after the listener exits. Wait for every session before recording
the final log digest, then verify the digest again when reading the
evidence after emulator shutdown. Reject any late append and preserve
the original log and receipt.

### Admission and deployment

Use `python3 -m agent_tools.android_acceptance_sweep ACTION REQUEST.json`
with private JSON files. Each ID is a distinct canonical UUIDv4. Omit any
fields outside the listed schema.

| Action | Fields | Expected evidence |
| --- | --- | --- |
| `sweep-eligibility` | `buildId` | Published source, complete requirement map, all 55 procedures per API, both routes and no conflicting records |
| `assign` | `buildId`, `api`, `route`, `lane`, `roleId` | Create-only role for one API, route and lane |
| `start` | `schemaVersion` equal to 1, `buildId`, `roleId`, `deploymentId`, `correlationId`, `api`, `caseId` | Consumed handle, immutable intent, worker process generation and native streams |
| `status`, `collect` | `correlationId` | Original handle and state, then verified evidence digest on collection |
| `finish-guest` | `correlationId`, `route`, `auxiliary` as a boolean | Terminal proof for the last settled job on the assigned guest |
| `seal-direct` | `buildId` | All 110 original direct streams reopened, with one digest of their identities and results |

Run eligibility before allocating devices. Assign each role to `direct` or
`mcp`. Use lane `control` for C and D, `product` for P, `runtime` for R and
`installer` for I. For an assigned UUID use `a-<roleId>` as the primary
role. The guest launcher resolves the SDK, signed packages, packaged CLI and
probe inputs from the build. Supply a free even console port in 5586–5678,
its free adjacent transport port, and a dedicated private ADB server port
in 12001–19999. Check existing leases first. Never borrow a historical role.

```sh
python3 -m agent_tools.android_acceptance_guest launch \
  --build-id "$BUILD" --role "$ROLE" --api "$API" --port "$PORT" --server "$SERVER"
```

Keep this supervisor running through verified retirement. Wait for
`prepared.json` in `.rag_index/android-acceptance-guests/$ROLE/`. Take the
actual deployment UUID from `binding.json`. Reconcile the emulator and
ADB generations, boot, AVD, SDK and package identities before each job.
API 29 prepares its 48 MiB heap in an empty disposable emulator and returns
to shell UID 2000. After the zygote restart the launcher checks user 0
with `cmd activity get-started-user-state 0`. It requires two consecutive
`RUNNING_UNLOCKED` observations before installing the probes and verifying
memory in two independent app processes. If unlock times out, inspect the
boot journal and keep the deployment isolated for reconciliation.
API 35 also waits through first-boot memory pressure before installation.
For C02 only, launch `x-<roleId>` with another console port on the original
server. Collect the case and close the auxiliary guest before continuing.
Keep other jobs on independent servers. Stagger D06 disk allocations.

Check the effective route to the local fixture on the prepared, empty
primary emulator before network tests. Use `qualify_gateway` in
`scripts/android_parity_runtime_underlay.py` with the prepared identity.
It asks the kernel for a route without opening a connection or changing
any settings. The Android network service may report connected Wi-Fi
even when the selected routing table has no IPv4 route.

The sweep checks again before reserving P04, P09, D06, D11, I07, I08
and R02 through R16 on both APIs. Instrumentation checks before its
first installation. Preserve a refused check and any upstream dispatch
journal. Reconcile the deployment before retirement. A route lookup
does not establish that app traffic reached a peer.

Before starting the API 35 runtime lane that includes R14, check the
empty guest with `qualify_cellular` in
`scripts/android_parity_runtime_underlay.py`. The data subscription
must be loaded, selected and active. Exactly one connected cellular
Internet network must match it. An enabled mobile data setting alone
does not establish this. The sweep checks again on the same deployment
before reserving R14. Both APIs must start the handoff on Wi-Fi.
Keep any upstream dispatch journal and reconcile
the original handle after a refusal. Leave the guest radio settings
unchanged during qualification.

### Direct and MCP passes

Run every direct case on both API levels. Submit once per correlation.
Observe and collect its original handle before advancing that device.
Inspect every refusal and preserve failed or interrupted jobs with their
original deployment. Keep running independent cases. Once the direct set
passes, use `seal-direct`. This local step keeps the full stream review
outside the lifetime of a server request.

Use separate deployments and a fresh server started by
`agent_tools/mcp_server.sh` for the matching pass. Send `vm_workflow`
the action `android-acceptance-sweep-eligibility`, then
`android-acceptance-start`, `android-acceptance-status` and
`android-acceptance-collect` per procedure. The `inputs` object uses the
matching fields from the table. The MCP session supplies the server
generation and request ID. The dispatch journal independently supplies
the published SHA. The direct launcher cannot choose this transport.
Keep the checkout and tools fixed until all MCP jobs settle.

### Instrumentation, retirement and records

For each API, launch an additional `instrument-<uuid>` role with the same
frozen guest command. Run these suites one device at a time because the
protocol fixtures use host ports 18081–18084. Keep visual capture in its
dedicated [Pixel 6 review](visual-regression.md).

```sh
python3 -m scripts.android_parity_instrumentation --build-id "$BUILD" --role "$ROLE"
```

After the cold test on API 35, the runner waits for the input dispatcher
to confirm focus on the same Home window as WindowManager. If that window
stays invisible to input, the runner checks the user, guest identity and
unlocked display, then puts the display to sleep and wakes it once. The
ordinary tests start only after focus returns. Keep the original input and
window records, including any display recovery receipts. A failed check
blocks submission. Never resubmit a test whose outcome is unknown.

Check every selector, the signed installed bytes, the local peers and
the terminal target reinstall. Instrumentation writes its own terminal
record. For a behavioral role call `finish-guest` first, using the last
successful correlation ID. Set `auxiliary` to true only for the second C02
transport. Confirm the terminal job and inspect the stopped test runtime,
installer sessions and owned resources before retirement.

```sh
python3 -m agent_tools.android_acceptance_guest retire \
  --build-id "$BUILD" --role "$ROLE" --api "$API"
python3 -m scripts.android_parity_environment purge-home \
  --root "$PWD/.rag_index/android-acceptance-guests" "$ROLE"
```

Verify the supervisor exit, release receipt and removal of the owned AVD.
Keep the original journals, signed inputs, failures and proof files.
After all 220 jobs and the exact-SHA visual review pass, run
`python3 -m agent_tools.android_acceptance_matrix --build-id "$BUILD" --reviewer "$REVIEW"`
with the reviewer's attestation. The recorder reopens both routes and
the sealed Android visual evidence. Check the six behavioral receipts,
one visual receipt and the separate limited shared document receipt in
`matrix-status`. The report generator in `agent_tools/android_acceptance_report.py`
joins those results with the reviewed regression catalog, actual suite
results, CI, cleanup and previous Linux acceptance status.

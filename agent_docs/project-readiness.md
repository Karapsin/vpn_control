# Project and release readiness

Use this checklist when planning native acceptance, packaging, integration,
visual review or a release. Start alongside development, before the first
expensive run. For a small change with none of these steps, use the
[test matrix](test-matrix.md#validation-tiers) directly.

The coordinator reviews all nine items at kickoff, including the time estimate
and cleanup limits. Use one row per item in the project plan. Mark irrelevant
items with a reason. If an optimization is unavailable, record the fallback
and budget its cost. Recheck the plan at handoff and before freezing inputs.
Keep private details in ignored records. [Contracts](contracts.md) govern
acceptance, safety and release authority.

| Check | Owner | Result or blocker | Evidence | Next action and time impact |
| --- | --- | --- | --- | --- |
| Example — Windows capacity | VM operator | Blocked on free space | Private preflight report | Check the approved secondary host. Start time unknown until admission. |

## Before the first build

### 1. Release readiness preflight

Map each planned check to its host, operator, prerequisite and cleanup owner.
Test access through the configured SSH agent and gateway to the actual target.
Verify pinned images, virtualization, SDKs, signing availability, Git LFS
baselines and the [visual provider plan](visual-regression.md#provider-selection).
Include local Windows UAC and macOS secure surfaces. Check current requirements
for this version. Old visual exceptions and operator permissions expire with
their original scope.

Run the applicable read-only host and guest checks early and again at admission.
Verify the full process inventory, memory pressure, swap, guest clock and package
access. Resolve a blocking process such as privileged `btop` with its owner or
use another qualified host. Preserve the operator's VPN. Never collect secrets,
relax the inventory check or stop unrelated processes to pass preflight. Report
blockers together as soon as known and continue independent work.

### 2. Dedicated VM host and storage capacity

Prefer a dedicated test host with reserved scratch storage and fresh disposable
guests. Keep it separate from the interactive workstation and from permanent
evidence. Use only authorized hosts and existing deployment routes. If sharing
is unavoidable, reserve an exclusive window for conflicting workloads and
reduce concurrency to fit. Run disruptive network checks only inside disposables.

Budget host RAM for the OS, full configured guest allocations and concurrent
builds. For each volume, add peak disk growth, build outputs, downloads,
extraction, evidence and restoration space that can coexist. Enforce both
launcher and reservation limits on the actual storage parent. For example,
a 70 GiB Windows disk needed 78 GiB free on its parent in v2.4.0. Check the
current image size and policy. Recheck capacity before overlapping a VM and a
build. Inspect writable disk claims on an enrolled Linux host with the configured
host alias in place of `HOST`.

```bash
python3 scripts/fixture_storage_host.py --host HOST coverage
```

### 3. Local package cache for Ubuntu, Fedora and Arch

Prefer an approved local cache of signed distribution packages. Warm the actual
APT, DNF and pacman prerequisites for the image, architecture and repository
snapshot. Verify current metadata, signatures and representative downloads from
inside a disposable guest, including cache misses. Test DNS, TLS and clock sync
there. Arch needs a working guest clock before keyring setup.

Without a compatible cache, verify the official mirrors directly or through
the [approved guest package proxy](tools/parity-worker-recipes.md#installed-linux-terminal-acceptance).
A proxy alone does not guarantee cache hits. Keep package settings separate from
app traffic. Preserve native package verification, real network tests and
package-manager idle checks. Reconcile a failed boot before changing routes on
a fresh deployment.

## During development

### 4. Early cold integration rehearsal

Run each new or changed native scenario directly on a separate discovery build
as soon as its driver works (`TEST-007`). Use a clean, published tool checkout
for native dispatch (`TEST-005`). In parallel with implementation, rehearse
the slowest release paths on authorized disposable runners with cold caches.
Use the intended toolchain, release cache rules, installer, relaunch and traffic
checks. Include the actual Windows desktop tests. For authorized hosted
rehearsals, use the [integration workflow](../.github/workflows/vpn-integration.yml)
on the development ref with `profile=all` and the exact discovery commit as
`target_sha`. Record the run ID. The advisory `core` profile only tests contracts.
The release still requires its own dispatch through `merge-dev`.

Compare each job's setup, tests, packaging and verification time plus observed
variation with its timeout. Use recent cold measurements and the
[Windows timing regression](../scripts/test_windows_desktop_ci_split.py) to
expose a short budget early. If a runner is unavailable, report the missing
rehearsal and use measured estimates only for planning. Preserve the first
timeout, inspect the last completed step and correct a deterministic overrun
before retrying. Continue independent cases and rerun failures first under
`TEST-001` and `TEST-006`. Rehearsal earns no release credit.

### 5. Windows artifact reuse and test sharding

Use the [existing parallel Windows jobs](developer-release-checklist.md#one-command-release-check)
for packaging, native tests, portable tests and guards. Record slow test classes.
When splitting a slow partition, assign each class to a shard by measured time.
Verify that every original test belongs to exactly one shard and that all
shards finished successfully. Account for any platform skips.

Reuse Windows package artifacts where the consumer supports it. Follow the
publisher's exact-SHA selection rule, record workflow, run, attempt and artifact
IDs, and verify EXE and MSI hashes and contents before use. Reject stale or
ambiguous inputs. The current `VPN Integration / all` job rebuilds and retests Windows.
Budget the full job until its workflow can consume those verified artifacts
and prove equivalent coverage. Always install, relaunch and test TUN in a
fresh disposable environment. Keep release Gradle cache restrictions intact.

## Before and during final acceptance

### 6. Native evidence equivalence by dependency

Finish discovery fixes, regressions, workflow edits and any authorized version
roll before the final sweep. Pin the published source, packages, runtime,
tooling and scenario inventory. Check `sweep-eligibility` at the target HEAD
before spending guest time. Keep discovery and evidence packages separate.

After a source or workflow change, check whether you can reuse native results.
Use [native_artifact_reuse](../agent_tools/native_artifact_reuse.py) to compare
executed inputs from both commits and reverify the frozen bytes. A complete
eligible pass needs a [recorded equivalence link](tools/visual-and-platform-evidence.md#windows-scenarios)
and all required current checks. Keep the original SHA and receipt. Today
`TEST-007` treats workflows as build inputs, even for a timeout-only edit.
Narrower reuse needs reviewed dependency tracking, contract changes and
tests proving that changed inputs invalidate the result.
If the verifier refuses or cannot represent a set, rebuild and rerun the
required sweep. Never transfer exact-SHA release CI, integration or visual approval.

### 7. Parallel Linux acceptance scheduling

Schedule independent work longest first across available workers. Give each
guest one operator, its own boot, workspace, writable disk, reservation, job
identity and receipts. Share only verified immutable inputs. Serialize
conflicting actions and respect the coordinator's claims (`TEST-003`).

For [installed Linux terminal acceptance](tools/parity-worker-recipes.md#installed-linux-terminal-acceptance),
the current coordinator requires the preceding case to settle. Run the sweep
serially and overlap independent work outside it. Two workers within a route
require coordinator support for independent claims, rejection of duplicates,
recovery after interruption and a verified complete result set. Never split the
ledger to bypass those checks. Finish all 15 direct guests before the 15 fresh
MCP guests. Verify 420 outcomes per route. Preserve unknown results and observe
the original handles without resubmission.

### 8. Duration-based ETA reporting

Estimate the time left from the first plan and update at each milestone,
failure or material change. Group recent timings by host, distribution,
procedure and route. Include setup, approvals, queueing, cleanup and remaining
gates. Add serial steps and use the longest concurrent path at each join.
Show a range and its assumptions. Where a dependency has no known end,
name the blocker, next check and remaining runtime once unblocked.

For example, at 777 of 840 outcomes in v2.4.0, nine updater guests still needed
about three hours. Report remaining guests and their durations alongside case
counts. For a release, include the longer of exhaustive integration and visual
review, then publishing and public verification. Use this short update format.

> 21 of 30 guests closed. Nine updater guests remain on one host. Estimated
> Linux finish in 3–4 hours if the mirrors stay healthy. Release checks follow.
> Next checkpoint after the first three updater runs or sooner if blocked.

## After each job and at handoff

### 9. Automatic cleanup and disposable artifact retention

At kickoff set a scratch quota, expiry and retained build count. Record what
the owner can safely delete after testing, including disposable overlays and
duplicate package extracts. Use supported cleanup hooks after verified closure.
Automate only authorized, task-owned items with an exact inventory.
Where no safe hook exists, review and retire the same list
manually using the [platform procedures](tools/lifecycle-and-api.md#mcp-tools).
The Git branch cleanup action manages CI branches only.

Verify terminal receipts, shutdown, released reservations, no open handles
and retained recovery copies before reclaiming space. Keep failures and their
beforeimages, required evidence, original artifacts, active baselines, user data
and anything uncertain or still referenced. Age alone never authorizes deletion.
Record retained paths privately, space recovered and outstanding holds. Feed
actual stage durations and peak usage into the next plan.

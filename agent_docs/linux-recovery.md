# Linux historical evidence reconciliation

Reviewed at `330931e03db5564fba32881ed03afa4748b89e80`. These observations earn
zero current direct or MCP passes. No earlier guest, credential, session or
operation was activated. Never repeat an unknown original action.

## Fedora cancellation

The [open regression record](parity-failure-regressions.md#next-checkpoint-prepush-and-host-observer-repairs) and
`1940fc03:agent_docs/work-in-progress.md` (lines 51 and 62–66) distinguish the
original incomplete capture **UNKNOWN** from later settlement on Fedora 2340.
The controller was `a9659a65-e0af-42c1-b904-74c013d95b58`, operation
`f1e73bba-c7ec-4713-a1e9-7541de49370b`, job
`9f2ad96a-3c82-4e05-b8d3-da3ac6b55ea5`.

The private local directory `~/.vpn-control-linux-native-48540b40/` still
contains 94 pairs of guest streams. Both byte counts and SHA-256 values match
their sibling `capture.private.json` files for all 94 pairs. Eight captures
have outer exit 1. Stream integrity alone establishes no product verdict.
The following entries are relative to that directory, each under
`guest-capture-<id>/materialization/guest-stdout.private`.

| ID | SHA-256 | Retained observation |
| --- | --- | --- |
| `97e27e84a41346a1a923b022ebfcd101` | `e499cedf7fff06584418b2d105773300eb88eabd1d7f964ac9d7df5752cba76f` | Original operation, opening and closing owner observations |
| `1fa14772b56246cfae69ffd233fba3db` | `8ebce4a87827a3cf19e943714e8a1f8a70ff8e345c12807e6f17d4c453fd0a35` | Matching job and operation, NOT_STARTED marker and process observations |
| `591aebfbf87b42b99d99196d68dcc4be` | `21fd45eaf942166fb47ad7ce2420e51024025d74e3ba5a8ba7377b61fe0ad20e` | CANCELLED with wait exit 130, matched package, owner exited, workspace removed, protected journal retained |

A distinct earlier cancellation on controller
`bed429e6-6847-4570-9706-5238dd43f8e3`, operation
`0ae0e308-9abc-4f3e-84f5-2e3fe93491e0`, job
`dfea41cd-4bbb-4b88-8c23-1eb2c91cec1a` also returned CANCELLED/130
(`guest-capture-38c596941f8d4` prefix, stdout digest
`0f6fa445069ba583d661556702373765827220a8d42f817650ef7fc5c65d0ed5`).
Neither cancellation proves denial or output draining.

The failed private streams include `guest-capture-6193a03d25334aaaac31e986c1506d8e`
with an undefined `handle` in an emitted program, `guest-stream-5a21b05d`
with FileNotFoundError, and `guest-stream-88191f16` and
`guest-capture-2de7e73b` with protected preflight refusals. Inspect each
sibling stderr and original program before assigning cause. A refusal
alone does not show a product fault. Preserve the other four exit-1 records
(`guest-stream-150de767`, `guest-stream-d61d79fd`,
`guest-capture-b03c3393`, `guest-capture-34464f1d`) separately.

Both local intents name `9be1a05ef87d118724c2a7e314c5628ccb6bb208`.
The following sizes and digests were checked against their original intents.

| Private file | Bytes | SHA-256 |
| --- | ---: | --- |
| `rpm9be-pair-cb7cd7a283964306ba5d4222c0e56f17/base.rpm` | 137441799 | `e9c13a5b50ba3117358871d18ce940f85dbbddf52e0cec83626ff6ad60e96399` |
| `rpm9be-pair-cb7cd7a283964306ba5d4222c0e56f17/target.rpm` | 137441863 | `42147b7b762d97fcce0915d72a5abd6baeeba345acd4d390fb9b9421892add01` |
| `rpm9be-tools-f42d3abd2ba447fe953249a6f6e18d87/tools-assets.tar` | 276480 | `573aa63d1e1116797a59a7933156d0c2899a55f4bcce93763688a1fda2d74957` |

The nine Python members of the tools archive match both the historical commit
and reviewed checkout byte for byte, including `scripts/test_linux_public_install.py`.
The archive contains no separate worker watcher or compact/cache proposal.
Local searches of the checkout, linked worktree, readable home, temporary and
mounted storage and Git history did not locate the two original review
directories named in the regression record or the solo-handoff manifest.
The missing beforeimages prevent proving the historical patch or its causal
RED/GREEN enrollment. Keep the original unknown and interrupted denial/drain
preparation open. Do not import old package, source or credentials into a new run.

## Current consumers and remaining regression work

| Boundary | Canonical coverage | Required follow-up |
| --- | --- | --- |
| Raw terminal evidence | `scripts/test_linux_public_install.py` separates the retained PTY from public stdout. `terminal_install_handoff` validates acceptance. `native_scenario_execution.ScenarioExecutor` separately persists GUI and scheduler receipts before projection. | Exercise the Fedora wrapper end to end, retaining bounded private command results before summary even on parse failure, interrupted reads and client loss. Keep authentication bytes out of evidence. |
| Protected files | `agent_tools/linux_rpm_protected_job_observe.py` uses descriptor-relative receipt checks. `test_linux_rpm_protected_job_observe` covers mounts, locks and symlink refusal. The GUI and scheduled collectors open leaves with no-follow after checking the job by path. | Exercise replaced parent and leaf generations during capture, partial reads and untrusted markers. A leaf check alone cannot prove the earlier parent still names the same directory. |
| Inline execution and wrapper | The historical public harness and `rpm_public_update.py` are available. `test_inline_plan_lifetime` concerns SSH descriptor ownership. | Recover or independently reproduce the actual installer observer payload and wrapper path. Check malformed payloads and wrong execution paths against the real consumer. SSH lifetime controls cannot establish these outcomes. |
| Observer identity and cache | `_apply_observation` compares reported job identity. `test_native_scenario_first_observation` and `test_native_collector_payload` exercise lease replacement, invalid cache state, raw digest and strict PID/start ticks. | Bind installer observer and child to opening and closing process generations, exact controller, operation and protected job. Test replacement, owner loss, stale negative cache and incomplete evidence independently. |

For each reproduced fault preserve the unfixed consumer and original inputs,
run the same causal assertion before and after repair, enroll the test in
routine checks and redo the native procedure directly before MCP. The
[existing collector controls](testing/agent-custody-regressions.md#frozen-engineering-source-and-first-observation-collection)
do not discharge the missing Fedora watcher evidence.

## Other historical observations

- [Ubuntu GUI](archive/parity/2026-10-14/failure-regressions-through-3944739.md#current-linux-preparation-and-hosted-visual-portability-2026-10-13)
  recorded 484 direct frames and scoped cleanup in case `38916e4f`. Preserve
  `a1be6063` UNKNOWN and the separate `cb3dfa06` registry refusal. Neither
  permits reusing the old guest or assuming a specific lost remote error.
- [Scheduler and installation ledger](archive/parity/2026-10-14/work-in-progress-through-3944739.md)
  records CP132's invalid HTTP fixture, CP135's HTTPS interval of 299.914 s
  with 1,435 TUN samples on RPM 2.1.15 and CP174's changed configuration on
  RPM 2.1.17 with 224/226 old-listener probes and recovery in about 0.265 s.
  Measure unchanged traffic and controlled restart separately.
- [DEB engineering recovery](archive/parity/2026-10-14/failure-regressions-through-3944739.md#historical-reviewed-mac-artifact-and-linux-fixture-controls-2026-10-12)
  demonstrated recovery and OFF cleanup for the historical 2.1.19 to 2.2.2
  pair. Repeat installation and recovery on fresh, source-matched packages.

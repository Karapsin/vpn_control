"""Closed Windows scenario table and the one driver behind ScenarioExecutor.

A scenario is one detached durable job on the VM host (windows_scenario_host_job),
carried by ssh_program_execution_remote over the existing SSH owner. The VM is named
by ``host`` and ``environment``. No request supplies a path, argv, source or bytes:
every byte comes from this checkout and a differing bundle refuses before any journal.
``discover``, ``observe`` and ``collect`` only read; a lost submit reply is resolved
by correlation and the job is never submitted twice.
"""
from __future__ import annotations

import argparse
import ast
import base64
from contextlib import ExitStack, contextmanager
import gzip
import hashlib
import inspect
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tempfile
import time
import uuid
import zlib
from typing import Any, Callable, Mapping

try:
    from . import durable_remote_job, native_artifact_registry, native_artifact_reuse, native_scenario_bundle, native_scenario_execution
    from . import native_row_queue
    from . import ssh_program_execution_remote as carrier
    from . import ssh_transport
    from . import windows_ordinary_task as planner
    from . import windows_scenario_host_job as host_job
except ImportError:  # pragma: no cover - MCP CLI fallback executes mcp_server.py as a script.
    import durable_remote_job  # type: ignore[no-redef]
    import native_artifact_registry  # type: ignore[no-redef]
    import native_artifact_reuse  # type: ignore[no-redef]
    import native_scenario_bundle  # type: ignore[no-redef]
    import native_scenario_execution  # type: ignore[no-redef]
    import native_row_queue  # type: ignore[no-redef]
    import ssh_program_execution_remote as carrier  # type: ignore[no-redef]
    import ssh_transport  # type: ignore[no-redef]
    import windows_ordinary_task as planner  # type: ignore[no-redef]
    import windows_scenario_host_job as host_job  # type: ignore[no-redef]


BUNDLE_SCENARIO_ID = "windows-scenario-driver"
_HOST_JOB_PATH = "agent_tools/windows_scenario_host_job.py"
_DATA_PARENT = ".cache/vpn-control-windows-scenarios"
_ARTIFACT_PARENT = _DATA_PARENT + "/artifacts"
_STAGE_SECONDS = 900  # One package over SSH stdin; a present, matching copy is never sent again.
_LOCAL_STATE = (".rag_index", "native-scenario-windows")
_EVIDENCE_PARENT = (".runtime", "windows-scenarios")
_MAX_REPLY = 2 * 1024 * 1024  # Above native_scenario_ssh's 8,192: terminal replies carry base64 streams.
_EVIDENCE_CHUNK = 1024 * 1024
# The pull's one admission gives each chunk a call's budget (_pull_evidence), since every chunk is a new SSH connection.
# A row with more evidence needs a pull that resumes.
_MAX_EVIDENCE = 8 * 1024 * 1024
_SUBMIT_SECONDS = 180
_OBSERVE_SECONDS = 60  # One read: its dispatch revalidation (an original-route status and a probe), transfer and run.
# A read-only call's own admission, before its first read: readiness's own budget (readiness.NORMAL_BUDGET). On a loaded
# coordinator (1-minute load 21-30) an admission took 15-47 s and a read 21-41 s (native 49358925, 6b6eca56); with one
# 60 s deadline for the admission and every read of a collection, the evidence pull after them was refused at its
# prelaunch revalidation, every time. A read-only admission's deadline is this budget plus each of its reads' own: the
# collect, decision and pull admissions (b21c6b55) as much as the status, job-file and wait reads.
_READ_ADMISSION_SECONDS = 180
# A collection read refused before it ran only because the host-readiness check could not finish in its budget: passing
# under load, not a fact about the job or the host. Collection stays pending and is read again (ScenarioExecutor).
# Every other refusal (trust, identity, account, journal) still ends the collection unavailable at once.
_PASSING_REFUSALS = frozenset({"readiness_deadline", "readiness_observation_unavailable"})
_EVIDENCE_NAME = re.compile(r"evidence-[0-9]{1,6}\.zip\Z")
# windows_uac_decision writes exactly these fields in a known input's terminal.
_DECISION_FIELDS = frozenset({"state", "operationId", "attempt", "decision", "prompt", "promptClosed", "approvalSucceeded",
                              "productOutcomeProved", "replayAllowed"})
# _READ_DECISION's reply for a decision every attempt of which ended refused before any input; and what collect names then.
_REFUSED_REASON = re.compile(r"instance_[a-z_]{1,64}\Z")
_REFUSED_ELSEWHERE = frozenset({"instance_uac_prompt_burned", "instance_uac_original_input_unknown"})
_UNANSWERED = re.compile(r"approve-refused:instance_[a-z_]{1,64}\Z")
_BIRTH = re.compile(r"(?:linux:([1-9][0-9]*)|darwin:([0-9]+):([0-9]+))\Z")
# The public route that started a job, recorded in its private local state before any connection.
ROUTES = frozenset({"direct", "mcp"})
ROUTE_NAME = "route.json"
_JOURNALS = (".rag_index", "native-scenario-executions")
_MATRIX_EVIDENCE = (".rag_index", "native-acceptance-evidence")

_OWNER = ("agent_tools/windows_ordinary_task_owner.ps1", "owner", "powershell")
_WORKER = ("agent_tools/windows_ordinary_process_owner.py", "worker", "data")
_HARNESS = (("scripts/test_packaged_cli.py", "harness", "data"),
            ("scripts/windows_install_admission_diagnostic.py", "diagnostic", "data"))
# "declare" belongs to a reboot preboot alone, "installed" to the installer rows and to the update rows, whose
# product installs or leaves a package the job reads back after the task.
_ALL_STAGES = tuple(stage for stage in host_job.STAGE_ORDER if stage != "declare")
_STAGES = tuple(stage for stage in _ALL_STAGES if stage != "installed")


def _worker_row(evidence: str, action: str, keys: tuple[str, ...], files: tuple[tuple[str, str, str], ...], *,
                package: dict[str, str] | None = None, prior: bool = False, msiexec: bool = False, deadline: int) -> dict[str, Any]:
    return {"evidenceClass": evidence, "bootstrapMode": "python-worker", "workerAction": action,
            "artifactKeys": ("bundleManifest", "scenarioInput", *keys), "guestFiles": (_OWNER, _WORKER, *files),
            "package": package, "priorInstall": prior,
            "readPins": (host_job.POWERSHELL_PATH, *((host_job.MSIEXEC_PATH,) if msiexec else ())), "subfolders": (),
            "expectedExit": 0, "expectedStreams": {}, "rawStreamLimitBytes": 16 * 1024 * 1024, "deadlineSeconds": deadline,
            "stages": _ALL_STAGES if package else _STAGES}


_BASE = {"role": "basePackage", "leaf": "package.msi"}
# The reboot actions' fixed sources; their roles are windows_postboot_source_roles.ROLES less the installed ones.
_REBOOT_FILES = (
    ("agent_tools/windows_postboot_source_roles.py", "sourceRoles", "data"),
    ("agent_tools/windows_postboot_action.py", "postbootAction", "data"),
    ("agent_tools/windows_preboot_action.py", "prebootAction", "data"),
    ("agent_tools/windows_autostart_reboot.py", "autostart", "data"),
    ("agent_tools/windows_lifecycle_cases.py", "lifecycle", "data"),
    ("agent_tools/windows_runtime_branch_cases.py", "runtime", "data"),
    ("agent_tools/windows_lifecycle_runtime_stages.py", "runtimeStages", "data"),
    ("scripts/windows_broker_fixture_observer.py", "observer", "data"),
    ("agent_tools/windows_lifecycle_traffic_worker.py", "trafficWorker", "data"),
    ("scripts/integration/socks_http_fixture.py", "upstreamFixture", "data"),
    ("agent_tools/windows_runtime_tcp_listeners.ps1", "listenerScript", "data"),
    ("agent_tools/windows_autostart_snapshot.ps1", "snapshotScript", "data"),
    ("agent_tools/windows_autostart_create_highest_fixture.ps1", "migrationScript", "data"),
    ("agent_tools/windows_autostart_task_start.ps1", "startScript", "data"),
    ("agent_tools/windows_postboot_startup_actors.ps1", "startupCollector", "data"),
)
_REBOOT_STAGES = {"pre": tuple(stage for stage in host_job.STAGE_ORDER if stage != "installed"), "post": _STAGES, "none": _STAGES}


def _reboot_row(name, phase, scenario):
    """One side of a reboot scenario. A preboot leaves the app running from its autostart task and declares it;
    readiness-reboot runs between; the postboot is a new operation naming its preboot through scenarioInput."""
    row = _worker_row("product", "windows-postboot-final" if phase == "post" else "windows-preboot-reboot", ("targetPackage",),
                      _REBOOT_FILES, prior=True, deadline=3600)
    row.update(stages=_REBOOT_STAGES[phase], reboot={"phase": phase, "scenario": scenario,
                                                     "preboot": name + ".pre" if phase == "post" else None})
    return row


# windows-proxy-lifecycle.<variant>: exactly the variants windows_ordinary_dedicated_driver accepts for this action.
# scheduled-refresh is the owner's own scheduled subscription refresh with no GUI (windows_lifecycle_scheduled_cases).
# no-tray-close attaches the GUI on an owned desktop with no notification area and closes it once (windows_no_tray_desktop).
PROXY_VARIANTS = ("gui-pending", "find-best-success", "find-best-verification-failure", "find-best-cancel",
                  "generated", "custom", "large", "prepare-failure", "commit-readiness-failure", "sibling-off", "scheduled-refresh",
                  "no-tray-close")
_PROXY_BRANCH_VARIANTS = frozenset({"generated", "custom", "large", "prepare-failure", "commit-readiness-failure", "sibling-off"})
_PROXY_SCHEDULED_VARIANTS = frozenset({"scheduled-refresh"})
_PROXY_NO_TRAY_VARIANTS = frozenset({"no-tray-close"})
_PROXY_FILES = (("agent_tools/windows_ordinary_dedicated_driver.py", "driver", "data"), ("agent_tools/windows_lifecycle_cases.py", "cases", "data"),
                ("agent_tools/windows_lifecycle_runtime_stages.py", "runtime", "data"), ("scripts/windows_broker_fixture_observer.py", "observer", "data"),
                ("agent_tools/windows_lifecycle_runtime_fixture_worker.py", "fixture", "data"),
                ("scripts/integration/socks_http_fixture.py", "socks", "data"), ("scripts/integration/https_subscription_relay_fixture.py", "https", "data"))
_PROXY_TRAFFIC = (("agent_tools/windows_lifecycle_traffic_worker.py", "traffic", "data"),)
_PROXY_BRANCH = (("agent_tools/windows_runtime_branch_cases.py", "branches", "data"), ("agent_tools/windows_runtime_tcp_listeners.ps1", "listener", "data"))
_PROXY_SCHEDULED = (("agent_tools/windows_lifecycle_scheduled_cases.py", "scheduled", "data"),)
_PROXY_NO_TRAY = (("agent_tools/windows_no_tray_desktop.py", "noTray", "data"),)


def _proxy_row(variant: str) -> dict[str, Any]:
    """The driver's roles as published files, and the files the job makes for the literal harness (windows_scenario_proxy)."""
    branch, scheduled = variant in _PROXY_BRANCH_VARIANTS, variant in _PROXY_SCHEDULED_VARIANTS
    no_tray = variant in _PROXY_NO_TRAY_VARIANTS
    traffic = branch or scheduled or no_tray or variant == "gui-pending"
    row = _worker_row("product", "windows-proxy-lifecycle", ("targetPackage",),
                      _PROXY_FILES + (_PROXY_TRAFFIC if traffic else ()) + (_PROXY_BRANCH if branch else ())
                      + (_PROXY_SCHEDULED if scheduled else ()) + (_PROXY_NO_TRAY if no_tray else ()), prior=True, deadline=3600)
    row.update(proxy={"variant": variant},
               generated=(("harness", "proxy-harness.py"), ("certificate", "proxy-localhost.pem"), ("privateKey", "proxy-localhost.key"),
                          ("trustStore", "proxy-trust.jks"), *((("trafficInput", "proxy-traffic.json"),) if traffic else ())),
               extracted=(("runtimeTool", "sing-box.exe"),))
    return row


# windows-scoped-tun.<variant>: windows_tun_stages through the same action and runtime as the proxy rows. Active proxy A,
# pending VPN B, then an async restart or find-best raises the vpn-broker prompt, which only windows-uac-decision answers.
TUN_VARIANTS = ("restart-deny", "restart-grant", "find-best-deny", "find-best-grant", "generated-grant", "custom-grant", "large-grant",
                "vpn-prepare-failure", "vpn-commit-failure", "resources-grant", "ssh-grant", "stage-squat", "sibling-grant", "find-best-active-tun")
_TUN_SIBLING = frozenset({"sibling-grant"})
_TUN_FILES = (("agent_tools/windows_tun_stages.py", "tun", "data"),)
# A grant has the TUN SYSTEM collector; only a grant whose runtime config has the generated TUN runs the direct sampler.
_TUN_GRANTS = frozenset({"restart-grant", "find-best-grant", "generated-grant", "custom-grant", "large-grant", "resources-grant",
                         "ssh-grant", "sibling-grant", "find-best-active-tun"})
_TUN_SAMPLED = frozenset({"restart-grant", "find-best-grant", "generated-grant", "resources-grant", "ssh-grant", "sibling-grant", "find-best-active-tun"})
# The configuration and fault variants add their location from the proxy rows' branch cases (its documents only).
_TUN_BRANCH = frozenset({"generated-grant", "custom-grant", "large-grant", "vpn-prepare-failure", "vpn-commit-failure", "find-best-active-tun"})
_TUN_BRANCH_FILES = (("agent_tools/windows_runtime_branch_cases.py", "branches", "data"),)
# The product refuses a preparation failure before it asks for the broker: no prompt, so no decision row and no join.
_TUN_PROMPTLESS = frozenset({"vpn-prepare-failure"})
# The reserved cases of dns-ws-ssh-cache-resources and pipe-storage-races (windows_tun_reserved_cases): resources-grant and
# ssh-grant are grants on the restart grant's collector route; ssh-grant adds the in-guest SSH relay. stage-squat is
# approved but has no collector: its broker refuses the stage the ordinary user made first, so no TUN comes up.
_TUN_RESERVED = (("agent_tools/windows_tun_reserved_cases.py", "reserved", "data"),)
_TUN_RESERVED_VARIANTS = frozenset({"resources-grant", "ssh-grant", "stage-squat"})
_TUN_RELAY = (("agent_tools/windows_ssh_relay_fixture.py", "relay", "data"),)
_TUN_SAMPLER = (("agent_tools/windows_tun_direct_sampler.py", "sampler", "data"),)
# A grant's TUN SYSTEM collector: the read-only observer the pinned contract names for scope tun and the receipts module
# it and the driver's record handoff read machine records with, beside the collector chain and the caller's close hold.
_TUN_COLLECTOR = (("agent_tools/windows_public_updater/update_receipts.py", "receipts", "data"),
                  ("agent_tools/windows_tun_native_observer.py", "collector", "data"))
# Refused before any journal, each with what is missing. None today: Find Best's prompt follows its pending event by its
# candidates' validation, which the decision waits out (windows_uac_decision.LATE_PROMPT_GATES); its denial keeps A and
# pending B as a restart's does, and its grant selects its winner (windows_tun_stages.denials, find_best_selection).
_TUN_REFUSED: dict[str, str] = {}


def _tun_row(variant: str) -> dict[str, Any]:
    """A proxy-lifecycle row plus the TUN stages, the decision of its prompt and, for a grant, the direct sampler and the
    TUN SYSTEM collector: the host job serves its one stage, tun, when the owner asks for the ready record, and the
    driver holds the owner until that collector's release."""
    grant, sampled = variant in _TUN_GRANTS, variant in _TUN_SAMPLED
    row = _worker_row("product", "windows-proxy-lifecycle", ("targetPackage",),
                      _PROXY_FILES + _TUN_FILES + (_TUN_SAMPLER if sampled else ()) + ((*_TUN_COLLECTOR, *_COLLECTOR_FILES) if grant else ())
                      + (_TUN_BRANCH_FILES if variant in _TUN_BRANCH else ())
                      + (_PROXY_BRANCH + _PROXY_TRAFFIC if variant in _TUN_SIBLING else ())
                      + (_TUN_RESERVED + (_TUN_RELAY if variant == "ssh-grant" else ()) if variant in _TUN_RESERVED_VARIANTS else ()), prior=True, deadline=3600)
    row.update(proxy={"variant": variant},
               tun={"variant": variant, **({"collectorStages": ("tun",), "finalStage": "tun"} if grant else {})},
               generated=(("harness", "proxy-harness.py"), ("certificate", "proxy-localhost.pem"), ("privateKey", "proxy-localhost.key"),
                          ("trustStore", "proxy-trust.jks"), *((("trafficInput", "proxy-traffic.json"),) if variant in _TUN_SIBLING else ()),
                          *((("samplerInput", "tun-direct-traffic.json"),) if sampled else ())),
               extracted=(("runtimeTool", "sing-box.exe"),), refusal=_TUN_REFUSED.get(variant))
    if variant == "find-best-active-tun":
        row["guestFiles"] += (("agent_tools/windows_active_tun_case.py", "activeTun", "data"),
                              ("agent_tools/windows_active_tun_network.py", "activeTunNetwork", "data"),
                              ("agent_tools/windows_tun_replacement_observer.py", "seedCollector", "data"))
        row["tun"].update(collectorStages=("tun-seed", "tun"), finalStage="tun")
    if variant not in _TUN_PROMPTLESS:
        # windows_uac_decision.ROWS answers the row's one vpn-broker prompt. Collect joins the row's own decision terminal: a deny's,
        # since an expired prompt is the same CANCELLED as Esc, and a grant's, so a pass names the reviewed approval.
        deny = variant.endswith("-deny")
        row["uac"] = {"prompt": "vpn-broker", "decision": "deny" if deny else "approve", "event": "scoped-tun-awaiting-current-input"}
        row["denyJoin"] = deny
        if not deny:
            row["approveJoin"] = True  # A grant and the commit-readiness fault, whose broker also ran on that approval.
    if variant == "find-best-active-tun":
        row["uac"]["events"] = ["scoped-tun-awaiting-current-input","active-tun-find-best-awaiting-input"]
    return row


# windows-public-update: the dedicated driver, its update module roles and, for a row with a SYSTEM
# collector, the collector's own sources and the caller's close hold. Subfolders keep the siblings
# each module expects: windows_public_updater beside the driver, windows_system_collector beside it too.
_UPDATE_FILES = (("agent_tools/windows_ordinary_dedicated_driver.py", "driver", "data"),
                 ("agent_tools/windows_public_updater/update_cases.py", "cases", "data"),
                 ("agent_tools/windows_public_updater/update_receipts.py", "receipts", "data"),
                 ("agent_tools/windows_public_updater/update_fixture_server.py", "server", "data"),
                 ("agent_tools/windows_public_updater/native_collector.py", "collector", "data"),
                 ("agent_tools/windows_lifecycle_cases.py", "lifecycle", "data"),
                 ("scripts/fixture_environment.py", "fixture_environment", "data"),
                 ("scripts/macos_packaging_jdk_preflight.py", "macos_packaging_jdk_preflight", "data"),
                 ("scripts/prepare_desktop_update_fixture.py", "prepare_desktop_update_fixture", "data"),
                 ("scripts/windows_broker_fixture_observer.py", "broker_observer", "data"))
_COLLECTOR_FILES = (("agent_tools/windows_system_collector/caller_hold.py", "caller_hold", "data"),
                    ("agent_tools/windows_system_collector/hold_protocol.py", "hold_protocol", "data"),
                    ("agent_tools/windows_system_collector/collector_contract.py", "collector_contract", "data"),
                    ("agent_tools/windows_system_collector/system_collector_worker.py", "system_worker", "data"),
                    ("agent_tools/windows_system_collector/native_primitives.py", "native_primitives", "data"),
                    ("agent_tools/windows_system_collector/ordinary_task_guard.ps1", "task_guard", "data"),
                    ("agent_tools/windows_system_collector/system_collector_native.cs", "native_bridge", "data"))
# The variants update_cases.VARIANTS accepts, less transport-loss, which it refuses itself.
UPDATE_VARIANTS = ("public-ready", "download-cancelled", "checksum-rejected", "uac-denied", "install-cancelled",
                   "participating-copy-lock", "protected-storage-rejected", "native-install-failed", "success-off",
                   "success-reconnect", "success-explicit-off", "different-admin", "wait-client-loss", "installer-wait-client-loss")
_NO_SYSTEM = ("public-ready", "download-cancelled", "checksum-rejected")
# Refused before any journal, each with exactly what is still missing.
_UPDATE_REFUSED = {
    # None: every update variant has a producer and its stages (native-install-failed's failing MSI from the fixture
    # workflow, protected-storage-rejected's counterfeit root from the ordinary user).
}
# The stages each variant's owner asks a SYSTEM collector for, the last one behind the caller's close hold. A grant's
# before-install also finds the controller the helper will name, authorization the live coordinator and worker,
# terminal-actors their exit beside the protected terminal and returned-cleanup the returned owner's exit.
# install-cancelled cancels while its prompt is up, so its coordinator and worker live only from the approval to the
# product's own CANCELLED: its before-install collector publishes the owner it saw and then stays as a SYSTEM watch of the
# installed helper image, which records every process naming that controller, live, and their exits, and publishes
# cancel-actors (native_collector.watch_cancelled_installer); terminal-actors then asks for exactly those two.
# participating-copy-lock adds fault-ready between before-install and authorization: the running copy the case started.
# native-install-failed is a grant that serves the pair's deliberately failing MSI (FAULT_KIND below): fault-ready binds
# its derivation receipt, and terminal-actors also reads the worker's own MSI result. protected-storage-rejected plants
# a counterfeit storage root as the ordinary user: fault-ready proves it as SYSTEM, and terminal-actors, once no process
# of the installed helper image is left, proves it unchanged beside the product's answer (Job._counterfeit_settled).
# Both bind their fault through the job's one fault-input value (Job._fault_inputs), as participating-copy-lock does.
_GRANT_STAGES = ("before-install", "authorization", "terminal-actors", "returned-cleanup")
_UPDATE_COLLECTORS = {"uac-denied": (("before-install", "terminal-actors"), "terminal-actors"),
                      "install-cancelled": (("before-install", "terminal-actors"), "terminal-actors"),
                      "participating-copy-lock": (("before-install", "fault-ready", "authorization", "terminal-actors", "returned-cleanup"),
                                                  "returned-cleanup"),
                      **{variant: (_GRANT_STAGES, "returned-cleanup")
                         for variant in ("success-off", "different-admin", "success-reconnect", "success-explicit-off", "wait-client-loss",
                                         "installer-wait-client-loss")},
                      "native-install-failed": (("before-install", "fault-ready", "authorization", "terminal-actors", "returned-cleanup"),
                                                "returned-cleanup"),
                      # Publication precedes the SYSTEM owner's final checks of both live ordinary process handles.
                      "protected-storage-rejected": (("before-install", "fault-ready", "terminal-actors"), "terminal-actors")}
# native-install-failed also takes the pair's failing MSI and its derivation receipt: both from the same frozen set.
_UPDATE_FAULT_KEYS = {"native-install-failed": ("faultPackage", "faultReceipt")}
# A connected row's own in-guest SOCKS upstream on its fixed loopback port and the sampler the case runs through the
# product's mixed listener before the update and, where the returned owner reconnects, after it; the job writes the
# loopback profile the location is added from and the sampler's input, both naming that port and body
# (host_job Job._update_connection). success-reconnect is updated connected, its intent on. success-explicit-off is the
# same connected owner turned off explicitly before the update: its returned owner keeps a location it could reconnect
# to, and must stay off (DESKTOP-004, PRODUCT-005), which success-off's fresh workspace, with no location, never tests.
_UPDATE_CONNECTED = frozenset({"success-reconnect", "success-explicit-off"})
_UPDATE_RECONNECT = frozenset({"success-reconnect"})
_UPDATE_CONNECTION_FILES = (("scripts/integration/socks_http_fixture.py", "upstreamFixture", "data"),
                            ("agent_tools/windows_lifecycle_traffic_worker.py", "trafficWorker", "data"))
_UPDATE_CONNECTION_GENERATED = (("connectionProfile", "update-connection-profile.txt"), ("trafficInput", "update-traffic-input.json"))
# A grant answered by another Administrators account than the fixture's own: a clone whose setup names secondAdministrator
# (windows_vm_unattend; windows_vm_deploy makes its secret), which windows_uac_decision.APPROVERS types. The job reads that
# account's SID beside the fixture administrator's and grants with it, so its collectors prove the coordinator ran elevated
# under it and the worker unelevated as the original user; the matrix counts the run only with that proof (_approval_facts).
_UPDATE_APPROVERS = {"different-admin": "second-administrator"}
# What a passed update row leaves installed: its target only after a granted install that succeeded
# (update_cases.SUCCESS_VARIANTS less transport-loss, which the case refuses), otherwise the base it started from.
# The job reads which after the task and claims installed-package for that one alone (host_job Job._update_after);
# the matrix binds the claim to that install's own journal (_update_facts).
_UPDATE_ENDS_WITH_TARGET = frozenset({"success-off", "success-reconnect", "success-explicit-off", "different-admin", "wait-client-loss",
                                      "installer-wait-client-loss"})


def _update_row(variant: str) -> dict[str, Any]:
    stages, final = _UPDATE_COLLECTORS.get(variant, ((), None))
    connected = variant in _UPDATE_CONNECTED
    row = _worker_row("product", "windows-public-update", ("targetPackage", "fixtureReceipt", *_UPDATE_FAULT_KEYS.get(variant, ())),
                      (*_UPDATE_FILES, *(_COLLECTOR_FILES if stages else ()), *(_UPDATE_CONNECTION_FILES if connected else ())),
                      prior=True, deadline=3600)
    row["update"] = {"variant": variant, "collectorStages": stages, "finalStage": final,
                     "ends": "target" if variant in _UPDATE_ENDS_WITH_TARGET else "base",
                     "connected": connected, "initialIntent": "reconnect" if variant in _UPDATE_RECONNECT else "off",
                     "cancelWatch": variant == "install-cancelled"}
    if connected:
        row["generated"] = _UPDATE_CONNECTION_GENERATED
    row["stages"] = _ALL_STAGES  # "installed": the registration and tree the task left, read back as an installer row's are.
    row["refusal"] = _UPDATE_REFUSED.get(variant)
    if variant in _UPDATE_APPROVERS:
        row["approver"] = _UPDATE_APPROVERS[variant]
    if variant not in _NO_SYSTEM:
        deny = variant == "uac-denied"
        # windows_uac_decision.ROWS answers each prompt; collect joins a deny row's own input terminal.
        row["uac"] = {"prompt": "install-helper", "decision": "deny" if deny else "approve",
                      "event": {"install-cancelled": "update-install-cancel-requested-before-authorization",
                                "installer-wait-client-loss": "update-installer-wait-client-lost"}.get(variant, "update-uac-action-pending")}
        row["denyJoin"] = deny
    return row


# The document family: the shared worker's document-acceptance action with one fixed case module per row, the three
# document modules that action names and the public harness. The publisher makes the large routing document in the
# guest from a fixed recipe the job checks, and one spool parent under the operation root.
_DOCUMENT_FILES = (("agent_tools/windows_document_client.py", "client", "data"),
                   ("agent_tools/windows_document_native.py", "windows", "data"),
                   ("agent_tools/windows_document_export_race.py", "race", "data"), *_HARNESS)
# windows-document-cold.<variant>: the cold module's variants. gui-owner is the CLI's transfer through a GUI-started
# owner, the CLI half of gui-cli-transfer; gui-picker is its GUI half, the GUI's own file-picker export and import.
DOCUMENT_COLD_VARIANTS = ("cold-reopen", "legacy-newline", "gui-owner", "cache-bytes", "gui-picker")
# cache-bytes fills the committed subscription cache by a refresh from the owner's own in-guest subscription source
# (windows_document_cache_fixture, loopback only). The source, the runtime stages it borrows (publish, ready, scoped trust)
# and its two producers are bundle files; the job makes the source's body from a fixed recipe and its localhost TLS files,
# and places them, with the stored locations the refresh must commit, beside the cold module. It proves the cache's
# readback warm, closed and cold, and between those its closed-state corruption step (MATRIX_SCENARIOS, cache-digest-bytes).
_CACHE_FILES = (("agent_tools/windows_document_cache_fixture.py", "cacheFixture", "data"),
                ("agent_tools/windows_lifecycle_runtime_stages.py", "runtime", "data"),
                ("scripts/integration/socks_http_fixture.py", "socks", "data"),
                ("scripts/integration/https_subscription_relay_fixture.py", "https", "data"))


# gui-picker drives the installed GUI's own file picker on an owned private desktop: the picker steps and the desktop they
# run on are bundle files, and the job makes its two small routing documents from a fixed recipe (PICKER_INPUTS).
_PICKER_FILES = (("agent_tools/windows_document_gui_picker.py", "picker", "data"),
                 ("agent_tools/windows_no_tray_desktop.py", "pickerDesktop", "data"))


def _document_row(cases: str, variant: str | None = None) -> dict[str, Any]:
    cache, picker = variant == host_job.DOCUMENT_CACHE, variant == host_job.DOCUMENT_PICKER
    row = _worker_row("product", "document-acceptance", ("targetPackage",),
                      ((cases, "cases", "data"), *_DOCUMENT_FILES, *(_CACHE_FILES if cache else ()), *(_PICKER_FILES if picker else ())),
                      prior=True, deadline=7200 if variant is None else 3600)
    # Only the acceptance row probes a second principal: its owner opens the window during the expiry wait.
    row["document"] = {"variant": variant, "principalProbe": variant is None, "rootSubfolders": (host_job.DOCUMENT_TEMP,)}
    if variant is not None:
        row["generated"] = (*((("legacyInput", host_job.DOCUMENT_LEGACY_INPUT),) if variant == "legacy-newline" else ()),
                            *((*host_job.CACHE_TLS, ("cacheBody", host_job.CACHE_BODY_LEAF)) if cache else ()),
                            *(((role, leaf) for role, leaf, _ in host_job.PICKER_INPUTS) if picker else ()),
                            ("coldInput", host_job.DOCUMENT_COLD_INPUT))
    row["refusal"] = None
    return row


# windows-document-responsive: the same action, document modules and harness with the responsive case module, plus the
# responsiveWork sources the planner and owner pin by digest (DOCUMENT_RESPONSIVE_SOURCES): the responsive cases, the
# runtime stages they borrow, the gated HTTPS work fixture and its two producers. The job makes the fixture's localhost
# TLS material as it does the proxy rows'. No principal probe: only the acceptance row runs one.
_RESPONSIVE_CASES = ("agent_tools/windows_document_responsive_cli_cases.py", "cases", "data")
_RESPONSIVE_FILES = (("agent_tools/windows_document_responsive_cases.py", "responsive", "data"),
                     ("agent_tools/windows_lifecycle_runtime_stages.py", "runtime", "data"),
                     ("agent_tools/windows_document_gated_https_fixture.py", "workFixture", "data"),
                     ("scripts/integration/socks_http_fixture.py", "socks", "data"),
                     ("scripts/integration/https_subscription_relay_fixture.py", "https", "data"))


def _responsive_row() -> dict[str, Any]:
    row = _worker_row("product", "document-acceptance", ("targetPackage",), (_RESPONSIVE_CASES, *_DOCUMENT_FILES, *_RESPONSIVE_FILES),
                      prior=True, deadline=3600)
    row["document"] = {"variant": host_job.DOCUMENT_RESPONSIVE, "principalProbe": False, "rootSubfolders": (host_job.DOCUMENT_TEMP,)}
    row["generated"] = host_job.RESPONSIVE_TLS
    row["refusal"] = None
    return row


# windows-disconnected-cli-config.ssh-relay-transfer: the same owner action and harness as the disconnected rows, its own
# case module, the in-guest SSH relay fixture (an SSH server and its home SOCKS relay), the pinned SOCKS fixture as the
# selected location, and the origin's localhost certificate, key and trust store, which the job makes as for the
# responsive row. The case module scopes the serve's JVM to that store and imports its key on stdin.
_SSH_RELAY_FILES = (("agent_tools/windows_ssh_relay_cases.py", "cases", "data"),
                    ("agent_tools/windows_ssh_relay_fixture.py", "relay", "data"),
                    ("scripts/integration/socks_http_fixture.py", "socks", "data"), *_HARNESS)


def _ssh_relay_row() -> dict[str, Any]:
    row = _worker_row("product", "disconnected-cli-config", ("targetPackage",), _SSH_RELAY_FILES, prior=True, deadline=7200)
    row.update(generated=host_job.SSH_RELAY_TLS, sshRelay={"variant": "relay-transfer"}, refusal=None)
    return row


# One row per closed name. A later name is a row here plus its stages in the host job.
# setup rows prepare the one VM and never count as matrix evidence; product rows claim
# installed-package only from the receipt facts public_evidence reads.
RECIPES: dict[str, dict[str, Any]] = {
    "windows-ordinary-qualification": {
        "evidenceClass": "component",
        "bootstrapMode": "qualification",
        "workerAction": None,
        "artifactKeys": ("bundleManifest",),
        "guestFiles": (_OWNER, ("agent_tools/windows_scenario_qualification_child.ps1", "child", "powershell")),
        "package": None,
        "priorInstall": False,
        "readPins": (host_job.POWERSHELL_PATH,),
        "subfolders": (),
        "qualificationArguments": ("-Value", "scenario-ok"),
        "expectedExit": 7,
        "expectedStreams": {"stdout": "stdout|scenario-ok", "stderr": "stderr|scenario-ok"},
        "rawStreamLimitBytes": 1024 * 1024,
        "deadlineSeconds": 300,
        "stages": _STAGES,
    },
    "windows-python-install": {
        "evidenceClass": "setup",
        "bootstrapMode": "python-install",
        "workerAction": None,
        "artifactKeys": ("bundleManifest", "pythonInstaller"),
        "guestFiles": (_OWNER,),
        "package": {"role": "pythonInstaller", "leaf": "python-3.13.15-amd64.exe"},
        "priorInstall": False,
        "readPins": (host_job.POWERSHELL_PATH,),
        "subfolders": (),
        "expectedExit": 0,
        "expectedStreams": {},
        "rawStreamLimitBytes": 1024 * 1024,
        "deadlineSeconds": 3600,
        "stages": _ALL_STAGES,
    },
    "windows-msi-base-install": _worker_row("setup", "msi-install", ("basePackage",), (), package=_BASE, msiexec=True, deadline=7200),
    # The VM's way back to a clean base: remove the one registered product by its code, install the admitted base.
    "windows-msi-base-reset": _worker_row("setup", "msi-reset", ("basePackage",), (), package=_BASE, msiexec=True, deadline=7200),
    "windows-packaged-cli-smoke": _worker_row("product", "qualification", ("targetPackage",), _HARNESS, prior=True, deadline=7200),
    "windows-disconnected-cli-config": _worker_row(
        "product", "disconnected-cli-config", ("targetPackage",),
        (("agent_tools/windows_disconnected_cli_cases.py", "cases", "data"), *_HARNESS), prior=True, deadline=14400),
    "windows-streaming-client-interrupt": _worker_row(
        "product", "streaming-client-interrupt", ("targetPackage",),
        (("agent_tools/windows_streaming_cli_cases.py", "cases", "data"), *_HARNESS), prior=True, deadline=7200),
    # A closed variant of the disconnected row: the same owner action and harness with its own case module,
    # SSH key import, the SSH Routing truth table and route choice, and routing import with their guards.
    "windows-disconnected-cli-config.ssh-import-routing": _worker_row(
        "product", "disconnected-cli-config", ("targetPackage",),
        (("agent_tools/windows_ssh_import_routing_cases.py", "cases", "data"), *_HARNESS), prior=True, deadline=7200),
    # A stdin key import and refreshes through a real in-guest SSH relay: disconnected, connected, after disconnecting,
    # with an unpinned relay host key and with the relay stopped.
    "windows-disconnected-cli-config.ssh-relay-transfer": _ssh_relay_row(),
    "windows-autostart-migration.pre": _reboot_row("windows-autostart-migration", "pre", "autostart-migration"),
    "windows-autostart-migration.post": _reboot_row("windows-autostart-migration", "post", "autostart-migration"),
    "windows-reboot-reconnect.pre": _reboot_row("windows-reboot-reconnect", "pre", "reconnect"),
    "windows-reboot-reconnect.post": _reboot_row("windows-reboot-reconnect", "post", "reconnect"),
    "windows-reboot-explicit-off.pre": _reboot_row("windows-reboot-explicit-off", "pre", "explicit-off"),
    "windows-reboot-explicit-off.post": _reboot_row("windows-reboot-explicit-off", "post", "explicit-off"),
    # Rebootless: a query starts a transient owner that never connects, then a GUI restores intent once.
    "windows-query-owner-gui-reconnect": _reboot_row("windows-query-owner-gui-reconnect", "none", "query-first"),
    **{"windows-proxy-lifecycle." + variant: _proxy_row(variant) for variant in PROXY_VARIANTS},
    **{"windows-scoped-tun." + variant: _tun_row(variant) for variant in TUN_VARIANTS},
    **{"windows-public-update." + variant: _update_row(variant) for variant in UPDATE_VARIANTS},
    "windows-document-acceptance": _document_row("agent_tools/windows_document_cli_cases.py"),
    **{"windows-document-cold." + variant: _document_row("agent_tools/windows_document_cold_cases.py", variant)
       for variant in DOCUMENT_COLD_VARIANTS},
    "windows-document-responsive": _responsive_row(),
}
SETUP_OR_COMPONENT = frozenset({"setup", "component"})
INPUT_SCHEMA = "vpn-control.windows-scenario.input"
_INPUT_FIELDS = frozenset({"schema", "schemaVersion", "scenarioId", "correlationId", "deploymentId", "sourceSha", "productVersion",
                           "artifactSetId", "priorInstall"})
# Only a postboot row's input names its preboot; no other row's input has the field.
# An update row also names the version it updates from and the earlier install of its target that recorded the tree.
_UPDATE_INPUT_FIELDS = frozenset({"baseVersion", "targetInstall"})
_MAX_INPUT_BYTES = 4096
# Fixed admission per package role: the registry kind, and for desktop packages the frozen-set source.
# A frozen set holds one package per platform and kind (native_artifact_reuse._mixed), so the pair's failing MSI has a
# kind of its own beside its target's desktop-package.
PACKAGE_KINDS = {"pythonInstaller": "test-toolchain-installer", "basePackage": "desktop-package", "targetPackage": "desktop-package",
                 "fixtureReceipt": "desktop-update-fixture-receipt", "faultPackage": "desktop-update-fault-package",
                 "faultReceipt": "desktop-update-fault-receipt"}
_MAX_PACKAGE_BYTES = 1024 * 1024 * 1024
_MAX_RECEIPT_BYTES = 1024 * 1024
_FIXTURE_URL = "https://github.com/Karapsin/vpn_control/releases/download/disposable-desktop-fixture/"
# The deliberately failing MSI the Windows fixture workflow derives from the pair's own target
# (scripts/windows_native_failure_msi.py, DELTA and SEQUENCE there): one LaunchCondition "0" in a new table, its
# LaunchConditions action at InstallExecuteSequence 100, after FindRelatedProducts and AppSearch and before
# RemoveExistingProducts and InstallInitialize, and a new package code. Windows Installer ends it with 1603 before any
# change to the machine, so the base stays installed. Its receipt names the target it came from and the failing package.
FAULT_KIND = "windows-native-install-failed-msi"
FAULT_DELTA = {"launchCondition": ["0", "VPN_CONTROL_NATIVE_ACCEPTANCE_DELIBERATE_FAILURE"],
               "executeSequence": ["LaunchConditions", None, 100],
               "table": {"name": "LaunchCondition", "columns": [["Condition", "s255"], ["Description", "l255"]]}}
FAULT_SUFFIX = "-native-install-failed.msi"
FAULT_INSTALLER_RESULT = 1603
_GUID = re.compile(r"\{[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}\}\Z")
_FAULT_RECEIPT_FIELDS = frozenset({"schemaVersion", "kind", "testOnly", "productionTrustChanged", "sourceFingerprint", "recipeSha256",
                                   "parent", "output", "delta", "expectedInstallerResult", "beforeSnapshotSha256",
                                   "afterSnapshotSha256", "nativeInstallationExecuted", "nativeAcceptance"})
_ASSET_FIELDS = frozenset({"platform", "architecture", "packageType", "displayVersion", "fileName", "downloadUrl", "sha256", "sizeBytes"})


class NativeScenarioWindowsError(ValueError):
    """A finite refusal; no private path or stream crosses it."""


def _need(condition: Any, reason: str) -> None:
    if not condition:
        raise NativeScenarioWindowsError(reason)


def _canonical_uuid(value: Any, reason: str) -> str:
    try:
        _need(type(value) is str and str(uuid.UUID(value)) == value, reason)
    except (ValueError, AttributeError, TypeError):
        raise NativeScenarioWindowsError(reason) from None
    return value


def _row(scenario_id: Any) -> dict[str, Any]:
    row = RECIPES.get(scenario_id) if isinstance(scenario_id, str) else None
    _need(row is not None, "windows_scenario_not_allowlisted")
    return row


def _binding(root: Path | str, plan: native_scenario_execution.ScenarioPlan) -> dict[str, Any]:
    """The original start intent names the VM; nothing here is caller supplied."""
    from . import readiness_windows_registration as registration
    from . import readiness_windows_remote as packets
    try:
        if plan.windows_fixture_id is None:
            binding, _, _ = registration.original_binding(root, plan.environment)
        else:
            from . import readiness_fixture_registry as fixtures
            from . import readiness_windows as windows
            fixture = fixtures.registered_fixture(root,plan.windows_fixture_id)
            backend = fixture.adapter.backend
            _need(type(backend) is windows.WindowsBackend and "epochRecovery" in backend.binding["context"],
                  "windows_scenario_recovered_binding_unavailable")
            backend._guard()
            binding = backend.binding
        provider, spec, _, _ = packets.validate_binding(binding)
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise NativeScenarioWindowsError("windows_scenario_environment_unavailable") from error
    _need(provider == "raw-qemu-windows" and spec.deployment_id == plan.environment and spec.host == plan.host,
          "windows_scenario_environment_mismatch")
    return binding


def verified_bundle(root: Path | str, plan: native_scenario_execution.ScenarioPlan,
                    bundle_resolver: Callable[[native_scenario_execution.ScenarioPlan], Path | str]) -> tuple[Path, dict[str, Any]]:
    """The frozen inventory, byte for byte this checkout: no caller supplies case bytes."""
    try:
        bundle = Path(bundle_resolver(plan)).resolve(strict=True)
        if plan.bundle_manifest_location_id is not None:
            selected = native_artifact_registry.verify_artifact_readonly(
                Path(root).resolve(strict=True), plan.artifact_ids["bundleManifest"], plan.bundle_manifest_location_id)
            artifact, location = selected.get("artifact") or {}, selected.get("location") or {}
            _need(selected.get("verification") == "verified" and artifact.get("platform") == "windows"
                  and artifact.get("artifactKind") in {"native-scenario-manifest", "scenario-bundle-manifest"}
                  and artifact.get("artifactId") == "sha256-" + plan.bundle_hash and artifact.get("sha256") == plan.bundle_hash
                  and type(artifact.get("size")) is int and 0 < artifact["size"] <= 1048576
                  and selected.get("observedSize") == artifact["size"]
                  and location.get("evidenceClass") == "local-verified"
                  and location.get("locationId") == plan.bundle_manifest_location_id
                  and Path(location.get("localPath", "")).name == native_scenario_bundle.MANIFEST_NAME
                  and Path(location["localPath"]).resolve(strict=True) == bundle / native_scenario_bundle.MANIFEST_NAME,
                  "windows_scenario_bundle_location_invalid")
        verified = native_scenario_bundle.verify_bundle(root, bundle, plan.bundle_hash)
    except (OSError, ValueError) as error:
        raise NativeScenarioWindowsError("windows_scenario_bundle_unavailable") from error
    _need(verified.get("scenarioId") == BUNDLE_SCENARIO_ID, "windows_scenario_bundle_foreign")
    for entry in verified["files"]:
        source = Path(root) / entry["path"]
        try:
            matches = source.is_file() and not source.is_symlink() and native_scenario_bundle._hash(source) == entry["sha256"]
        except OSError:
            matches = False
        _need(matches, "windows_scenario_bundle_differs_from_checkout")
    return bundle, verified


def _verified_artifact(root: Path | str, artifact_id: str, reason: str,
                       location_id: str | None = None) -> tuple[dict[str, Any], Path]:
    """Registered local bytes, re-read now; a remote or changed record refuses."""
    try:
        verified = native_artifact_registry.verify_artifact_readonly(root, artifact_id, location_id)
    except (OSError, ValueError):
        raise NativeScenarioWindowsError(reason + "_unavailable") from None
    location = verified.get("location") or {}
    _need(verified.get("verification") == "verified" and location.get("evidenceClass") == "local-verified"
          and isinstance(location.get("localPath"), str), reason + "_unavailable")
    return verified["artifact"], Path(location["localPath"])


def scenario_input(root: Path | str, plan: native_scenario_execution.ScenarioPlan, row: Mapping[str, Any]) -> dict[str, Any] | None:
    """The typed input of a package row: names its own operation, VM, source, version and frozen set."""
    if "scenarioInput" not in row["artifactKeys"]:
        return None
    artifact, path = _verified_artifact(root, plan.artifact_ids["scenarioInput"], "windows_scenario_input")
    _need(artifact.get("platform") == "windows" and artifact.get("artifactKind") == "scenario-input"
          and type(artifact.get("size")) is int and artifact["size"] <= _MAX_INPUT_BYTES, "windows_scenario_input_invalid")
    try:
        raw = path.read_bytes()
        value = json.loads(raw)
    except (OSError, ValueError):
        raise NativeScenarioWindowsError("windows_scenario_input_invalid") from None
    postboot = (row.get("reboot") or {}).get("phase") == "post"
    fields = (_INPUT_FIELDS | (_UPDATE_INPUT_FIELDS if row.get("update") else frozenset())
              | (frozenset({"priorPreboot"}) if postboot else frozenset()))
    _need(hashlib.sha256(raw).hexdigest() == artifact["sha256"] and isinstance(value, dict) and set(value) == fields,
          "windows_scenario_input_invalid")
    prior = value["priorInstall"]
    _need(value["schema"] == INPUT_SCHEMA and type(value["schemaVersion"]) is int and value["schemaVersion"] == 1
          and value["scenarioId"] == plan.scenario_id and value["correlationId"] == plan.correlation_id
          and value["deploymentId"] == plan.environment
          and isinstance(value["sourceSha"], str) and re.fullmatch(r"[0-9a-f]{40}", value["sourceSha"]) is not None
          and isinstance(value["productVersion"], str) and host_job._VERSION.fullmatch(value["productVersion"]) is not None
          and isinstance(value["artifactSetId"], str) and re.fullmatch(r"artifact-set-[0-9a-f]{64}", value["artifactSetId"]) is not None
          and (prior is None if not row["priorInstall"] else isinstance(prior, str) and prior != plan.correlation_id),
          "windows_scenario_input_invalid")
    if row["priorInstall"]:
        _canonical_uuid(prior, "windows_scenario_input_invalid")
    if postboot:
        _canonical_uuid(value["priorPreboot"], "windows_scenario_input_invalid")
        _need(value["priorPreboot"] not in {plan.correlation_id, prior}, "windows_scenario_input_invalid")
    if row.get("update"):
        base, target = value["baseVersion"], value["targetInstall"]
        _need(isinstance(base, str) and host_job._VERSION.fullmatch(base) is not None, "windows_scenario_input_invalid")
        # The planner keeps the expanded cases off the 2.2.13 baseline, and an update needs an older base.
        _need(base != "2.2.13", "windows_scenario_update_base_baseline")
        _need(tuple(map(int, base.split("."))) < tuple(map(int, value["productVersion"].split("."))), "windows_scenario_update_not_newer")
        _need(_canonical_uuid(target, "windows_scenario_input_invalid") not in {plan.correlation_id, prior}, "windows_scenario_input_invalid")
    return value


def fixture_receipt(path: Path, artifact: Mapping[str, Any], value: Mapping[str, Any], target: Mapping[str, Any]) -> dict[str, Any]:
    """The CI fixture pair's receipt, which the guest's update server reads: one source built twice, its target
    the admitted target package, its manifest the one asset served. The base build is never installed from here."""
    try:
        raw = path.read_bytes()
        receipt = json.loads(raw)
        _need(hashlib.sha256(raw).hexdigest() == artifact["sha256"] and type(receipt) is dict, "windows_scenario_fixture_receipt")
        base, built = receipt["builds"]
        manifest = receipt["manifest"]
        asset = manifest["assets"][0]
        version = value["productVersion"]
        _need(receipt["testOnly"] is True and receipt["productionTrustChanged"] is False and receipt["architecture"] == "x86_64"
              and re.fullmatch(r"[0-9a-f]{64}", receipt["sourceFingerprint"]) is not None
              and base["label"] == "base" and built["label"] == "target"
              and base["sourceFingerprint"] == built["sourceFingerprint"] == receipt["sourceFingerprint"]
              and re.fullmatch(r"[0-9a-f]{64}", built["codeFingerprint"]) is not None and base["codeFingerprint"] == built["codeFingerprint"]
              and built["version"] == version and host_job._VERSION.fullmatch(base["version"]) is not None
              and tuple(map(int, base["version"].split("."))) < tuple(map(int, version.split(".")))
              and manifest["assets"] == built["assets"] and len(manifest["assets"]) == 1
              and manifest["buildNumber"] == host_job.version_build(version) and manifest["releaseTag"] == host_job.FIXTURE_RELEASE
              and set(asset) == {"platform", "architecture", "packageType", "displayVersion", "fileName", "downloadUrl", "sha256", "sizeBytes"}
              and asset["platform"] == "windows" and asset["architecture"] == "x86_64" and asset["packageType"] == "msi"
              and asset["displayVersion"] == version and host_job._FIXTURE_FILE.fullmatch(asset["fileName"]) is not None
              and asset["downloadUrl"] == _FIXTURE_URL + asset["fileName"]
              and asset["sha256"] == target["sha256"] and asset["sizeBytes"] == target["bytes"], "windows_scenario_fixture_receipt")
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError):
        raise NativeScenarioWindowsError("windows_scenario_fixture_receipt") from None
    return {"fileName": asset["fileName"], "sourceFingerprint": receipt["sourceFingerprint"]}


def _fixture_asset(asset: Any, version: str, sha256: str, size: int, name: str) -> bool:
    return (type(asset) is dict and set(asset) == _ASSET_FIELDS and asset["platform"] == "windows" and asset["architecture"] == "x86_64"
            and asset["packageType"] == "msi" and asset["displayVersion"] == version and asset["fileName"] == name
            and host_job._FIXTURE_FILE.fullmatch(name) is not None and asset["downloadUrl"] == _FIXTURE_URL + name
            and asset["sha256"] == sha256 and asset["sizeBytes"] == size)


def fault_receipt(path: Path, artifact: Mapping[str, Any], value: Mapping[str, Any], target: Mapping[str, Any],
                  fault: Mapping[str, Any], fixture: Mapping[str, Any]) -> dict[str, Any]:
    """The fixture workflow's receipt of the failing MSI it derived from this pair's target: the target it came from,
    the failing package by digest and size, and exactly the declared change set. Read only; the MSI tables themselves
    were read back on the builder, which refuses any other change."""
    try:
        raw = path.read_bytes()
        receipt = json.loads(raw)
        version = value["productVersion"]
        _need(hashlib.sha256(raw).hexdigest() == artifact["sha256"] and type(receipt) is dict and set(receipt) == _FAULT_RECEIPT_FIELDS
              and receipt["schemaVersion"] == 1 and receipt["kind"] == FAULT_KIND and receipt["testOnly"] is True
              and receipt["productionTrustChanged"] is False and receipt["nativeInstallationExecuted"] is False
              and receipt["nativeAcceptance"] is None and receipt["sourceFingerprint"] == fixture["sourceFingerprint"]
              and receipt["expectedInstallerResult"] == FAULT_INSTALLER_RESULT
              and all(isinstance(receipt[key], str) and re.fullmatch(r"[0-9a-f]{64}", receipt[key]) is not None
                      for key in ("recipeSha256", "beforeSnapshotSha256", "afterSnapshotSha256"))
              and receipt["beforeSnapshotSha256"] != receipt["afterSnapshotSha256"], "windows_scenario_fault_receipt")
        parent, output = receipt["parent"], receipt["output"]
        name = fixture["fileName"]
        _need(type(parent) is dict and set(parent) == {"asset", "productCode", "upgradeCode", "productVersion", "packageCode"}
              and _fixture_asset(parent["asset"], version, target["sha256"], target["bytes"], name)
              and parent["productVersion"] == version and parent["upgradeCode"] == host_job.UPGRADE_CODE
              and all(isinstance(parent[key], str) and _GUID.fullmatch(parent[key]) is not None for key in ("productCode", "packageCode")),
              "windows_scenario_fault_receipt_parent")
        _need(type(output) is dict and set(output) == {"asset", "packageCode"}
              and _fixture_asset(output["asset"], version, fault["sha256"], fault["bytes"], name[:-len(".msi")] + FAULT_SUFFIX)
              and isinstance(output["packageCode"], str) and _GUID.fullmatch(output["packageCode"]) is not None
              and output["packageCode"] != parent["packageCode"], "windows_scenario_fault_receipt_output")
        _need(receipt["delta"] == {**FAULT_DELTA, "packageCode": {"before": parent["packageCode"], "after": output["packageCode"]}},
              "windows_scenario_fault_receipt_delta")
    except NativeScenarioWindowsError:
        raise
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError):
        raise NativeScenarioWindowsError("windows_scenario_fault_receipt") from None
    return {"fileName": output["asset"]["fileName"], "packageCode": output["packageCode"], "parentPackageCode": parent["packageCode"]}


def _paired_reset(root: Path | str, package_id: str, value: Mapping[str, Any]) -> dict[str, Any] | None:
    """Only a reset can install the earlier test build from a canonical target set."""
    reason = "windows_scenario_paired_base"
    try:
        stored = native_artifact_reuse._load_set_readonly(Path(root), value["artifactSetId"])
        if not any(p["artifactId"] == package_id and p["artifactKind"] == "desktop-update-base-package"
                   for p in stored["packages"]):
            return None
        verified = native_artifact_reuse.artifact_set_verify_readonly(root, stored)
        _need(verified["verification"] == "verified" and verified["originalSourceSha"] == value["sourceSha"], reason)
        canonical = verified["productVersion"]
        version = value["productVersion"]
        _need(version != "2.2.13" and host_job._VERSION.fullmatch(version) is not None, reason)

        def member(kind: str, suffix: str, limit: int) -> tuple[dict[str, Any], Path]:
            entry, = (p for p in stored["packages"] if p["artifactKind"] == kind and p["platform"] == "windows")
            artifact, path = _verified_artifact(root, entry["artifactId"], reason, entry["locationId"])
            _need(artifact["artifactKind"] == kind and artifact["platform"] == "windows"
                  and artifact["sourceSha"] == value["sourceSha"] and path.suffix.lower() == suffix
                  and type(artifact["size"]) is int and 0 < artifact["size"] <= limit, reason)
            return artifact, path

        base, path = member("desktop-update-base-package", ".msi", _MAX_PACKAGE_BYTES)
        target, _ = member(PACKAGE_KINDS["targetPackage"], ".msi", _MAX_PACKAGE_BYTES)
        receipt, receipt_path = member(PACKAGE_KINDS["fixtureReceipt"], ".json", _MAX_RECEIPT_BYTES)
        _need(package_id == "sha256-" + base["sha256"] and base["sha256"] != target["sha256"], reason)
        pair = fixture_receipt(receipt_path, receipt, {"productVersion": canonical},
                               {"sha256": target["sha256"], "bytes": target["size"]})
        _need(all(item["sourceFingerprint"] == pair["sourceFingerprint"] for item in (base, target, receipt)), reason)
        raw = receipt_path.read_bytes()
        _need(hashlib.sha256(raw).hexdigest() == receipt["sha256"], reason)
        pair_record = json.loads(raw)
        _need(type(pair_record["schemaVersion"]) is int and pair_record["schemaVersion"] == 1
              and pair_record["nativeOs"].startswith("Windows-")
              and type(pair_record["manifest"]["schemaVersion"]) is int and pair_record["manifest"]["schemaVersion"] == 1
              and type(pair_record["manifest"]["buildNumber"]) is int, reason)
        older, newer = pair_record["builds"]
        for build, item, expected in ((older, base, version), (newer, target, canonical)):
            asset, = build["assets"]
            _need(build["version"] == expected and type(build["buildNumber"]) is int
                  and build["buildNumber"] == host_job.version_build(expected)
                  and type(asset["sizeBytes"]) is int
                  and _fixture_asset(asset, expected, item["sha256"], item["size"], f"vpn-control-{expected}.msi"), reason)
        return {"sha256": base["sha256"], "bytes": base["size"], "localPath": str(path)}
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError):
        raise NativeScenarioWindowsError(reason) from None


def admitted_packages(root: Path | str, plan: native_scenario_execution.ScenarioPlan, row: Mapping[str, Any],
                      value: Mapping[str, Any] | None) -> dict[str, dict[str, Any]]:
    """Package IDs a caller names: platform windows, the role's fixed kind, the input's source, a frozen set's member.

    The set's own product version must be the one the input names. That catches a mislabelled input, not a
    substituted package: the set records whatever its caller registered.
    """
    packages, fixture = {}, None
    for role in [key for key in row["artifactKeys"] if key in PACKAGE_KINDS]:
        if role == "basePackage" and plan.scenario_id == "windows-msi-base-reset" and value is not None:
            paired = _paired_reset(root, plan.artifact_ids[role], value)
            if paired is not None:
                packages[role] = paired
                continue
        artifact, path = _verified_artifact(root, plan.artifact_ids[role], "windows_scenario_package")
        _need(artifact.get("platform") == "windows" and artifact.get("artifactKind") == PACKAGE_KINDS[role]
              and type(artifact.get("size")) is int and 0 < artifact["size"] <= _MAX_PACKAGE_BYTES, "windows_scenario_package_kind")
        if role == "pythonInstaller":
            # The planner and the owner pin these bytes; no source or set can stand in for them.
            _need(artifact["sha256"] == planner.PYTHON_INSTALLER_SHA256 and artifact["size"] == planner.PYTHON_INSTALLER_BYTES,
                  "windows_scenario_python_installer")
        else:
            _need(value is not None and artifact.get("sourceSha") == value["sourceSha"], "windows_scenario_package_source")
            if role == "fixtureReceipt":
                _need(path.suffix.lower() == ".json" and artifact["size"] <= _MAX_RECEIPT_BYTES, "windows_scenario_package_kind")
                fixture = fixture_receipt(path, artifact, value, packages["targetPackage"])
            elif role == "faultReceipt":
                # Its failing MSI was admitted just before it, from the same frozen set (row artifactKeys order).
                _need(path.suffix.lower() == ".json" and artifact["size"] <= _MAX_RECEIPT_BYTES and fixture is not None
                      and "faultPackage" in packages, "windows_scenario_package_kind")
                fault_receipt(path, artifact, value, packages["targetPackage"], packages["faultPackage"], fixture)
            else:
                _need(path.suffix.lower() == ".msi", "windows_scenario_package_kind")
            try:
                frozen = native_artifact_reuse.artifact_set_verify_readonly(root, value["artifactSetId"])
            except (OSError, ValueError):
                frozen = {"verification": "unavailable"}
            _need(frozen.get("verification") == "verified" and frozen.get("originalSourceSha") == value["sourceSha"]
                  and plan.artifact_ids[role] in {item.get("artifactId") for item in frozen.get("packages", [])},
                  "windows_scenario_package_not_frozen")
            _need(frozen.get("productVersion") == value["productVersion"], "windows_scenario_package_version")
        packages[role] = {"sha256": artifact["sha256"], "bytes": artifact["size"], "localPath": str(path)}
    return packages


def staged_roles(row: Mapping[str, Any]) -> tuple[str, ...]:
    """The admitted packages a row pushes into the guest, staged on the host before its job exists.

    native-install-failed serves its failing MSI in place of the target, so the target's own bytes stay on the host.
    """
    if row.get("update"):
        faults = _UPDATE_FAULT_KEYS.get(row["update"]["variant"], ())
        return (*(() if faults else ("targetPackage",)), "fixtureReceipt", *faults)
    return (row["package"]["role"],) if row["package"] else ()


def _admit(root: Path | str, request: Mapping[str, Any],
           bundle_resolver: Callable[[native_scenario_execution.ScenarioPlan], Path | str]) -> tuple[dict[str, Any], Any, Any, dict[str, Any]]:
    if not isinstance(request, Mapping):
        raise NativeScenarioWindowsError("windows_scenario_request_invalid")
    row = _row(request.get("scenarioId"))
    # A row whose evidence has no producer yet is closed, named and refused here, before any journal.
    _need(row.get("refusal") is None, str(row.get("refusal")))
    # An expired prompt ends as the same public CANCELLED as Esc, so a deny row would pass with no decision at all.
    # It is admitted only where collect joins the decision's own input terminal. A row is a deny row by its decision
    # or by its name, so a "-deny" variant with no decision row is refused here too.
    uac = row.get("uac") or {}
    deny = uac.get("decision") == "deny" or str(request.get("scenarioId")).endswith("-deny")
    _need(not deny or uac.get("decision") == "deny" and row.get("denyJoin") is True, "windows_scenario_deny_needs_decision_join")
    plan = native_scenario_execution.ScenarioPlan.from_mapping(request)
    _canonical_uuid(plan.correlation_id, "windows_scenario_correlation_invalid")
    _canonical_uuid(plan.environment, "windows_scenario_environment_invalid")
    # A TUN grant's prompt is answered only by windows-uac-decision, with this deployment's reviewed profile of that prompt.
    # Without one its decision refuses and the prompt expires into the grant's CANCELLED, a run that can only stay
    # unsettled (_decision_joined): the row fails closed here instead, before any journal. A deny row needs none to
    # start: its run is the prompt windows-uac-review captures the profile's frame from, and an unanswered denial stays
    # unsettled rather than failed.
    _need(uac.get("decision") != "approve" or not row.get("tun") or _reviewed_profile(root, plan.environment, uac["prompt"]),
          "windows_scenario_uac_profile_unreviewed")
    _need(set(plan.artifact_ids) == set(row["artifactKeys"]), "windows_scenario_artifacts_invalid")
    _need(plan.artifact_ids["bundleManifest"] == "sha256-" + plan.bundle_hash, "windows_scenario_bundle_artifact_invalid")
    binding = _binding(root, plan)
    # Only a clone made with a second Administrators account can be approved by one: any other is refused before a journal.
    _need(row.get("approver") is None or "secondAdministrator" in binding["setup"], "windows_scenario_update_second_administrator_absent")
    verified_bundle(root, plan, bundle_resolver)
    value = scenario_input(root, plan, row)
    return row, plan, value, admitted_packages(root, plan, row, value)


def _reviewed_profile(root: Path | str, deployment: str, prompt: str) -> bool:
    """Whether windows_uac_decision's own load admits the deployment's reviewed profile of this prompt: local files only,
    with the same private-file rules and validation its decision applies before any key."""
    try:
        from . import windows_uac_decision as uac
    except ImportError:  # pragma: no cover - MCP CLI fallback executes mcp_server.py as a script.
        import windows_uac_decision as uac  # type: ignore[no-redef]
    try:
        uac._load_profile(Path(root).resolve(strict=True), deployment, prompt)
    except (OSError, ValueError):
        return False
    return True


def admit_start(root: Path | str, request: Mapping[str, Any],
                bundle_resolver: Callable[[native_scenario_execution.ScenarioPlan], Path | str]) -> dict[str, Any]:
    """Pure gates before any journal: no connection, no guest and no intent exists yet."""
    return _admit(root, request, bundle_resolver)[0]


def public_evidence(result: Mapping[str, Any]) -> dict[str, Any]:
    """A setup or component row never claims installed-package, whatever its receipt says.

    Nor does a job the direct script stopped early: no task ran, so --version never held. An update row claims the
    package its variant ends with (RECIPES update.ends): its target after a granted install, otherwise the base it
    started from. The public result names no base artifact, so here a base claim is only a digest other than the
    target's; the matrix binds it to the base install's own journal (_update_facts).
    """
    row = _row(result.get("scenarioId"))
    if row["evidenceClass"] in SETUP_OR_COMPONENT:
        return {"evidenceClass": row["evidenceClass"], "productAction": False}
    windows = (result.get("scenarioEvidence") or {}).get("windows") if isinstance(result.get("scenarioEvidence"), Mapping) else None
    target = (result.get("artifactIds") or {}).get("targetPackage") if isinstance(result.get("artifactIds"), Mapping) else None
    proven = (result.get("state") == "terminal" and result.get("collectionState") == "complete" and isinstance(windows, Mapping)
              and windows.get("stoppedAfter") is None
              and windows.get("installedPackage") is True and isinstance(windows.get("packageSha256"), str)
              and isinstance(target, str))
    if proven and row.get("update"):
        proven = (re.fullmatch(r"[0-9a-f]{64}", windows["packageSha256"]) is not None
                  and (target == "sha256-" + windows["packageSha256"]) is (row["update"]["ends"] == "target"))
    elif proven:
        proven = target == "sha256-" + windows["packageSha256"]
    return {"evidenceClass": "installed-package" if proven else "installed-package-unproven", "productAction": True}


def _instance_definitions() -> str:
    """The same canonical definitions readiness packets embed, so the guards cannot drift."""
    from . import windows_vm_instance as instance
    source = inspect.getsource(instance._vm_main)
    node = next(item for item in ast.parse(source).body if isinstance(item, ast.FunctionDef))
    nodes = [item for item in node.body if isinstance(item, (ast.Import, ast.ImportFrom, ast.Assign, ast.FunctionDef))
             and not (isinstance(item, ast.FunctionDef) and item.name == "launch")]
    return "\n".join(ast.get_source_segment(source, item) for item in nodes)


def render_program(plan: native_scenario_execution.ScenarioPlan, binding: Mapping[str, Any], bundle: Path,
                   verified: Mapping[str, Any], target: Mapping[str, Any], *, stop_after: str | None = None,
                   value: Mapping[str, Any] | None = None, packages: Mapping[str, Mapping[str, Any]] | None = None,
                   clean_start: bool = False) -> tuple[str, str]:
    """One fixed job source: host module, canonical guards, closed plan and the frozen files.

    Package rows carry only admitted digests and sizes; the bytes wait in the host's
    artifact cache, staged before submit, and the job reads nothing a caller named.
    Submit sends render_loader's program over render_job_body's cached bytes instead: the same code, run the same way.
    """
    from . import windows_vm_deploy_remote as deployment
    text, files = _job_text(bundle, verified)
    bindings, data = _job_bindings(plan, binding, verified, target, stop_after=stop_after, value=value, packages=packages,
                                   clean_start=clean_start)
    source = (text + "\n" + bindings + "FILES_GZ=" + repr(files) + "\n"
              + deployment.guest_rpc_definitions() + "\nwire=partial_wire=-1\nQGA_PEER_PID=QGA_GUARD=None\n"
              + "raise SystemExit(_host_main())\n")
    compile(source, "windows scenario job", "exec")
    return source, data


def _job_text(bundle: Path, verified: Mapping[str, Any]) -> tuple[str, str]:
    """The host job's text with the canonical definitions in place, and the frozen bundle, gzip and base64."""
    entries = {entry["path"]: {"sha256": entry["sha256"], "sizeBytes": entry["sizeBytes"]} for entry in verified["files"]}
    raw_files = {path: (bundle / path).read_bytes() for path in entries}
    _need(all(hashlib.sha256(raw_files[path]).hexdigest() == entry["sha256"] for path, entry in entries.items()),
          "windows_scenario_bundle_changed")
    payload = gzip.compress(json.dumps({path: base64.b64encode(raw).decode("ascii") for path, raw in raw_files.items()},
                                       sort_keys=True).encode("ascii"), mtime=0)
    text = raw_files[_HOST_JOB_PATH].decode("utf-8")
    marker = "    _CANONICAL_INSTANCE_DEFINITIONS()\n"
    _need(text.count(marker) == 1, "windows_scenario_host_source")
    text = text.replace(marker, "".join("    " + line + "\n" for line in _instance_definitions().splitlines()))
    return text, base64.b64encode(payload).decode("ascii")


def render_job_body(bundle: Path, verified: Mapping[str, Any]) -> bytes:
    """What every row of one bundle runs, byte for byte: render_program's source without the row's bindings and last line.

    It names no operation, VM or package, so its digest is the cache key, and an unchanged bundle is staged once per host.
    """
    from . import windows_vm_deploy_remote as deployment
    text, files = _job_text(bundle, verified)
    source = (text + "\nFILES_GZ=" + repr(files) + "\n" + deployment.guest_rpc_definitions()
              + "\nwire=partial_wire=-1\nQGA_PEER_PID=QGA_GUARD=None\n")
    compile(source, "windows scenario job", "exec")
    return source.encode("utf-8")


def render_loader(plan: native_scenario_execution.ScenarioPlan, binding: Mapping[str, Any], verified: Mapping[str, Any],
                  target: Mapping[str, Any], body: bytes, *, stop_after: str | None = None,
                  value: Mapping[str, Any] | None = None, packages: Mapping[str, Mapping[str, Any]] | None = None,
                  clean_start: bool = False) -> tuple[str, str]:
    """The program a row submits: its bindings (render_program's exactly), the body's digest and size, and _LOADER.

    Run with that body in the host's artifact cache it executes what render_program's source executes; the body
    defines none of the binding names, which a test holds. Base64 keeps the bindings out of the carrier's escaping.
    """
    bindings, data = _job_bindings(plan, binding, verified, target, stop_after=stop_after, value=value, packages=packages,
                                   clean_start=clean_start)
    deflated = base64.b64encode(zlib.compress(bindings.encode("utf-8"), 9)).decode("ascii")
    source = "BINDINGS=" + repr(deflated) + "\nBODY=(" + repr(hashlib.sha256(body).hexdigest()) + "," + str(len(body)) + ")\n" + _LOADER
    compile(source, "windows scenario loader", "exec")
    return source, data


def _job_bindings(plan: native_scenario_execution.ScenarioPlan, binding: Mapping[str, Any], verified: Mapping[str, Any],
                  target: Mapping[str, Any], *, stop_after: str | None, value: Mapping[str, Any] | None,
                  packages: Mapping[str, Mapping[str, Any]] | None, clean_start: bool = False) -> tuple[str, str]:
    """SPEC, SETUP, CONTEXT and the closed job plan as Python assignments, and the job's data directory."""
    row = _row(plan.scenario_id)
    data = str(PurePosixPath(target["home"]) / _DATA_PARENT / plan.environment / plan.correlation_id)
    entries = {entry["path"]: {"sha256": entry["sha256"], "sizeBytes": entry["sizeBytes"]} for entry in verified["files"]}
    job_plan = {"schemaVersion": 1, "operationId": plan.correlation_id, "scenarioId": plan.scenario_id, "machine": plan.environment,
                "bundleHash": plan.bundle_hash, "user": binding["setup"]["user"], "dataDirectory": data,
                "row": row, "files": entries, "stopAfter": stop_after,
                "artifactDirectory": str(PurePosixPath(target["home"]) / _ARTIFACT_PARENT),
                "packages": {role: {"sha256": item["sha256"], "bytes": item["bytes"]} for role, item in (packages or {}).items()},
                "product": None if value is None else {"sourceSha": value["sourceSha"], "productVersion": value["productVersion"],
                                                       **({"baseVersion": value["baseVersion"]} if row.get("update") else {})},
                "prior": {**({} if value is None or value["priorInstall"] is None else {
                    "install": value["priorInstall"], **({"targetInstall": value["targetInstall"]} if row.get("update") else {})}),
                          **({"preboot": value["priorPreboot"]} if value is not None and "priorPreboot" in value else {})}}
    if row.get("update") or row.get("tun"):
        job_plan["administrator"] = binding["setup"]["administrator"]  # The account a grant approves with; its SID is read in the guest.
        if row.get("approver") == "second-administrator":
            # Another Administrators account approves this grant: the job reads its SID too and grants with it.
            job_plan["approvingAdministrator"] = binding["setup"]["secondAdministrator"]
    if clean_start and row["priorInstall"] and (row.get("reboot") or {}).get("phase") != "post":
        # The caller ran no reset before this row: the job proves the start itself (host_job Job._since_install).
        job_plan["cleanStart"] = True
    bindings = {"SPEC": binding["spec"], "SETUP": binding["setup"], "CONTEXT": binding["context"], "PLAN": _plain(job_plan)}
    return "".join(key + "=" + repr(item) + "\n" for key, item in bindings.items()), data


def _plain(value: Any) -> Any:
    return json.loads(json.dumps(value))


def _py(program: str, *arguments: str) -> tuple[str, ...]:
    return ("python3", "-I", "-B", "-c", "exec(" + repr(program) + ")", *arguments)


# Fixed read-only programs for the host. They take token arguments and no source.
_TARGET = r'''import json,os,pwd,subprocess,sys
e=pwd.getpwuid(os.geteuid())
if sys.platform.startswith('linux'):
 b=open('/proc/sys/kernel/random/boot_id').read(128).strip()
else:b=subprocess.run(['/usr/sbin/sysctl','-n','kern.bootsessionuuid'],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=3,check=True).stdout.decode('ascii').strip().lower()
print(json.dumps({'kind':'ssh','uid':os.geteuid(),'principal':e.pw_name,'home':e.pw_dir,'bootId':b},sort_keys=True))'''

_COLLECT = r'''import base64,json,os,stat,sys
job=sys.argv[1]
def read(name,limit):
 fd=os.open(os.path.join(job,name),os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
 try:
  info=os.fstat(fd)
  if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)!=0o600 or info.st_size>limit: raise ValueError()
  raw=os.read(fd,limit+1)
  if len(raw)!=info.st_size: raise ValueError()
  return raw
 finally: os.close(fd)
def timing():
 try:
  value=json.loads(read("timing.json",16384))
  return value if type(value) is dict else None
 except Exception: return None
try:
 print(json.dumps({"state":"collected","receipt":base64.b64encode(read("scenario-receipt.json",8192)).decode(),"jobExit":json.loads(read("job-exit.json",1024)),"timing":timing()},separators=(",",":")))
except Exception: print(json.dumps({"state":"unknown"},separators=(",",":")))'''

# Stage one admitted package into the host's artifact cache: digest and size are the only arguments,
# the bytes arrive on stdin, land in a private temporary file, are hashed, then linked create-only.
# It runs under the SSH login's umask, not the durable owner's: makedirs gives its mode only to the
# leaf, so the umask is what keeps a first-created cache parent private.
_STAGE = r'''import hashlib,json,os,stat,sys
digest,size,mode=sys.argv[1],int(sys.argv[2]),sys.argv[3]
if len(digest)!=64 or any(c not in "0123456789abcdef" for c in digest) or not 0<size<=1073741824 or mode not in ("check","write"):raise SystemExit(2)
os.umask(0o077)
parent=os.path.join(os.path.expanduser("~"),".cache","vpn-control-windows-scenarios");directory=os.path.join(parent,"artifacts")
os.makedirs(directory,mode=0o700,exist_ok=True)
for path in (parent,directory):
 info=os.lstat(path)
 if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)&0o077:raise SystemExit(3)
target=os.path.join(directory,digest)
def present():
 try:fd=os.open(target,os.O_RDONLY|os.O_NOFOLLOW)
 except FileNotFoundError:return None
 try:
  info=os.fstat(fd)
  if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)!=0o600 or info.st_size!=size:return False
  h=hashlib.sha256()
  while True:
   b=os.read(fd,1048576)
   if not b:break
   h.update(b)
  return h.hexdigest()==digest
 finally:os.close(fd)
state=present()
if state is not None or mode=="check":
 print(json.dumps({"state":"present" if state else ("absent" if state is None else "differs")}));raise SystemExit(0)
temporary=os.path.join(directory,"."+digest+"."+str(os.getpid())+".partial")
fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);h=hashlib.sha256();total=0
try:
 while total<size:
  b=sys.stdin.buffer.read(min(1048576,size-total))
  if not b:break
  v=memoryview(b)
  while v:v=v[os.write(fd,v):]
  h.update(b);total+=len(b)
 os.fsync(fd)
finally:os.close(fd)
if total!=size or h.hexdigest()!=digest or sys.stdin.buffer.read(1):
 os.unlink(temporary);print(json.dumps({"state":"differs"}));raise SystemExit(0)
try:os.link(temporary,target)
except FileExistsError:pass
os.unlink(temporary);d=os.open(directory,os.O_RDONLY);os.fsync(d);os.close(d)
print(json.dumps({"state":"staged" if present() else "differs"}))'''

# The decision's own input terminal, read from the VM root it was written under. Two token arguments, no source.
# Without one, a decision whose every attempt ended refused before any input reads as that refusal (windows_uac_decision
# _UacOwner.fail): no input journal, each attempt's terminal input-refused with nothing attempted, and none refused for a
# prompt another decision burned or whose input stays unknown. An attempt with no terminal yet, or anything else, is
# unavailable, exactly as before.
_READ_DECISION = r'''import json,os,re,stat,sys
root,decision=sys.argv[1:]
def load(path):
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 try:
  info=os.fstat(fd)
  if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)!=0o600 or not 0<info.st_size<=65536: raise ValueError()
  raw=os.read(fd,65537)
 finally: os.close(fd)
 return json.loads(raw)
def refused(directory):
 info=os.lstat(directory)
 if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)!=0o700: raise ValueError()
 if os.path.lexists(os.path.join(directory,'input.intent.json')): raise ValueError()
 names=os.listdir(directory)
 if len(names)>256: raise ValueError()
 numbers=sorted(found[1] for found in (re.fullmatch(r'attempt-([0-9]{4})\.intent\.json',name) for name in names) if found)
 if not numbers: raise ValueError()
 for number in numbers:
  value=load(os.path.join(directory,'attempt-'+number+'.terminal.json'))
  if type(value) is not dict: raise ValueError()
  reason=value.get('reason')
  if (value.get('state')!='input-refused' or value.get('inputAttempted') is not False or value.get('operationId')!=decision
      or value.get('attempt')!=int(number) or type(reason) is not str or re.fullmatch('instance_[a-z_]{1,64}',reason) is None
      or reason in ('instance_uac_prompt_burned','instance_uac_original_input_unknown')): raise ValueError()
 return {"state":"refused","attempts":len(numbers),"reason":reason}
try:
 if re.fullmatch('[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',decision) is None:raise ValueError()
 directory=os.path.join(root,'windows-uac',decision)
 try: value=load(os.path.join(directory,'input.terminal.json'))
 except FileNotFoundError: print(json.dumps(refused(directory),separators=(",",":")))
 else: print(json.dumps({"state":"read","value":value},separators=(",",":")))
except Exception: print(json.dumps({"state":"unavailable"},separators=(",",":")))'''

_PULL = r'''import base64,json,os,stat,sys
job,name,offset,length=sys.argv[1:]
fd=os.open(os.path.join(job,name),os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
try:
 info=os.fstat(fd)
 if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)!=0o600: raise ValueError()
 print(json.dumps({"size":info.st_size,"data":base64.b64encode(os.pread(fd,int(length),int(offset))).decode()},separators=(",",":")))
finally: os.close(fd)'''

_READ_JOB_FILE = r'''import json,os,stat,sys
try:
 fd=os.open(os.path.join(sys.argv[1],sys.argv[2]),os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
 try:
  info=os.fstat(fd)
  if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_size>8192: raise ValueError()
  raw=os.read(fd,8193)
 finally: os.close(fd)
 print(json.dumps({"state":"read","value":json.loads(raw)},separators=(",",":")))
except Exception: print(json.dumps({"state":"unavailable"},separators=(",",":")))'''

# One host read for a client waiting on a row's prompt: the job's status copy, read every quarter second until it names
# the event with no decision terminal, the job's receipt exists or the bound ends, and the context the action reads.
# Host files only, as _READ_JOB_FILE reads them: no lock, QMP, QGA or guest, so the job never waits on it.
_WAIT_UAC = r'''import json,os,stat,sys,time
data,event,seconds=sys.argv[1],sys.argv[2],int(sys.argv[3])
def read(name):
 try:
  fd=os.open(os.path.join(data,name),os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
  try:
   info=os.fstat(fd)
   if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_size>8192: return None
   raw=os.read(fd,8193)
  finally: os.close(fd)
  return json.loads(raw)
 except Exception: return None
limit=time.monotonic()+seconds
while True:
 status=read("status.json")
 pending=type(status) is dict and type(status.get("uacEvents")) is list and event in status["uacEvents"] and status.get("uacDecision") is None
 ended=os.path.lexists(os.path.join(data,"scenario-receipt.json"))
 if pending or ended or time.monotonic()>=limit: break
 time.sleep(.25)
print(json.dumps({"state":"read","status":status,"context":read("uac-context.json"),"ended":ended,"observedAt":round(time.time(),3)},separators=(",",":")))'''
_UAC_WAIT_SECONDS = 60
_UAC_CONTEXT_FIELDS = frozenset({"operationRoot", "ordinarySid", "ordinarySessionId", "bootFileTimeUtc"})

# One host read for a client waiting on a job's end: the durable owner's own job directory, polled every half second
# until its terminal record exists, the owner it recorded is gone, or the bound ends. Host files only, as _WAIT_UAC reads
# them: no lock, QMP, QGA or guest, so the job never waits on it. "ended" decides nothing: it tells the client to ask
# status now, and status reads the original as it always did. A wrong "not ended" costs one bound, never a replay.
_WAIT_JOB = r'''import json,os,stat,sys,time
job,seconds=sys.argv[1],int(sys.argv[2])
def read(name):
 try:
  fd=os.open(os.path.join(job,name),os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
  try:
   info=os.fstat(fd)
   if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_size>16384: return None
   raw=os.read(fd,16385)
  finally: os.close(fd)
  value=json.loads(raw)
  return value if type(value) is dict else None
 except Exception: return None
def gone(owner):
 if type(owner) is not dict or type(owner.get("pid")) is not int or owner["pid"]<=0 or type(owner.get("birth")) is not str: return False
 if owner["birth"].startswith("linux:"):
  try:
   tail=open("/proc/%d/stat"%owner["pid"]).read().rsplit(")",1)[1].split()
   return tail[0]=="Z" or "linux:"+str(int(tail[19]))!=owner["birth"]
  except FileNotFoundError: return True
  except (OSError,IndexError,ValueError): return False
 try: os.kill(owner["pid"],0)
 except ProcessLookupError: return True
 except OSError: return False
 return False
limit=time.monotonic()+seconds
why=None
while True:
 if os.path.lexists(os.path.join(job,"terminal.json")):
  why="terminal";break
 record=read("owner.json")
 if record is not None and gone(record.get("owner")):
  why="owner-gone";break
 if time.monotonic()>=limit: break
 time.sleep(.5)
print(json.dumps({"state":"read","ended":why is not None,"why":why,"observedAt":round(time.time(),3)},separators=(",",":")))'''
_JOB_WAIT_SECONDS = 110

# The target's identity, as _TARGET prints it, and the state of each named copy in the host's artifact cache, with the
# check _STAGE makes, in one read: a submit needs no separate check per copy. Arguments are <sha256>:<bytes> tokens. It
# creates nothing: an absent cache is every copy absent, and a cache folder others can open refuses as _STAGE refuses.
_TARGET_STAGED = r'''import hashlib,json,os,pwd,stat,subprocess,sys
e=pwd.getpwuid(os.geteuid())
if sys.platform.startswith('linux'):
 b=open('/proc/sys/kernel/random/boot_id').read(128).strip()
else:b=subprocess.run(['/usr/sbin/sysctl','-n','kern.bootsessionuuid'],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=3,check=True).stdout.decode('ascii').strip().lower()
copies=[]
for word in sys.argv[1:]:
 digest,_,size=word.partition(":")
 if len(digest)!=64 or any(c not in "0123456789abcdef" for c in digest) or not size.isdigit() or not 0<int(size)<=1073741824:raise SystemExit(2)
 copies.append((digest,int(size)))
parent=os.path.join(os.path.expanduser("~"),".cache","vpn-control-windows-scenarios");directory=os.path.join(parent,"artifacts")
for path in (parent,directory):
 try:info=os.lstat(path)
 except FileNotFoundError:continue
 if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)&0o077:raise SystemExit(3)
def state(digest,size):
 try:fd=os.open(os.path.join(directory,digest),os.O_RDONLY|os.O_NOFOLLOW)
 except FileNotFoundError:return "absent"
 try:
  info=os.fstat(fd)
  if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)!=0o600 or info.st_size!=size:return "differs"
  h=hashlib.sha256()
  while True:
   block=os.read(fd,1048576)
   if not block:break
   h.update(block)
  return "present" if h.hexdigest()==digest else "differs"
 finally:os.close(fd)
print(json.dumps({'kind':'ssh','uid':os.geteuid(),'principal':e.pw_name,'home':e.pw_dir,'bootId':b,'staged':{d:state(d,s) for d,s in copies}},sort_keys=True))'''
_TARGET_FIELDS = frozenset({"kind", "uid", "principal", "home", "bootId"})

# The submitted program of a row: its own bindings, deflated, and the digest and size of the job body it runs. The body
# (this checkout's host job, the canonical definitions and the frozen bundle) is the same bytes for every row of one
# bundle, so it waits in the host's artifact cache, staged as a package is, and only this program travels per row: small
# enough for one inline SSH child. The body is read without following links, owned by the account, private, of its
# size and digest, before a byte of it runs; otherwise the job refuses before any guest effect, as a host setup does.
_LOADER = r'''import base64,hashlib,json,os,stat,zlib
exec(zlib.decompress(base64.b64decode(BINDINGS)).decode("utf-8"))
def _job_body(digest,size):
 fd=os.open(os.path.join(PLAN["artifactDirectory"],digest),os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
 try:
  info=os.fstat(fd)
  if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)&0o077 or info.st_size!=size:raise ValueError("job_body_unsafe")
  parts=[];total=0
  while total<=size:
   part=os.read(fd,1048576)
   if not part:break
   parts.append(part);total+=len(part)
 finally:os.close(fd)
 raw=b"".join(parts)
 if len(raw)!=size or hashlib.sha256(raw).hexdigest()!=digest:raise ValueError("job_body_changed")
 return raw
try:_body=compile(_job_body(*BODY),"windows scenario job","exec")
except Exception as error:
 print(json.dumps({"failure":"host_setup:"+(str(error) if str(error) in ("job_body_unsafe","job_body_changed") else "job_body_unavailable"),"operationId":PLAN["operationId"],"scenarioExit":2,"schemaVersion":1},separators=(",",":"),sort_keys=True))
 raise SystemExit(2)
exec(_body)
del _body
raise SystemExit(_host_main())
'''
_BINDING_NAMES = ("SPEC", "SETUP", "CONTEXT", "PLAN")
_TIMING_NAME = "timing.jsonl"
_HOST_TIMING_NAME = "host-timing.json"


def _private_directory(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = os.lstat(path)
    _need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and not stat.S_IMODE(info.st_mode) & 0o077,
          "windows_scenario_private_state_unsafe")
    return path


def _create_private(path: Path, raw: bytes) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def _read_private(path: Path) -> Any:
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        _need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and not stat.S_IMODE(info.st_mode) & 0o077,
              "windows_scenario_private_state_unsafe")
        return json.loads(stream.read())


def _refused_before_input(reply: Any) -> bool:
    """_READ_DECISION's refusal: every attempt ended input-refused with nothing attempted, and none for another's input."""
    return (isinstance(reply, Mapping) and set(reply) == {"state", "attempts", "reason"} and reply["state"] == "refused"
            and type(reply["attempts"]) is int and reply["attempts"] >= 1 and isinstance(reply["reason"], str)
            and _REFUSED_REASON.fullmatch(reply["reason"]) is not None and reply["reason"] not in _REFUSED_ELSEWHERE)


def _update_grant(row: Mapping[str, Any]) -> bool:
    """An update row approved by the reviewed decision: its collector has an authorization stage."""
    return ((row.get("uac") or {}).get("decision") == "approve" and isinstance(row.get("update"), Mapping)
            and "authorization" in row["update"].get("collectorStages", ()))


def _approval_unanswered(row: Mapping[str, Any], summary: Mapping[str, Any], receipt: Mapping[str, Any]) -> bool:
    """A grant whose prompt expired unanswered because the reviewed decision refused before any input: a TUN grant's
    CANCELLED, or an update grant's failure. Collect joined that refusal (_decision_joined). Nothing approved the broker
    or the installer, so the run says nothing of the product."""
    uac = row.get("uac") or {}
    windows = summary.get("windows") if isinstance(summary.get("windows"), Mapping) else {}
    tun = receipt.get("tun") if isinstance(receipt.get("tun"), Mapping) else {}
    joined = windows.get("uacDecision")
    return (uac.get("decision") == "approve" and (row.get("approveJoin") is True and tun.get("knownEnd") == "cancelled" or _update_grant(row))
            and isinstance(joined, str) and _UNANSWERED.fullmatch(joined) is not None)


def _start_ticks(birth: Any) -> int | None:
    match = _BIRTH.fullmatch(birth) if isinstance(birth, str) else None
    if match is None:
        return None
    return int(match[1]) if match[1] else int(match[2]) * 1_000_000 + int(match[3]) + 1


def _uac_token(uac: Mapping[str, Any], status: Any) -> str | None:
    """The run template reports the row's prompt event from every event, not a recent window, and the host job
    adds the decision's input terminal once it exists: until then the prompt is pending."""
    pending = status.get("uacEvents") if isinstance(status, Mapping) else None
    decided = isinstance(status, Mapping) and status.get("uacDecision") is not None
    return ("uac-pending:" + uac["prompt"] + ":" + uac["decision"]
            if isinstance(pending, list) and uac["event"] in pending and not decided else None)


def _exit_marker(stdout: bytes, operation: str) -> dict[str, Any] | None:
    """Job exit 1 is also what an uncaught Python error exits with; only the job's own line counts."""
    lines = stdout.decode("utf-8", "replace").strip().splitlines()
    try:
        value = json.loads(lines[-1]) if lines else None
    except ValueError:
        return None
    if (isinstance(value, dict) and value.get("operationId") == operation and type(value.get("scenarioExit")) is int
            and (value.get("failure") is None or isinstance(value.get("failure"), str))):
        return value
    return None


class NativeScenarioWindowsDriver:
    """Private adapter. ``stop_after`` is constructor wiring for the direct script, never request data.

    ``route`` is wiring too: ``mcp`` only from native_scenario_ssh, the delegate mcp_server builds, and
    ``direct`` for a script that builds this driver itself. Submit records it before any connection.
    ``clean_start`` is wiring of a caller that ran no reset before a product row: the job then proves its start
    (host_job Job._since_install and its census) instead. The MCP route never sets it.
    """

    def __init__(self, repository_root: Path | str, bundle_resolver: Callable[[native_scenario_execution.ScenarioPlan], Path | str],
                 timeout_seconds: int = 30, ssh_binary: str = "ssh", configuration_root: Path | str | None = None,
                 *, stop_after: str | None = None, route: str = "direct", clean_start: bool = False):
        _need(stop_after is None or stop_after in host_job.STOP_AFTER, "windows_scenario_stop_after_invalid")
        _need(route in ROUTES, "windows_scenario_route_invalid")
        _need(type(clean_start) is bool, "windows_scenario_clean_start_invalid")
        self.root = Path(repository_root).resolve()
        self.configuration_root = Path(configuration_root).resolve() if configuration_root is not None else self.root
        self.bundle_resolver = bundle_resolver
        self.timeout_seconds = timeout_seconds
        self.ssh_binary = ssh_binary
        self.stop_after = stop_after
        self.route = route
        self.clean_start = clean_start
        self._row: dict[str, Any] | None = None

    def _local(self, plan: native_scenario_execution.ScenarioPlan) -> Path:
        return self.configuration_root.joinpath(*_LOCAL_STATE, plan.correlation_id)

    def _timing(self, plan: native_scenario_execution.ScenarioPlan | None, value: Mapping[str, Any]) -> None:
        """One line of how long a call took, appended beside the job's program record. It decides nothing, and a line
        that cannot be written is simply missing."""
        if plan is None:
            return
        try:
            directory = self._local(plan)
            if not directory.is_dir():
                return
            line = (json.dumps({"schemaVersion": 1, **value}, sort_keys=True, separators=(",", ":")) + "\n").encode()
            descriptor = os.open(directory / _TIMING_NAME, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                os.write(descriptor, line)
            finally:
                os.close(descriptor)
        except (OSError, TypeError, ValueError):
            pass

    @contextmanager
    def row_admission(self, plan: native_scenario_execution.ScenarioPlan, seconds: int | None = None):
        """One transport admission for every call of one row: submit, waits, status and collect.

        Each call made inside it skips its own readiness admission; every SSH child still revalidates the admitted
        transport at its dispatch (connection, boot and account), as each call's own admission did. A call whose
        transport failed leaves the admission stale, and the next call admits afresh before it sends anything. The
        public dispatch boundary admits its own calls: inside one, this changes nothing.
        """
        row = _row(plan.scenario_id)
        _need(self._row is None, "windows_scenario_row_admission_nested")
        seconds = row["deadlineSeconds"] + 3600 if seconds is None else seconds
        _need(type(seconds) is int and 0 < seconds <= 7 * 86400, "windows_scenario_row_admission_invalid")
        state = {"plan": plan, "deadline": time.monotonic() + seconds, "stack": None, "stale": True, "admissions": 0}
        self._row = state
        try:
            yield state
        finally:
            self._row = None
            if state["stack"] is not None:
                state["stack"].close()

    def _row_ready(self, state: dict[str, Any]) -> None:
        if not state["stale"]:
            return
        if state["stack"] is not None:
            stack, state["stack"] = state["stack"], None
            stack.close()
        plan, began = state["plan"], time.monotonic()
        stack = ExitStack()
        try:
            stack.enter_context(ssh_transport.admitted_transport(self.configuration_root, plan.host, plan.correlation_id,
                                                                 deadline=state["deadline"]))
        except BaseException:
            stack.close()
            raise
        finally:
            self._timing(plan, {"phase": "admission", "scope": "row", "startedAt": round(time.time() - (time.monotonic() - began), 3),
                                "seconds": round(time.monotonic() - began, 3)})
        state.update(stack=stack, stale=False, admissions=state["admissions"] + 1)

    @contextmanager
    def _admitted(self, config: Any, plan: native_scenario_execution.ScenarioPlan, seconds: int):
        """Send pattern of readiness_windows: an explicit transport admission around the SSH child."""
        state = self._row
        if state is not None and state["plan"] == plan:
            self._row_ready(state)
            try:
                yield
            except BaseException:
                state["stale"] = True  # A refused or failed call: the next one admits afresh.
                raise
            return
        if ssh_transport._dispatch_binding(config, plan.host) is not None:
            yield  # The public dispatch boundary already admitted this host.
            return
        began = time.monotonic()
        with ssh_transport.admitted_transport(self.configuration_root, plan.host, plan.correlation_id, deadline=began + seconds):
            self._timing(plan, {"phase": "admission", "scope": "call", "startedAt": round(time.time() - (time.monotonic() - began), 3),
                                "seconds": round(time.monotonic() - began, 3)})
            yield

    def _send(self, config: Any, host: str, command: tuple[str, ...], *, seconds: int, keep: Path | None = None,
              stdin_path: Path | None = None, plan: native_scenario_execution.ScenarioPlan | None = None,
              label: str | None = None) -> dict[str, Any] | None:
        began, wall = time.monotonic(), time.time()
        done = None
        try:
            argv = ssh_transport.build_ssh_argv(config, host, self.timeout_seconds, command=command, ssh_binary=self.ssh_binary)
            connection = ssh_transport.connection_host(config, host)

            def run(environment=None):
                if stdin_path is None:
                    return ssh_transport.run_ssh(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                                 timeout=seconds, env=environment, check=False)
                with stdin_path.open("rb") as source:
                    return ssh_transport.run_ssh(argv, stdin=source, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                                 timeout=seconds, env=environment, check=False)
            try:
                if connection.password is not None:
                    with tempfile.TemporaryDirectory(prefix="vpn-control-askpass-") as directory:
                        _, environment = ssh_transport._askpass_environment(connection.password, Path(directory))
                        done = run(environment)
                else:
                    done = run()
            except (OSError, subprocess.TimeoutExpired):
                return None
        finally:
            if done is None or done.returncode != 0:
                if self._row is not None:
                    self._row["stale"] = True  # No reply: the next call admits afresh, as it always did.
            self._timing(plan, {"phase": label or (keep.name if keep is not None else "call"), "startedAt": round(wall, 3),
                                "seconds": round(time.monotonic() - began, 3),
                                "returnCode": None if done is None else done.returncode,
                                "argvBytes": sum(len(part.encode("utf-8")) + 1 for part in command),
                                "replyBytes": None if done is None else len(done.stdout)})
        if keep is not None:  # A first contact's only record of what the host said.
            _create_private(keep.with_name(keep.name + ".stdout.private"), done.stdout)
            _create_private(keep.with_name(keep.name + ".stderr.private"), done.stderr)
            _create_private(keep.with_name(keep.name + ".returncode"), str(done.returncode).encode())
        if done.returncode != 0 or len(done.stdout) > _MAX_REPLY:
            return None
        try:
            value = json.loads(done.stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        return value if isinstance(value, dict) else None

    @staticmethod
    def _bundle_location(plan: native_scenario_execution.ScenarioPlan) -> dict[str, Any]:
        return {"schemaVersion": 1, "correlationId": plan.correlation_id,
                "artifactId": plan.artifact_ids["bundleManifest"], "bundleHash": plan.bundle_hash,
                "locationId": plan.bundle_manifest_location_id}

    def _retained(self, plan: native_scenario_execution.ScenarioPlan) -> dict[str, Any] | None:
        directory = self._local(plan)
        try:
            selected = directory / "bundle-location.json"
            if plan.bundle_manifest_location_id is not None or os.path.lexists(selected):
                _need(plan.bundle_manifest_location_id is not None and _read_private(selected) == self._bundle_location(plan),
                      "windows_scenario_bundle_location_changed")
            return {"program": _read_private(directory / "program.json"), "packet": _read_private(directory / "admission.json")}
        except FileNotFoundError:
            return None

    def _identity(self, plan: native_scenario_execution.ScenarioPlan, program: Mapping[str, Any], owner: Any) -> native_scenario_execution.JobIdentity:
        receipt = str(PurePosixPath(program["dataDirectory"]) / "scenario-receipt.json")
        ticks = _start_ticks(owner.get("birth")) if isinstance(owner, Mapping) else None
        pid = owner.get("pid") if isinstance(owner, Mapping) and ticks is not None else None
        return native_scenario_execution.JobIdentity("windows-" + plan.correlation_id, pid if type(pid) is int else None,
                                                     ticks if type(pid) is int else None, receipt)

    def _stage(self, config: Any, plan: native_scenario_execution.ScenarioPlan, package: Mapping[str, Any], directory: Path,
               role: str, state: Any) -> None:
        """A copy reaches the host's artifact cache before the job exists; a matching copy is kept, never resent.

        ``state`` is what the target read found for this digest: present, absent, or anything else, which refuses.
        """
        _need(state in ("present", "absent"), "windows_scenario_stage_unavailable")
        if state == "present":
            return
        # The first role keeps the names a single package always had.
        suffix = "" if role in ("package", "basePackage", "pythonInstaller", "targetPackage") else "-" + role
        staged = self._send(config, plan.host, _py(_STAGE, package["sha256"], str(package["bytes"]), "write"), seconds=_STAGE_SECONDS,
                            keep=directory / ("stage-write" + suffix), stdin_path=Path(package["localPath"]), plan=plan)
        # "present": another submit on this host staged the same digest between the read and this write (bf9266d7, two
        # operators sharing one host cache). _STAGE says so only after it hashed the cached copy, regular, the account's,
        # 0600, of this size and digest, so it is the copy this submit needs; "differs" and anything else still refuse.
        _need(staged is not None and staged.get("state") in ("staged", "present"), "windows_scenario_stage_unavailable")

    @staticmethod
    def _target_staged(reply: Any, copies: Mapping[str, Mapping[str, Any]]) -> tuple[dict[str, Any], dict[str, Any]]:
        """The target read's identity, exactly _TARGET's fields, and one cache state for each copy it was asked about."""
        _need(isinstance(reply, dict) and set(reply) == _TARGET_FIELDS | {"staged"} and isinstance(reply["staged"], dict)
              and set(reply["staged"]) == {copy["sha256"] for copy in copies.values()}, "windows_scenario_target_unavailable")
        return {key: reply[key] for key in sorted(_TARGET_FIELDS)}, reply["staged"]

    def submit(self, plan: native_scenario_execution.ScenarioPlan) -> native_scenario_execution.JobIdentity:
        row, _, value, packages = _admit(self.root, plan.as_dict(), self.bundle_resolver)
        bundle, verified = verified_bundle(self.root, plan, self.bundle_resolver)
        binding = _binding(self.root, plan)
        directory = self._local(plan)
        _private_directory(directory.parent)
        try:
            os.mkdir(directory, 0o700)  # Create-only: a second submit of this correlation stops here.
        except FileExistsError:
            raise NativeScenarioWindowsError("windows_scenario_job_already_exists") from None
        if plan.bundle_manifest_location_id is not None:
            try:
                _create_private(directory / "bundle-location.json",
                                json.dumps(self._bundle_location(plan), sort_keys=True).encode())
            except (OSError, ValueError) as error:
                # This create-only local binding precedes every effect-bearing send.
                raise native_scenario_execution.SubmitNotSent("windows_scenario_bundle_location_unavailable") from error
        # Which public route started this job; the matrix needs a direct and an MCP twin of every row.
        _create_private(directory / ROUTE_NAME, json.dumps({"schemaVersion": 1, "correlationId": plan.correlation_id,
                                                            "route": self.route}, sort_keys=True).encode())
        if plan.scenario_id == 'windows-scoped-tun.find-best-active-tun':
            from . import windows_active_tun_case
            try:
                windows_active_tun_case.create_phase_bindings(self.root, plan.as_dict())
            except (OSError, ValueError) as error:
                raise native_scenario_execution.SubmitNotSent('windows_scenario_uac_phase_binding_unavailable') from error
        config = ssh_transport.load_config(self.configuration_root)
        # The job body every row of this bundle runs, kept here as the exact bytes the host's cached copy must be.
        body = render_job_body(bundle, verified)
        _create_private(directory / "job-body.py", body)
        copies = {"jobBody": {"sha256": hashlib.sha256(body).hexdigest(), "bytes": len(body), "localPath": str(directory / "job-body.py")},
                  **{role: packages[role] for role in staged_roles(row)}}
        # The admission deadline clips every call under it, so it is the sum of their own budgets:
        # a slow but in-budget staging never shortens the prepare or submit into an unknown outcome.
        seconds = _OBSERVE_SECONDS + 2 * _SUBMIT_SECONDS + _STAGE_SECONDS * len(copies)
        # Only the durable submit command below can start the job: the target read, staging into the artifact cache and
        # the carrier's preparation create no job and touch no guest. A failure before that command is sent is therefore
        # proven unsent (SubmitNotSent); one at or after it stays ambiguous, read back only by correlation.
        sent = False
        try:
            with self._admitted(config, plan, seconds):
                # One read: who the target is, and which copies its cache already holds byte for byte.
                found = self._send(config, plan.host, _py(_TARGET_STAGED, *sorted({copy["sha256"] + ":" + str(copy["bytes"]) for copy in copies.values()})),
                                   seconds=_OBSERVE_SECONDS, keep=directory / "target", plan=plan)
                _need(found is not None, "windows_scenario_target_unavailable")
                target, staged = self._target_staged(found, copies)
                for role, copy in copies.items():
                    self._stage(config, plan, copy, directory, role, staged[copy["sha256"]])
                source, data = render_loader(plan, binding, verified, target, body, stop_after=self.stop_after,
                                             value=value, packages=packages, clean_start=self.clean_start)
                program = {"language": "python3", "source": source, "args": [], "cwd": target["home"], "targetContext": target}
                _create_private(directory / "program.json", json.dumps({"program": program, "dataDirectory": data}, sort_keys=True).encode())
                packet = self._send(config, plan.host, carrier.prepare_command(plan.correlation_id, program, durable_remote_job.owner_source()),
                                    seconds=_SUBMIT_SECONDS, keep=directory / "prepare", plan=plan)
                _need(packet is not None, "windows_scenario_preparation_unavailable")
                submit = carrier.durable_command(plan.correlation_id, program, packet, mode="submit", wait_seconds=2)
                carrier.durable_command(plan.correlation_id, program, packet, mode="observe")  # Validate with an inert render.
                _create_private(directory / "admission.json", json.dumps(packet, sort_keys=True).encode())
                sent = True  # From here on the job may exist.
                reply = self._send(config, plan.host, submit, seconds=_SUBMIT_SECONDS, keep=directory / "submit", plan=plan)
        except Exception as error:
            if sent:
                raise
            reason = str(error) if isinstance(error, NativeScenarioWindowsError) else "unexpected:" + type(error).__name__
            raise native_scenario_execution.SubmitNotSent(reason) from error
        _need(reply is not None, "windows_scenario_submit_unavailable")
        status = reply.get("status")
        _need(isinstance(status, Mapping) and status.get("operationId") == plan.correlation_id, "windows_scenario_submit_unavailable")
        return self._identity(plan, {"dataDirectory": data}, status.get("owner"))

    def _status(self, plan: native_scenario_execution.ScenarioPlan) -> tuple[dict[str, Any], dict[str, Any]] | None:
        retained = self._retained(plan)
        if retained is None:
            return None
        program = retained["program"]["program"]
        try:
            config = ssh_transport.load_config(self.configuration_root)
            with self._admitted(config, plan, _READ_ADMISSION_SECONDS + _OBSERVE_SECONDS):
                reply = self._send(config, plan.host, carrier.durable_command(plan.correlation_id, program, retained["packet"], mode="observe", wait_seconds=0),
                                   seconds=_OBSERVE_SECONDS, plan=plan, label="observe")
        except (OSError, ValueError, ssh_transport.SshConfigError):
            return None
        if (reply is None or reply.get("schemaVersion") != 1 or reply.get("operationId") != plan.correlation_id
                or not isinstance(reply.get("status"), Mapping) or reply["status"].get("operationId") != plan.correlation_id):
            return None
        return reply, retained["program"]

    def discover(self, plan: native_scenario_execution.ScenarioPlan) -> native_scenario_execution.JobIdentity | None:
        found = self._status(plan)
        if found is None:
            return None
        reply, program = found
        identity = self._identity(plan, program, reply["status"].get("owner"))
        return identity if identity.pid is not None else None

    def observe(self, plan: native_scenario_execution.ScenarioPlan, identity: native_scenario_execution.JobIdentity) -> native_scenario_execution.DriverObservation:
        unknown = native_scenario_execution.ObservationStatus.UNKNOWN
        found = self._status(plan)
        if found is None:
            return native_scenario_execution.DriverObservation(unknown, "observer_unavailable")
        reply, program = found
        status = reply["status"]
        observed = self._identity(plan, program, status.get("owner"))
        observed = observed if observed.pid is not None else None
        paths = (observed.receipt_path,) if observed is not None else ()
        state = status.get("state")
        if state == "running":
            return native_scenario_execution.DriverObservation(native_scenario_execution.ObservationStatus.RUNNING,
                                                               self._uac_pending(plan, program) or "original_owner_running", observed, evidence_paths=paths)
        if state != "terminal":
            return native_scenario_execution.DriverObservation(unknown, str(status.get("reason", "remote_unknown")), observed, evidence_paths=paths)
        terminal = status.get("terminal")
        code = terminal.get("exitCode") if isinstance(terminal, Mapping) else None
        try:
            marker = _exit_marker(base64.b64decode(reply.get("stdout", ""), validate=True), plan.correlation_id)
        except (ValueError, TypeError):
            marker = None
        if (type(code) is not int or code not in host_job.KNOWN_EXITS or marker is None or marker["scenarioExit"] != code
                or observed is None):
            failure = host_job.token(marker.get("failure")) if marker and marker.get("failure") else "unverified"
            return native_scenario_execution.DriverObservation(unknown, "job_exit_unknown:" + failure, observed, evidence_paths=paths)
        receipt = {**plan.as_dict(), "jobId": observed.job_id, "pid": observed.pid, "startTicks": observed.start_ticks, "exitCode": code}
        # A job refused before it started leaves no receipt: its own line is the only cause there is.
        excerpt = host_job.token(marker["failure"]) if marker.get("failure") else None
        return native_scenario_execution.DriverObservation(native_scenario_execution.ObservationStatus.TERMINAL, "remote_receipt",
                                                           observed, receipt, paths, excerpt)

    def _read_job_file(self, plan: native_scenario_execution.ScenarioPlan, data: str, name: str) -> Any:
        config = ssh_transport.load_config(self.configuration_root)
        with self._admitted(config, plan, _READ_ADMISSION_SECONDS + _OBSERVE_SECONDS):
            reply = self._send(config, plan.host, _py(_READ_JOB_FILE, data, name), seconds=_OBSERVE_SECONDS, plan=plan,
                                label="read-" + name)
        return reply["value"] if isinstance(reply, Mapping) and reply.get("state") == "read" else None

    def _uac_pending(self, plan: native_scenario_execution.ScenarioPlan, program: Mapping[str, Any]) -> str | None:
        """uac-pending:<prompt>:<decision> once this row's owner published its prompt event; a fixed client polls for it.

        A row with no prompt reads nothing more. A miss proves nothing, so the job just stays running.
        """
        uac = _row(plan.scenario_id).get("uac")
        if uac is None:
            return None
        try:
            status = self._read_job_file(plan, program["dataDirectory"], "status.json")
        except (OSError, ValueError, ssh_transport.SshConfigError):
            return None
        return _uac_token(uac, status)

    def _retain_uac_context(self, plan: native_scenario_execution.ScenarioPlan, value: Any) -> None:
        """Keep the job's context as first read, create-only, beside the job's program record.

        The job writes it once, at its context stage, before any prompt; the action reads this copy instead of a host
        read and the driver's import at the prompt. It checks the copy as it checks a read, and the packet checks it
        against the live guest. A shape this cannot be is not kept.
        """
        if (not isinstance(value, dict) or set(value) != _UAC_CONTEXT_FIELDS or not all(type(value[key]) is str for key in
                                                                                       ("operationRoot", "ordinarySid", "bootFileTimeUtc"))
                or type(value["ordinarySessionId"]) is not int):
            return
        try:
            _create_private(_private_directory(self._local(plan)) / "uac-context.json", json.dumps(value, sort_keys=True).encode())
        except FileExistsError:
            pass

    def uac_context(self, plan: native_scenario_execution.ScenarioPlan) -> dict[str, Any]:
        """The operation root and SIDs this job's context stage retained. Holds no QMP or QGA socket and takes no lock."""
        retained = self._retained(plan)
        _need(retained is not None, "windows_scenario_job_unknown")
        value = self._read_job_file(plan, retained["program"]["dataDirectory"], "uac-context.json")
        _need(isinstance(value, dict), "windows_scenario_uac_context_unavailable")
        self._retain_uac_context(plan, value)
        return value

    def wait_uac_pending(self, plan: native_scenario_execution.ScenarioPlan, seconds: int) -> dict[str, Any] | None:
        """One host read that returns as soon as this row's prompt event is pending, for a fixed client to call at once.

        A client that sleeps and then asks status sees the event one status round trip late, up to a minute on a loaded
        coordinator, and the prompt's 90 s count runs from its birth (runs d476687a and a47da155). This read waits on the
        host next to the job's own status copy instead, and keeps the context so the action needs no read of its own.
        None means the read failed and proves nothing. ``ended`` means the job has its receipt: ask status.
        """
        uac = _row(plan.scenario_id).get("uac")
        _need(uac is not None, "windows_scenario_no_uac_prompt")
        _need(type(seconds) is int and 0 <= seconds <= _UAC_WAIT_SECONDS, "windows_scenario_uac_wait_invalid")
        retained = self._retained(plan)
        _need(retained is not None, "windows_scenario_job_unknown")
        try:
            config = ssh_transport.load_config(self.configuration_root)
            with self._admitted(config, plan, _READ_ADMISSION_SECONDS + seconds + _OBSERVE_SECONDS):
                reply = self._send(config, plan.host, _py(_WAIT_UAC, retained["program"]["dataDirectory"], uac["event"], str(seconds)),
                                   seconds=seconds + _OBSERVE_SECONDS, plan=plan, label="wait-uac")
        except (OSError, ValueError, ssh_transport.SshConfigError):
            return None
        if not isinstance(reply, Mapping) or reply.get("state") != "read" or type(reply.get("ended")) is not bool:
            return None
        self._retain_uac_context(plan, reply.get("context"))
        observed = reply.get("observedAt")
        result={"token": _uac_token(uac, reply.get("status")), "ended": reply["ended"],
                "observedAt": observed if type(observed) in (int, float) else None}
        if plan.scenario_id == "windows-scoped-tun.find-best-active-tun" and result["token"] is not None:
            from . import windows_active_tun_case
            status=reply.get("status");phase=status.get("uacPhase")
            _need(phase in windows_active_tun_case.PHASES and status.get("uacInputCorrelationId")
                  ==windows_active_tun_case.phase_correlation(plan.correlation_id,phase),
                  "windows_active_tun_phase_status_invalid")
            result.update(phase=phase,inputCorrelationId=status["uacInputCorrelationId"])
        return result

    def wait_job(self, plan: native_scenario_execution.ScenarioPlan, seconds: int) -> dict[str, Any] | None:
        """One host read that returns as soon as this job's durable owner has ended, for a client to ask status at once.

        A client that slept and asked status saw the end up to one status round late (39 to 61 s each, natively), and
        each round spent a contact. This read waits on the host beside the owner's own job directory instead: its
        terminal record, or the owner it recorded gone. It reads only; status still decides from the original job, and
        nothing is ever submitted again. None means the read failed and proves nothing: ask status instead.
        """
        _need(type(seconds) is int and 0 <= seconds <= _JOB_WAIT_SECONDS, "windows_scenario_job_wait_invalid")
        retained = self._retained(plan)
        _need(retained is not None, "windows_scenario_job_unknown")
        root = retained["packet"].get("remoteRoot") if isinstance(retained["packet"], Mapping) else None
        expected = "/tmp/vpn-control-program-" + str(retained["program"]["program"]["targetContext"]["uid"]) + "-" + plan.correlation_id
        _need(root in (expected, "/private" + expected), "windows_scenario_job_unknown")
        try:
            config = ssh_transport.load_config(self.configuration_root)
            with self._admitted(config, plan, _READ_ADMISSION_SECONDS + seconds + _OBSERVE_SECONDS):
                reply = self._send(config, plan.host, _py(_WAIT_JOB, root + "/" + plan.correlation_id, str(seconds)),
                                   seconds=seconds + _OBSERVE_SECONDS, plan=plan, label="wait-job")
        except (OSError, ValueError, ssh_transport.SshConfigError):
            return None
        if not isinstance(reply, Mapping) or reply.get("state") != "read" or type(reply.get("ended")) is not bool:
            return None
        why = reply.get("why") if reply.get("why") in ("terminal", "owner-gone") else None
        observed = reply.get("observedAt")
        if reply["ended"] is not (why is not None):
            return None
        return {"ended": reply["ended"], "why": why, "observedAt": observed if type(observed) in (int, float) else None}

    def _retain_host_timing(self, plan: native_scenario_execution.ScenarioPlan, value: Any) -> None:
        """The job's own stage and program times, kept create-only beside its program record. Never evidence."""
        if not isinstance(value, dict):
            return
        try:
            raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
            if len(raw) <= 16384:
                _create_private(_private_directory(self._local(plan)) / _HOST_TIMING_NAME, raw)
        except (OSError, TypeError, ValueError):
            pass

    def collect(self, plan: native_scenario_execution.ScenarioPlan, identity: native_scenario_execution.JobIdentity) -> Mapping[str, Any] | None:
        """Read a terminal job's receipt and evidence: reads only, each with its own budget inside its admission.

        A read refused before it ran only because the host-readiness check ran out of time (_PASSING_REFUSALS) raises
        CollectionPending: the executor keeps the collection pending and reads again. Any other failure is None.
        """
        retained = self._retained(plan)
        if retained is None or identity.pid is None:
            return None
        data = retained["program"]["dataDirectory"]
        try:
            config = ssh_transport.load_config(self.configuration_root)
            # The receipt, the decision read and the evidence pull each take their own admission: natively (b21c6b55, a
            # loaded host) the three shared one 60 s budget, and every pull was cut off at its end. Each read-only admission
            # also allows for its own readiness check before its first read (49358925, 6b6eca56: up to 47 s).
            with self._admitted(config, plan, _READ_ADMISSION_SECONDS + _OBSERVE_SECONDS):
                reply = self._send(config, plan.host, _py(_COLLECT, data), seconds=_OBSERVE_SECONDS, plan=plan, label="collect")
            if reply is None or reply.get("state") != "collected":
                return None
            self._retain_host_timing(plan, reply.get("timing"))
            raw = base64.b64decode(reply["receipt"], validate=True)
            summary = self._summary(plan, raw, reply.get("jobExit"))
            if summary is not None:
                # Custody precedes the semantic UAC join: an unanswered prompt may have a known native end and
                # complete original evidence, while its acceptance must still remain unknown.
                self._retain_collection_file(plan, "scenario-receipt.json", raw)
                self._pull_evidence(config, plan, data, json.loads(raw).get("evidence"))
                if plan.scenario_id == "windows-scoped-tun.find-best-active-tun":
                    self._pull_active_tun(config, plan, data, json.loads(raw))
                if not self._decision_joined(config, plan, summary, json.loads(raw)):
                    # A deny row or a TUN grant passes, and a grant fails by its CANCELLED, only with its decision's
                    # own terminal; retained raw evidence alone never supplies it.
                    return None
        except ssh_transport._readiness.ReadinessBlocked as refusal:
            if refusal.reason in _PASSING_REFUSALS:
                raise native_scenario_execution.CollectionPending(refusal.reason) from None
            return None
        except (OSError, ValueError, KeyError, TypeError, ssh_transport.SshConfigError):
            return None
        return summary

    def _decision_joined(self, config: Any, plan: native_scenario_execution.ScenarioPlan, summary: dict[str, Any],
                         receipt: Mapping[str, Any]) -> bool:
        """A passed deny row, or a passed TUN grant, joins its decision's input terminal: input-ack-only, its own answer,
        the prompt closed. So does a grant that failed only by the product's CANCELLED of its request.

        An expired prompt ends as the same public CANCELLED as Esc, so the receipt alone cannot tell a deny from no answer.
        A grant's receipt proves the approved broker ran as the approving administrator, but not who typed the
        credential: the join names the reviewed decision as the one approval. A grant's prompt that expired because the
        decision never typed ends in that same CANCELLED, a known end the driver exits 1 with: its failure is the
        product's only after a typed approval closed the prompt. A decision whose every attempt refused before any input
        is a known end too: the run is collected failed and names that refusal, which the matrix reads as
        approval-unanswered and never counts. Without either it stays unsettled, as a deny row's pass does, rather than
        stand as a failure of the product. Any other failure needs no join.
        """
        if plan.scenario_id == "windows-scoped-tun.find-best-active-tun":
            if summary["result"] not in {"passed","failed"}:
                return False
            from . import windows_active_tun_case
            phases=(windows_active_tun_case.PHASES if summary["result"]=="passed"
                    else self._active_tun_reached_phases(plan,receipt))
            refusals=[]
            if not phases:
                summary["windows"].update(uacDecision="not-requested",uacDecisionPhases=[])
                return True
            root = _binding(self.root, plan)["spec"]["root"]
            for phase in phases:
                correlation = windows_active_tun_case.phase_correlation(plan.correlation_id, phase)
                decision = str(uuid.uuid5(uuid.UUID(correlation), "windows-uac-decision"))
                with self._admitted(config, plan, _READ_ADMISSION_SECONDS + _OBSERVE_SECONDS):
                    reply = self._send(config, plan.host, _py(_READ_DECISION, root, decision),
                        seconds=_OBSERVE_SECONDS, plan=plan, label="read-decision-" + phase)
                value = reply.get("value") if isinstance(reply, Mapping) and reply.get("state") == "read" else None
                if summary["result"]=="failed" and _refused_before_input(reply):
                    self._retain_collection_file(plan,"uac-phase-"+phase+"-refused.json",
                        (json.dumps(reply,sort_keys=True,separators=(",", ":"))+"\n").encode())
                    refusals.append(reply["reason"])
                    continue
                if not (isinstance(value, Mapping) and set(value) == _DECISION_FIELDS
                        and value["state"] == "input-ack-only" and value["operationId"] == decision
                        and value["decision"] == "approve" and value["prompt"] == "vpn-broker"
                        and value["promptClosed"] is True and value["approvalSucceeded"] is False
                        and value["productOutcomeProved"] is False and value["replayAllowed"] is False
                        and type(value["attempt"]) is int):
                    return False
                self._retain_collection_file(plan, "uac-phase-" + phase + ".json",
                    (json.dumps(value,sort_keys=True,separators=(",", ":"))+"\n").encode())
            summary["windows"]["uacDecisionPhases"]=list(phases)
            summary["windows"]["uacDecision"] = ("approve-acknowledged-prompt-closed" if summary["result"]=="passed"
                else "approve-refused:"+refusals[0] if refusals else "approve-reached-phases-known" if phases else "not-requested")
            return True
        row = _row(plan.scenario_id)
        uac = row.get("uac") or {}
        grant = uac.get("decision") == "approve" and row.get("approveJoin") is True
        tun = receipt.get("tun") if isinstance(receipt.get("tun"), Mapping) else {}
        cancelled = grant and summary["result"] == "failed" and tun.get("knownEnd") == "cancelled"
        # An update grant that failed: its prompt may have expired unanswered too. It is collected as before unless the
        # decision's host folder proves a refusal before any input; only a read that failed is read again.
        update = _update_grant(row) and summary["result"] == "failed"
        if not (uac.get("decision") == "deny" or grant or update) or (summary["result"] != "passed" and not (cancelled or update)):
            return True
        decision = str(uuid.uuid5(uuid.UUID(plan.correlation_id), "windows-uac-decision"))
        root = _binding(self.root, plan)["spec"]["root"]
        with self._admitted(config, plan, _READ_ADMISSION_SECONDS + _OBSERVE_SECONDS):
            reply = self._send(config, plan.host, _py(_READ_DECISION, root, decision), seconds=_OBSERVE_SECONDS, plan=plan,
                               label="read-decision")
        if update and reply is None:
            return False
        if _refused_before_input(reply):
            self._retain_collection_file(plan, f"uac-input-refusal-{reply['attempts']:04d}.json",
                                         (json.dumps(dict(reply), sort_keys=True, separators=(",", ":")) + "\n").encode())
        value = reply.get("value") if isinstance(reply, Mapping) and reply.get("state") == "read" else None
        joined = (isinstance(value, Mapping) and set(value) == _DECISION_FIELDS and value["state"] == "input-ack-only"
                  and value["operationId"] == decision and value["decision"] == uac["decision"] and value["prompt"] == uac["prompt"]
                  and value["promptClosed"] is True and value["approvalSucceeded"] is False and value["productOutcomeProved"] is False
                  and value["replayAllowed"] is False and type(value["attempt"]) is int)
        if joined:
            summary["windows"]["uacDecision"] = uac["decision"] + "-acknowledged-prompt-closed"
            return True
        # Its CANCELLED after a decision that refused before any input (native c7b6562a) is a known end of the decision:
        # collected failed and naming that refusal, which the matrix never counts (approval-unanswered). A pass and a deny
        # row never join a refusal: nothing typed proves either.
        if (cancelled or update) and _refused_before_input(reply):
            summary["windows"]["uacDecision"] = "approve-refused:" + reply["reason"]
            return True
        return update

    def _active_tun_reached_phases(self,plan,receipt):
        """A closed failed run joins only input phases its retained journal reached."""
        task=receipt.get("task")
        if task is None or isinstance(task,Mapping) and task.get("state")=="refused-before-launch":
            return ()
        _need(isinstance(task,Mapping) and task.get("state")=="task-finished" and task.get("taskDeleted") is True,
              "windows_active_tun_failed_task_unsettled")
        record=receipt.get("evidence")
        _need(isinstance(record,Mapping) and isinstance(record.get("name"),str)
              and _EVIDENCE_NAME.fullmatch(record["name"]),"windows_active_tun_failed_evidence_absent")
        raw=self.configuration_root.joinpath(*_EVIDENCE_PARENT,plan.correlation_id,record["name"]).read_bytes()
        _need(hashlib.sha256(raw).hexdigest()==record["sha256"],"windows_active_tun_failed_evidence_changed")
        try:
            events=sorted(host_job.evidence_events(raw))
        except (ValueError,KeyError,TypeError,host_job.zipfile.BadZipFile):
            raise NativeScenarioWindowsError("windows_active_tun_failed_evidence_invalid") from None
        seed=[(index,event) for index,(_,event) in enumerate(events) if event.get("kind")=="scoped-tun-awaiting-current-input"
              and event.get("value",{}).get("variant")=="custom-grant"]
        final=[(index,event) for index,(_,event) in enumerate(events) if event.get("kind")=="active-tun-find-best-awaiting-input"]
        _need(len(seed)<=1 and len(final)<=1 and (not final or seed)
              and (not final or seed[0][0]<final[0][0])
              and all(event.get("operationId")==plan.correlation_id for _,event in [*seed,*final]),
              "windows_active_tun_failed_phase_journal_invalid")
        return tuple([*(('seed',) if seed else ()),*(('find-best',) if final else ())])

    def _pull_active_tun(self, config, plan, data, receipt):
        from . import windows_active_tun_network
        value=receipt.get("activeTun")
        if value is None and receipt.get("result")!="passed":
            return
        _need(type(value) is dict and value.get("hostListenersClosed") is True
            and value.get("ledgerFile")=="active-tun-host-ledger.json"
            and type(value.get("ledgerBytes")) is int and 0<value["ledgerBytes"]<=2*1024*1024,
            "windows_active_tun_native_witness_missing")
        chunks=[];offset=0
        with self._admitted(config,plan,_READ_ADMISSION_SECONDS+3*_OBSERVE_SECONDS):
            while offset<value["ledgerBytes"]:
                reply=self._send(config,plan.host,_py(_PULL,data,"active-tun-host-ledger.json",str(offset),str(_EVIDENCE_CHUNK)),
                    seconds=_OBSERVE_SECONDS,plan=plan,label="pull-active-tun-ledger")
                _need(type(reply) is dict and reply.get("size")==value["ledgerBytes"],"windows_active_tun_ledger_unavailable")
                raw=base64.b64decode(reply["data"],validate=True)
                _need(0<len(raw)<=_EVIDENCE_CHUNK,"windows_active_tun_ledger_unavailable")
                chunks.append(raw);offset+=len(raw)
        raw=b"".join(chunks)
        _need(len(raw)==value["ledgerBytes"] and hashlib.sha256(raw).hexdigest()==value["ledgerFileSha256"],
            "windows_active_tun_ledger_changed")
        self._retain_collection_file(plan,"active-tun-host-ledger.json",raw)
        ledger=json.loads(raw)
        _need(type(ledger) is list and ledger and ledger[-1].get("kind")=="closed",
              "windows_active_tun_ledger_not_closed")
        if receipt.get("result")!="passed":
            return
        _need(value.get("nativeWitnessValidated") is True,"windows_active_tun_native_witness_missing")
        directory=self.configuration_root.joinpath(*_EVIDENCE_PARENT,plan.correlation_id)
        evidence=(directory/receipt["evidence"]["name"]).read_bytes()
        try:
            events=host_job.evidence_events(evidence)
        except (ValueError,KeyError,TypeError,host_job.zipfile.BadZipFile):
            raise NativeScenarioWindowsError("windows_active_tun_evidence_invalid") from None
        checked=windows_active_tun_network.validate_evidence(plan.correlation_id,value["network"],ledger,events)
        _need(checked==value.get("proof"),"windows_active_tun_witness_changed")

    def _summary(self, plan: native_scenario_execution.ScenarioPlan, raw: bytes, job_exit: Any) -> dict[str, Any] | None:
        receipt = json.loads(raw)
        if (not isinstance(receipt, dict) or not isinstance(job_exit, Mapping) or job_exit.get("operationId") != plan.correlation_id
                or type(job_exit.get("exitCode")) is not int or receipt.get("exitCode") != job_exit["exitCode"]):
            return None
        task = receipt.get("task") if isinstance(receipt.get("task"), Mapping) else {}
        windows = receipt.get("windows") if isinstance(receipt.get("windows"), Mapping) else {}
        return {"state": "collected", "scenarioId": plan.scenario_id, "correlationId": plan.correlation_id,
                "result": receipt.get("result"), "exitCode": job_exit["exitCode"],
                "windows": {"evidenceClass": _row(plan.scenario_id)["evidenceClass"], "installedPackage": windows.get("installedPackage") is True,
                            "packageSha256": windows.get("packageSha256"), "taskDeleted": task.get("taskDeleted"),
                            "taskExitCode": task.get("ownerExitCode"), "taskEvents": task.get("events"),
                            "parked": task.get("parked"), "stoppedAfter": receipt.get("stoppedAfter"),
                            "failure": receipt.get("failure")},
                "actualReceiptRaw": raw.decode("utf-8"), "actualReceiptSha256": hashlib.sha256(raw).hexdigest()}

    def _retain_collection_file(self, plan: native_scenario_execution.ScenarioPlan, name: str, raw: bytes) -> None:
        """Create-only original custody, independent of acceptance; repeat reads must find exactly the same bytes."""
        path = _private_directory(self.configuration_root.joinpath(*_EVIDENCE_PARENT, plan.correlation_id)) / name
        try:
            _create_private(path, raw)
        except FileExistsError:
            descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
            with os.fdopen(descriptor, "rb") as stream:
                info = os.fstat(stream.fileno())
                _need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o600
                      and info.st_size == len(raw) and stream.read(len(raw) + 1) == raw, "windows_scenario_evidence_changed")

    def _pull_evidence(self, config: Any, plan: native_scenario_execution.ScenarioPlan, data: str, evidence: Any) -> None:
        """Raw evidence stays on the host until here; a collection is complete only with its bytes."""
        if evidence is None:
            return
        _need(isinstance(evidence, Mapping) and isinstance(evidence.get("name"), str) and _EVIDENCE_NAME.fullmatch(evidence["name"])
              and type(evidence.get("bytes")) is int and 0 <= evidence["bytes"] <= _MAX_EVIDENCE and isinstance(evidence.get("sha256"), str),
              "windows_scenario_evidence_invalid")
        directory = _private_directory(self.configuration_root.joinpath(*_EVIDENCE_PARENT, plan.correlation_id))
        target = directory / evidence["name"]
        if target.exists():
            _need(native_scenario_bundle._hash(target) == evidence["sha256"], "windows_scenario_evidence_changed")
            return
        digest = hashlib.sha256()
        parts = []
        offset = 0
        # One admission for the whole pull, with a call's budget for each chunk: every chunk is a new SSH connection.
        chunks = max(1, -(-evidence["bytes"] // _EVIDENCE_CHUNK))
        with self._admitted(config, plan, _READ_ADMISSION_SECONDS + _OBSERVE_SECONDS * chunks):
            while offset < evidence["bytes"]:
                reply = self._send(config, plan.host, _py(_PULL, data, evidence["name"], str(offset), str(_EVIDENCE_CHUNK)),
                                   seconds=_OBSERVE_SECONDS, plan=plan, label="pull")
                _need(reply is not None and reply.get("size") == evidence["bytes"], "windows_scenario_evidence_unavailable")
                part = base64.b64decode(reply["data"], validate=True)
                _need(0 < len(part) <= _EVIDENCE_CHUNK, "windows_scenario_evidence_unavailable")
                digest.update(part)
                parts.append(part)
                offset += len(part)
        _need(offset == evidence["bytes"] and digest.hexdigest() == evidence["sha256"], "windows_scenario_evidence_changed")
        _create_private(target, b"".join(parts))


# The matrix. One reviewed table, built from design.md adapter steps 4-8 with the row names the code accepts:
# each Windows-applicable requirement scenario and the rows whose passed direct and MCP runs together prove it.
# () is a scenario no built row proves yet, which stays missing; its comment names what design.md wants.
# windows-visual is proven by no row: its producer (MATRIX_PRODUCERS) maps its three scenarios to the exact-SHA capture,
# comparison and review evidence of visual_platform and visual_review. android-48m-heap is no Windows scenario.
_U, _P, _T = "windows-public-update.", "windows-proxy-lifecycle.", "windows-scoped-tun."
_SMK, _CFG, _STR, _QRY = ("windows-packaged-cli-smoke", "windows-disconnected-cli-config", "windows-streaming-client-interrupt",
                          "windows-query-owner-gui-reconnect")
_DOC, _RSP, _CLD = "windows-document-acceptance", "windows-document-responsive", "windows-document-cold."
_SSH, _RLY = "windows-disconnected-cli-config.ssh-import-routing", "windows-disconnected-cli-config.ssh-relay-transfer"
MATRIX_SCENARIOS: dict[str, dict[str, tuple[str, ...]]] = {
    "windows-native-cli": {
        "msi-installer": (_U + "success-off", _U + "native-install-failed"),
        "public-update": (_U + "public-ready", _U + "download-cancelled", _U + "checksum-rejected", _U + "wait-client-loss",
                          _U + "success-off"),
        "packaged-public-cli": (_SMK, _CFG),
        "stdout-stderr-exit": (_CFG, _STR),
        "unicode-space-path": (_SMK, _CFG),
        "config-parity": (_CFG, _P + "generated", _P + "custom", _P + "large"),
        # RSP brings the owner-held refresh's status, cancel and wait; UPD(install-cancelled) an install cancelled while its
        # prompt is up, whose coordinator and worker a SYSTEM watch saw between the approval and the product's CANCELLED.
        "operation-progress-cancellation": (_CFG, _STR, _RSP, _P + "find-best-cancel", _U + "download-cancelled", _U + "install-cancelled"),
        "ordinary-user": (_CFG, _P + "find-best-success"),
        # TUN(approve) and UPD(success-off): each prompt is scoped to its one helper while the app stays unelevated. The
        # update half counts as every update row does: with the target its job reads back after the task (Job._update_after).
        "scoped-elevation": (_T + "restart-grant", _U + "success-off"),
        "headless-serve": (_SMK, _P + "find-best-success"),
        # design.md: PRX(gui-pending, no-tray-close). gui-pending proves an attach, a crash and the at-once re-attach under
        # one sampler and one runtime, but a crash is no detach (DESKTOP-001 names them apart). On Windows a GUI detaches
        # only when it closes without a tray (Main.kt onCloseRequest): no-tray-close attaches one on an owned desktop with
        # no notification area and proves its close's detach, the lease released, under its own sampler and runtime.
        "gui-attach-detach": (_P + "gui-pending", _P + "no-tray-close"),
        "runtime-owner": (_P + "sibling-off",),
        "traffic-continuity": (_P + "gui-pending", _U + "success-reconnect"),
        # PRX in proxy-only mode; TUN in VPN mode, where the winner's start needs the vpn-broker prompt: a denial keeps
        # active A and pending B with no broker left, a grant commits its winner (A or B) with traffic through its TUN.
        # Neither runs Find Best while a TUN is already up, so CONFIG-011's "whether VPN is active" stays unclaimed.
        "find-best": (_P + "find-best-success", _P + "find-best-verification-failure", _P + "find-best-cancel",
                      _T + "find-best-deny", _T + "find-best-grant", _T + "find-best-active-tun"),
        # SSH proves import, the SSH Routing truth table and route choice; RLY a stdin key import and refreshes through a
        # real in-guest relay, connected and disconnected, an unpinned host key and a stopped relay without fallback.
        "ssh-import-routing": (_SSH, _RLY),
    },
    "windows-visual": {"scene-capture": (), "geometry-contrast": (), "agent-verdict": ()},
    "windows-installer-lifecycle": {
        "msi-uac-grant-denial": (_U + "success-off", _U + "uac-denied", _U + "install-cancelled"),
        "ordinary-elevated-owner": (_U + "success-off", _U + "success-reconnect"),
        # different-admin is approved by the clone's second Administrators account; success-off by the fixture's own. Each
        # counts only with its approval proven (_approval_facts): the coordinator elevated under the approving account,
        # that account the second one or the fixture's as the row says, and the installer worker as the original user.
        "different-approving-admin": (_U + "different-admin",),
        "original-user-worker": (_U + "success-off", _U + "different-admin"),
        "participating-copy-locks": (_U + "participating-copy-lock",),
        "protected-storage-adversarial": (_U + "protected-storage-rejected",),
        "next-owner-recovery": (_U + "success-off", _U + "wait-client-loss", _U + "installer-wait-client-loss"),
        # PRODUCT-005: the update keeps the prior intent. UPD(success-reconnect) a connected owner's on, and
        # UPD(success-explicit-off) a connected owner's explicit off, whose returned owner has a location it could use.
        # success-off is no row of it: its fresh workspace has no location, so no returned owner of it could reconnect.
        "reconnect-off-preserved": (_U + "success-explicit-off", _U + "success-reconnect", "windows-reboot-reconnect.pre",
                                    "windows-reboot-reconnect.post"),
    },
    "windows-scoped-vpn": {
        "standard-user-gui-proxy": (_P + "gui-pending",),
        # TUN(approve): the reviewed approval, the broker and its runtime found elevated by the SYSTEM collector, traffic
        # through the TUN only between its ready and off records, and both originals ended after the product's own off.
        "scoped-uac-tun-traffic": (_T + "restart-grant",),
        "denial-preserves-active-a": (_T + "restart-deny",),
        # PRX(prepare-failure, commit-readiness-failure) and TUN(fault): in VPN mode the product refuses the unsupported
        # document before any prompt with A untouched, and after an approval the elevated runtime's bind conflict brings A
        # back as a new unelevated runtime with no broker, route or stage left.
        "prepare-commit-recovery": (_P + "prepare-failure", _P + "commit-readiness-failure", _T + "vpn-prepare-failure",
                                    _T + "vpn-commit-failure"),
        # Proxy sibling-off and scoped TUN sibling-grant each prove that the product's own OFF preserves the same live
        # sibling runtime. The scoped row also proves that the approved broker and its runtime end.
        "exact-child-stop": (_P + "sibling-off", _T + "sibling-grant"),
        # PRX(generated, custom) and TUN(config): the approved broker's runtime config, as SYSTEM read it for the ready record
        # and the ordinary user reads it in that window, is the product's VPN config of the same documents; the generated
        # one's TUN carries the direct sampler, a CUSTOM document defines no TUN and its traffic half is the proxy row's.
        "generated-custom-config": (_P + "generated", _P + "custom", _T + "generated-grant", _T + "custom-grant"),
        "large-config": (_P + "large", _T + "large-grant"),  # PRX(large) and TUN(config), the document beyond the inline limit.
        # windows_tun_reserved_cases, each inside an approved broker's own row: resources-grant (the capture refused before any
        # prompt, the correlation journal before the decision, URL-context paths, the staged cache and rule set, the cache
        # published back after off, the stage removed) and ssh-grant (the managed key inline in the stage only, the TUN
        # traffic over the SSH chain of the imported key).
        "dns-ws-ssh-cache-resources": (_T + "resources-grant", _T + "ssh-grant"),
        # stage-squat (the stage the ordinary user made first refused with CONFLICT, untouched, A and pending B kept) and
        # resources-grant's window (the broker's pipe refuses a second client and a same-name instance).
        "pipe-storage-races": (_T + "stage-squat", _T + "resources-grant"),
        "ordinary-autostart-migration": ("windows-autostart-migration.pre", "windows-autostart-migration.post"),
    },
    "windows-owner-lifecycle": {
        "attach-traffic": (_P + "gui-pending",),
        "hide-show-traffic": (_P + "gui-pending",),
        # design.md: PRX(gui-pending, no-tray-close). A close detaches only without a usable tray (DESKTOP-002, Main.kt
        # onCloseRequest), and gui-pending's close hides into the shell's tray. no-tray-close runs the GUI on an owned
        # desktop with no Shell_TrayWnd: its WM_CLOSE must end and detach the GUI while the sampler and runtime go on.
        "close-detach-traffic": (_P + "no-tray-close",),
        "gui-crash-traffic": (_P + "gui-pending",),
        "cli-disconnect-long-work": (_RSP,),
        "scheduled-without-gui": (_P + "scheduled-refresh",),
        "missing-owner-status-no-start": (_SMK, _CFG),
        "static-discovery-no-workspace": (_SMK, _CFG),
        "transient-query-owner": (_SMK, _QRY),
        "disconnected-serve": (_P + "gui-pending",),
        "explicit-off-intent": (_P + "gui-pending", "windows-reboot-explicit-off.pre", "windows-reboot-explicit-off.post"),
        "query-owner-gui-reconnect": (_QRY,),
    },
    # Limited: android-48m-heap is no Windows scenario (MATRIX_LIMITED).
    "document-persistence-transfer": {
        "large-import-readback": (_DOC, _CFG),
        "exact-retry-no-op": (_DOC,),
        "retained-result-export": (_DOC, _CFG),
        "cold-independent-reopen": (_CLD + "cold-reopen",),
        "protobuf-newline-compatibility": (_CLD + "legacy-newline",),
        # CLD(cache-bytes) proves the committed cache's readback, warm, closed and cold, and the scenario's other half: the
        # Android anchor (AndroidPreferencesSerializerTest) fails a read of bytes it cannot decode rather than serve a
        # substitute, and with the product closed the row changes one cached byte to invalid UTF-8, cuts the last byte and
        # appends one; each time an independent serve must keep exactly those bytes aside, load the defaults and return
        # the typed status (PRODUCT-003). A build that writes its defaults over them fails the row.
        "cache-digest-bytes": (_CLD + "cache-bytes",),
        "failed-persistence": (_DOC,),
        "mutable-input-resource-failure": (_DOC,),
        # The second real principal is DOC's own LOCAL SERVICE probe: a DOC row passes only with it observed denied, and
        # a DOC run whose owner passed but whose probe proved no denial fails this scenario alone (MATRIX_PRINCIPAL).
        "wrong-principal-owner-context-kind": (_DOC,),
        "expiry-forged-id-hash-length": (_DOC,),
        "interruption-response-loss": (_DOC,),
        "responsive-status-cancel": (_RSP,),
        "private-no-overwrite-export": (_DOC, _CFG),
        "racing-parent-destination": (_DOC,),
        "unicode-surrogate": (_DOC, _CFG),
        # The CLI half is CLD(gui-owner): the CLI's large transfers through a GUI-started owner. The GUI half is
        # CLD(gui-picker): the GUI's own file-picker export and import against the CLI's, and each read by the other.
        "gui-cli-transfer": (_CLD + "gui-owner", _CLD + "gui-picker"),
    },
}
# A shared requirement Windows can only partly prove: recorded as limited, its other platforms' scenarios missing.
MATRIX_LIMITED = {"document-persistence-transfer": ("android-48m-heap",)}
# The one verdict on the product a job reaches after its owner passed: the acceptance row's LOCAL SERVICE probe that proved
# no denial of the owner-private endpoint (document_principal_not_denied). Such a run is failed-principal, a failure of
# this scenario alone; for the row's other scenarios it never counts, and it holds a pass only of this requirement.
MATRIX_PRINCIPAL = {"document-persistence-transfer": "wrong-principal-owner-context-kind"}
_PRINCIPAL_FAILURE = "document_principal_not_denied"
# A Windows requirement whose observation another producer makes from evidence that is no scenario row (T12).
MATRIX_PRODUCERS = {"windows-visual": "agent_tools/windows_visual_matrix.py"}
# TEST-008. The harness's own known failures: a fixture the harness started, refused by the OS or not ready before the
# product took any part, which the owner closes by the same known-failure closing as a case oracle and ends 1. Such a
# run is failed-harness, never the product's failed: it never counts as a pass, it blocks its scenario while named, and
# it does not hold a later pass of its package, because it says nothing of the product. Fix the tool and rerun the row.
# The list is closed and reviewed. The protected row's pre-product shell refusal also requires the separate
# exact evidence sequence in _protected_preproduct_shell. Any other reason or unproved original stays failed.
MATRIX_HARNESS_FAILURES = (
    # windows_document_native.fixture_refused, and the export race's own (9761f1d3): document-<fixture>-fixture-refused.
    re.compile(r"document-(?:race|persistence|export|spool)-fixture-refused:[a-z0-9-]{1,40}:(?:[0-9]{1,10}|errno-[0-9]{1,6}|none)\Z"),
    # The responsive row's gated work fixture and the cache row's subscription source, ended before the serve existed.
    re.compile(r"document-(?:work|cache)-fixture-not-ready:(?:timeout|ended|refused):[!-~]{1,100}\Z"),
)
_COLLECTION_FINAL_UNKNOWN = frozenset({"collector_output_limit"})  # Overflow stays unknown; other misses may collect later.
# The durable job's own final UNKNOWNs (durable_remote_job.observe): an owner gone without a terminal, a host boot since
# submit, a terminal whose stream overflowed. A missed read or any other reason may still settle on the next status.
_DURABLE_FINAL_UNKNOWN = frozenset({"original_owner_missing", "boot_changed", "output_overflow"})


def _matrix_module():
    try:
        from . import native_acceptance_matrix
    except ImportError:  # pragma: no cover - script-style fallback
        import native_acceptance_matrix  # type: ignore[no-redef]
    return native_acceptance_matrix


def _matrix_requirement(requirement_id: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    _need(isinstance(requirement_id, str) and requirement_id in MATRIX_SCENARIOS, "windows_matrix_requirement_unknown")
    matrix = _matrix_module()
    try:
        requirements = matrix.load_requirements()
    except matrix.NativeAcceptanceMatrixError:
        raise NativeScenarioWindowsError("windows_matrix_ledger_unavailable") from None
    requirement = requirements[requirement_id]
    applicable = [name for name in requirement["requiredScenarios"] if name not in MATRIX_LIMITED.get(requirement_id, ())]
    _need(set(MATRIX_SCENARIOS[requirement_id]) == set(applicable), "windows_matrix_table_differs")
    return requirement, requirements


def _route(root: Path, correlation: str) -> str | None:
    try:
        value = _read_private(root.joinpath(*_LOCAL_STATE, correlation, ROUTE_NAME))
    except (OSError, ValueError):
        return None
    if (isinstance(value, dict) and set(value) == {"schemaVersion", "correlationId", "route"} and value["schemaVersion"] == 1
            and value["correlationId"] == correlation and value["route"] in ROUTES):
        return value["route"]
    return None


_INSTALL_ROWS = frozenset({"windows-msi-base-install", "windows-msi-base-reset"})
# What an installer row records of what it left (host_job Job.stage_installed), and what an update row names after its task.
_INSTALLED_FACTS = frozenset({"packageSha256", "productCode", "productVersion", "packageCode", "treeSha256", "treeFiles"})


def _install_journal(root: Path, correlation: Any, environment: str) -> tuple[str, dict[str, Any]] | None:
    """A passed install on this clone, as its own collected journal records it: the package it admitted and the install
    it read back (registration and complete tree). None for anything else; this never refuses."""
    try:
        _canonical_uuid(correlation, "windows_matrix_install_unbound")
        record = native_scenario_execution.ScenarioExecutor(root.joinpath(*_JOURNALS), None)._read(correlation)
        plan = native_scenario_execution.ScenarioPlan.from_mapping(record["plan"])
        collection = record.get("collection") or {}
        summary = json.loads(collection["rawJson"])
        raw = summary["actualReceiptRaw"]
        receipt = json.loads(raw)
        installed = receipt["installed"]
        package = plan.artifact_ids.get("basePackage")
        bound = (plan.scenario_id in _INSTALL_ROWS and plan.environment == environment
                 and record["state"] == native_scenario_execution.ExecutionState.TERMINAL.value and record.get("exitCode") == host_job.EXIT_PASSED
                 and collection.get("state") == "complete" and hashlib.sha256(raw.encode("utf-8")).hexdigest() == summary["actualReceiptSha256"]
                 and receipt.get("scenarioId") == plan.scenario_id and receipt.get("correlationId") == correlation
                 and receipt.get("deploymentId") == environment and receipt.get("result") == "passed" and receipt.get("exitCode") == host_job.EXIT_PASSED
                 and type(installed) is dict and set(installed) == _INSTALLED_FACTS and isinstance(package, str)
                 and package == "sha256-" + str(installed["packageSha256"]))
    except (NativeScenarioWindowsError, native_scenario_execution.ScenarioExecutionError, OSError, ValueError, KeyError, TypeError, AttributeError):
        return None
    return (package, installed) if bound else None


def _update_facts(root: Path, plan: native_scenario_execution.ScenarioPlan, row: Mapping[str, Any], value: Mapping[str, Any],
                  receipt: Mapping[str, Any] | None) -> dict[str, Any]:
    """What an update run's record says it started from and ended with, each only when bound to an install's own journal.

    baseInstall is the base install the input names, basePackage the package that install admitted once its journal
    binds; targetInstall is the earlier install of this target that recorded its tree. installedPackage is the package
    the job read installed after the task (Job._update_after), when that read is one of those two journals' installs
    exactly and the run started from the base: what the job found before its task is the base install's own record.
    proven is the claim a passed run counts with: that package is the one its variant ends with, and the receipt
    claims exactly it.
    """
    base = _install_journal(root, value["priorInstall"], plan.environment)
    if base is not None and base[1]["productVersion"] != value["baseVersion"]:
        base = None
    target = _install_journal(root, value["targetInstall"], plan.environment)
    if target is not None and (target[0] != plan.artifact_ids["targetPackage"] or target[1]["productVersion"] != value["productVersion"]):
        target = None
    receipt = receipt if isinstance(receipt, Mapping) else {}
    update = receipt.get("update") if isinstance(receipt.get("update"), Mapping) else {}
    after = update.get("installedAfter")
    installs = {"base": base, "target": target}
    named = (base is not None and receipt.get("installed") == base[1]
             and update.get("baseInstall") == value["priorInstall"] and update.get("targetInstall") == value["targetInstall"]
             and isinstance(after, Mapping) and set(after) == _INSTALLED_FACTS | {"role"} and after["role"] in installs
             and installs[after["role"]] is not None and {key: after[key] for key in _INSTALLED_FACTS} == installs[after["role"]][1])
    installed = installs[after["role"]][0] if named else None
    claim = receipt.get("windows") if isinstance(receipt.get("windows"), Mapping) else {}
    proven = (named and after["role"] == row["update"]["ends"] and claim.get("installedPackage") is True
              and isinstance(claim.get("packageSha256"), str) and installed == "sha256-" + claim["packageSha256"])
    return {"baseInstall": value["priorInstall"], "basePackage": None if base is None else base[0], "targetInstall": value["targetInstall"],
            "installedPackage": installed, "proven": proven}


_APPROVAL_SID = re.compile(r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+\Z")
_APPROVAL_FACTS = ("approver", "approvedByAnotherAdministrator", "coordinatorIsApprover", "workerIsOriginalUser")


def _approval_facts(row: Mapping[str, Any], receipt: Mapping[str, Any] | None) -> dict[str, Any]:
    """Who approved a grant run and who installed, as its own receipt records them (host_job Job._finish).

    approver is the account the job granted with. approvedByAnotherAdministrator: that account's SID is not the fixture
    administrator's, both read by the job's context. coordinatorIsApprover: the installer coordinator the authorization
    stage's SYSTEM census found ran elevated under that SID. workerIsOriginalUser: its worker ran unelevated as the
    ordinary user, who is neither administrator. proven is all of that for the row's own approver (RECIPES approver, the
    fixture administrator otherwise), with another administrator exactly when the row is approved by one.
    """
    approver = row.get("approver", "administrator")
    receipt = receipt if isinstance(receipt, Mapping) else {}
    update = receipt.get("update") if isinstance(receipt.get("update"), Mapping) else {}
    approval = update.get("approval") if isinstance(update.get("approval"), Mapping) else {}
    installer = update.get("installer") if isinstance(update.get("installer"), Mapping) else {}
    context = receipt.get("context") if isinstance(receipt.get("context"), Mapping) else {}

    def sid(value: Any) -> bool:
        return isinstance(value, str) and _APPROVAL_SID.fullmatch(value) is not None

    def actor(role: str) -> Mapping[str, Any]:
        value = installer.get(role)
        return value if isinstance(value, Mapping) else {}
    approving, fixture, ordinary = approval.get("approvingAdminSid"), approval.get("administratorSid"), context.get("ordinarySid")
    known = sid(approving) and sid(fixture) and sid(ordinary) and ordinary not in (approving, fixture)
    recorded = approval.get("approver")
    facts = {"approver": recorded if recorded in ("administrator", "second-administrator") else None,
             "approvedByAnotherAdministrator": bool(known and approving != fixture),
             "coordinatorIsApprover": bool(known and actor("coordinator").get("sid") == approving and actor("coordinator").get("elevated") == 1),
             "workerIsOriginalUser": bool(known and actor("worker").get("sid") == ordinary and actor("worker").get("elevated") == 0)}
    proven = (facts["approver"] == approver and facts["coordinatorIsApprover"] and facts["workerIsOriginalUser"]
              and facts["approvedByAnotherAdministrator"] is (approver == "second-administrator"))
    return {**facts, "proven": proven}


_PROTECTED_PREPRODUCT_SHELL = "protected-update-shell-unsettled-before-product"
_PROTECTED_PREPRODUCT_EVENTS = ("owner-started", "update-interactive-desktop-unsettled",
                                "known-failure-closing", "known-failure-closed", "owner-terminal")


def _protected_preproduct_shell(correlation: str, receipt: Mapping[str, Any], events: list[dict]) -> bool:
    """Only the zero-child protected preflight's complete original worker journal."""
    if tuple(event.get("kind") for event in events) != _PROTECTED_PREPRODUCT_EVENTS:
        return False
    if any(type(event.get("schemaVersion")) is not int or event["schemaVersion"] != 1
           or type(event.get("ordinal")) is not int or event["ordinal"] != index
           or event.get("operationId") != correlation or type(event.get("value")) is not dict
           for index, event in enumerate(events)):
        return False
    start, refusal, closing, closed, terminal = (event["value"] for event in events)
    task, update, context = (receipt.get(key) for key in ("task", "update", "context"))
    installed = receipt.get("installed")
    if not all(isinstance(value, Mapping) for value in (task, update, context, installed, start.get("context"))):
        return False
    session_id = context.get("ordinarySessionId")
    worker_session_id = start["context"].get("ordinarySessionId")
    if (type(session_id) is not int or session_id <= 0
            or type(worker_session_id) is not int or worker_session_id != session_id):
        return False
    absent_root = {"present": False, "files": [], "directories": []}
    fault = update.get("fault")
    if (set(installed) != set(host_job.INSTALLED_FACTS)
            or update.get("installedAfter") != {"role": "base", **installed}
            or fault != {"rootBefore": absent_root, "rootAfter": absent_root}
            or any(fault[key]["present"] is not False for key in ("rootBefore", "rootAfter"))):
        return False
    if (receipt.get("correlationId") != correlation or receipt.get("scenarioId") != "windows-public-update.protected-storage-rejected"
            or receipt.get("result") != "failed" or type(receipt.get("exitCode")) is not int or receipt["exitCode"] != 1
            or receipt.get("stage") != "run" or receipt.get("failure") != "task_exit_code"
            or update.get("variant") != "protected-storage-rejected" or update.get("collectors") != {}
            or task.get("state") != "task-finished" or task.get("taskDeleted") is not True or task.get("parked") is not False
            or task.get("commandLineMatched") is not True or type(task.get("ownerPid")) is not int or task["ownerPid"] <= 0
            or any(type(task.get(key)) is not int or task[key] != 1 for key in ("ownerExitCode", "terminalExitCode"))
            or type(task.get("workerEvents")) is not int or task["workerEvents"] != len(events)
            or start.get("operationId") != correlation or type(start.get("pid")) is not int or start["pid"] <= 0
            or start.get("sourceClosing") is not True
            or any(context.get(key) is None or start["context"].get(key) != context[key]
                   for key in ("bootFileTimeUtc", "bootIdentifier", "ordinarySid"))):
        return False
    holder = refusal.get("foreground")
    action = "windows-public-update"
    return (type(holder) is dict and set(holder) == {"pid", "image", "className", "owned"}
            and type(holder["pid"]) is int and holder["pid"] > 0 and type(holder["className"]) is str and bool(holder["className"])
            and type(holder["image"]) is str and holder["image"].casefold() in
            {"startmenuexperiencehost.exe", "searchhost.exe", "searchapp.exe", "shellexperiencehost.exe"}
            and holder["owned"] is False and refusal == {"foreground": holder, "reason": "shell-surface",
                                                          "promptRequested": False, "replayAllowed": False}
            and refusal["promptRequested"] is False and refusal["replayAllowed"] is False
            and closing.get("action") == action and closing.get("errorClass") == "AssertionError"
            and closing.get("replayAllowed") is False
            and all(closing.get(key) == [] for key in ("quit", "caseQuit", "ownClose", "exited"))
            and closed == {"action": action, "reason": _PROTECTED_PREPRODUCT_SHELL, "children": [],
                           "replayAllowed": False, "nativeAcceptanceComplete": False}
            and closed["replayAllowed"] is False and closed["nativeAcceptanceComplete"] is False
            and type(terminal.get("exitCode")) is int and terminal["exitCode"] == 1
            and terminal.get("errorClass") == "AssertionError" and terminal.get("allOriginalChildrenTerminalAndEof") is True
            and terminal.get("sourceClosing") is True and terminal.get("fullWindowsAcceptance") is False)


def _harness_failure(root: Path, correlation: str, receipt: Mapping[str, Any]) -> str | None:
    """The closed harness reason proved by the run's pulled evidence copy, or None.
    The copy must be the one the receipt hashed, and its owner journal must hold exactly one
    known-failure closing and one closed record with the same reason and an owner terminal of exit 1. None for anything
    else, so the run stays the product's failed: this never refuses."""
    evidence = receipt.get("evidence")
    if not (isinstance(evidence, Mapping) and isinstance(evidence.get("name"), str) and _EVIDENCE_NAME.fullmatch(evidence["name"])
            and isinstance(evidence.get("sha256"), str)):
        return None
    path = root.joinpath(*_EVIDENCE_PARENT, correlation, evidence["name"])
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > _MAX_EVIDENCE:
            return None
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != evidence["sha256"]:
            return None
        events = [value for _, value in host_job.evidence_events(raw)]
    except Exception:  # noqa: BLE001 - an unreadable copy proves no harness failure; the run stays failed.
        return None

    def values(kind: str) -> list[Any]:
        return [event.get("value") for event in events if event.get("kind") == kind]
    closing, closed, terminal = values("known-failure-closing"), values("known-failure-closed"), values("owner-terminal")
    if not (len(closing) == len(closed) == len(terminal) == 1 and all(isinstance(item, Mapping) for item in (*closing, *closed, *terminal))):
        return None
    reason = closing[0].get("reason")
    if not isinstance(reason, str) or closed[0].get("reason") != reason or terminal[0].get("exitCode") != 1:
        return None
    if reason == _PROTECTED_PREPRODUCT_SHELL:
        return reason if _protected_preproduct_shell(correlation, receipt, events) else None
    return reason if any(pattern.fullmatch(reason) for pattern in MATRIX_HARNESS_FAILURES) else None


def _matrix_row(root: Path, correlation: str) -> dict[str, Any]:
    """One row as the matrix reads it, from its journal, its input and its route only; nothing is collected.

    An update row also names its base install, the package that install admitted, its target's install and the package
    the job read installed after the task (_update_facts); it passes only with that last one bound and its own. A grant
    row (its collector has an authorization stage) also names who approved and who installed (_approval_facts) and passes
    only with that proven; a run whose package is proven but whose approval is not is approval-unproven.
    """
    try:
        record = native_scenario_execution.ScenarioExecutor(root.joinpath(*_JOURNALS), None)._read(correlation)
    except (native_scenario_execution.ScenarioExecutionError, OSError, ValueError):
        record = None
    _need(record is not None, "windows_matrix_journal_unavailable:" + correlation)
    plan = native_scenario_execution.ScenarioPlan.from_mapping(record["plan"])
    _need(plan.scenario_id in RECIPES, "windows_matrix_not_windows_row:" + correlation)
    row = RECIPES[plan.scenario_id]
    facts = {"correlationId": correlation, "scenarioId": plan.scenario_id, "deploymentId": plan.environment,
             "route": _route(root, correlation), "classification": "setup", "receiptSha256": None,
             "exitCode": record.get("exitCode"), "stage": None, "failure": None}
    if row["evidenceClass"] in SETUP_OR_COMPONENT:
        return facts
    try:
        value = scenario_input(root, plan, row)
    except NativeScenarioWindowsError:
        raise NativeScenarioWindowsError("windows_matrix_input_unavailable:" + correlation) from None
    # A native-install-failed run's failing MSI and its derivation receipt are artifacts of the same frozen set and
    # source, so the record binds them beside the target and the fixture receipt.
    facts.update(sourceSha=value["sourceSha"], productVersion=value["productVersion"], artifactSetId=value["artifactSetId"],
                 packages=sorted(plan.artifact_ids[key] for key in ("targetPackage", "fixtureReceipt", "faultPackage", "faultReceipt")
                                 if key in plan.artifact_ids),
                 targetPackage=plan.artifact_ids["targetPackage"])
    update = _update_facts(root, plan, row, value, None) if row.get("update") else None
    approval = _approval_facts(row, None) if row.get("update") and "authorization" in row["update"]["collectorStages"] else None
    collection = record.get("collection") or {}
    if record["state"] == native_scenario_execution.ExecutionState.TERMINAL.value and collection.get("state") == "complete":
        summary = json.loads(collection["rawJson"])
        raw = summary["actualReceiptRaw"]
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        _need(digest == summary["actualReceiptSha256"], "windows_matrix_receipt_changed:" + correlation)
        receipt = json.loads(raw)
        task = receipt.get("task") if isinstance(receipt.get("task"), dict) else {}
        facts.update(receiptSha256=digest, stage=host_job.token(receipt.get("stage")) if receipt.get("stage") else None,
                     failure=host_job.token(receipt.get("failure")) if receipt.get("failure") else None,
                     # The run's measured size: the collection the route carried back and the job's status polls of
                     # its owner, which pick the set's largest-evidence and longest rows (_mcp_route).
                     collectedBytes=len(collection["rawJson"].encode("utf-8")),
                     polls=task["polls"] if type(task.get("polls")) is int and task["polls"] >= 0 else 0)
        public = public_evidence(native_scenario_execution.ScenarioExecutor._public(record))
        if update is not None:
            update = _update_facts(root, plan, row, value, receipt)
        if approval is not None:
            approval = _approval_facts(row, receipt)
        if receipt.get("stoppedAfter") is not None:
            kind = "stopped"
        elif receipt.get("result") == "passed":
            proven = public["evidenceClass"] == "installed-package" and (update is None or update["proven"])
            kind = ("passed" if approval is None or approval["proven"] else "approval-unproven") if proven else "installed-package-unproven"
            if kind == "passed" and native_row_queue.suspect(root, correlation) is not None:
                # The next row's clean start found what this row left behind (native_row_queue): its pass never counts.
                kind = "suspect"
        elif receipt.get("result") == "failed":
            # A verdict on the installed product needs its task to have run, and is the owner's own: its exit 1, which a
            # case oracle failure ends with. An earlier stop is the row's setup; a failure after the task (the task journal,
            # the command line read, the evidence copy, the declaration, another exit) is the harness's. A grant's CANCELLED
            # whose prompt the reviewed decision never answered is the decision's, never the product's.
            if _approval_unanswered(row, summary, receipt):
                kind = "approval-unanswered"
            elif task.get("state") != "task-finished":
                kind = "failed-before-task"
            elif receipt.get("failure") == "task_exit_code" and all(type(task.get(key)) is int and task[key] == 1
                                                                   for key in ("ownerExitCode", "terminalExitCode")):
                # TEST-008: the same exit 1 for a fixture of the harness the OS refused or that was never ready, as
                # the owner's own journal names it, is failed-harness: the tool's, never the product's, never a pass.
                harness = _harness_failure(root, correlation, receipt)
                kind = "failed" if harness is None else "failed-harness"
                if harness is not None:
                    facts["harnessFailure"] = harness
            elif (receipt.get("failure") == _PRINCIPAL_FAILURE and (row.get("document") or {}).get("principalProbe") is True
                  and all(type(task.get(key)) is int and task[key] == row["expectedExit"] for key in ("ownerExitCode", "terminalExitCode"))):
                # The owner passed, and the row's own LOCAL SERVICE probe proved no denial: the product's verdict on its
                # owner-private endpoint (MATRIX_PRINCIPAL). The probe's other ends are the harness's.
                kind = "failed-principal"
            else:
                kind = "failed-after-task"
        else:
            raise NativeScenarioWindowsError("windows_matrix_receipt_changed:" + correlation)
    elif record["state"] == native_scenario_execution.ExecutionState.TERMINAL.value and record["exitCode"] == host_job.EXIT_REFUSED:
        kind = "refused"  # Refused before any guest effect: no claim of any kind.
    elif record["state"] == native_scenario_execution.ExecutionState.NOT_SUBMITTED.value:
        kind = "refused"  # Proven never submitted: no job, no guest effect, no claim of any kind.
    elif (record["state"] == native_scenario_execution.ExecutionState.UNKNOWN.value
          and (record["lastReason"].startswith("job_exit_unknown:") or record["lastReason"] in _DURABLE_FINAL_UNKNOWN)
          or record["state"] == native_scenario_execution.ExecutionState.TERMINAL.value
          and collection.get("reason") in _COLLECTION_FINAL_UNKNOWN):
        kind = "unknown"
    else:
        raise NativeScenarioWindowsError("windows_matrix_row_unsettled:" + correlation)
    facts["classification"] = kind
    if update is not None:
        facts["update"] = {key: update[key] for key in ("baseInstall", "basePackage", "targetInstall", "installedPackage")}
    if approval is not None:
        facts["approval"] = {key: approval[key] for key in _APPROVAL_FACTS}
    return facts


def _matrix_row_state(rows: list[Mapping[str, Any]], name: str, principal: bool = False, admitted: frozenset[str] = frozenset()) -> str:
    """A row proves its part with a passed direct run and either a passed MCP run or, when it is no representative of
    the set's MCP route (_mcp_route), a passed MCP admission dry run of that direct run (admitted); a failure or an
    unknown of either route wins.

    A failed-principal run fails only the scenario its probe proves (principal); for any other it never counts.
    """
    found = [row for row in rows if row["scenarioId"] == name]
    kinds = {row["classification"] for row in found}
    if "failed" in kinds or principal and "failed-principal" in kinds:
        return "failed"
    if "unknown" in kinds:
        return "unknown"
    routes = {row["route"] for row in found if row["classification"] == "passed"}
    if "direct" not in routes:
        return "missing"
    return "passed" if ROUTES <= routes or name in admitted else "missing"


# TEST-002 for the MCP route of a sweep: a real MCP twin of each route shape its rows have, and of its longest row and
# the row with the largest evidence, the route-level risks; every other row needs only its MCP admission dry run.
# plain is a row with none of the other static shapes; QRY's rebootless "none" phase is plain.
MCP_SHAPES = ("plain", "uac-approve", "uac-deny", "update", "reboot-pre", "reboot-post", "longest", "largest-evidence")
# What the dry run proves of one row's MCP start, each a route behaviour that once failed through MCP alone: its artifact
# keys are the adapter's; its bundle manifest resolves to one local location (two copies refused, 055c3b3c); its input
# resolves as collect resolves it; its admission gates pass; and a repeat start of the operation reaches the executor's
# duplicate answer rather than an admission refusal (3a1459ee, a bundle changed in the checkout). A follow that ends
# before terminal is a route behaviour no dry run shows: the longest row's real twin carries it.
MCP_ADMISSION_CHECKS = ("artifact-keys", "bundle-single-location", "input-at-collect", "admission-gates", "repeat-start")


def route_shapes(name: str) -> frozenset[str]:
    """A row's static MCP route shapes, from its recipe alone."""
    row = _row(name)
    uac = row.get("uac") or {}
    shapes = {shape for shape, present in (("uac-approve", uac.get("decision") == "approve"), ("uac-deny", uac.get("decision") == "deny"),
                                           ("update", bool(row.get("update"))),
                                           ("reboot-pre", (row.get("reboot") or {}).get("phase") == "pre"),
                                           ("reboot-post", (row.get("reboot") or {}).get("phase") == "post")) if present}
    return frozenset(shapes or {"plain"})


def _mcp_route(rows: list[Mapping[str, Any]], names: set[str]) -> dict[str, Any]:
    """The representatives of a set's MCP route for these counted rows: each shape they have needs a passed MCP twin of
    some named row of that shape, and the longest row (most job polls of its direct pass, then deadline, then name)
    and the largest-evidence row (most collected bytes of its direct pass, then name) need their own. A row with a
    shape no twin covers yet is a representative too, until one does."""
    passed = [row for row in rows if row["classification"] == "passed"]
    direct = [row for row in passed if row["route"] == "direct" and row["scenarioId"] in names]
    measured = {}
    for row in direct:
        best = measured.get(row["scenarioId"], (0, 0))
        measured[row["scenarioId"]] = (max(best[0], row.get("polls") or 0), max(best[1], row.get("collectedBytes") or 0))
    longest = max(measured, key=lambda name: (measured[name][0], RECIPES[name]["deadlineSeconds"], name), default=None)
    largest = max(measured, key=lambda name: (measured[name][1], name), default=None)
    twins: dict[str, list[str]] = {}
    for row in passed:
        if row["route"] == "mcp":
            for shape in route_shapes(row["scenarioId"]) | {shape for shape, name in (("longest", longest), ("largest-evidence", largest))
                                                             if row["scenarioId"] == name}:
                twins.setdefault(shape, []).append(row["correlationId"])
    required = sorted({shape for name in names for shape in route_shapes(name)} | {shape for shape, name in
                      (("longest", longest), ("largest-evidence", largest)) if name is not None}, key=MCP_SHAPES.index)
    uncovered = [shape for shape in required if shape not in twins]
    representatives = sorted({name for name in names if route_shapes(name) & set(uncovered)} | {name for name in (longest, largest) if name})
    return {"required": required, "covered": {shape: sorted(twins[shape]) for shape in required if shape in twins},
            "uncovered": uncovered, "longest": longest, "largestEvidence": largest, "representatives": representatives}


def _mcp_adapter():
    try:
        from . import native_scenario_ssh
    except ImportError:  # pragma: no cover - script-style fallback
        import native_scenario_ssh  # type: ignore[no-redef]
    return native_scenario_ssh


class _ReadonlyRegistry:
    """The registry the MCP resolvers call, verifying without housekeeping: the same unique-local-location rule."""
    verify_artifact = staticmethod(native_artifact_registry.verify_artifact_readonly)
    verify_artifact_readonly = staticmethod(native_artifact_registry.verify_artifact_readonly)


def _mcp_resolvers(root: Path, adapter: Any) -> tuple[Callable[..., Any], Callable[..., Any]]:
    """The MCP route's own bundle and input resolvers, compiled from mcp_server's scenario actions, so no copy can drift."""
    path = Path(__file__).resolve().with_name("mcp_server.py")
    raw = path.read_bytes()
    key = (hashlib.sha256(raw).hexdigest(), str(root), id(adapter))
    if key not in _MCP_RESOLVERS:
        tree = ast.parse(raw, filename=str(path))
        found = {node.name: node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name in ("resolve_bundle", "resolve_input")}
        _need(set(found) == {"resolve_bundle", "resolve_input"}, "windows_mcp_route_resolvers_unavailable")
        module = ast.Module(body=[found["resolve_bundle"], found["resolve_input"]], type_ignores=[])
        namespace = {"adapter": adapter, "registry": _ReadonlyRegistry, "REPO_ROOT": root, "Path": Path, "__builtins__": __builtins__}
        exec(compile(ast.fix_missing_locations(module), str(path), "exec"), namespace)  # noqa: S102 - the server's own source.
        _MCP_RESOLVERS.clear()
        _MCP_RESOLVERS[key] = (namespace["resolve_bundle"], namespace["resolve_input"])
    return _MCP_RESOLVERS[key]


_MCP_RESOLVERS: dict[tuple[str, str, int], tuple[Callable[..., Any], Callable[..., Any]]] = {}


def _check(action: Callable[[], Any]) -> str:
    try:
        action()
    except OSError:
        return "os_error"
    except (ValueError, KeyError, TypeError, AttributeError, NameError) as error:
        return (type(error).__name__ + ":" + str(error))[:200]
    return "passed"


class _NoSubmitDriver:
    """A driver for the repeat-start dry run: any use of it means the executor did not answer with the duplicate."""

    def __getattr__(self, name: str) -> Any:
        raise NativeScenarioWindowsError("mcp_repeat_start_reached_driver")


def _repeat_start(root: Path, plan: native_scenario_execution.ScenarioPlan) -> str:
    """Exercise the MCP route's duplicate path: ScenarioExecutor.start of this plan on the real journal."""
    executor = native_scenario_execution.ScenarioExecutor(root.joinpath(*_JOURNALS), _NoSubmitDriver())
    try:
        result = executor.start(plan.as_dict())
    except (native_scenario_execution.ScenarioExecutionError, NativeScenarioWindowsError, OSError, ValueError):
        return "mcp_repeat_start_refused"
    duplicate = (result.get("duplicate") is True and result.get("correlationId") == plan.correlation_id
                 and result.get("scenarioId") == plan.scenario_id)
    return "passed" if duplicate else "mcp_repeat_start_refused"


def mcp_admission(root: Path | str, correlation: Any) -> dict[str, Any]:
    """Read only: would an MCP start of this journaled operation be admitted now, through the route's own resolvers and
    admission, without running it. Nothing is written, submitted or connected."""
    root = Path(root).resolve()
    _canonical_uuid(correlation, "windows_matrix_correlations_invalid")
    try:
        record = native_scenario_execution.ScenarioExecutor(root.joinpath(*_JOURNALS), None)._read(correlation)
    except (native_scenario_execution.ScenarioExecutionError, OSError, ValueError):
        record = None
    _need(record is not None, "windows_matrix_journal_unavailable:" + correlation)
    plan = native_scenario_execution.ScenarioPlan.from_mapping(record["plan"])
    _need(plan.scenario_id in RECIPES, "windows_matrix_not_windows_row:" + correlation)
    adapter = _mcp_adapter()
    checks = {"artifact-keys": "passed" if adapter.SCENARIO_ARTIFACT_KEYS.get(plan.scenario_id) == frozenset(plan.artifact_ids)
              else "mcp_artifact_keys_differ"}
    try:
        resolve_bundle, resolve_input = _mcp_resolvers(root, adapter)
    except (NativeScenarioWindowsError, OSError, SyntaxError, ValueError):
        resolve_bundle = resolve_input = None
    if resolve_bundle is None:
        checks.update({name: "windows_mcp_route_resolvers_unavailable" for name in MCP_ADMISSION_CHECKS if name != "artifact-keys"})
    else:
        checks["bundle-single-location"] = _check(lambda: resolve_bundle(plan))
        checks["input-at-collect"] = _check(lambda: resolve_input(plan)) if "scenarioInput" in plan.artifact_ids else "passed"
        checks["admission-gates"] = (_check(lambda: adapter.admit_start(root, plan.as_dict(), resolve_bundle))
                                     if checks["bundle-single-location"] == "passed" else "mcp_bundle_unresolved")
        # A repeat MCP start of this journaled correlation, after that admission: the route's own executor must reach
        # its duplicate answer for this same immutable plan. The driver refuses every call, so nothing is submitted.
        checks["repeat-start"] = (_repeat_start(root, plan) if checks["admission-gates"] == "passed"
                                  else "mcp_repeat_start_refused")
    return {"correlationId": correlation, "scenarioId": plan.scenario_id, "admitted": all(value == "passed" for value in checks.values()),
            "checks": {name: checks[name] for name in MCP_ADMISSION_CHECKS}}


def matrix_review(root: Path | str, requirement_id: str, correlation_ids: Any) -> dict[str, Any]:
    """Read only: each named row's class and route, the set's MCP route (_mcp_route) with the admission dry run of every
    other counted row's direct pass, and the state of every scenario of one requirement."""
    requirement, _ = _matrix_requirement(requirement_id)
    root = Path(root).resolve()
    _need(isinstance(correlation_ids, (list, tuple)) and 0 < len(correlation_ids) <= 256
          and len(set(correlation_ids)) == len(correlation_ids), "windows_matrix_correlations_invalid")
    for correlation in correlation_ids:
        _canonical_uuid(correlation, "windows_matrix_correlations_invalid")
    rows = [_matrix_row(root, correlation) for correlation in correlation_ids]
    product = [row for row in rows if row["classification"] != "setup"]
    # One package: every product row names the same source, version, frozen set and target package.
    for key, reason in (("sourceSha", "windows_matrix_mixed_source"), ("productVersion", "windows_matrix_mixed_source"),
                        ("artifactSetId", "windows_matrix_mixed_source"), ("targetPackage", "windows_matrix_mixed_package")):
        _need(len({row[key] for row in product}) <= 1, reason)
    mapped = {name for names in MATRIX_SCENARIOS[requirement_id].values() if names and all(name in RECIPES for name in names)
              for name in names}
    route = _mcp_route(rows, mapped)
    admission: dict[str, dict[str, Any]] = {}
    for name in sorted(mapped - set(route["representatives"])):
        found = [row for row in rows if row["scenarioId"] == name and row["classification"] == "passed"]
        if any(row["route"] == "mcp" for row in found):
            continue
        for row in (row for row in found if row["route"] == "direct"):
            admission[name] = mcp_admission(root, row["correlationId"])
            if admission[name]["admitted"]:
                break
    admitted = frozenset(name for name, result in admission.items() if result["admitted"])
    scenarios = {}
    for scenario, names in MATRIX_SCENARIOS[requirement_id].items():
        if not names or any(name not in RECIPES for name in names):
            scenarios[scenario] = "unmapped"
            continue
        principal = MATRIX_PRINCIPAL.get(requirement_id) == scenario
        states = {_matrix_row_state(rows, name, principal, admitted) for name in names}
        scenarios[scenario] = next((state for state in ("failed", "unknown", "missing") if state in states), "passed")

    # TEST-008: a named failed-harness run of a counted row blocks its scenario, unless the product's failure or an
    # unknown holds it already: it is no pass and no product failure. Rerun the row once the tool is fixed.
    for scenario, names in MATRIX_SCENARIOS[requirement_id].items():
        if scenarios[scenario] in ("missing", "passed") and any(row["scenarioId"] in names and row["classification"] == "failed-harness"
                                                                for row in rows):
            scenarios[scenario] = "failed-harness"
    return {"requirementId": requirement_id, "platform": requirement["platform"], "rows": rows, "scenarios": scenarios,
            "mcpRoute": {**route, "admission": admission},
            "package": None if not product else {key: product[0][key] for key in ("sourceSha", "productVersion", "artifactSetId",
                                                                                     "targetPackage")}}


MATRIX_EVIDENCE_SCHEMA = "vpn-control.windows-matrix-evidence"


def verify_route_document(document: Mapping[str, Any]) -> None:
    """The MCP route rule a passed matrix document holds, re-derived from its own rows (matrix_record calls it too):
    its recorded route is _mcp_route of its rows, and every counted row has a passed direct run and either a passed
    MCP twin or, being no representative, an admitted dry run of one of those direct runs with every check passed."""
    try:
        if document["result"] != "passed":
            return
        rows = list(document["rows"])
        names = {name for names in document["rowsByScenario"].values() for name in names}
        recorded = document["mcpRoute"]
        route = _mcp_route(rows, names)
        _need({key: recorded[key] for key in route} == route, "windows_matrix_route_differs")
        for name in sorted(names):
            found = [row for row in rows if row["scenarioId"] == name and row["classification"] == "passed"]
            direct = {row["correlationId"] for row in found if row["route"] == "direct"}
            _need(bool(direct), "windows_matrix_route_direct_missing:" + name)
            if any(row["route"] == "mcp" for row in found):
                continue
            entry = recorded["admission"].get(name)
            _need(name not in route["representatives"] and isinstance(entry, Mapping) and entry.get("admitted") is True
                  and entry.get("correlationId") in direct and entry.get("scenarioId") == name
                  and entry.get("checks") == {check: "passed" for check in MCP_ADMISSION_CHECKS}, "windows_matrix_route_mcp_missing:" + name)
    except (KeyError, TypeError, AttributeError, ValueError) as error:
        if isinstance(error, NativeScenarioWindowsError):
            raise
        raise NativeScenarioWindowsError("windows_matrix_route_document_invalid") from None


def _head(root: Path) -> str:
    done = subprocess.run(["git", "rev-parse", "--verify", "HEAD^{commit}"], cwd=root, capture_output=True, text=True, check=False)
    _need(done.returncode == 0 and re.fullmatch(r"[0-9a-f]{40}", done.stdout.strip()) is not None, "windows_sweep_head_unavailable")
    return done.stdout.strip()


def sweep_eligibility(root: Path | str, artifact_set_id: Any, requirement_ids: Any = None) -> dict[str, Any]:
    """Read only, before a final sweep (TEST-007): for each planned row, whether a pass on this frozen set would count
    for the checkout's HEAD. Nothing is started, written or connected.

    A record counts at HEAD only from HEAD itself or through an equivalence link, so the candidate's source must be
    HEAD or reach it (native_artifact_reuse); a limited record never links, so its source must be HEAD itself. A
    requirement with a scenario no row proves, an unretracted pass of its source, a recorded failure or unknown of its
    source, or a settled failed or unknown run of its rows on the target package that no observation records cannot
    pass. A refused row, or an update row whose frozen set lacks its fixture receipt or fault artifacts, never runs.
    A requirement no row maps (windows-visual) has no matrix producer. eligible is False on any refusal.
    """
    root = Path(root).resolve()
    matrix = _matrix_module()
    mapped_requirements = [name for name, table in MATRIX_SCENARIOS.items() if any(table.values())]
    requested = list(mapped_requirements if requirement_ids is None else requirement_ids)
    _need(requested and all(isinstance(name, str) and name in MATRIX_SCENARIOS for name in requested)
          and len(set(requested)) == len(requested), "windows_sweep_requirement_unknown")
    _need(isinstance(artifact_set_id, str) and re.fullmatch(r"artifact-set-[0-9a-f]{64}", artifact_set_id) is not None,
          "windows_sweep_artifact_set_invalid")
    refusals: list[str] = []
    head = _head(root)
    try:
        verified = native_artifact_reuse.artifact_set_verify_readonly(root, artifact_set_id)
        frozen = native_artifact_reuse._load_set_readonly(root, artifact_set_id) if verified.get("verification") == "verified" else {}
    except (native_artifact_reuse.ArtifactReuseError, OSError, ValueError):
        verified, frozen = {"verification": "unavailable"}, {}
    if verified.get("verification") != "verified":
        refusals.append("windows_sweep_artifact_set_unverified")
    source, version = verified.get("originalSourceSha"), verified.get("productVersion")
    kinds = {item["artifactKind"]: item["artifactId"] for item in frozen.get("packages", []) if item.get("platform") == "windows"}
    target = kinds.get(PACKAGE_KINDS["targetPackage"])
    if frozen and target is None:
        refusals.append("windows_sweep_target_package_missing")
    equivalence = None
    if source is not None:
        if source == head and not native_artifact_reuse._dirty_paths(root):
            equivalence = "same-source"
        else:
            try:
                proof = native_artifact_reuse.acceptance_equivalence_check_readonly(root, artifact_set_id, source, head)
                equivalence = "linkable:" + ",".join(sorted({entry["class"] for entry in proof["changedPaths"]}))
            except (native_artifact_reuse.ArtifactReuseError, OSError, ValueError) as error:
                refusals.append("windows_sweep_source_not_equivalent:" + str(error)[:160])
    try:
        directory = matrix._existing_directory(root)
        requirements = matrix.load_requirements()
        earlier = [] if directory is None else matrix._records_read_only(directory, requirements)
        retracted = set() if directory is None else matrix._read_retractions(directory, requirements)
    except (matrix.NativeAcceptanceMatrixError, OSError):
        raise NativeScenarioWindowsError("windows_matrix_ledger_unavailable") from None
    adapter = _mcp_adapter()
    candidate_refusals = list(refusals)  # Of the candidate itself: no requirement of it can count.
    rows: dict[str, dict[str, Any]] = {}
    report: dict[str, dict[str, Any]] = {}
    for requirement_id in requested:
        table = MATRIX_SCENARIOS[requirement_id]
        reasons = []
        unmapped = sorted(name for name, names in table.items() if not names or any(name not in RECIPES for name in names))
        if unmapped:
            reasons.append("unmapped:" + ",".join(unmapped))
        limited = bool(MATRIX_LIMITED.get(requirement_id))
        if limited and source is not None and source != head:
            reasons.append("limited-record-needs-exact-head")  # A limited record is never equivalence-linked.
        same = [item for item in earlier if item["requirementId"] == requirement_id and item["originalSourceSHA"] == source]
        if any(item["result"] == "passed" and item["receiptId"] not in retracted for item in same):
            reasons.append("already-recorded")
        if any(item["result"] in ("failed", "unknown") for item in same):
            reasons.append("recorded-failure-or-unknown")
        names = {name for names in table.values() for name in names if name in RECIPES}
        if names and target is not None:
            holding = {"failed", "unknown"} | ({"failed-principal"} if requirement_id in MATRIX_PRINCIPAL else set())
            recorded = _recorded_rows(root, earlier, requirement_id, source) if source else set()
            try:
                unrecorded = sorted(run["correlationId"] for run in _settled_runs(root, names, target)
                                    if run["classification"] in holding and run["correlationId"] not in recorded)
            except NativeScenarioWindowsError as error:
                unrecorded = ["unreadable:" + str(error)]
            if unrecorded:
                reasons.append("unrecorded-outcome:" + unrecorded[0])
        for name in sorted(names):
            row = RECIPES[name]
            notes = []
            if row.get("refusal") is not None:
                notes.append("row-refused:" + str(row["refusal"]))
            missing = [key for key in row["artifactKeys"] if key in PACKAGE_KINDS and key not in ("targetPackage",)
                       and PACKAGE_KINDS[key] not in kinds]
            if missing:
                notes.append("set-lacks:" + ",".join(missing))
            if adapter.SCENARIO_ARTIFACT_KEYS.get(name) != frozenset(row["artifactKeys"]):
                notes.append("mcp-artifact-keys-differ")
            rows.setdefault(name, {"shapes": sorted(route_shapes(name), key=MCP_SHAPES.index), "reasons": notes, "requirements": []})
            rows[name]["requirements"].append(requirement_id)
        if any(rows[name]["reasons"] for name in names):
            reasons.append("rows-cannot-run:" + ",".join(sorted(name for name in names if rows[name]["reasons"])))
        report[requirement_id] = {"counts": not reasons and not candidate_refusals, "reasons": reasons,
                                  "scope": "limited" if limited else "full-native", "rows": sorted(names)}
        refusals.extend(requirement_id + ":" + reason for reason in reasons)
    for name, entry in rows.items():
        entry["counts"] = not entry["reasons"] and all(report[requirement]["counts"] for requirement in entry["requirements"])
    # The twins the set will need: one per static shape (any row of it; the first named here), then the longest and
    # the largest-evidence rows, which the direct passes decide (_mcp_route).
    twins = {shape: next((name for name in sorted(rows) if shape in rows[name]["shapes"] and not rows[name]["reasons"]), None)
             for shape in MCP_SHAPES if shape not in ("longest", "largest-evidence") and any(shape in entry["shapes"] for entry in rows.values())}
    twins.update({"longest": "decided-by-direct-passes", "largest-evidence": "decided-by-direct-passes"})
    return {"eligible": not refusals, "refusals": refusals, "head": head,
            "candidate": {"artifactSetId": artifact_set_id, "sourceSha": source, "productVersion": version, "targetPackage": target,
                          "equivalence": equivalence},
            "requirements": report, "rows": rows, "mcpTwins": twins}


def _settled_runs(root: Path, names: set[str], target: str) -> list[dict[str, Any]]:
    """Every settled run of these rows on this target package, named or not, read from the journals alone.

    A run still unsettled has no outcome to record yet; any other refusal of a matching run refuses the scan.
    """
    journals = root.joinpath(*_JOURNALS)
    executor = native_scenario_execution.ScenarioExecutor(journals, None)
    try:
        paths = sorted(journals.glob("*.json"))
    except OSError:
        raise NativeScenarioWindowsError("windows_matrix_journals_unavailable") from None
    runs = []
    for path in paths:
        correlation = path.name[:-len(".json")]
        try:
            _canonical_uuid(correlation, "windows_matrix_correlations_invalid")
            record = executor._read(correlation)
        except (NativeScenarioWindowsError, native_scenario_execution.ScenarioExecutionError, OSError, ValueError):
            continue  # Not a scenario journal of a readable row.
        if (record is None or record["plan"]["scenarioId"] not in names
                or record["plan"]["artifactIds"].get("targetPackage") != target):
            continue
        try:
            runs.append(_matrix_row(root, correlation))
        except NativeScenarioWindowsError as error:
            if not str(error).startswith("windows_matrix_row_unsettled:"):
                raise
    return runs


def _recorded_rows(root: Path, earlier: list[Mapping[str, Any]], requirement_id: str, source: str) -> set[str]:
    """The rows every recorded observation of this requirement and source named, retracted or not."""
    matrix = _matrix_module()
    named: set[str] = set()
    for item in earlier:
        if (item["requirementId"] != requirement_id or item["originalSourceSHA"] != source
                or not item["evidencePath"].startswith("/".join(_MATRIX_EVIDENCE) + "/")):
            continue
        try:
            matrix._verify_evidence(root, item["evidencePath"], item["evidenceHash"])
            document = json.loads(root.joinpath(*PurePosixPath(item["evidencePath"]).parts).read_bytes())
            named.update(row["correlationId"] for row in document["rows"])
        except (matrix.NativeAcceptanceMatrixError, OSError, ValueError, KeyError, TypeError):
            continue  # Evidence that no longer verifies names no row.
    return named


def _matrix_evidence(root: Path, requirement_id: str, document: Mapping[str, Any]) -> tuple[str, str]:
    matrix = _matrix_module()
    raw = (json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")
    digest = hashlib.sha256(raw).hexdigest()
    name = requirement_id + "-" + digest[:12] + ".json"
    path = root.joinpath(*_MATRIX_EVIDENCE, name)
    try:
        _private_directory(path.parent)
        if not os.path.lexists(path):
            # The ledger's own publish: a synced private temporary file linked create-only under the name, so an
            # interrupted write never leaves part of a document there.
            matrix._exclusive_write(path, raw)
    except (matrix.NativeAcceptanceMatrixError, OSError):
        if not os.path.lexists(path):
            raise NativeScenarioWindowsError("windows_matrix_evidence_unavailable") from None
    # Create-only: the same document again is the same evidence; anything else under its name refuses.
    try:
        same = native_scenario_bundle._hash(path) == digest
    except OSError:
        same = False
    _need(same, "windows_matrix_evidence_differs")
    return "/".join((*_MATRIX_EVIDENCE, name)), digest


def matrix_observation(root: Path | str, requirement_id: str, correlation_ids: Any, reviewer_attestation: str) -> dict[str, Any]:
    """The matrix-record input for one requirement, from collected rows; it records nothing itself.

    A passed observation needs every scenario of the requirement passed: each of its rows passed directly, and through
    MCP when it represents a route shape of the set (_mcp_route) or else by its MCP admission dry run (mcp_admission),
    all on one package, and every settled failed or unknown run of those rows on that package, named or not,
    already in a recorded observation of the requirement. A failed or unknown row yields a failed or unknown
    observation at once. Setup, stopped, refused, installed-package-unproven, approval-unproven, approval-unanswered,
    failed-before-task and failed-after-task rows never count. A failed-principal run is a failed one of its MATRIX_PRINCIPAL scenario alone,
    and of no other. An update run counts only with the package read after its task bound to an install journal of its clone (the
    target after a granted install, otherwise the base it started from), and its entry names both installs. A grant
    run also counts only with its approval proven, and its entry names it (approval-unproven otherwise).
    The attestation is the coordinator's, never this code's.
    """
    _need(isinstance(reviewer_attestation, str) and reviewer_attestation.strip() and len(reviewer_attestation) <= 240,
          "windows_matrix_attestation_invalid")
    _need(requirement_id not in MATRIX_PRODUCERS, "windows_matrix_other_producer:" + str(MATRIX_PRODUCERS.get(requirement_id)))
    root = Path(root).resolve()
    review = matrix_review(root, requirement_id, correlation_ids)
    requirement, requirements = _matrix_requirement(requirement_id)
    matrix = _matrix_module()
    states = review["scenarios"]
    results = {name: state for name, state in states.items() if state in ("failed", "unknown")}
    limited = MATRIX_LIMITED.get(requirement_id, ())
    if results:
        result = "failed" if "failed" in results.values() else "unknown"
        missing = sorted(set(requirement["requiredScenarios"]) - set(results))
    else:
        # TEST-008: no record is made of a harness failure, failed or passed; it names the scenario to rerun.
        harness = sorted(name for name, state in states.items() if state == "failed-harness")
        _need(not harness, "windows_matrix_harness_failure:" + "".join(harness[:1]))
        open_scenarios = [name for name, state in states.items() if state != "passed"]
        _need(not open_scenarios, "windows_matrix_incomplete:" + str(len(open_scenarios)))
        result, results, missing = "passed", dict(states), list(limited)
    counted = {name for scenario in results for name in MATRIX_SCENARIOS[requirement_id][scenario]}
    rows = [row for row in review["rows"] if row["scenarioId"] in counted and row["classification"] != "setup"]
    package = review["package"]
    _need(package is not None and rows, "windows_matrix_incomplete:" + str(len(states)))
    source = package["sourceSha"]
    if result == "passed":
        try:
            directory = matrix._existing_directory(root)
            earlier = [] if directory is None else matrix._records_read_only(directory, requirements)
            retracted = set() if directory is None else matrix._read_retractions(directory, requirements)
        except (matrix.NativeAcceptanceMatrixError, OSError):
            raise NativeScenarioWindowsError("windows_matrix_ledger_unavailable") from None
        # Recorded once: a passed record of this requirement and source that was not retracted refuses another.
        _need(not any(item["requirementId"] == requirement_id and item["originalSourceSHA"] == source and item["result"] == "passed"
                      and item["receiptId"] not in retracted for item in earlier), "windows_matrix_already_recorded")
        # Failed or unknown at once, so none is left out: a pass waits until every settled failed or unknown run of a
        # counted row on this package is in a recorded observation of this requirement, where it stands beside the pass.
        recorded = _recorded_rows(root, earlier, requirement_id, source)
        holding = {"failed", "unknown"} | ({"failed-principal"} if requirement_id in MATRIX_PRINCIPAL else set())
        unrecorded = sorted(run["correlationId"] for run in _settled_runs(root, counted, package["targetPackage"])
                            if run["classification"] in holding and run["correlationId"] not in recorded)
        _need(not unrecorded, "windows_matrix_unrecorded_outcome:" + "".join(unrecorded[:1]))
    artifacts = sorted({artifact for row in rows for artifact in row["packages"]})
    scope = "limited" if limited else "full-native"
    deployments = sorted({row["deploymentId"] for row in rows})
    environment = "windows-qemu-" + (deployments[0] if len(deployments) == 1 else
                                     str(len(deployments)) + "-clones-" + hashlib.sha256(",".join(deployments).encode()).hexdigest()[:12])
    # An update row's entry also names the base install it started from, the package that install admitted, its target's
    # install and the package read installed after its task: the base is a package of another source, so it is bound here
    # and never among the record's artifacts.
    document = {"schema": MATRIX_EVIDENCE_SCHEMA, "schemaVersion": 1, "requirementId": requirement_id,
                "platform": requirement["platform"], "result": result, "evidenceScope": scope, "package": package,
                "immutableArtifactIDs": artifacts, "scenarios": states,
                "rowsByScenario": {name: list(MATRIX_SCENARIOS[requirement_id][name]) for name in results},
                "mcpRoute": review["mcpRoute"],
                "rows": [{**{key: row.get(key) for key in ("correlationId", "scenarioId", "deploymentId", "route", "classification",
                                                           "receiptSha256", "exitCode", "stage", "failure", "polls", "collectedBytes")},
                          **({"update": row["update"]} if "update" in row else {}),
                          **({"approval": row["approval"]} if "approval" in row else {})} for row in review["rows"]]}
    verify_route_document(document)
    path, digest = _matrix_evidence(root, requirement_id, document)
    observation = {"requirementId": requirement_id, "platform": requirement["platform"], "originalSourceSHA": source,
                   "immutableArtifactIDs": artifacts, "evidencePath": path, "evidenceHash": digest, "environment": environment,
                   "result": result, "scenarioResults": results, "missingEvidence": missing,
                   "nextFixedCommand": "none" if result == "passed" else "inspect-evidence",
                   "reviewerAttestation": reviewer_attestation, "evidenceScope": scope}
    try:
        matrix._stored_observation(observation, requirements)
        matrix._verify_evidence(root, path, digest)
        matrix._verify_artifacts_readonly(root, artifacts, requirement["platform"], source, scope)
    except (matrix.NativeAcceptanceMatrixError, OSError, ValueError) as error:
        raise NativeScenarioWindowsError("windows_matrix_record_invalid") from error
    return observation


def main(argv: list[str] | None = None) -> int:
    """Print one matrix observation for review: the record input on stdout, the row review on stderr. Records nothing."""
    parser = argparse.ArgumentParser(prog="native_scenario_windows")
    actions = parser.add_subparsers(dest="action", required=True)
    observe = actions.add_parser("matrix-observation")
    observe.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
    observe.add_argument("--requirement", required=True)
    observe.add_argument("--reviewer-attestation", required=True)
    observe.add_argument("correlation", nargs="+")
    # Read only: whether MCP starts of these journaled operations would be admitted now (mcp_admission).
    admission = actions.add_parser("mcp-admission")
    admission.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
    admission.add_argument("correlation", nargs="+")
    # Read only, before a final sweep: whether a pass of each planned row on this frozen set would count at HEAD; exit 1
    # refuses the sweep (sweep_eligibility).
    eligibility = actions.add_parser("sweep-eligibility")
    eligibility.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
    eligibility.add_argument("--artifact-set", required=True)
    eligibility.add_argument("--requirement", action="append")
    options = parser.parse_args(argv)
    try:
        if options.action == "mcp-admission":
            results = [mcp_admission(options.root, correlation) for correlation in options.correlation]
            print(json.dumps(results, indent=2, sort_keys=True))
            return 0 if all(result["admitted"] for result in results) else 1
        if options.action == "sweep-eligibility":
            report = sweep_eligibility(options.root, options.artifact_set, options.requirement)
            print(json.dumps(report, indent=2, sort_keys=True))
            if not report["eligible"]:
                print(json.dumps({"refused": "windows_sweep_cannot_count:" + report["refusals"][0]}), file=sys.stderr)
            return 0 if report["eligible"] else 1
        print(json.dumps(matrix_review(options.root, options.requirement, options.correlation), indent=2, sort_keys=True), file=sys.stderr)
        observation = matrix_observation(options.root, options.requirement, options.correlation, options.reviewer_attestation)
    except NativeScenarioWindowsError as error:
        print(json.dumps({"refused": str(error)}), file=sys.stderr)
        return 1
    print(json.dumps(observation, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

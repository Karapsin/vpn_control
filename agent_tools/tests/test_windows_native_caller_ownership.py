"""TEST-001 causal private-caller regressions, with public Constant-only source projections.

Only canonical orchestration and physical custody run in owned inert source copies.
No Root source session, credential, transport, VM, app, or native acceptance is invoked.
The component return-boundary proof and full guarded Plan/driver proof are separate.
"""

import ast
import copy
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
import uuid
from pathlib import Path

from agent_tools import native_review_source_closure as canonical_custody
from agent_tools import native_scenario_execution as canonical_execution
from agent_tools import source_module_loader as canonical_loader
from agent_tools.tests import red_gate

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = Path(__file__).parent / "fixtures/windows_native_caller_ownership"
PROVENANCE_SHA = "db9f7de109c88ba36d317f8282488125b7de508ed1eac313643b832776d0a6fd"
PROVENANCE_BYTES = 1475
S = "b6122f4e5a1bdb4fdad2824db22493b4c7bab08e"
D = None
TREE = {}
MATERIAL = None
VERSIONS = {}
SRC = {}
E = None
REFS = None


def fixture_material(directory=FIXTURE):
    provenance_path = directory / "provenance.json"
    raw = provenance_path.read_bytes()
    if (
        len(raw) != PROVENANCE_BYTES
        or hashlib.sha256(raw).hexdigest() != PROVENANCE_SHA
    ):
        raise ValueError("caller_fixture_provenance_changed")
    provenance = json.loads(raw)
    if (
        set(provenance)
        != {"schemaVersion", "kind", "files", "origin", "executionScope"}
        or provenance["schemaVersion"] != 1
        or provenance["kind"] != "authenticated-private-caller-public-projection"
    ):
        raise ValueError("caller_fixture_provenance_schema")
    expected = {
        "caller-v1.before.source",
        "caller-v2.before.source",
        "caller-v3.fixed.source",
        "projection.json",
        "cases.json",
    }
    if set(provenance["files"]) != expected:
        raise ValueError("caller_fixture_file_set")
    held = {}
    for name, row in provenance["files"].items():
        path = directory / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("caller_fixture_file_kind")
        body = path.read_bytes()
        if (
            len(body) != row["bytes"]
            or hashlib.sha256(body).hexdigest() != row["sha256"]
        ):
            raise ValueError("caller_fixture_bytes_changed")
        held[name] = body
    projection = json.loads(held["projection.json"])
    cases = json.loads(held["cases.json"])
    if (
        set(projection) != {"schemaVersion", "kind", "versions"}
        or projection["schemaVersion"] != 1
        or projection["kind"] != "constant-only-public-role-projection"
        or set(projection["versions"]) != {"v1", "v2", "v3"}
    ):
        raise ValueError("caller_fixture_projection_schema")
    if (
        cases.get("schemaVersion") != 1
        or cases.get("privacyRolesOnly") is not True
        or cases.get("nativeOrCredentialOrRootSourceSession") is not False
    ):
        raise ValueError("caller_fixture_cases_schema")
    sources = {}
    for version, name in cases["variants"].items():
        body = held[name]
        parsed = ast.parse(body)
        constants = [n for n in ast.walk(parsed) if isinstance(n, ast.Constant)]
        seen = set()
        for row in projection["versions"][version]:
            if (
                set(row) != {"constantOrdinal", "role", "publicValue"}
                or type(row["constantOrdinal"]) is not int
                or row["constantOrdinal"] in seen
                or not 0 <= row["constantOrdinal"] < len(constants)
                or constants[row["constantOrdinal"]].value != row["publicValue"]
            ):
                raise ValueError("caller_fixture_role_projection")
            seen.add(row["constantOrdinal"])
        sources[version] = body
    return {
        "sources": sources,
        "projection": projection,
        "provenance": provenance,
        "held": held,
    }


def public_loader_name(tag):
    tree = TREE[tag]
    assignments = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "loader_name" for t in n.targets)
        and isinstance(n.value, ast.Constant)
    ]
    if assignments:
        return assignments[0].value.value
    calls = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "ModuleType"
        and n.args
        and isinstance(n.args[0], ast.Constant)
    ]
    if len(calls) != 1:
        raise ValueError("caller_fixture_loader_shape")
    return calls[0].args[0].value


def need(x, r):
    if not x:
        raise ValueError(r)


def run_nodes(nodes, g):
    exec(
        compile(
            ast.fix_missing_locations(
                ast.Module(body=copy.deepcopy(nodes), type_ignores=[])
            ),
            "<authenticated-actual-consumer>",
            "exec",
        ),
        g,
    )


def one(tree, pred):
    a = [n for n in ast.walk(tree) if pred(n)]
    assert len(a) == 1, [(type(n).__name__, getattr(n, "lineno", None)) for n in a]
    return a[0]


def fn(tree, name):
    return one(tree, lambda n: isinstance(n, ast.FunctionDef) and n.name == name)


def plan(scenario="windows-ordinary-qualification"):
    return {
        "scenarioId": scenario,
        "host": "fixture-host",
        "environment": "fixture",
        "bundleHash": "a" * 64,
        "artifactIds": {"bundleManifest": "sha256-" + "a" * 64},
        "correlationId": str(uuid.uuid4()),
        "bundleManifestLocationId": "location-" + "b" * 64,
    }


class Driver:
    def __init__(self):
        self.calls = []
        self.identity = E.JobIdentity("owned-inert-job", 123, 456, "/owned/receipt")

    def submit(self, p):
        self.calls.append("submit")
        return self.identity

    def discover(self, p):
        self.calls.append("discover")
        return self.identity

    def observe(self, p, i):
        self.calls.append("observe")
        r = {**p.as_dict(), **i.as_dict(), "exitCode": 0}
        r.pop("receiptPath")
        return E.DriverObservation(E.ObservationStatus.TERMINAL, "owned_terminal", i, r)

    def collect(self, p, i):
        self.calls.append("collect")
        raw = json.dumps(
            {
                "schema": "vpn-control." + p.scenario_id + ".receipt",
                "scenarioId": p.scenario_id,
                "correlationId": p.correlation_id,
                "result": "passed",
            }
        )
        return {
            "state": "collected",
            "scenarioId": p.scenario_id,
            "correlationId": p.correlation_id,
            "result": "passed",
            "exitCode": 0,
            "actualReceiptRaw": raw,
            "actualReceiptSha256": hashlib.sha256(raw.encode()).hexdigest(),
        }

    def wait_uac_pending(self, *a):
        self.calls.append("UAC_FRONTIER")
        raise RuntimeError("inert_UAC_denied")


def held(path, digest, *a, **kw):
    b = Path(path).read_bytes()
    need(hashlib.sha256(b).hexdigest() == digest, "fixture_pin")
    return b


def save_at(base, name, value):
    b = (
        value
        if isinstance(value, bytes)
        else (json.dumps(value, sort_keys=True) + "\n").encode()
    )
    p = base / name
    p.write_bytes(b)
    return {"path": str(p), "sha256": hashlib.sha256(b).hexdigest()}


def r1(tag, mode):
    with tempfile.TemporaryDirectory(prefix="r1-", dir=D) as td:
        root = Path(td)
        base = root / "caller"
        base.mkdir()
        pdata = plan()
        pp = E.ScenarioPlan.from_mapping(pdata)
        driver = Driver()
        ex = E.ScenarioExecutor(root / ".rag_index/native-scenario-executions", driver)
        ex.start(pdata)
        driver.calls.clear()
        if mode == "--collect":
            with ex._journal_lock():
                rec = ex._require(pp.correlation_id)
                ex._apply_observation(
                    rec, pp, driver.identity, driver.observe(pp, driver.identity)
                )
                ex._write(rec)
            driver.calls.clear()
        raw = json.dumps(
            {
                "schemaVersion": 1,
                "sourceSha": S,
                "callerSha256": "c" * 64,
                "requestSha256": "d" * 64,
                "originalMode": "--context",
                "stopAfter": "context",
                "plan": pdata,
                "scenarioInput": None,
            },
            sort_keys=True,
        ).encode()
        fence = base / ("start-" + pp.correlation_id + ".intent.json")
        fence.write_bytes(raw)
        owned = base / ("owned-" + pp.correlation_id + ".json")
        owned.write_text(
            json.dumps(
                {
                    "sourceSha": S,
                    "plan": pdata,
                    "startFenceSha256": hashlib.sha256(raw).hexdigest(),
                    "duplicate": False,
                }
            )
        )
        request = {
            "plan": pdata,
            "originalStartRequest": {
                "path": str(fence),
                "sha256": hashlib.sha256(raw).hexdigest(),
            },
            "originalOwnership": {
                "path": str(owned),
                "sha256": hashlib.sha256(owned.read_bytes()).hexdigest(),
            },
        }

        def denied(*a):
            raise FileNotFoundError("owned_local_packages_and_bundle_are_absent")

        g = {
            "mode": mode,
            "request": request,
            "execution": E,
            "windows": types.SimpleNamespace(
                scenario_input=denied,
                admitted_packages=denied,
                RECIPES={pdata["scenarioId"]: {}},
            ),
            "need": need,
            "root": root,
            "base": base,
            "expected": S,
            "machine": "fixture",
            "SCENARIOS": {"--context": pdata["scenarioId"]},
            "json": json,
            "held": held,
            "typed": None,
            "executor": ex,
            "plan": pp,
            "BUNDLE_SHA": pp.bundle_hash,
            "BUNDLE_ARTIFACT": pp.artifact_ids["bundleManifest"],
            "BUNDLE_LOCATION": pp.bundle_manifest_location_id,
        }
        gate = one(
            TREE[tag],
            lambda n: (
                isinstance(n, ast.If)
                and any(
                    isinstance(k, ast.Assign)
                    and any(
                        isinstance(z, ast.Name) and z.id == "preplan" for z in k.targets
                    )
                    for k in ast.walk(n)
                )
                and "mode" in ast.unparse(n.test)
                and len(n.body) > 1
            ),
        )
        run_nodes([gate], g)
        if tag == "fixed":
            observer = one(
                TREE[tag],
                lambda n: (
                    isinstance(n, ast.If)
                    and any(
                        isinstance(k, ast.Assign)
                        and any(
                            isinstance(z, ast.Name) and z.id == "original_proof"
                            for z in k.targets
                        )
                        for k in n.body
                    )
                ),
            )
            run_nodes([observer], g)
        # Keep exact canonical dispatch statements; omit only new-start else (not selected in these observer modes).
        dispatch = one(
            TREE[tag],
            lambda n: (
                isinstance(n, ast.If) and ast.unparse(n.test) == "mode == '--status'"
            ),
        )
        dispatch = copy.deepcopy(dispatch)
        dispatch.orelse[0].orelse = []
        run_nodes([dispatch], g)
        assert (
            "submit" not in driver.calls
            and driver.calls
            and set(driver.calls) <= {"observe", "collect"}
            and g["result"]["state"] == "terminal"
        ), driver.calls


def r1_bundle(tag, mode):
    def chosen(n):
        return (
            isinstance(n, ast.Expr)
            and isinstance(n.value, ast.Call)
            and (
                (
                    isinstance(n.value.func, ast.Name)
                    and n.value.func.id == "held"
                    and "BUNDLE_PATH" in ast.unparse(n)
                )
                or (
                    isinstance(n.value.func, ast.Attribute)
                    and n.value.func.attr == "verified_bundle"
                )
            )
        )

    def project(nodes):
        out = []
        for n in nodes:
            if chosen(n):
                out.append(copy.deepcopy(n))
            elif isinstance(n, ast.If):
                body, other = project(n.body), project(n.orelse)
                if body or other:
                    out.append(
                        ast.If(
                            test=copy.deepcopy(n.test),
                            body=body or [ast.Pass()],
                            orelse=other,
                        )
                    )
            elif isinstance(n, ast.Try):
                out.extend(project(n.body))
        return out

    nodes = project(TREE[tag].body)
    calls = []

    def denied(*a):
        calls.append("LOCAL_BUNDLE")
        raise FileNotFoundError("owned_local_bundle_absent")

    g = {
        "mode": mode,
        "report": None,
        "held": denied,
        "BUNDLE_PATH": Path("/owned/missing-manifest"),
        "BUNDLE_SHA": "a" * 64,
        "windows": types.SimpleNamespace(verified_bundle=denied),
        "root": Path("/owned"),
        "plan": None,
        "resolver": None,
    }
    try:
        run_nodes(nodes, g)
    except FileNotFoundError:
        assert mode == "--target", calls
        return
    assert mode in {"--status", "--collect"} and not calls, calls


def r2(tag, current, original):
    tree = TREE[tag]
    assignment = one(
        tree,
        lambda n: (
            isinstance(n, ast.Assign)
            and any(isinstance(x, ast.Name) and x.id == "report" for x in n.targets)
            and isinstance(n.value, ast.Dict)
            and any(
                isinstance(k, ast.Constant) and k.value == "stopAfter"
                for k in n.value.keys
            )
        ),
    )
    pp = E.ScenarioPlan.from_mapping(plan())
    g = {
        "mode": current,
        "original_mode": original,
        "original_stop": "context" if original == "--context" else None,
        "result": {"state": "terminal"},
        "expected": S,
        "j": {"exitCode": 0, "state": "terminal", "collection": {"state": "complete"}},
        "plan": pp,
        "typed": None,
        "journal_path": Path("/owned/journal"),
        "journal": b"owned",
        "hashlib": hashlib,
        "action": "none",
    }
    run_nodes([assignment], g)
    assert g["report"]["stopAfter"] == ("context" if original == "--context" else None)


def r3(tag, kind):
    with tempfile.TemporaryDirectory(prefix="r3-", dir=D) as td:
        root = Path(td)
        base = root / "caller"
        base.mkdir()
        pdata = plan("windows-public-update.different-admin")
        pp = E.ScenarioPlan.from_mapping(pdata)
        driver = Driver()
        real = E.ScenarioExecutor(
            root / ".rag_index/native-scenario-executions", driver
        )
        if kind == "existing":
            real.start(pdata)
            driver.calls.clear()

        class Race:
            def start(self, p):
                real.start(p)
                return real.start(p)

            def status(self, c):
                return real.status(c)

            def collect(self, c):
                return real.collect(c)

        def admitted(*a):
            if kind == "between_checks":
                real.start(pdata)

        proof = types.SimpleNamespace(close=lambda: None)
        owners = [("reservation", proof)]
        g = {
            "request": {"originalStartRequest": None, "originalOwnership": None},
            "base": base,
            "root": root,
            "plan": pp,
            "plan_data": pdata,
            "os": os,
            "json": json,
            "hashlib": hashlib,
            "request_raw": b"owned-request",
            "expected": S,
            "caller_sha": "c" * 64,
            "mode": "--different-admin-review",
            "original_stop": None,
            "typed": None,
            "windows": types.SimpleNamespace(
                admit_start=admitted,
                RECIPES={pdata["scenarioId"]: {"deadlineSeconds": 1}},
            ),
            "resolver": lambda p: None,
            "guard": lambda: None,
            "executor": Race() if kind == "duplicate_return" else real,
            "save": lambda n, v: save_at(base, n, v),
            "need": need,
            "driver": driver,
            "action": "none" if kind == "fresh" else "review",
            "time": time,
            "proof": proof,
            "owners": owners,
            "re": __import__("re"),
        }
        dispatch = one(
            TREE[tag],
            lambda n: (
                isinstance(n, ast.If) and ast.unparse(n.test) == "mode == '--status'"
            ),
        )
        start = dispatch.orelse[0].orelse
        try:
            run_nodes(start, g)
        except ValueError as e:
            if kind != "fresh" and str(e) in {
                "preexisting_canonical_original_refused",
                "canonical_duplicate_original_refused",
            }:
                assert "UAC_FRONTIER" not in driver.calls
                return
            raise
        if kind != "fresh":
            raise AssertionError(("unowned duplicate adopted", driver.calls))
        assert (
            g["result"]["state"] == "terminal"
            and driver.calls.count("submit") == 1
            and "UAC_FRONTIER" not in driver.calls
        ), driver.calls


def r4(tag, kind):
    with tempfile.TemporaryDirectory(prefix="r4-", dir=D) as td:
        root = Path(td)
        tools = root / "agent_tools"
        tools.mkdir()
        base = root / "evidence"
        base.mkdir()
        op = "inert-owned"
        name = public_loader_name(tag)
        for file in ["source_module_loader.py", "native_review_source_closure.py"]:
            shutil.copyfile(D / "references" / file, tools / file)
        foreign = types.ModuleType("_foreign_owned_fixture")
        old_marker = sys.modules.get("_fixture_foreign_marker")
        sys.modules["_fixture_foreign_marker"] = foreign
        entry = '"""Inert source fixture: no SDK/native callable."""\n'
        if kind == "replace":
            entry += (
                "import sys\nsys.modules["
                + repr(name)
                + "]=sys.modules['_fixture_foreign_marker']\n"
            )
        if kind == "session_failure":
            entry += "raise RuntimeError('inert_entry_acquisition_failure')\n"
        (tools / "ssh_direct_nested_channel.py").write_text(entry)
        manifest = {
            str(p): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in tools.glob("*.py")
        }
        frozen_fd = []

        class Frozen:
            def __init__(self, r):
                self.fd = -1

            def acquire(self):
                self.fd = os.open(tools / "ssh_direct_nested_channel.py", os.O_RDONLY)
                frozen_fd.append(self.fd)

            def guard(self):
                pass

            def close(self):
                if self.fd >= 0:
                    os.close(self.fd)
                    self.fd = -1
                if kind == "close_failure":
                    raise RuntimeError("inert_owned_close_failure")

        path_before = list(sys.path)
        modules_before = {
            k: v for k, v in sys.modules.items() if k.startswith("_vpn_source_")
        }
        sentinel = None
        if kind == "collision":
            sys.modules[name] = foreign
        if kind == "evidence_collision":
            sentinel = base / ("physical-preflight-" + op)
            sentinel.mkdir()
            (sentinel / "foreign.txt").write_text("foreign-purpose")
        src = MATERIAL["sources"][VERSIONS[tag]]
        g = {
            "root": root,
            "Frozen37": Frozen,
            "owners": [],
            "sys": sys,
            "hashlib": hashlib,
            "manifest": manifest,
            "Path": Path,
            "types": types,
            "source": None,
            "loader": None,
            "evidence": None,
            "mode": "--physical-preflight",
            "base": base,
            "operation": op,
            "caller_path": SRC[tag],
            "caller_sha": hashlib.sha256(src).hexdigest(),
            "caller_raw": src,
            "json": json,
            "os": os,
            "expected": S,
            "failure": None,
            "report": None,
            "re": re,
            "need": need,
            "normalized": lambda x: x,
            "path_before": path_before,
            "loader_name": name,
            "loader_installed": False,
            "evidence_created": False,
        }
        outer = next(n for n in TREE[tag].body if isinstance(n, ast.Try))
        try:
            caught = None
            try:
                run_nodes([outer], g)
            except BaseException as error:
                caught = error
            flags = {
                "noSpuriousNameError": not isinstance(caught, NameError),
                "evidenceAcquisitionFailurePreserved": kind != "evidence_collision"
                or isinstance(caught, FileExistsError),
                "pathRestored": sys.path == path_before,
                "namespaceOwnershipPreserved": (
                    sys.modules.get(name) is foreign
                    if kind in {"collision", "replace"}
                    else name not in sys.modules
                ),
                "foreignEvidenceUntouched": sentinel is None
                or sorted(x.name for x in sentinel.iterdir()) == ["foreign.txt"],
                "sourceNamespaceClosed": all(
                    k in modules_before
                    for k in sys.modules
                    if k.startswith("_vpn_source_")
                ),
                "sourceClosed": g.get("source") is None or g["source"].closed,
                "allExplicitFDsClosed": True,
            }
            all_fds = list(frozen_fd) + (
                g["source"].held.fds if g.get("source") is not None else []
            )
            for fd in all_fds:
                try:
                    os.fstat(fd)
                except OSError:
                    pass
                else:
                    flags["allExplicitFDsClosed"] = False
            assert all(flags.values()), flags
        finally:
            sys.path[:] = path_before
            if sys.modules.get(name) is foreign or sys.modules.get(name) is g.get(
                "loader"
            ):
                sys.modules.pop(name, None)
            if old_marker is None:
                sys.modules.pop("_fixture_foreign_marker", None)
            else:
                sys.modules["_fixture_foreign_marker"] = old_marker


def r5_publication(tag, kind):
    expected = "a" * 40
    if tag == "before":
        # Exact inherited actual publication if-statement, supplied deterministic Git observations only.
        node = one(
            TREE[tag],
            lambda n: (
                isinstance(n, ast.If)
                and isinstance(n.test, ast.Attribute)
                and n.test.attr == "returncode"
                and isinstance(n.test.value, ast.Call)
                and any(
                    isinstance(a, ast.Constant) and a.value == "merge-base"
                    for a in n.test.value.args
                )
            ),
        )
        calls = []

        def git(*args, **kw):
            calls.append(args)
            return types.SimpleNamespace(returncode=0, stdout=b"")

        run_nodes([node], {"git": git, "expected": expected})
        assert kind == "exact", "stale ancestor accepted"
    else:
        g = {}
        run_nodes([fn(TREE[tag], "exact_publication")], g)
        row = expected + "\trefs/heads/ci/" + expected[:12] + "\n"
        if kind == "stale":
            row = "b" * 40 + "\trefs/heads/dev\n"
        if kind == "foreign":
            row = expected + "\trefs/heads/main\n"
        if kind == "duplicate":
            row += row
        assert g["exact_publication"](row, expected) == (kind == "exact")


def r5_owned_git(tag):
    with tempfile.TemporaryDirectory(prefix="r5-", dir=D) as td:
        root = Path(td)
        repo = root / "repo"
        remote = root / "remote.git"
        repo.mkdir()

        def cmd(*a):
            return subprocess.run(
                ["git", *a], cwd=repo, capture_output=True, check=True
            ).stdout

        cmd("init", "-q")
        cmd("config", "user.email", "owned-fixture@example.invalid")
        cmd("config", "user.name", "Owned Fixture")
        (repo / "agent_tools").mkdir()
        (repo / "agent_tools/a.py").write_text("fixture=1\n")
        (repo / "gradle.properties").write_text("version=fixture\n")
        cmd("add", ".")
        cmd("commit", "-qm", "owned inert fixture")
        head = cmd("rev-parse", "HEAD").decode().strip()
        cmd("init", "--bare", "-q", str(remote))
        cmd("remote", "add", "origin", str(remote))
        cmd("push", "-q", "origin", "HEAD:refs/heads/ci/" + head[:12])
        cmd("update-ref", "refs/remotes/origin/dev", head)
        (repo / "gradle.properties").write_text("dirty owned out-of-agent path\n")
        tree = copy.deepcopy(TREE[tag])
        cut = next(
            i
            for i, n in enumerate(tree.body)
            if isinstance(n, ast.ClassDef) and n.name == "Frozen37"
        )
        nodes = tree.body[:cut]
        # Finite role-only substitutions: exact authorized source/checkout and self-capture prefix omitted; no guard predicate edit.
        start = next(
            i
            for i, n in enumerate(nodes)
            if isinstance(n, ast.FunctionDef) and n.name == "git"
        )
        nodes = nodes[start:]
        g = {
            "root": repo,
            "expected": head,
            "subprocess": subprocess,
            "Path": Path,
            "os": os,
            "stat": __import__("stat"),
            "hashlib": hashlib,
            "mode": "--physical-preflight",
            "MODES": {"--physical-preflight"},
        }
        try:
            run_nodes(nodes, g)
        except SystemExit as e:
            assert str(e) == "agent tools dirty"
            return
        raise AssertionError("whole actual prefix accepted out-of-agent dirty worktree")


def r3_adapter_guard(tag):
    with tempfile.TemporaryDirectory(prefix="r3-guard-", dir=D) as td:
        root = Path(td)
        tools = root / "agent_tools"
        tools.mkdir()
        base = root / "caller"
        base.mkdir()
        for name in REFS["files"]:
            shutil.copyfile(D / "references" / name, tools / name)
        entry = tools / "ssh_direct_nested_channel.py"
        entry.write_text('"""Owned inert entry; no transport implementation."""\n')
        manifest = {
            str(p): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in tools.glob("*.py")
        }
        loader = types.ModuleType("_owned_r3_loader_" + uuid.uuid4().hex)
        loader.__file__ = str(tools / "source_module_loader.py")
        sys.modules[loader.__name__] = loader
        exec(
            compile(
                Path(loader.__file__).read_bytes(),
                loader.__file__,
                "exec",
                dont_inherit=True,
            ),
            loader.__dict__,
        )
        source = loader.SourceSession(
            tools, "ssh_direct_nested_channel", expected_sources=manifest
        )
        try:
            raw_engine = source.load("native_scenario_execution")
            calls = []

            class Inert:
                def submit(self, p):
                    calls.append("submit")
                    entry.write_text(
                        entry.read_text() + "# actual owned source drift\n"
                    )
                    return raw_engine.JobIdentity(
                        "inert-owned", 123, 456, "/owned/receipt"
                    )

            driver = Inert()
            pdata = plan("windows-msi-base-reset")
            pp = raw_engine.ScenarioPlan.from_mapping(pdata)
            if tag == "before":
                executor = loader.Adapter(
                    tools, "native_scenario_execution", session=source
                ).ScenarioExecutor(
                    root / ".rag_index/native-scenario-executions", driver
                )
            else:
                f = {
                    "source": source,
                    "root": root,
                    "manifest": manifest,
                    "hashlib": hashlib,
                    "types": types,
                    "need": need,
                }
                run_nodes([fn(TREE[tag], "stock_executor")], f)
                executor = f["stock_executor"](driver)
            proof = types.SimpleNamespace(close=lambda: None)
            g = {
                "request": {"originalStartRequest": None, "originalOwnership": None},
                "base": base,
                "root": root,
                "plan": pp,
                "plan_data": pdata,
                "os": os,
                "json": json,
                "hashlib": hashlib,
                "request_raw": b"owned-request",
                "expected": S,
                "caller_sha": "c" * 64,
                "mode": "--target",
                "original_stop": None,
                "typed": None,
                "windows": types.SimpleNamespace(
                    admit_start=lambda *a: None,
                    RECIPES={pdata["scenarioId"]: {"deadlineSeconds": 1}},
                ),
                "resolver": lambda p: None,
                "guard": source.guard,
                "executor": executor,
                "save": lambda n, v: save_at(base, n, v),
                "need": need,
                "driver": driver,
                "action": "none",
                "time": time,
                "proof": proof,
                "owners": [("reservation", proof)],
                "re": re,
            }
            dispatch = one(
                TREE[tag],
                lambda n: (
                    isinstance(n, ast.If)
                    and ast.unparse(n.test) == "mode == '--status'"
                ),
            )
            caught = None
            try:
                run_nodes(dispatch.orelse[0].orelse, g)
            except BaseException as e:
                caught = e
            assert caught is not None and calls == ["submit"], (
                "must exercise actual post-return source fault"
            )
            owned_path = base / ("owned-" + pp.correlation_id + ".json")
            assert owned_path.exists(), "owned canonical reply lost before postguard"
            value = json.loads(owned_path.read_bytes())
            assert value["duplicate"] is False and value["plan"] == pdata
        finally:
            source.close()
            sys.modules.pop(loader.__name__, None)
            for fd in source.held.fds:
                try:
                    os.fstat(fd)
                except OSError:
                    pass
                else:
                    raise AssertionError("owned SourceSession FD leaked")


def full_guarded_branch(
    tag, drift, *, stop_at_fence=False, check_factory_integrity=False
):
    with tempfile.TemporaryDirectory(prefix="v3-guarded-", dir=D) as td:
        root = Path(td)
        tools = root / "agent_tools"
        tools.mkdir()
        base = root / "caller"
        base.mkdir()
        for name in REFS["files"]:
            shutil.copyfile(D / "references" / name, tools / name)
        entry = tools / "ssh_direct_nested_channel.py"
        entry.write_text('"""Owned inert entry. No native or transport."""\n')
        driver_source = """import json,hashlib\nfrom . import native_scenario_execution as e\nclass Inert:\n def submit(self,p):return e.JobIdentity('inert-owned',123,456,'/owned/receipt')\n def discover(self,p):return e.JobIdentity('inert-owned',123,456,'/owned/receipt')\n def observe(self,p,i):\n  r={**p.as_dict(),**i.as_dict(),'exitCode':0};r.pop('receiptPath')\n  return e.DriverObservation(e.ObservationStatus.TERMINAL,'inert_terminal',i,r)\n def collect(self,p,i):\n  raw=json.dumps({'schema':'vpn-control.'+p.scenario_id+'.receipt','scenarioId':p.scenario_id,'correlationId':p.correlation_id,'result':'passed'})\n  return {'state':'collected','scenarioId':p.scenario_id,'correlationId':p.correlation_id,'result':'passed','exitCode':0,'actualReceiptRaw':raw,'actualReceiptSha256':hashlib.sha256(raw.encode()).hexdigest()}\n"""
        (tools / "inert_driver.py").write_text(driver_source)
        sessions = []
        loaders = []
        calls = []
        baseline_path = list(sys.path)

        def current_fixture():
            manifest = {
                str(p): hashlib.sha256(p.read_bytes()).hexdigest()
                for p in tools.glob("*.py")
            }
            loader = types.ModuleType("_owned_v3_loader_" + uuid.uuid4().hex)
            loader.__file__ = str(tools / "source_module_loader.py")
            sys.modules[loader.__name__] = loader
            loaders.append(loader)
            exec(
                compile(
                    Path(loader.__file__).read_bytes(),
                    loader.__file__,
                    "exec",
                    dont_inherit=True,
                ),
                loader.__dict__,
            )
            source = loader.SourceSession(
                tools, "ssh_direct_nested_channel", expected_sources=manifest
            )
            sessions.append(source)
            execution = loader.Adapter(
                tools, "native_scenario_execution", session=source
            )
            driver = loader.Adapter(tools, "inert_driver", session=source).Inert()
            f = {
                "source": source,
                "root": root,
                "manifest": manifest,
                "hashlib": hashlib,
                "types": types,
                "need": need,
            }
            run_nodes([fn(TREE[tag], "stock_executor")], f)
            return source, execution, driver, f["stock_executor"]

        try:
            source, execution, driver, factory = current_fixture()
            pdata = plan("windows-msi-base-reset")
            pp = execution.ScenarioPlan.from_mapping(pdata)
            # Actual Adapter retrieval instruments Plan.as_dict; no method/function override or rawPlan substitution.
            assert pp.as_dict.__code__.co_filename.endswith(
                "source_module_loader.py"
            ), "Plan must be actually guarded"
            assert driver.submit.__code__.co_filename.endswith(
                "source_module_loader.py"
            ), "driver must be normally guarded"
            if check_factory_integrity:
                check_stock_executor_factory(source, factory, driver)
            executor = factory(driver)
            proof = types.SimpleNamespace(close=lambda: None)

            class InterruptedAfterFence(BaseException):
                pass

            def admit_start(*args):
                if stop_at_fence:
                    raise InterruptedAfterFence()

            def retained(name, value):
                out = save_at(base, name, value)
                calls.append(name)
                if name == "start-reply.private.json" and drift:
                    # Actual owned held bytes change strictly AFTER stock start+rawreply save, BEFORE ownership construction.
                    entry.write_text(
                        entry.read_text() + "# actual return-frontier source drift\n"
                    )
                return out

            g = {
                "request": {"originalStartRequest": None, "originalOwnership": None},
                "base": base,
                "root": root,
                "plan": pp,
                "plan_data": pdata,
                "os": os,
                "json": json,
                "hashlib": hashlib,
                "request_raw": b"owned-request",
                "expected": S,
                "caller_sha": "c" * 64,
                "mode": "--target",
                "original_stop": None,
                "typed": None,
                "windows": types.SimpleNamespace(
                    admit_start=admit_start,
                    RECIPES={pdata["scenarioId"]: {"deadlineSeconds": 1}},
                ),
                "resolver": lambda p: (_ for _ in ()).throw(
                    AssertionError("no new bundle resolver")
                ),
                "guard": source.guard,
                "executor": executor,
                "save": retained,
                "need": need,
                "driver": driver,
                "action": "none",
                "time": time,
                "proof": proof,
                "owners": [("reservation", proof)],
                "re": re,
            }
            dispatch = one(
                TREE[tag],
                lambda n: (
                    isinstance(n, ast.If)
                    and ast.unparse(n.test) == "mode == '--status'"
                ),
            )
            caught = None
            try:
                run_nodes(dispatch.orelse[0].orelse, g)
            except BaseException as e:
                caught = e
            fence = base / ("start-" + pdata["correlationId"] + ".intent.json")
            owned = base / ("owned-" + pdata["correlationId"] + ".json")
            if stop_at_fence:
                assert isinstance(caught, InterruptedAfterFence), caught
                assert not calls and not owned.exists() and fence.is_file()
                original = fence.read_bytes()
                assert json.loads(original)["plan"] == pdata
                journal = (
                    root
                    / ".rag_index/native-scenario-executions"
                    / (pdata["correlationId"] + ".json")
                )
                assert not journal.exists(), (
                    "the admitted stock executor must be uncalled"
                )
                try:
                    run_nodes(dispatch.orelse[0].orelse, g)
                except FileExistsError:
                    pass
                else:
                    raise AssertionError("an interrupted fenced start was replayed")
                assert (
                    not calls
                    and not owned.exists()
                    and not journal.exists()
                    and fence.read_bytes() == original
                )
                return
            if drift:
                assert isinstance(caught, ValueError), (
                    "real drift must be refused by source custody",
                    caught,
                )
            else:
                assert caught is None, (type(caught).__name__, str(caught))
            assert (base / "start-reply.private.json").exists(), (
                "actual raw reply must be retained"
            )
            assert owned.exists(), (
                "guarded Plan lost ownership before receipt retention"
            )
            value = json.loads(owned.read_bytes())
            assert value["duplicate"] is False and value["plan"] == pdata
            if not drift:
                assert g["result"]["state"] == "terminal", (
                    "clean normal guarded composition must pass"
                )
            # Original-only recovery on a fresh owned source fixture (not a Root source qualification), no artifacts available.
            source.close()
            source2, execution2, driver2, factory2 = current_fixture()
            ex2 = factory2(driver2)
            request = {
                "plan": pdata,
                "originalStartRequest": {
                    "path": str(fence),
                    "sha256": hashlib.sha256(fence.read_bytes()).hexdigest(),
                },
                "originalOwnership": {
                    "path": str(owned),
                    "sha256": hashlib.sha256(owned.read_bytes()).hexdigest(),
                },
            }
            observer = one(
                TREE[tag],
                lambda n: (
                    isinstance(n, ast.If)
                    and any(
                        isinstance(k, ast.Assign)
                        and any(
                            isinstance(z, ast.Name) and z.id == "original_proof"
                            for z in k.targets
                        )
                        for k in n.body
                    )
                ),
            )
            dispatch = one(
                TREE[tag],
                lambda n: (
                    isinstance(n, ast.If)
                    and ast.unparse(n.test) == "mode == '--status'"
                ),
            )
            only_observer = copy.deepcopy(dispatch)
            only_observer.orelse[0].orelse = []
            for mode in ["--status", "--collect"]:
                h = {
                    "mode": mode,
                    "request": request,
                    "held": held,
                    "json": json,
                    "need": need,
                    "SCENARIOS": {"--target": pdata["scenarioId"]},
                    "expected": S,
                    "base": base,
                    "executor": ex2,
                }
                if tag == "fixed":
                    check_observer_binding(observer, h, owned)
                run_nodes([observer], h)
                h["plan"] = execution2.ScenarioPlan.from_mapping(h["plan_data"])
                source2.guard()
                run_nodes([only_observer], h)
                assert h["result"]["state"] == "terminal", h["result"]
            return {
                "guardedPlan": True,
                "guardedDriver": True,
                "drift": drift,
                "rawReplyRetained": True,
                "ownedRetained": True,
                "statusAndCollectRecovered": True,
                "noPackageOrBundlePresent": True,
            }
        finally:
            for source in reversed(sessions):
                source.close()
                for fd in source.held.fds:
                    try:
                        os.fstat(fd)
                    except OSError:
                        pass
                    else:
                        raise AssertionError("explicit owned source FD leaked")
                assert not any(
                    n == source.prefix or n.startswith(source.prefix + ".")
                    for n in sys.modules
                )
            for loader in loaders:
                assert sys.modules.get(loader.__name__) is loader
                sys.modules.pop(loader.__name__)
            assert sys.path == baseline_path, "owned test changed sys.path"


def check_stock_executor_factory(source, factory, driver):
    module = source.load("native_scenario_execution")
    raw_path, raw = source.cache[module.__name__]
    methods = ("__init__", "start", "status", "collect")
    for name in methods:
        original = getattr(module.ScenarioExecutor, name)

        def wrong_implementation(*args):
            raise AssertionError("foreign executor must not be invoked")

        setattr(module.ScenarioExecutor, name, wrong_implementation)
        try:
            try:
                factory(driver)
            except ValueError as error:
                assert str(error) == "executor_method_source_changed"
            else:
                raise AssertionError(
                    "a foreign executor method passed source authentication"
                )
        finally:
            setattr(module.ScenarioExecutor, name, original)
    source.cache[module.__name__] = (raw_path, raw + b"\n")
    try:
        try:
            factory(driver)
        except ValueError as error:
            assert str(error) == "executor_raw_source_changed"
        else:
            raise AssertionError("mismatched held executor bytes passed authentication")
    finally:
        source.cache[module.__name__] = (raw_path, raw)


def check_observer_binding(observer, scope, owned_path):
    original = scope["request"]
    changed = copy.deepcopy(original)
    changed["plan"]["correlationId"] = str(uuid.uuid4())
    try:
        run_nodes([observer], {**scope, "request": changed})
    except ValueError as error:
        assert str(error) == "original_plan_changed"
    else:
        raise AssertionError("mismatched plan passed original-only retention")
    raw = owned_path.read_bytes()
    for key, value in (
        ("duplicate", True),
        ("startFenceSha256", "f" * 64),
        ("plan", {**original["plan"], "environment": "foreign"}),
    ):
        try:
            changed = copy.deepcopy(original)
            ownership = {**json.loads(raw), key: value}
            owned_path.write_text(json.dumps(ownership))
            changed["originalOwnership"]["sha256"] = hashlib.sha256(
                owned_path.read_bytes()
            ).hexdigest()
            try:
                run_nodes([observer], {**scope, "request": changed})
            except ValueError as error:
                assert str(error) == "original_not_owned_new_start"
            else:
                raise AssertionError(
                    "mismatched retained ownership passed original-only retention"
                )
        finally:
            owned_path.write_bytes(raw)


CASES = {
    "test_original_observers_need_no_current_local_artifacts": (
        "v1",
        "C1 original-only observer artifact independence",
    ),
    "test_context_recovery_keeps_original_stop_after": (
        "v1",
        "C2 recovered context identity",
    ),
    "test_existing_or_raced_original_refused_before_uac": (
        "v1",
        "C3 duplicate original cannot reach UAC",
    ),
    "test_bootstrap_namespace_path_evidence_and_holders": (
        "v1",
        "C4 caller ownership cleanup",
    ),
    "test_exact_published_source_and_complete_clean_tree": (
        "v1",
        "C5 exact published clean source",
    ),
    "test_primitive_return_retained_before_postguard": (
        "v1",
        "C6 primitive reply retained before postguard",
    ),
    "test_guarded_plan_driver_return_and_original_recovery": (
        "v2",
        "C7 guarded Plan retains ownership then recovers",
    ),
}


class NativeCallerOwnershipTests(unittest.TestCase):
    def setUp(self):
        global D, TREE, MATERIAL, VERSIONS, SRC, E, REFS
        MATERIAL = fixture_material()
        before = CASES.get(self._testMethodName, ("v1", ""))[0]
        VERSIONS = {"before": before, "fixed": "v3"}
        TREE = {
            tag: ast.parse(MATERIAL["sources"][version])
            for tag, version in VERSIONS.items()
        }
        SRC = {
            tag: FIXTURE
            / (
                "caller-"
                + version
                + (".fixed.source" if version == "v3" else ".before.source")
            )
            for tag, version in VERSIONS.items()
        }
        self.temporary = tempfile.TemporaryDirectory(prefix="native-caller-causal-")
        self.addCleanup(self.temporary.cleanup)
        D = Path(self.temporary.name).resolve(strict=True)
        references = D / "references"
        references.mkdir()
        owners = {
            "native_scenario_execution.py": canonical_execution,
            "source_module_loader.py": canonical_loader,
            "native_review_source_closure.py": canonical_custody,
        }
        rows = {}
        for name, module in owners.items():
            raw = Path(module.__file__).read_bytes()
            (references / name).write_bytes(raw)
            rows[name] = {
                "sha256": hashlib.sha256(raw).hexdigest(),
                "bytes": len(raw),
                "path": name,
            }
        REFS = {"files": rows}
        engine_raw = (references / "native_scenario_execution.py").read_bytes()
        name = "_owned_caller_engine_" + uuid.uuid4().hex
        E = types.ModuleType(name)
        E.__file__ = str(references / "native_scenario_execution.py")
        sys.modules[name] = E
        self.addCleanup(
            lambda: sys.modules.pop(name, None) if sys.modules.get(name) is E else None
        )
        exec(compile(engine_raw, E.__file__, "exec", dont_inherit=True), E.__dict__)
        self.tag = (
            "before"
            if os.environ.get("NATIVE_CALLER_OWNERSHIP_BEFORE") == "1"
            else "fixed"
        )

    def assertConsumer(self, function, *args):
        marker = CASES[self._testMethodName][1]
        try:
            function(self.tag, *args)
        except AssertionError as error:
            self.fail(marker + ": " + str(error))
        except FileNotFoundError as error:
            if str(error) != "owned_local_packages_and_bundle_are_absent":
                raise
            self.fail(
                marker + ": actual local artifact refusal blocked original observer"
            )
        except RuntimeError as error:
            if str(error) != "inert_UAC_denied":
                raise
            self.fail(marker + ": actual original reached denied inert UAC boundary")

    def test_original_observers_need_no_current_local_artifacts(self):
        for mode in ["--status", "--collect"]:
            self.assertConsumer(r1, mode)
            self.assertConsumer(r1_bundle, mode)
        self.assertConsumer(r1_bundle, "--target")

    def test_context_recovery_keeps_original_stop_after(self):
        for mode in ["--context", "--status", "--collect"]:
            self.assertConsumer(r2, mode, "--context")
        self.assertConsumer(r2, "--collect", "--base")

    def test_existing_or_raced_original_refused_before_uac(self):
        for kind in ["existing", "between_checks", "duplicate_return", "fresh"]:
            self.assertConsumer(r3, kind)

    def test_bootstrap_namespace_path_evidence_and_holders(self):
        for kind in [
            "collision",
            "replace",
            "evidence_collision",
            "session_failure",
            "close_failure",
        ]:
            self.assertConsumer(r4, kind)

    def test_exact_published_source_and_complete_clean_tree(self):
        old = {
            k: os.environ.get(k) for k in ["GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL"]
        }
        os.environ.update(
            {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
        )
        try:
            for kind in ["exact", "stale", "foreign", "duplicate"]:
                self.assertConsumer(r5_publication, kind)
            self.assertConsumer(r5_owned_git)
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_primitive_return_retained_before_postguard(self):
        self.assertConsumer(r3_adapter_guard)

    def test_guarded_plan_driver_return_and_original_recovery(self):
        self.assertConsumer(full_guarded_branch, True)
        self.assertConsumer(full_guarded_branch, False)

    def test_fence_after_interruption_refuses_replay(self):
        full_guarded_branch("fixed", False, stop_at_fence=True)

    def test_stock_executor_refuses_noncanonical_methods_or_bytes(self):
        full_guarded_branch("fixed", False, check_factory_integrity=True)

    def test_before_sources_are_real_positive_consumers(self):
        # This is not a blanket before-failure fixture: clean new execution and exact publication succeed.
        r3("before", "fresh")
        r5_publication("before", "exact")
        VERSIONS["before"] = "v2"
        TREE["before"] = ast.parse(MATERIAL["sources"]["v2"])
        full_guarded_branch("before", False)

    def test_fixture_and_provenance_changes_refuse_before_execution(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            for name in [*MATERIAL["held"], "provenance.json"]:
                shutil.copyfile(FIXTURE / name, directory / name)
            for name in [*MATERIAL["held"], "provenance.json"]:
                path = directory / name
                original = path.read_bytes()
                path.write_bytes(original + b"\n")
                with self.assertRaisesRegex(ValueError, "caller_fixture_"):
                    fixture_material(directory)
                path.write_bytes(original)
            # A same-message unconditional exception cannot authenticate as preserved original code.
            path = directory / "caller-v1.before.source"
            path.write_text("raise ValueError('same refusal')\n")
            with self.assertRaisesRegex(ValueError, "caller_fixture_"):
                fixture_material(directory)

    def test_public_fixture_roles_exclude_private_identity_and_paths(self):
        allowed_uuids = {
            row["publicValue"]
            for rows in MATERIAL["projection"]["versions"].values()
            for row in rows
            if row["role"].startswith("uuid:")
        }
        allowed_sids = {
            row["publicValue"]
            for rows in MATERIAL["projection"]["versions"].values()
            for row in rows
            if row["role"].startswith("sid:")
        }
        for raw in MATERIAL["sources"].values():
            self.assertNotRegex(raw, rb"/Users/|/home/[A-Za-z]|arch-sudo\.local")
            self.assertLessEqual(
                set(
                    re.findall(
                        r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", raw.decode()
                    )
                ),
                allowed_uuids,
            )
            self.assertLessEqual(
                set(re.findall(r"S-1-5-21-(?:[0-9]+-){3}[0-9]+", raw.decode())),
                allowed_sids,
            )

    def test_actual_before_same_oracles_red_when_required(self):
        images = [FIXTURE / name for name in (*MATERIAL["held"], "provenance.json")]
        if not red_gate.red_required(self, *images):
            return
        for method, (_, marker) in CASES.items():
            done = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "unittest",
                    __name__ + ".NativeCallerOwnershipTests." + method,
                ],
                cwd=ROOT,
                env={**os.environ, "NATIVE_CALLER_OWNERSHIP_BEFORE": "1"},
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=120,
            )
            output = done.stdout + done.stderr
            self.assertEqual(1, done.returncode, output.decode(errors="replace"))
            self.assertIn(marker.encode(), output)
            self.assertIn(b"FAILED (failures=1)", output)
            self.assertNotIn(b"ERROR:", output)


if __name__ == "__main__":
    unittest.main()

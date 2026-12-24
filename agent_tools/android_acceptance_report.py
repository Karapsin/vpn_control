"""Render a private, offline Android delivery report from completed acceptance receipts.

python3 -m agent_tools.android_acceptance_report --build-id UUID --ledger FILE \
    --catalog FILE --catalog-sha256 REVIEWED_DIGEST --output NEW_FILE.html

Only reviewed issue descriptions, bounded counts, public names and proof hashes
leave the evidence directory. The report never creates or updates matrix records.
"""
from __future__ import annotations

import argparse
import base64
from collections import Counter
from hashlib import sha256
from html import escape
import math
import os
from pathlib import Path
import re
from statistics import median

from . import android_acceptance_freeze as freeze
from . import android_acceptance_matrix as android
from . import android_acceptance_runner as runner
from . import android_acceptance_sweep as sweep
from . import linux_acceptance_stage as stage
from . import native_acceptance_matrix as matrix
from .linux_acceptance_stage import require
from scripts.android_parity_inventory import APIS, CASES, DOCUMENTS, OPERATIONS, ROUTES, VISUAL, coverage
from scripts.visual_review import scene_inventory


SUITES = dict(zip(
    "android-unit shared-model shared-core shared-ui desktop linux instrumentation-29 instrumentation-35 "
    "signature protocol localization storage cli installer lifecycle native-harness agent".split(),
    ("Android unit tests", "Shared model", "Shared core", "Shared UI", "Desktop", "Linux regression checks",
     "Instrumentation on API 29", "Instrumentation on API 35", "Signature verification", "Local protocols",
     "Localization", "Storage", "Command line", "Installer", "Lifecycle", "Native test harness", "Agent tools"),
    strict=True))
SKIPS = {"platform": "different platform", "fixture": "fixture unavailable", "capability": "unsupported capability",
         "separate-run": "separate run", "optional-tool": "optional tool unavailable", "conditional": "conditional"}
GROUP_NAMES = {"C": "CLI", "P": "Product", "R": "Runtime", "D": "Documents", "I": "Installer"}
ROUTE_NAMES = {"direct": "Direct", "mcp": "MCP"}
WORKFLOWS = ("Fast Checks", "Android Release APK", "Linux Desktop Package", "Windows Desktop Package",
             "macOS Desktop Package")


def _hash(value):
    require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value), "Invalid receipt digest")
    return value


def _count(value, minimum=1):
    require(type(value) is int and minimum <= value <= 2 ** 63 - 1, "Invalid observation count")
    return value


def _fields(value, allowed):
    require(type(value) is dict and value.keys() == set(allowed.split()), "Unexpected delivery metadata")
    return value


def _entries(rows, key, fields):
    require(type(rows) is list and rows, "Empty receipt list")
    data = {_fields(row, fields)[key]: row for row in rows}
    require(len(data) == len(rows), "Duplicate receipt")
    return data


def _read_catalog(path, reviewed):
    actual, data = stage.inspect_file(path, 1 << 20, retain=True)
    require(actual == _hash(reviewed), "Issue catalog does not match its reviewed SHA-256")
    catalog = _fields(stage.decode(data), "schemaVersion issues")
    require(_count(catalog["schemaVersion"]) == 1, "Unsupported issue catalog")
    result = _entries(catalog["issues"], "key", "key kind label symptom repair related")
    for key, row in result.items():
        require(re.fullmatch("[a-z0-9-]{2,64}", key) and row["kind"] in {"product", "tooling"},
                "Unknown issue category")
        links = row["related"]
        require(type(links) is list and len(set(links)) == len(links) and set(links) <= set(CASES) | {VISUAL},
                "Invalid procedure references")
        for name in ("label", "symptom", "repair"):
            text = row[name]
            # A reviewed catalog contains short plain prose only. Refuse pasted
            # commands, file names, addresses, URLs, markup and opaque identifiers.
            require(type(text) is str and 1 <= len(text) <= (80 if name == "label" else 320)
                    and re.fullmatch(r"[A-Za-z0-9 ()'.,+%!?–—’\-]+", text)
                    and not re.search(r"(?i)(?:[a-f0-9-]{24,}|\b\d+(?:\.\d+){3}\b|\w\.\w)", text),
                    "Issue catalog must contain reviewed plain text")
    return result


def _supplement(data, frozen, catalog, deployments):
    _fields(data, "schemaVersion sourceSha manifestSha256 prepushSha256 suites regressions cleanup")
    require(_count(data["schemaVersion"]) == 1 and data["sourceSha"] == frozen["build"]["sourceSha"]
            and _hash(data["manifestSha256"]) == frozen["artifacts"]["manifest"]["sha256"],
            "Unrelated delivery ledger")
    _hash(data["prepushSha256"])
    suites = _entries(data["suites"], "suite", "suite passed skipped evidenceSha256")
    require(suites.keys() <= SUITES.keys() and {"instrumentation-29", "instrumentation-35"} <= suites.keys(),
            "Unknown suite or missing instrumentation results")
    tests = []
    for name, suite in suites.items():
        skip = suite["skipped"]
        require(type(skip) is dict and skip.keys() <= SKIPS.keys(), "Unexpected reason for skipped tests")
        summary = ", ".join(f"{_count(n)} {SKIPS[k]}" for k, n in skip.items()) or "None"
        tests.append((SUITES[name], _count(suite["passed"]), summary, _receipt(suite["evidenceSha256"])))
    entries = _entries(data["regressions"], "key", "key failed passed redSha256 greenSha256")
    require(entries.keys() == catalog.keys(), "Missing or unreviewed causal regressions")
    fixes = {"product": [], "tooling": []}
    for key, issue in catalog.items():
        row = entries[key]
        require(row["redSha256"] != row["greenSha256"], "RED and GREEN must have different evidence")
        name = _Markup(escape(issue["label"]) + _links(issue["related"]))
        fixes[issue["kind"]].append((name, issue["symptom"], issue["repair"], _count(row["failed"]),
                                     _count(row["passed"]), _receipt(row["redSha256"], row["greenSha256"])))
    cleanup = _fields(data["cleanup"], "discoveryGuests sweepGuests historical evidenceSha256")
    _count(cleanup["discoveryGuests"])
    _count(cleanup["sweepGuests"], deployments)
    require(cleanup["historical"] in {"held", "reconciled"}, "Missing historical disposition")
    _hash(cleanup["evidenceSha256"])
    return tests, fixes, cleanup


def _ci(source, gate, manifest):
    branch = "ci/" + source[:12]
    jobs = gate["workflows"]
    expected = [row["name"] for row in manifest["branches"]["dev"]["workflows"]]
    require(len(expected) == len(WORKFLOWS) and set(expected) == set(WORKFLOWS) == jobs.keys()
            and gate["sha"] == source and gate["branch"] == branch and gate["missing"] == []
            and gate["devAdvanced"] is True and gate["requiredWorkflowsVerified"] is True
            and gate["outcome"] == "merged", "Incomplete exact-source CI or dev delivery")
    rows = []
    for name in WORKFLOWS:
        item = jobs[name]
        require(item["headSha"] == source and item["headBranch"] == branch and item["event"] == "push"
                and item["workflowName"] == name and item["status"] == "completed" and item["conclusion"] == "success",
                "Unverified exact-source workflow")
        rows.append((name, _count(item["databaseId"]), "Passed"))
    require(len({row[1] for row in rows}) == len(rows), "Duplicate workflow run")
    return rows


def _visual(source, document, inventory):
    require(document["build"]["sourceSha"] == source and inventory, "Visual receipt belongs to a different build")
    scenes = {item["id"]: item for item in document["scenes"]}
    require(len(scenes) == len(document["scenes"]) and {"android/" + key for key in scenes} == inventory.keys(),
            "Visual evidence differs from the exact scene inventory")
    rows = []
    for record in inventory.values():
        name, kind = record["scene_id"], record["capability"]
        item = scenes[name]
        require(kind in {"app", "native"} and item["verdict"] == "pass", "Missing Android visual verdict")
        hashes = [item["actualSha256"], item["baselineSha256"], item["contactSha256"]]
        if kind == "app" or item["geometrySha256"] is not None:
            hashes.append(item["geometrySha256"])
        rows.append((name, "Compose" if kind == "app" else "Android", _count(item["changedPixels"], 0),
                     "Checked" if len(hashes) == 4 else "Native surface", "Passed", _receipt(*hashes)))
    return rows


def _matrix(repo, frozen, results, visual):
    source = frozen["build"]["sourceSha"]
    state = matrix.matrix_status(repo, source)
    directory = matrix._existing_directory(repo)
    require(directory and state["currentSourceSHA"] == source, "Missing current acceptance matrix")
    requirements = matrix.load_requirements()
    rows = {row["requirementId"]: row for row in state["requirements"]}
    records = [r for r in matrix._records_read_only(directory, requirements)
               if r["receiptId"] not in state["retractedReceiptIds"] and r["originalSourceSHA"] == source]
    for key in android.REQUIREMENTS | {VISUAL}:
        row = rows[key]
        names = set(requirements[key]["requiredScenarios"])
        if key == DOCUMENTS:
            require(row["status"] == "open" and set(row["limitedPassedScenarios"]) == names,
                    "Missing limited Android document coverage")
        else:
            require(row["status"] == "passed" and not row["missingScenarios"], "Unresolved Android matrix row")
        doc = visual if key == VISUAL else android.document(frozen, results, key)
        expected = android._observation(doc, None)
        del expected["reviewerAttestation"]
        require(expected["scenarioResults"] == dict.fromkeys(names, "passed")
                and any(all(record.get(field) == value for field, value in expected.items()) for record in records),
                "Android coverage does not match these receipts")
    linux = []
    for name in sorted(k for k, req in requirements.items() if req["platform"] == "linux"):
        row = rows[name]
        status = row["status"]
        require(status in {"passed", "failed", "unknown", "historical", "conflicting", "open"}, "Unknown matrix state")
        validity = "No valid current pass"
        if status == "passed":
            # Matrix summary metadata comes from the first current receipt, which
            # may have only limited coverage. Re-evaluate every exact receipt
            # together. Other current receipts have verified equivalence links.
            exact = [r for r in records if r["requirementId"] == name]
            current = _count(row["receiptCount"])
            complete = matrix._row(requirements[name], exact, source)["status"] == "passed"
            require(len(exact) <= current and (complete or len(exact) < current), "Inconsistent Linux receipts")
            if complete:
                validity = "Exact source" if len(exact) == current else "Exact and equivalent"
            else:
                validity = "Equivalent"
        linux.append((name, status.title(), validity))
    return linux


def _coverage():
    rows = []
    for api in APIS:
        for key, clauses in coverage(api).items():
            area = key.removeprefix(f"android-api{api}-")
            group = {"native-cli": "CLI", "actions": "Actions", "installer": "Installer", DOCUMENTS: "Documents"}[area]
            for name, cases in clauses.items():
                rows.append((api, group, name, _links(cases), "Limited" if key == DOCUMENTS else "Passed"))
    return rows


def _identity(frozen):
    source = frozen["build"]["sourceSha"]
    require(re.fullmatch("[a-f0-9]{40}", source), "Expected exact delivered source")
    packages = frozen["packages"]
    version = frozen["build"]["targetVersion"]
    require(packages["target"]["version"] == version and packages.keys() == {"prior", "base", "target"},
            "Mismatched target version")
    rows = []
    last = 0
    for name in ("prior", "base", "target"):
        item = packages[name]
        require(item["package"] == "com.kardinal.vpncontrol" and re.fullmatch(r"\d+\.\d+\.\d+", item["version"])
                and item["signerSha256"] == packages["target"]["signerSha256"]
                and item["sha256"] == frozen["artifacts"][name]["sha256"]
                and _count(item["versionCode"]) > last, "Unexpected package family")
        last = item["versionCode"]
        rows.append((name.title() + " APK", f"{item['version']} ({last})", _hash(item["sha256"])))
    tools = frozen["tooling"]
    rows.append(("Fixture APK signer", "Same certificate", _hash(packages["target"]["signerSha256"])))
    rows.append(("Packaged CLI", "Linux", _hash(tools["files"]["launcher"]["bin/vpn-control"]["sha256"])))
    for library in ("libbox.so", "libsing-box.so"):
        rows.append((library, "x86_64", _hash(tools["native"]["lib/x86_64/" + library])))
    for key in freeze.DEFINITIONS:
        rows.append((key.title(), "Frozen", _hash(frozen["artifacts"][key]["sha256"])))
    return rows


def _measurement(value, minimum=0):
    require(type(value) in (float, int) and minimum <= value <= 10 ** 10 and math.isfinite(value),
            "Invalid elapsed time")
    return value


def _traffic(samples):
    counts = Counter(row["check"] for row in samples)
    require(counts and counts.keys() <= {"direct", "proxy", "vpn", "dns", "blocked-vpn", "blocked-proxy"},
            "Unclassified traffic")
    durations = [_count(row["elapsedMicros"]) for row in samples if row["check"] in {"direct", "vpn", "proxy"}]
    return (counts["direct"], counts["proxy"], counts["vpn"], counts["dns"],
            counts["blocked-vpn"] + counts["blocked-proxy"], f"{median(durations) / 1000:,.2f} ms")


def _runtime(case, result):
    if case == "R10":
        measured = _measurement(result["measuredMs"], 350)
        elapsed = _measurement(result["totalMs"], measured)
        return f"Candidate {measured:,.1f} ms, public command {elapsed:,.1f} ms"
    if case == "R12":
        connected, cold = (_measurement(result[mode]["elapsedSeconds"], 298) for mode in ("connected", "cold"))
        return f"Connected {connected:,.1f} s, new process {cold:,.1f} s"
    if case == "R15":
        return ", ".join(f"{_count(result['live'][key])} {key}" for key in ("status", "stats", "logs"))
    return f"{_count(len(result['states']))} runtime observations"


def _installer(case, result):
    require(result["case"] == case and result["stage"] == "complete", "Incomplete installer result")
    phase = result["terminal"]
    expected = "installed" if case in {"I06", "I07", "I08", "I09"} else (
        "cancelled" if case in {"I02", "I03", "I04", "I05"} else None)
    require((phase is None and expected is None)
            or (expected and phase and phase["installPhase"] == expected
                and phase["installed"] is (expected == "installed")), "Unexpected PackageInstaller outcome")
    before, after = result["source"], result["installed"]
    change = f"{_count(before['versionCode'])} → {_count(after['versionCode'])}"
    require(_hash(after["sha256"]) == after["installedSha256"], "Installed bytes do not match the APK")
    notes = {"I01": "Interaction required", "I02": "Unknown sources permission",
             "I03": "Recreated confirmation", "I04": "Original staged session",
             "I05": "Original session after client loss", "I06": "Original handoff after process loss",
             "I10": "Wrong signer or package", "I11": "Wrong version", "I12": "Damaged file"}
    observations = result["observations"]
    if case == "I07":
        require([observations[k]["check"] for k in ("active", "off", "after")] == ["vpn", "direct", "direct"],
                "Missing explicit OFF evidence")
        notes[case] = "VPN → direct → direct after replacement"
    if case == "I08":
        samples = observations["beforeAndDuring"]
        require(len(samples) == 5 and all(r["sample"]["check"] == "vpn" for r in [*samples, observations["after"]]),
                "Missing installer traffic evidence")
        notes[case] = "5 VPN requests before replacement, 1 on the restored connection"
    if case == "I09":
        require(len(observations["cycles"]) == 41, "Missing receipt retention sequence")
        notes[case] = "2 upgrades with 41 cancelled sessions between them"
    return (change, expected.title() if expected else "No handoff", notes[case], _receipt(after["sha256"]))


def _native(results):
    procedures, traffic, installs, deployments = [], [], [], set()
    dates = {route: [] for route in ROUTES}
    for route in ROUTES:
        for api in APIS:
            cases = results[route][str(api)]
            require(cases.keys() == set(CASES), "Incomplete procedure table")
            for case in CASES:
                item = cases[case]
                intent, evidence, values = item["intent"], item["evidence"], item["measurements"]
                deployments.add(freeze.identifier(intent["deploymentId"]))
                start, end = _count(evidence["startedNs"]), _count(evidence["endedNs"])
                require(start < end and _hash(evidence["measurementsSha256"]) == freeze.fingerprint(values),
                        "Unbound measurement or negative duration")
                dates[route].extend((start, end))
                raw = evidence["raw"]["observations"]
                title = runner.driver(case).CASES[case]
                operations = ", ".join(OPERATIONS[case])
                label = (case, api, ROUTE_NAMES[route])
                if case.startswith("P"):
                    actions = Counter(a["frontend"] for a in values["actions"])
                    require(actions and actions.keys() <= {"gui", "cli"}, "Unclassified product action")
                    operations += f". Recorded actions include {actions['gui']} GUI and {actions['cli']} CLI."
                if case.startswith("R") and case != "R01":
                    traffic.append((*label, *_traffic(values["probes"]), _runtime(case, values)))
                if case.startswith("I"):
                    installs.append((*label, *_installer(case, values)))
                procedures.append((*label, GROUP_NAMES[case[0]], _more(title, operations),
                                   f"{(end - start) / 10 ** 9:,.1f} s", _count(raw["public"]), "Passed",
                                   _receipt(freeze.fingerprint(evidence))))
    require(max(dates["direct"]) < min(dates["mcp"]), "MCP started before the direct procedures finished")
    return procedures, traffic, installs, len(deployments)


class _Markup(str):
    """Only escaped, internally generated markup can be nested in a cell."""


def _more(label, info):
    return _Markup(f"<details><summary>{escape(label)}</summary><p>{escape(info)}</p></details>")


def _links(cases):
    if not cases:
        return ""
    links = ['<a href="#visual-results">Visual</a>' if case == VISUAL else
             f'<a href="#individual-runs" data-case="{escape(case)}">{escape(case)}</a>' for case in cases]
    return _Markup('<span class="links">' + " ".join(links) + "</span>")


def _receipt(*values):
    content = "".join(f"<code>{_hash(value)}</code>" for value in values)
    return _Markup(f'<details class="digest"><summary>{values[0][:10]}…</summary>{content}</details>')


def _cell(value):
    if isinstance(value, _Markup):
        return value
    text = escape(str(value))
    if value in {"Passed", "Installed", "Limited", "Historical", "Cancelled", "No handoff"}:
        style = "ok" if value in {"Passed", "Installed"} else "note"
        return f'<span class="pill {style}">{text}</span>'
    if re.fullmatch("[a-f0-9]{64}", text):
        return f"<code>{text}</code>"
    return text


def _table(title, labels, rows, filters=(), *, anchor=None):
    headers = labels.split("|")
    controls = []
    for index in filters:
        choices = sorted({str(row[index]) for row in rows})
        options = "".join(f"<option>{escape(value)}</option>" for value in choices)
        controls.append(f'<label>{escape(headers[index])}<select data-col="{index}">'
                        f'<option value="">All</option>{options}</select></label>')
    head = "".join(f'<th scope="col">{escape(name)}</th>' for name in headers)
    body = []
    for row in rows:
        cells = "".join(f'<td data-label="{escape(name)}">{_cell(value)}</td>'
                        for name, value in zip(headers, row, strict=True))
        body.append(f"<tr>{cells}</tr>")
    identifier = f' id="{escape(anchor)}"' if anchor else ""
    return (f'<article{identifier}><h3>{escape(title)}</h3>'
            f'<div class="controls" role="search" aria-label="{escape(title)}">'
            f'<label>Search<input type="search" autocomplete="off" placeholder="Filter these rows"></label>'
            f'{"".join(controls)}<button type="button">Reset</button>'
            f'<output aria-live="polite">{len(rows)} of {len(rows)}</output></div>'
            f'<div class="scroll" role="region" aria-label="{escape(title)}" tabindex="0">'
            f'<table><caption>{escape(title)}</caption><thead><tr>{head}</tr></thead>'
            f'<tbody>{"".join(body)}</tbody></table></div>'
            '<p class="empty" hidden>No matches. Change a filter or reset the table.</p></article>')


def _procedures(rows):
    return _table("Individual runs", "ID|API|Route|Group|Procedure and commands|Time|CLI calls|Result|Receipt",
                  rows, (1, 2, 3, 0), anchor="individual-runs")


def _traffic_table(rows):
    return _table("Ordinary application probes", "ID|API|Route|Direct|Proxy|VPN|DNS|Blocked|Median|Observations",
                  rows, (1, 2, 0))


def _installer_table(rows):
    return _table("PackageInstaller outcomes", "ID|API|Route|Build codes|Final state|Recovery check|Installed APK",
                  rows, (1, 2, 4))


def _visual_table(rows):
    return _table("Individual visual verdicts", "Scene|Surface|Changed pixels|Geometry|Review|Hashes",
                  rows, (1,), anchor="visual-results")


def _fix_table(kind, rows):
    return _table(f"{len(rows)} {kind} fixes", "Area|Observed failure|Repair|RED|GREEN|Receipts", rows)


_STYLE = """
:root{--ink:#102c33;--muted:#46616a;--line:#d6e1df;--accent:#056750;--bg:#f4f7f5;
--ok:#d8f2e6;--info:#e0eef9;--hold:#fff0cc;color:var(--ink);background:var(--bg);
font:16px/1.5 system-ui,sans-serif;scroll-padding-top:5rem}
*{box-sizing:border-box}
[hidden]{display:none!important}
body,h1,h2,h3,p{margin:0}
a{color:inherit}
:focus-visible{outline:3px solid #1b87c1;outline-offset:2px}
.wrap{width:min(1180px,94%);margin-inline:auto}
header{background:#103940;color:white;padding:clamp(28px,6vw,68px) 0 28px}
.kicker{font-size:.86rem;letter-spacing:.12em;text-transform:uppercase;color:#abeed7;font-weight:750}
h1,h2,h3{line-height:1.2;text-wrap:balance;letter-spacing:-.025em}
h1{font-size:clamp(2rem,5vw,3.85rem);margin:.2em 0}
h2{font-size:clamp(1.55rem,3vw,2.1rem)}
h3{font-size:1.15rem}
p{max-width:88ch;margin-top:.7rem}
header p{color:#e5f4ef}
code{font: .84rem/1.5 ui-monospace,monospace;overflow-wrap:anywhere}
header code{color:#bef8e2}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(150px,100%),1fr));gap:10px;margin-top:26px}
.tile{border-radius:12px;padding:16px;background:#1c4d53;color:#e7fbf6;font-size:.88rem}
.tile b{display:block;font-size:1.8rem;color:#c1f5dd}
nav{background:white;position:sticky;top:0;z-index:3;box-shadow:0 1px var(--line)}
nav .wrap,.controls{display:flex;align-items:center;gap:.6rem}
nav .wrap{overflow:auto;padding-block:5px}
nav a,button,input,select{font:inherit;border-radius:8px;min-height:44px}
nav a{display:flex;align-items:center;padding-inline:10px;white-space:nowrap;text-decoration:none;
font-weight:650;font-size:.91rem}
nav a:hover,nav a:focus{background:var(--ok);color:var(--accent)}
section{padding-top:40px}
section>p,footer p{color:var(--muted)}
article{margin-top:18px;border-radius:16px;background:white;box-shadow:0 0 0 1px var(--line);padding:18px}
.controls{flex-wrap:wrap;align-items:end;margin:14px 0;font-size:.86rem}
label{display:grid;gap:3px;color:var(--muted);min-width:105px;font-weight:600}
label:first-child{min-width:min(200px,100%);flex:1 0 auto}
button,input,select{border:1px solid #87a29d;padding:8px 12px;color:var(--ink);background:white;max-width:100%}
button,select,summary{cursor:pointer}
button{font-weight:650;color:var(--accent)}
button:hover{background:var(--ok)}
output{align-self:end;padding-block:12px;color:var(--muted);font-variant-numeric:tabular-nums}
.scroll{max-height:min(75vh,52rem);overflow:auto;overscroll-behavior-x:contain}
table{width:100%;border-spacing:0;font-size:.89rem;font-variant-numeric:tabular-nums}
caption{position:absolute;clip-path:inset(50%);height:1px;width:1px;overflow:hidden}
th,td{vertical-align:top;text-align:left;padding:12px 10px;border-bottom:1px solid var(--line)}
th{position:sticky;top:0;background:#eaf3ef;font-size:.83rem;white-space:nowrap;z-index:1}
td:first-child{font-weight:620}
tr:nth-child(even){background:#f8faf9}
tbody tr:hover{background:#eef7f4}
td code{display:block;max-width:38rem}
summary{color:var(--accent);font-weight:600}
details p{font-size:.84rem;overflow-wrap:anywhere;color:var(--muted)}
.digest{font: .83rem/1.55 ui-monospace,monospace}
.digest summary{white-space:nowrap}
.digest code{padding-top:6px;min-width:12ch}
.links{display:flex;gap:.2rem;flex-wrap:wrap}
.links a{padding:4px 6px;min-width:3ch;color:var(--accent);font-weight:650;border-radius:5px}
.links a:hover,.links a:focus{background:var(--ok)}
.pill{display:inline-block;white-space:nowrap;border-radius:20px;padding:2px 9px;font-weight:650;font-size:.83rem}
.ok{color:#075339;background:var(--ok)}
.note{color:#244c63;background:var(--info)}
.empty{padding:12px;background:var(--hold)}
footer{padding:36px 0 60px;font-size:.9rem}
@media screen and (max-width:960px){
:root{scroll-padding-top:1rem}
nav{position:static}
nav .wrap{flex-wrap:wrap;gap:0}
article{padding:12px}
.tile{padding:12px}
.scroll{max-height:68vh}
table,tbody,tr{display:block}
thead{position:absolute;clip-path:inset(50%);width:1px;height:1px;overflow:hidden}
tr{padding:9px 3px;border-bottom:1px solid var(--line)}
td{display:grid;grid-template-columns:minmax(6.5rem,32%) minmax(0,1fr);gap:8px;border:none;
padding:5px;justify-items:start;overflow-wrap:anywhere}
td:before{content:attr(data-label);font-weight:600;color:var(--muted)}
details,td code{max-width:100%;min-width:0}
.controls label{flex:1 1 auto;max-width:100%;grid-template-columns:minmax(0,1fr)}
.controls label:first-child{flex-basis:100%}
.tiles{grid-template-columns:repeat(2,minmax(0,1fr))}
}
@media print{
:root,body,header,header p,header code,.tile,.tile b,.kicker{background:white;color:black}
:root{font-size:10pt}
nav,.controls,.empty,footer a{display:none}
.wrap{width:100%}
header,section,article{padding:8px 0;box-shadow:none}
.scroll{max-height:none;overflow:visible}
table{font-size:8pt}
th,td{position:static;white-space:normal;padding:5px;overflow-wrap:anywhere}
tr,h2,h3{break-inside:avoid}
tr[hidden]{display:table-row!important}
.digest summary{white-space:normal}
.digest code,td code{min-width:0;font-size:7pt}
}
"""

_SCRIPT = r"""
'use strict';
for(const panel of document.querySelectorAll('article')){
  const search=panel.querySelector('input'), filters=[...panel.querySelectorAll('select')];
  const rows=[...panel.querySelectorAll('tbody tr')];
  const index=rows.map(row=>[...row.cells].map(cell=>cell.textContent).join(' ').toLowerCase());
  function update(){
    const query=search.value.trim().toLowerCase().split(/\s+/);
    let shown=0;
    rows.forEach((row,i)=>{
      row.hidden=!query.every(word=>index[i].includes(word)) ||
        filters.some(f=>f.value && row.cells[f.dataset.col].textContent!==f.value);
      if(!row.hidden) shown++;
    });
    panel.querySelector('output').textContent=shown+' of '+rows.length;
    panel.querySelector('.empty').hidden=shown!==0;
    panel.querySelector('.scroll').scrollTop=0;
  }
  search.addEventListener('input',update);
  for(const filter of filters) filter.addEventListener('change',update);
  panel.querySelector('button').addEventListener('click',()=>{
    search.value='';
    for(const filter of filters) filter.value='';
    update();
    search.focus();
  });
  if(panel.id==='individual-runs'){
    const id=panel.querySelector('select[data-col="0"]');
    for(const link of document.querySelectorAll('a[data-case]')){
      link.addEventListener('click',()=>{
        search.value='';
        for(const filter of filters) filter.value='';
        id.value=link.dataset.case;
        update();
        id.focus({preventScroll:true});
      });
    }
  }
}
let folded=[];
addEventListener('beforeprint',()=>{
  folded=[...document.querySelectorAll('details:not([open])')];
  for(const item of folded) item.open=true;
});
addEventListener('afterprint',()=>{for(const item of folded) item.open=false;});
"""


def _page(kicker, title, summary, source, tiles, sections, footer):
    def integrity(content):
        return "'sha256-" + base64.b64encode(sha256(content.encode()).digest()).decode() + "'"
    policy = (f"default-src 'none'; base-uri 'none'; form-action 'none'; "
              f"style-src {integrity(_STYLE)}; script-src {integrity(_SCRIPT)}")
    cards = "".join(f'<div class="tile"><b>{escape(str(count))}</b>{escape(label)}</div>' for count, label in tiles)
    nav, content = [], []
    for index, (short, heading, description, tables) in enumerate(sections, start=1):
        nav.append(f'<a href="#part{index}">{escape(short)}</a>')
        content.append(f'<section id="part{index}"><h2>{escape(heading)}</h2><p>{escape(description)}</p>'
                       f'{"".join(tables)}</section>')
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{policy}"><meta name="referrer" content="no-referrer">
<title>{escape(title)} · {escape(source[:12])}</title><style>{_STYLE}</style></head>
<body id="top"><header><div class="wrap"><div class="kicker">{escape(kicker)}</div>
<h1>{escape(title)}</h1><p>{escape(summary)}</p><p>Source <code>{escape(source)}</code></p>
<div class="tiles">{cards}</div></div></header>
<nav aria-label="Report sections"><div class="wrap">{''.join(nav)}</div></nav>
<main class="wrap">{''.join(content)}</main>
<footer class="wrap"><a href="#top">Back to top</a><p>{escape(footer)}</p></footer>
<script>{_SCRIPT}</script></body></html>
"""


def _delivery(frozen, results, visual, inventory, linux, ci, ledger, catalog, reviewed):
    identity = _identity(frozen)
    scenes = _visual(frozen["build"]["sourceSha"], visual, inventory)
    procedures, traffic, installer, deployments = _native(results)
    tests, fixes, cleanup = _supplement(ledger, frozen, catalog, deployments)
    identity.extend([
        ("Visual review", "Receipt", _hash(visual["receiptSha256"])),
        ("Visual comparison", "Report", _hash(visual["comparisonSha256"])),
        ("Managed pre-push", "Receipt", ledger["prepushSha256"]),
        ("Issue catalog", "Reviewed", _hash(reviewed)),
        ("Test and cleanup ledger", "Summary", freeze.fingerprint(ledger)),
        ("Environment retirement", "Receipt", cleanup["evidenceSha256"]),
    ])
    package = frozen["packages"]["target"]
    coverage_rows = _coverage()
    behavioral = sum(row[-1] == "Passed" for row in coverage_rows)
    documents = {row[2] for row in coverage_rows if row[-1] == "Limited"}
    operations = set().union(*OPERATIONS.values())
    totals = Counter(row[2] for row in procedures)
    surfaces = Counter(row[1] for row in scenes)
    historical = ("Earlier unresolved installer and cleanup records remain on hold with their original evidence."
                  if cleanup["historical"] == "held" else
                  "The original evidence reconciled the earlier installer and cleanup records.")
    tiles = [(len(CASES), "procedures per API"), (totals["Direct"], "direct passes"),
             (totals["MCP"], "MCP passes"), (len(scenes), "visual passes"),
             (len(fixes["product"]), "product fixes"), (len(ci), "CI workflows")]
    sections = [
        ("Coverage", "Coverage by requirement",
         f"All seven Android requirements passed. The two API levels cover {behavioral} behavioral clauses. "
         f"Android also covers {len(documents)} distinct shared document clauses. These count as limited evidence "
         "while the four-platform requirement remains open. API 29 exercised 56,000 domains, an identical retry, "
         "a conflicting retry, consecutive edits and a cold readback with a 48 MiB heap limit. "
         "Select a procedure ID to compare its four runs.",
         [_table("Clause mapping", "API|Requirement|Clause|Procedures|Coverage", coverage_rows, (0, 1, 4))]),
        ("Procedures", "Procedure results",
         f"All {len(procedures)} runs used independent operation identities. Direct runs finished before "
         f"MCP runs began on separate deployments. Search by ID or command to explore {len(operations)} registry "
         "entries, including unsupported desktop actions. Expand a procedure to see its commands. Time covers "
         "the procedure itself. CLI calls count packaged client invocations during observation.",
         [_procedures(procedures)]),
        ("Tests", "Tests and regression evidence",
         "The coordinator reviewed the local suite and cleanup receipts separately. Counts can overlap across groups. "
         "Each skip has a recorded reason. RED counts failures reproduced on the original input. GREEN counts "
         "passing checks in the corresponding retest. Expand a receipt for the two hashes in that order. "
         "When multiple logs support a result, its digest covers their sorted SHA-256 hashes.",
         [_table("Final local checks", "Suite|Passed|Skipped|Evidence", tests),
          _fix_table("test and infrastructure", fixes["tooling"])]),
        ("Product", "Product fixes",
         "Each row connects an observed failure to its repair and focused regression. "
         "Select an ID to see the related native procedures.",
         [_fix_table("product", fixes["product"])]),
        ("Traffic", "Scheduled refresh and live traffic",
         "Ordinary applications sent fresh requests to controlled peers. VPN samples require Android VPN transport "
         "and a matching peer response. Direct and explicit proxy samples use their own paths. The median covers "
         "successful direct, proxy and VPN requests together. DNS and intentionally blocked probes are separate. "
         "R10 uses a delayed candidate. R12 measures WorkManager delivery with a live VPN and after process loss. "
         "Samples establish the observed path at each checkpoint. They cannot show continuous uptime between checks.",
         [_traffic_table(traffic)]),
        ("Installer", "Installer recovery",
         "The final state reflects independent observation of the original installer receipt and installed bytes. "
         "Expected refusals and cancellations preserve the opening build. The connected upgrade verifies traffic "
         "during preparation and again after Android replaces the application and a new process restores the VPN.",
         [_installer_table(installer)]),
        ("Visual", "Visual review",
         f"The Pixel 6 on API 35 covered {surfaces['Compose']} Compose scenes and {surfaces['Android']} native "
         "surfaces. Each row passed the repository thresholds and individual review. Hashes identify the capture, "
         "baseline, contact sheet and any geometry evidence, in that order.",
         [_visual_table(scenes)]),
        ("Delivery", "Delivery and build identity",
         "The five required push workflows passed on the exact source advanced to origin/dev. "
         "Native acceptance used non-debuggable x86_64 fixtures and the packaged host client. "
         "The release workflow built the app and verified the production ARM64 APK signer. "
         "This campaign did not publish a release.",
         [_table("Exact-source workflows", "Workflow|Run ID|Result", ci),
          _table("Build and evidence identities", "Item|Version or role|SHA-256", identity)]),
        ("Limits", "Limitations and cleanup",
         "Testing used local emulators and controlled protocol peers. Physical phones and a complete Linux rerun "
         "were outside scope. The table shows which earlier Linux records still count for this source. "
         "Equivalent records reuse verified artifacts. Historical records give no credit on the delivered source. "
         f"The coordinator recorded retirement of {cleanup['discoveryGuests']} discovery and "
         f"{cleanup['sweepGuests']} sweep guests, including auxiliary devices. {historical}",
         [_table("Linux evidence on this source", "Requirement|Matrix state|Validity", linux)]),
    ]
    return _page(f"VPN Control · {package['version']} · origin/dev", "Android acceptance",
                 "GUI and command-line parity on Android 10 and Android 15, verified through direct execution and MCP.",
                 frozen["build"]["sourceSha"], tiles, sections,
                 "This standalone report contains public measurements and SHA-256 receipt references. "
                 "Raw streams, screenshots, device identities and credentials stay outside the report.")


def build_report(repo: Path, build_id: str, ledger: Path, catalog: Path, catalog_sha256: str) -> str:
    """Reopen original, completed procedures and corroborate all matrix rows before rendering."""
    from .android_visual_matrix import review

    issues = _read_catalog(catalog, catalog_sha256)
    summary = stage._read(ledger)
    frozen = freeze.load(repo, build_id)
    source = frozen["build"]["sourceSha"]
    require(freeze.fingerprint(freeze.source(repo, source)) == frozen["build"]["fingerprint"],
            "Report inputs differ from the delivered source")
    ci = _ci(source, stage._read(repo / ".rag_index" / "ci-gate" / (source + ".json")),
             stage._read(repo / ".github" / "required-workflows.json"))
    inventory = scene_inventory(["android"], repo / "visual-tests" / "scenes.json")
    visual = review(repo, source)
    results = sweep.collect_all(repo, frozen)
    linux = _matrix(repo, frozen, results, visual)
    return _delivery(frozen, results, visual, inventory, linux, ci, summary, issues, catalog_sha256)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-id", required=True)
    parser.add_argument("--ledger", required=True, type=Path)
    parser.add_argument("--catalog", required=True, type=Path)
    parser.add_argument("--catalog-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    html = build_report(Path(__file__).resolve().parents[1], args.build_id, args.ledger.absolute(),
                        args.catalog.absolute(), args.catalog_sha256).encode()
    path = args.output.absolute()
    require(path.suffix == ".html" and path.parent.resolve(strict=True) == path.parent,
            "Select a new HTML file in an existing directory")
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as stream:
        stream.write(html)
        stream.flush()
        os.fsync(stream.fileno())
    print("Android report SHA-256", sha256(html).hexdigest())


if __name__ == "__main__":
    main()

"""Offline Android reporting must retain every paired result without publishing raw observations."""
from __future__ import annotations

import base64
import copy
from hashlib import sha256
from html import escape
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

from agent_tools import android_acceptance_report as report
from agent_tools import android_visual_matrix


ROOT = Path(__file__).resolve().parents[2]
SOURCE = "1a" * 20
SECRET = "/private/traces/never-include-this"
HASH = report.freeze.fingerprint


def _family():
    artifacts = {k: dict(sha256=HASH(k), artifactId="sha256-" + HASH(k), localPath=SECRET)
                 for k in report.freeze.SLOTS + report.freeze.DEFINITIONS}
    packages = {k: dict(package="com.kardinal.vpncontrol", version=f"2.4.{i}", versionCode=18000 + i * 20,
                        sha256=HASH(k), signerSha256=HASH("signer")) for i, k in enumerate(("prior", "base", "target"))}
    tools = dict(files={"launcher": {"bin/vpn-control": {"sha256": HASH("launcher")}}},
                 native={"lib/x86_64/" + k: HASH(k) for k in ("libbox.so", "libsing-box.so")})
    return dict(build=dict(sourceSha=SOURCE, targetVersion="2.4.2", correlationId=str(uuid.uuid4()),
                           fingerprint=HASH({"files": True})), packages=packages, artifacts=artifacts, tooling=tools)


def _measurements(case, packages):
    if case[0] == "P":
        return dict(actions=[dict(frontend=k, operation=SECRET) for k in ("gui", "cli")])
    if case[0] == "R" and case != "R01":
        return dict(probes=[dict(check=k, elapsedMicros=3150, body=SECRET)
                            for k in ("direct", "vpn", "proxy", "blocked-vpn", "dns")],
                    states=[{"endpoint": SECRET}], measuredMs=420, totalMs=555.1, live=dict(status=2, stats=9, logs=14),
                    connected=dict(elapsedSeconds=313.21), cold=dict(elapsedSeconds=344))
    if case[0] == "I":
        first, end = report.runner.packages(case)
        terminal = None
        if end == "target":
            terminal = dict(installPhase="installed", installed=True, receiptId=SECRET)
        elif case in {"I02", "I03", "I04", "I05"}:
            terminal = dict(installPhase="cancelled", installed=False, receiptId=SECRET)
        sample = dict(sample=dict(check="vpn", body=SECRET))
        return dict(case=case, stage="complete", source=packages[first], terminal=terminal,
                    installed=dict(packages[end], installedSha256=packages[end]["sha256"], path=SECRET),
                    observations=dict(active=dict(check="vpn"), off=dict(check="direct"),
                                      after=sample if case == "I08" else dict(check="direct"),
                                      beforeAndDuring=[sample] * 5, cycles=[{}] * 41))
    return dict(payload=SECRET)


def _sweeps(frozen):
    table = {}
    start = 1
    for route in report.ROUTES:
        table[route] = {}
        for api in report.APIS:
            deployment = str(uuid.uuid4())
            table[route][str(api)] = cells = {}
            for case in report.CASES:
                values = _measurements(case, frozen["packages"])
                request = str(uuid.uuid4())
                intent = dict(correlationId=request, deploymentId=deployment, caseId=case, route=route, api=api,
                              origin=None if route == "direct" else dict(request=request, details=SECRET),
                              sourceSha=SOURCE, manifestSha256=frozen["artifacts"]["manifest"]["sha256"],
                              buildId=frozen["build"]["correlationId"],
                              packages={k: v["sha256"] for k, v in frozen["packages"].items()})
                evidence = dict(caseId=case, api=api, startedNs=start, endedNs=start + 100,
                                measurementsSha256=HASH(values), identitySha256=HASH(deployment),
                                raw=dict(observations=dict(public=3, sha256=HASH(request))))
                cells[case] = dict(intent=intent, evidence=evidence, measurements=values)
                start += 110
    return table


def _visual():
    inventory = report.scene_inventory(["android"])
    rows = [dict(id=r["scene_id"], verdict="pass", changedPixels=49, actualSha256=HASH(key),
                 baselineSha256=HASH(key + "root"), contactSha256=HASH(key + "contact"),
                 geometrySha256=HASH(key + "geometry") if r["capability"] == "app" else None, notes=SECRET)
            for key, r in inventory.items()]
    clauses = report.matrix.load_requirements()[report.VISUAL]["requiredScenarios"]
    document = dict(requirementId=report.VISUAL, build=dict(sourceSha=SOURCE), scenes=rows,
                    immutableArtifactIDs=["sha256-" + HASH("visual")], coverage={"35": dict.fromkeys(clauses, [])},
                    receiptSha256=HASH("visual"), comparisonSha256=HASH("comparison"))
    return inventory, document


def _ci():
    branch = "ci/" + SOURCE[:12]
    jobs = {name: dict(workflowName=name, headSha=SOURCE, headBranch=branch, status="completed", event="push",
                       conclusion="success", databaseId=i, url=SECRET) for i, name in enumerate(report.WORKFLOWS, 1)}
    return dict(workflows=jobs, branch=branch, devAdvanced=True, requiredWorkflowsVerified=True,
                missing=[], outcome="merged", sha=SOURCE)


def _issues():
    return dict(schemaVersion=1, issues=[dict(key=key, kind=key, symptom="A delayed reply closed a newer form.",
                                            label="Response identity", repair="Check the opening identity.",
                                            related=["P09"] if key == "product" else [])
                                         for key in ("product", "tooling")])


def _ledger():
    return dict(schemaVersion=1, sourceSha=SOURCE, manifestSha256=HASH("manifest"), prepushSha256=HASH("prepush"),
                suites=[dict(suite=f"instrumentation-{api}", passed=12, skipped=dict(platform=2),
                             evidenceSha256=HASH(api)) for api in report.APIS],
                regressions=[dict(key=key, failed=2, passed=3, redSha256=HASH("red"), greenSha256=HASH("green"))
                             for key in ("product", "tooling")],
                cleanup=dict(discoveryGuests=3, sweepGuests=8, historical="held", evidenceSha256=HASH("cleanup")))


def _firefox_viewport(page: Path, binary: str):
    """Firefox reports the JS measurement through a success-only background in its screenshot."""
    from PIL import Image

    profile = page.parent / "firefox-profile"
    profile.mkdir(mode=0o700)
    # A fresh Firefox profile can contact the region service before loading
    # the first file. Keep its startup offline as well as the measured page.
    (profile / "user.js").write_text(
        'user_pref("browser.region.network.url", "");\n'
        'user_pref("browser.region.update.enabled", false);\n'
        'user_pref("network.manage-offline-status", false);\n'
        'user_pref("network.captive-portal-service.enabled", false);\n'
        'user_pref("network.connectivity-service.enabled", false);\n', encoding="utf-8")
    result = page.with_suffix(".png")
    args = [binary, "--headless", "--no-remote", "--offline", "--profile", str(profile), "--window-size", "640,400",
            "--screenshot", str(result), page.as_uri()]
    env = dict(os.environ, HOME=str(profile), XDG_CONFIG_HOME=str(profile), XDG_CACHE_HOME=str(profile),
               MOZ_DISABLE_NONLOCAL_CONNECTIONS="1")
    proc = subprocess.run(args, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
    if proc.returncode or not result.is_file():
        raise AssertionError(f"Firefox viewport capture failed ({proc.returncode}) {proc.stderr[:1200]!r}")
    with Image.open(result) as image:
        if image.convert("RGB").getpixel((10, 100)) != (23, 108, 79):
            raise AssertionError("Firefox did not confirm all six viewport measurements in offline mode")


def _verify_viewport(page: Path):
    """Use the first sandboxed browser that can start. Rendering failures are terminal."""
    # A PATH entry can be a launcher which aborts or cannot see the worker's temporary files.
    names = ("google-chrome-stable", "google-chrome", "chromium", "chrome-headless-shell")
    browsers = [browser for name in names if (browser := shutil.which(name))]
    cache = Path.home() / ".cache" / "ms-playwright"
    shells = cache.glob("chromium_headless_shell-*/chrome-headless-shell-linux64/chrome-headless-shell")
    cached = next((path for path in sorted(shells, reverse=True) if os.access(path, os.X_OK)), None)
    if cached:
        browsers.append(str(cached))
    firefox = shutil.which("firefox") if sys.platform.startswith("linux") else None
    if not (browsers or firefox) or (hasattr(os, "geteuid") and os.geteuid() == 0):
        raise unittest.SkipTest("Requires a sandboxed browser and a non-root user")

    startup = page.with_name("startup.html")
    startup.write_text("<body><script>document.body.textContent='ready'</script>", encoding="utf-8")
    seen = set()
    for index, browser in enumerate(browsers):
        target = os.path.realpath(browser)
        if target in seen:
            continue
        seen.add(target)
        profile = page.parent / f"profile-{index}"
        flags = [browser, "--headless", "--dump-dom", "--disable-gpu", "--password-store=basic",
                 "--disable-background-networking", "--disable-component-update",
                 "--host-resolver-rules=MAP * ~NOTFOUND", "--no-proxy-server", "--disable-default-apps",
                 "--disable-extensions", "--disable-sync", "--no-first-run", f"--user-data-dir={profile}"]

        def dump(target, timeout):
            try:
                return subprocess.run([*flags, target.as_uri()], capture_output=True, timeout=timeout, check=True,
                                      env=dict(os.environ, HOME=str(profile), XDG_CONFIG_HOME=str(profile),
                                               XDG_CACHE_HOME=str(profile)))
            except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
                stderr = getattr(exc, "stderr", None) or b""
                raise AssertionError(f"{browser} {target.name} failed: {exc} stderr {stderr[-1200:]!r}") from exc

        try:
            probe = dump(startup, 25)
        except AssertionError as exc:
            problem = str(exc)
        else:
            if b"<body>ready</body>" in probe.stdout:
                # Never retry a page crash, timeout or failed layout assertion in another browser.
                proc = dump(page, 25)
                if b"<body>[]</body>" not in proc.stdout:
                    raise AssertionError(f"Viewport failure {proc.stderr[:300]!r} {proc.stdout[:300]!r}")
                return
            problem = f"{browser} did not execute the local startup script. stderr {probe.stderr[-1200:]!r}"
        print(problem, file=sys.stderr)
    if firefox:
        return _firefox_viewport(page, firefox)
    raise AssertionError("No working sandboxed browser. " + problem)


class AndroidAcceptanceReportTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.frozen = _family()
        cls.runs = _sweeps(cls.frozen)
        cls.inventory, cls.visual = _visual()
        cls.manifest = report.stage._read(ROOT / ".github" / "required-workflows.json")
        cls.catalog = {issue["key"]: issue for issue in _issues()["issues"]}
        docs = [report.android.document(cls.frozen, cls.runs, key) for key in report.android.REQUIREMENTS]
        cls.records = [dict(report.android._observation(doc, "reviewer"), receiptId=str(i))
                       for i, doc in enumerate([*docs, cls.visual])]
        cls.state = dict(currentSourceSHA=SOURCE, retractedReceiptIds=[], requirements=[])
        for name, row in report.matrix.load_requirements().items():
            limited = name == report.DOCUMENTS
            status = "open" if limited else "historical" if name.startswith("linux-") else "passed"
            cls.state["requirements"].append(dict(requirementId=name, status=status, missingScenarios=[],
                                                  limitedPassedScenarios=row["requiredScenarios"] if limited else []))

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name).resolve()

    def write(self, key, values):
        path = self.root / key
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(values), encoding="utf-8")
        return path

    def test_full_report_reopens_inputs_and_drops_paths_operations_and_private_fields(self):
        manifest = self.write(".github/required-workflows.json", self.manifest)
        self.write(f".rag_index/ci-gate/{SOURCE}.json", _ci())
        self.write("visual-tests/scenes.json", report.stage._read(ROOT / "visual-tests" / "scenes.json"))
        catalog = self.write("catalog.json", _issues())
        ledger = self.write("ledger.json", _ledger())
        approved = sha256(catalog.read_bytes()).hexdigest()
        key = self.frozen["build"]["correlationId"]
        with (patch.object(report.freeze, "load", return_value=self.frozen),
              patch.object(report.freeze, "source", return_value={"files": True}),
              patch.object(report.sweep, "collect_all", return_value=self.runs) as collect,
              patch.object(android_visual_matrix, "review", return_value=self.visual) as review,
              patch.object(report.matrix, "matrix_status", return_value=self.state),
              patch.object(report.matrix, "_existing_directory", return_value=manifest.parent),
              patch.object(report.matrix, "_records_read_only", return_value=self.records)):
            html = report.build_report(self.root, key, ledger, catalog, approved)
        collect.assert_called_once_with(self.root, self.frozen)
        review.assert_called_once_with(self.root, SOURCE)
        self.assertNotIn(SECRET, html)
        self.assertNotIn(key, html)
        self.assertNotIn(self.runs["mcp"]["35"]["R01"]["intent"]["correlationId"], html)
        self.assertEqual(220, html.count('<td data-label="Receipt">'))
        self.assertEqual(len(self.inventory), html.count('<td data-label="Scene">'))
        self.assertEqual(48, html.count('<td data-label="Final state">'))
        self.assertEqual(1, html.count('id="individual-runs"'))
        self.assertGreaterEqual(html.count('data-case="P09"'), 2)
        for word in (SOURCE, "73 behavioral clauses", "17 distinct", "limited evidence", "2 different platform",
                     "313.2 s", "344.0 s", "3.15 ms", "41 cancelled sessions", "No valid current pass",
                     "operations.wait", "2.4.2", "MCP", "41 cancelled", "type=\"search\""):
            self.assertTrue(word in html, word)
        for label in ("Run ID", "Fixture APK signer", "verified the production ARM64 APK signer"):
            with self.subTest(label=label):
                self.assertTrue(label in html, label)
        self.assertNotRegex(html, r'(?i)(?:https?://|file://|<(?:script|link|img|iframe) [^>]*src=| on\w+=)')
        for tag in ("style", "script"):
            script, = re.findall(f"<{tag}>(.*?)</{tag}>", html, re.DOTALL)
            encoded = base64.b64encode(sha256(script.encode()).digest()).decode()
            self.assertIn(f"{tag}-src 'sha256-{encoded}'", html)

    def test_gate_requires_an_exact_unique_success_for_every_manifest_workflow(self):
        for field, bad in (("headSha", "d" * 40), ("headBranch", "dev"), ("status", "in_progress"),
                           ("conclusion", "cancelled"), ("databaseId", 2), ("databaseId", True), ("event", "dispatch")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                gate = _ci()
                gate["workflows"]["Fast Checks"][field] = bad
                report._ci(SOURCE, gate, self.manifest)
        with self.assertRaises(ValueError):
            report._ci(SOURCE, dict(_ci(), devAdvanced=False), self.manifest)
        partial = _ci()
        del partial["workflows"]["Fast Checks"]
        with self.assertRaises(ValueError):
            report._ci(SOURCE, partial, self.manifest)

    def test_narrow_viewport_keeps_each_filter_inside_its_label(self):
        # Measure the actual controls, including intrinsic select widths. Page width
        # alone misses a long dropdown overlapping a neighbouring filter.
        rows = report._native(self.runs)[0][:len(report.CASES)]
        page = report._page("Preview", "Android", "", SOURCE, [],
                            [("Runs", "Runs", "", [report._procedures(rows)])], "")
        frames = "".join(f'<iframe width="{width}" height="760" srcdoc="{escape(page)}"></iframe>'
                         for width in (320, 360, 420, 768, 861, 900))
        probe = self.root / "measure.html"
        probe.write_text(frames + """
<script>
onload=()=>{
  const overflow=[];
  const frames=document.querySelectorAll('iframe');
  if(frames.length!==6) throw Error('Missing viewports');
  for(const frame of frames){
    const area=frame.contentDocument.querySelector('.scroll');
    if(area.scrollWidth>area.clientWidth)
      overflow.push([frame.width,'table',area.scrollWidth,area.clientWidth]);
    const inputs=frame.contentDocument.querySelectorAll('label :is(input,select)');
    if(inputs.length!==5) throw Error('Missing filters');
    for(const input of inputs){
      const box=input.getBoundingClientRect(), label=input.parentElement.getBoundingClientRect();
      if(box.width<1 || box.left<label.left-0.5 || box.right>label.right+0.5)
        overflow.push([frame.width,input.dataset.col,box.width,label.width]);
    }
  }
  document.body.textContent=JSON.stringify(overflow);
  if(!overflow.length && !navigator.onLine) document.documentElement.style.background='rgb(23,108,79)';
};
</script>""", encoding="utf-8")
        _verify_viewport(probe)

    @unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("firefox"),
                         "Requires a local sandboxed Firefox")
    def test_viewport_after_both_chromium_launchers_time_out(self):
        firefox = shutil.which("firefox")
        run = subprocess.run
        candidates = {"google-chrome-stable": "chrome", "chromium": "chromium", "firefox": firefox}

        def launch(argv, **kwargs):
            if argv[0] == firefox:
                return run(argv, **kwargs)
            raise subprocess.TimeoutExpired(argv, kwargs["timeout"], stderr=b"startup timeout")

        with (patch.object(shutil, "which", side_effect=candidates.get),
              patch.object(Path, "home", return_value=self.root), patch("sys.stderr"),
              patch.object(subprocess, "run", side_effect=launch) as calls):
            self.test_narrow_viewport_keeps_each_filter_inside_its_label()
            self.assertEqual([entry.args[0][0] for entry in calls.call_args_list], ["chrome", "chromium", firefox])

    @unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("firefox"),
                         "Requires a local sandboxed Firefox")
    def test_firefox_rejects_an_overlapping_filter(self):
        binary = shutil.which("firefox")
        # Build the broken CSS into the page so its content security policy covers it.
        overlap = report._STYLE + "label select{transform:translateX(100vw)}"
        with (patch.object(shutil, "which", side_effect={"firefox": binary}.get),
              patch.object(Path, "home", return_value=self.root), patch.object(report, "_STYLE", overlap),
              self.assertRaisesRegex(AssertionError, "did not confirm all six")):
            self.test_narrow_viewport_keeps_each_filter_inside_its_label()

    def test_viewport_falls_back_only_after_an_unusable_launcher(self):
        candidates = {"chromium": "broken", "chrome-headless-shell": "working"}
        abort = subprocess.CalledProcessError(-6, ["broken"], stderr=b"launcher aborted")
        ready = subprocess.CompletedProcess([], 0, b"<body>ready</body>", b"")
        measured = subprocess.CompletedProcess([], 0, b"<body>[]</body>", b"")
        with (patch.object(shutil, "which", side_effect=candidates.get),
              patch.object(Path, "home", return_value=self.root),
              patch.object(subprocess, "run", side_effect=[abort, ready, measured]) as run,
              patch("sys.stderr") as stderr):
            self.test_narrow_viewport_keeps_each_filter_inside_its_label()
        self.assertEqual([str(c.args[0][0]) for c in run.call_args_list], ["broken", "working", "working"])
        self.assertIn("launcher aborted", str(stderr.write.call_args_list))
        for call in run.call_args_list:
            self.assertGreater(call.kwargs["timeout"], 0)
            self.assertLessEqual(call.kwargs["timeout"], 25)
            self.assertNotIn("--no-sandbox", call.args[0])

    def test_viewport_does_not_retry_a_render_failure_or_hide_unusable_browsers(self):
        candidates = {"chromium": "one", "chrome-headless-shell": "two"}
        ready = subprocess.CompletedProcess([], 0, b"<body>ready</body>", b"")
        abort = subprocess.CalledProcessError(-6, ["one"], stderr=b"renderer aborted")
        timeout = subprocess.TimeoutExpired(["two"], 10, stderr=b"launcher timed out")
        overflow = subprocess.CompletedProcess([], 0, b"<body>[[320,9,360,120]]</body>", b"filter overflow")
        for responses, error in (([ready, abort], "renderer aborted"), ([abort, timeout], "launcher timed out"),
                                 ([ready, overflow], "filter overflow")):
            with (self.subTest(error=error), patch.object(shutil, "which", side_effect=candidates.get),
                  patch.object(Path, "home", return_value=self.root), patch("sys.stderr"),
                  patch.object(subprocess, "run", side_effect=responses) as run):
                with self.assertRaisesRegex(AssertionError, error):
                    self.test_narrow_viewport_keeps_each_filter_inside_its_label()
                self.assertEqual(run.call_count, 2)

    def test_catalog_review_hash_plain_text_and_file_identity_are_mandatory(self):
        catalog = self.write("catalog.json", _issues())
        previous = sha256(catalog.read_bytes()).hexdigest()
        with self.assertRaises(ValueError):
            report._read_catalog(catalog, HASH("different"))
        link = self.root / "link.json"
        link.symlink_to(catalog)
        with self.assertRaises(ValueError):
            report._read_catalog(link, previous)
        for text in (SECRET, "<img src=x>", "10.0.2.2", "host.example", "x\nextra", "a" * 128):
            item = _issues()
            item["issues"][0]["symptom"] = text
            path = self.write("catalog.json", item)
            with self.subTest(text=text), self.assertRaises(ValueError):
                report._read_catalog(path, sha256(path.read_bytes()).hexdigest())
        for related in (["Z99"], ["P05", "P05"], [SECRET]):
            item = _issues()
            item["issues"][0]["related"] = related
            path = self.write("catalog.json", item)
            with self.subTest(related=related), self.assertRaises(ValueError):
                report._read_catalog(path, sha256(path.read_bytes()).hexdigest())

    def test_unapproved_supplement_fields_invalid_counts_and_unreported_regressions_fail(self):
        for update in (
            lambda r: r.update(sourceSha="b" * 40),
            lambda r: r.update(manifestSha256=HASH("wrong")),
            lambda r: r.update(prepushSha256="future"),
            lambda r: r["suites"].pop(),
            lambda r: r["suites"][1].update(notes=SECRET),
            lambda r: r["suites"][0].update(skipped={"secret": 1}),
            lambda r: r["suites"][0].update(passed=True),
            lambda r: r["regressions"].pop(),
            lambda r: r["regressions"].append(r["regressions"][0]),
            lambda r: r["regressions"][0].update(redSha256=HASH("green")),
            lambda r: r["regressions"][0].update(failed=0),
            lambda r: r["cleanup"].update(historical="discarded"),
            lambda r: r["cleanup"].update(sweepGuests=3),
        ):
            data = _ledger()
            update(data)
            with self.assertRaises(ValueError):
                report._supplement(data, self.frozen, self.catalog, 4)

    def test_missing_scene_geometry_automation_or_review_blocks_all_visual_claims(self):
        for update in (
            lambda v: v["scenes"].pop(),
            lambda v: v["scenes"].append(v["scenes"][0]),
            lambda v: v["build"].update(sourceSha="2" * 40),
            lambda v: v["scenes"][0].update(changedPixels=-1),
            lambda v: v["scenes"][0].update(verdict="expected_change"),
            lambda v: v["scenes"][0].update(baselineSha256=SECRET),
            lambda v: next(r for r in v["scenes"] if r["geometrySha256"]).update(geometrySha256=None),
        ):
            document = copy.deepcopy(self.visual)
            update(document)
            with self.assertRaises(ValueError):
                report._visual(SOURCE, document, self.inventory)

    def test_one_missing_case_measurement_drift_or_interleaved_route_is_fatal(self):
        for update in (
            lambda r: r.pop("R01"),
            lambda r: r["R01"]["evidence"].update(startedNs=5),
            lambda r: r["P04"]["measurements"].update(actions=[]),
            lambda r: r["I07"]["evidence"]["raw"]["observations"].update(public=0),
        ):
            runs = copy.deepcopy(self.runs)
            update(runs["mcp"]["29"])
            with self.assertRaises(ValueError):
                report._native(runs)

    def test_scheduler_benchmark_and_ordinary_app_measurements_keep_distinct_units(self):
        self.assertEqual(report._traffic([dict(check="vpn", elapsedMicros=4000), dict(check="blocked-proxy"),
                                          dict(check="dns"), dict(check="direct", elapsedMicros=3000)]),
                         (1, 0, 1, 1, 1, "3.50 ms"))
        with self.assertRaises(ValueError):
            report._traffic([dict(check="vpn", elapsedMicros=False)])
        with self.assertRaises(ValueError):
            report._runtime("R12", dict(connected=dict(elapsedSeconds=301), cold=dict(elapsedSeconds=0)))
        with self.assertRaises(ValueError):
            report._runtime("R10", dict(measuredMs=805.1, totalMs=480))

    def test_a_handoff_wrong_apk_or_missing_live_probe_cannot_count_as_installation(self):
        for update in (
            lambda r: r["terminal"].update(installPhase="handed_off"),
            lambda r: r["installed"].update(installedSha256=HASH("wrong")),
            lambda r: r["observations"]["beforeAndDuring"].pop(),
            lambda r: r["observations"]["after"]["sample"].update(check="direct"),
        ):
            values = _measurements("I08", self.frozen["packages"])
            update(values)
            with self.assertRaises(ValueError):
                report._installer("I08", values)

    def test_requires_current_paired_matrix_and_distinct_android_limited_document_proof(self):
        for update in (
            lambda records, rows: records.pop(),
            lambda records, rows: records[0].update(originalSourceSHA="f" * 40),
            lambda records, rows: records[0].update(evidenceHash=HASH("other sweep")),
            lambda records, rows: records.remove(next(r for r in records if r["requirementId"] == report.DOCUMENTS)),
            lambda records, rows: next(r for r in rows if r["requirementId"] == report.DOCUMENTS)
            .update(limitedPassedScenarios=[]),
            lambda records, rows: next(r for r in rows if r["requirementId"] == report.VISUAL).update(status="open"),
        ):
            records, state = copy.deepcopy((self.records, self.state))
            update(records, state["requirements"])
            with (patch.object(report.matrix, "matrix_status", return_value=state),
                  patch.object(report.matrix, "_existing_directory", return_value=self.root),
                  patch.object(report.matrix, "_records_read_only", return_value=records),
                  self.assertRaises(ValueError)):
                report._matrix(self.root, self.frozen, self.runs, self.visual)

    def test_reviewed_hash_cannot_authorize_a_substituted_device_artifact_or_evidence_location(self):
        for change in (dict(environment="other-device"), dict(immutableArtifactIDs=["sha256-" + HASH("elsewhere")]),
                       dict(evidencePath="unexpected/receipt.json")):
            records = copy.deepcopy(self.records)
            records[0].update(change)
            with (self.subTest(replaced=list(change)),
                  patch.object(report.matrix, "matrix_status", return_value=self.state),
                  patch.object(report.matrix, "_existing_directory", return_value=self.root),
                  patch.object(report.matrix, "_records_read_only", return_value=records),
                  self.assertRaises(ValueError)):
                report._matrix(self.root, self.frozen, self.runs, self.visual)

    def test_linux_credit_requires_full_coverage_independent_of_receipt_order(self):
        name = "linux-native-cli"
        requirement = report.matrix.load_requirements()[name]
        limited = dict(requirementId=name, receiptId="limited", originalSourceSHA=SOURCE, evidenceScope="limited",
                       scenarioResults={}, result="passed", immutableArtifactIDs=[], evidencePath="example.json",
                       evidenceHash=HASH("example"), environment="linux", missingEvidence=[],
                       nextFixedCommand="collect-native-scenario")
        exact = dict(limited, receiptId="exact", evidenceScope="full-native",
                     scenarioResults=dict.fromkeys(requirement["requiredScenarios"], "passed"))
        older = dict(exact, receiptId="previous", originalSourceSHA="b" * 40)
        equivalent = dict(older, _equivalenceLink=dict(targetSourceSHA=SOURCE, linkId="verified",
                                                       requiredCurrentChecks=["fast"]))
        for active, expected in (
            ([limited, equivalent], "Equivalent"), ([equivalent, limited], "Equivalent"),
            ([exact, equivalent], "Exact and equivalent"), ([equivalent, exact], "Exact and equivalent"),
            ([exact, older], "Exact source"), ([older], "No valid current pass"),
            ([limited, older], "No valid current pass"),
            ([dict(exact, _verificationError="missing")], "No valid current pass"),
        ):
            row = report.matrix._row(requirement, active, SOURCE)
            state = dict(self.state, requirements=[row if r["requirementId"] == name else r
                                                   for r in self.state["requirements"]],
                         retractedReceiptIds=["retracted"])
            records = self.records + active + [dict(exact, receiptId="retracted")]
            with (self.subTest(first=active[0]["receiptId"], expected=expected),
                  patch.object(report.matrix, "matrix_status", return_value=state),
                  patch.object(report.matrix, "_existing_directory", return_value=self.root),
                  patch.object(report.matrix, "_records_read_only", return_value=records)):
                linux = report._matrix(self.root, self.frozen, self.runs, self.visual)
                self.assertIn((name, row["status"].title(), expected), linux)

    def test_existing_destination_is_never_overwritten(self):
        output = self.write("previous.html", {"sentinel": 1})
        before = output.read_bytes()
        with patch.object(report, "build_report", return_value="html"), self.assertRaises(FileExistsError):
            report.main(["--build-id", self.frozen["build"]["correlationId"], "--ledger", "ledger",
                         "--catalog", "catalog", "--catalog-sha256", HASH("reviewed"), "--output", str(output)])
        self.assertEqual(output.read_bytes(), before)

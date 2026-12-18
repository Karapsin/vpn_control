"""An already lit consent desktop can precede its dialog. Only synthetic pixels enter this suite."""
import hashlib
import json
from pathlib import Path
import unittest
from unittest import mock

from agent_tools import windows_uac_decision as decision
from agent_tools.tests import red_gate
from agent_tools.tests import test_windows_uac_decision as harness


FIXTURE = Path(__file__).parent / "fixtures/uac_review_draw"
BEFORE = FIXTURE / "windows_uac_decision.before.source"
PROVENANCE = FIXTURE / "provenance.json"
ROW = "windows-public-update.uac-denied"
EVENT = {"operationId": harness.CORRELATION, "name": "event-000009-update-uac-action-pending.json",
         "value": "deny-current-prompt", "variant": "uac-denied"}


def original_flow():
    metadata = PROVENANCE.read_bytes()
    if hashlib.sha256(metadata).hexdigest() != "89b6ecb787c20eab3ea7e99dd714f79aa206159b5e7ed6e09c572eeafdcfe380":
        raise ValueError("review draw provenance")
    source = BEFORE.read_bytes()
    record = json.loads(metadata)
    if len(source) != record["beforeBytes"] or hashlib.sha256(source).hexdigest() != record["beforeSha256"]:
        raise ValueError("review draw source")
    # Use the packet globals provided by run_review for both implementations.
    namespace = {}
    exec(compile(source, str(BEFORE), "exec", dont_inherit=True), vars(decision), namespace)
    return namespace["_uac_review_flow"]


def desktop(*, dialog):
    """A dim desktop with either a small busy cursor or the newly drawn central panel."""
    pixels = bytearray(b"\x29\x36\x3e" * (1280 * 800))
    if dialog:
        for y in range(240, 560):
            start = (y * 1280 + 400) * 3
            pixels[start:start + 480 * 3] = b"\xe8\xe8\xe8" * 480
    else:
        for y in range(-9, 10):
            for x in range(-9, 10):
                if 36 <= x*x + y*y <= 81:
                    start = ((400 + y) * 1280 + 640 + x) * 3
                    pixels[start:start + 3] = b"\x00\x80\xff"
    return b"P6\n1280 800\n255\n" + pixels


@unittest.skipUnless(harness.POSIX, "the review owner runs on a POSIX host")
class ReviewDrawTests(unittest.TestCase):
    def setUp(self):
        self.flow = harness.ReviewFlowTests("runTest")
        self.flow.setUp()
        self.addCleanup(self.flow.doCleanups)

    def review(self, *, age=2, after=None, changed=None, admission_seconds=0):
        flow = self.flow
        early = desktop(dialog=False)
        later = desktop(dialog=True) if after is None else after
        monitor, script = flow.monitor, flow.script
        start = flow.clock[0] + admission_seconds
        self.shots = []

        def screen(command, arguments=None):
            if command == "screendump":
                elapsed = flow.clock[0] - start
                self.shots.append(elapsed)
                flow.frames = [early if age + elapsed < 5 else later]
            return monitor(command, arguments)

        def read(label, source):
            if not flow.scripts:
                flow.clock[0] = start
            row = harness.consent(ageSeconds=age + int(flow.clock[0] - start))
            if flow.scripts and changed:
                row.update(changed)
            flow.censuses = [harness.census(events=[EVENT], consents=[row])]
            return script(label, source)

        with mock.patch.object(flow, "monitor", screen), mock.patch.object(flow, "script", read):
            reply = flow.run_review("deny", scenario=ROW)
        self.assertEqual(([], [], []), (flow.keys, flow.moves(), flow.answered()))
        self.assertFalse(reply["pointerMoved"])
        self.assertFalse(reply["replayAllowed"])
        inputs = {"correlationId": harness.CORRELATION, "prompt": "install-helper", "decision": "deny"}
        return decision._project_review(reply, decision.review_id(harness.CORRELATION), flow.decision, inputs, submitted=True)

    def test_early_lit_review_retains_the_later_dialog(self):
        result, raw = self.review()
        self.assertEqual("review-frame-retained", result["state"])
        self.assertEqual(hashlib.sha256(desktop(dialog=True)).hexdigest(), result["frameSha256"],
                         "review retained the early dim desktop")
        self.assertEqual(desktop(dialog=True), raw)
        self.assertEqual([0, 3], self.shots)
        self.assertEqual(5, result["consentAgeSeconds"])
        self.assertFalse(result["promptAnswered"])
        self.assertEqual(0, result["wakeMilliseconds"])
        self.assertEqual(2, len(self.flow.scripts))

    def test_original_review_retains_the_early_desktop(self):
        if red_gate.red_required(self, BEFORE, PROVENANCE):
            with mock.patch.object(decision, "_uac_review_flow", original_flow()):
                with self.assertRaisesRegex(AssertionError, "review retained the early dim desktop"):
                    self.test_early_lit_review_retains_the_later_dialog()
            self.assertEqual([0], self.shots)

    def test_five_second_old_consent_needs_no_extra_wait(self):
        result, raw = self.review(age=5)
        self.assertEqual("review-frame-retained", result["state"])
        self.assertEqual(desktop(dialog=True), raw)
        self.assertEqual([0], self.shots)

    def refused(self, reason, **kwargs):
        result, raw = self.review(**kwargs)
        self.assertEqual(("refused", reason, None), (result["state"], result["reason"], raw))
        self.assertFalse(list(self.flow.root.rglob("*.frame.ppm")))

    def test_changed_consent_after_redraw_refuses(self):
        self.refused("instance_uac_consent_changed", changed={"birth": "134368653100000001"})
        self.assertEqual([0, 3], self.shots)

    def test_expired_consent_after_redraw_refuses(self):
        self.refused("instance_uac_prompt_age", changed={"ageSeconds": 90})
        self.assertEqual([0, 3], self.shots)

    def test_redraw_to_black_refuses_without_waking(self):
        self.refused("instance_uac_display_black", after=harness.frame(fill=0))
        self.assertEqual([0, 3], self.shots)

    def test_insufficient_gate_budget_refuses_before_sleeping(self):
        self.refused("instance_uac_prompt_age", admission_seconds=decision.GATE_SECONDS - 1)
        self.assertLessEqual(self.flow.clock[0], 100 + decision.GATE_SECONDS)

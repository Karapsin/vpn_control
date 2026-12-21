"""A reviewed UAC crop whose boundary sits on a control edge is refused at review (uac-crop-antialiased-control-edge).

Natively (NG5, 2026-11-20) approve decision 9aa29f7b refused with instance_uac_frame_unrecognized, cropsMatched
[T,T,T,T,T,T,T,F]: crop 8 of profile 0b9172b4 (vpn-broker.v1-b94248d3.json), the Yes/No row [437,697,844,733],
differed from review de17b9cc's frame in exactly one pixel, (842,728), on the anti-aliased lower right corner of the
blue button (e5ebf1 reviewed, e4ebf0 at the decision). The two frames are renders of the same genuine prompt. The
builder at 06c0be3e accepted a crop whose right edge ran 1 px past that corner, and the exact hash failed later.

The fix refuses, at review, any region whose boundary band (outer 1-px ring and 2 px inside) holds a pixel on a strong,
non-straight local edge (CropOnEdge); the decision's hashes stay exact. The fixtures keep the native dialog pixels,
with generated account and machine names blanked equally in both frames, pasted onto a constant background. The
native button corner, caret, labels and crop geometry remain exact; provenance records original and sanitized hashes.
"""
import ast
import copy
import gzip
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock

from agent_tools import windows_uac_decision as decision
from agent_tools.tests import red_gate

FIXTURE = Path(__file__).parent / "fixtures/windows_uac_crop_edge"
PROVENANCE = json.loads((FIXTURE / "provenance.json").read_bytes())
BEFORE = PROVENANCE["beforeSha256"]
PROFILE = PROVENANCE["profile"]
DEPLOYMENT = PROFILE["deploymentId"]
FIELD = PROFILE["field"]["rect"]
V1 = [row["rect"] for row in PROFILE["crops"]]
ROW = [437, 697, 844, 733]  # crop 8, the Yes/No row
CORNER = (842, 728)  # the one pixel that changed between the two renders
# Each item's ink bounding box, 3 px out on every side: the title, the app name, the publisher, the instruction, the
# account name, the computer\account line, and the Yes and No labels inside their buttons.
INSET = [[434, 223, 843, 297], [434, 334, 667, 357], [435, 376, 562, 393], [434, 503, 769, 523], [434, 551, 517, 568],
         [435, 645, 643, 664], [526, 707, 551, 723], [734, 707, 757, 723]]


def native_frame(name):
    """A 1280x800 PPM: the native dialog region of `name`, its own bytes, on the recorded constant background."""
    frames = PROVENANCE["frames"]
    region = gzip.decompress((FIXTURE / name).read_bytes())
    assert hashlib.sha256(region).hexdigest() == frames[name]["regionSha256"]
    width, height, (x0, y0, x1, y1) = frames["width"], frames["height"], frames["region"]
    pixels = bytearray(bytes(frames["background"]) * (width * height))
    stride = (x1 - x0) * 3
    for row in range(y1 - y0):
        at = ((y0 + row) * width + x0) * 3
        pixels[at:at + stride] = region[row * stride:(row + 1) * stride]
    return b"P6\n%d %d\n255\n" % (width, height) + bytes(pixels)


REVIEWED = native_frame("reviewed-dialog.rgb.gz")
REFUSED = native_frame("refused-dialog.rgb.gz")


def _before_module():
    """The preserved unfixed builder, executed in the agent_tools package."""
    raw = (FIXTURE / "windows_uac_decision.py.before.source").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == BEFORE["windows_uac_decision.py.before.source"]
    module = types.ModuleType("agent_tools._before_windows_uac_decision")
    module.__file__ = str(FIXTURE / "windows_uac_decision.py.before.source")
    module.__package__ = "agent_tools"
    sys.modules[module.__name__] = module
    exec(compile(raw, module.__file__, "exec", dont_inherit=True), module.__dict__)
    return module


def _current_without_crop_rule(directory):
    """Current code, with only the authenticated original crop-rule delta removed.

    Whole historical packet bytes are not a baseline for unrelated later changes
    such as REVIEW diagnostics. Keep those current definitions and source groups.
    The two old builders authenticate the exact crop-only projection; unrecognized
    mixed builder edits refuse rather than silently projecting more behavior.
    """
    original = (FIXTURE / "windows_uac_decision.py.before.source").read_bytes()
    digest = "195cb0c91e5f68077590a30f31f5d143f1d28aa45a087e26ab7dd3fecb213f16"
    if (BEFORE["windows_uac_decision.py.before.source"] != digest
            or hashlib.sha256(original).hexdigest() != digest):
        raise ValueError("crop_projection_original_changed")
    current = Path(decision.__file__).read_bytes()
    if decision._EXECUTING_CODE != compile(current, decision.__file__, "exec", dont_inherit=True, optimize=sys.flags.optimize):
        raise ValueError("crop_projection_current_source_changed")
    old_tree, tree = ast.parse(original), ast.parse(current)
    builders = ("reviewed_uac_profile", "reviewed_uac_route_profile")
    removed = {"CropOnEdge", "_edge_pixels", "_refuse_edges", "_review_identity_edges", "_EDGE_MARGIN", "_EDGE_STEP"}
    old_definitions = {node.name: node for node in old_tree.body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
    definitions = {node.name: node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
    if removed & set(old_definitions) or not (removed - {"_EDGE_MARGIN", "_EDGE_STEP"}) <= set(definitions):
        raise ValueError("crop_projection_definition_changed")
    edits = []
    lines = current.splitlines(keepends=True)

    def span(node):
        return (sum(map(len, lines[:node.lineno - 1])) + node.col_offset,
                sum(map(len, lines[:node.end_lineno - 1])) + node.end_col_offset)

    for name in builders:
        node, before = definitions[name], old_definitions[name]
        # Retain the exact later caret option on both sides of the crop-only comparison.
        # Require the same pass-through to the original maker in each builder.
        before = copy.deepcopy(before)
        before.args.kwonlyargs.append(ast.arg(arg="reviewed_caret"))
        before.args.kw_defaults.append(ast.Constant(value=None))
        maker, = [item for item in ast.walk(before) if isinstance(item, ast.Call)
                  and isinstance(item.func, ast.Name) and item.func.id == "_make_profile"]
        maker.keywords.append(ast.keyword(arg="reviewed_caret", value=ast.Name(id="reviewed_caret", ctx=ast.Load())))
        projected = copy.deepcopy(node)
        calls = [index for index, item in enumerate(projected.body) if isinstance(item, ast.Expr)
                 and isinstance(item.value, ast.Call) and isinstance(item.value.func, ast.Name)
                 and item.value.func.id == "_review_identity_edges"]
        if len(calls) != 1:
            raise ValueError("crop_projection_call_changed")
        call = projected.body.pop(calls[0]).value
        if (call.keywords or [arg.id if isinstance(arg, ast.Name) else None for arg in call.args]
                != ["profile", "pixels", "width", "height"]):
            raise ValueError("crop_projection_call_changed")
        if name == "reviewed_uac_profile":
            assignments = [item for item in projected.body if isinstance(item, ast.Assign)
                           and isinstance(item.value, ast.Call) and isinstance(item.value.func, ast.Name)
                           and item.value.func.id == "_make_profile"]
            old_assignments = [item for item in before.body if isinstance(item, ast.Assign)
                               and isinstance(item.value, ast.Call) and isinstance(item.value.func, ast.Name)
                               and item.value.func.id == "_make_profile"]
            expected = ast.parse("profile, (width, height, pixels) = value").body[0].targets
            if len(assignments) != 1 or len(old_assignments) != 1 or [ast.dump(target) for target in assignments[0].targets] != [ast.dump(target) for target in expected]:
                raise ValueError("crop_projection_unpack_changed")
            assignments[0].targets = copy.deepcopy(old_assignments[0].targets)
        if ast.dump(projected) != ast.dump(before):
            raise ValueError("crop_projection_builder_delta_changed")
        edits.append((*span(node), ast.unparse(before).encode()))
    found = set()
    for node in tree.body:
        name = (node.name if isinstance(node, (ast.FunctionDef, ast.ClassDef)) else
                node.targets[0].id if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) else None)
        if name in removed:
            found.add(name);edits.append((*span(node), b""))
    if found != removed:
        raise ValueError("crop_projection_removals_changed")
    projected = current
    for start, end, replacement in sorted(edits, reverse=True):
        projected = projected[:start] + replacement + projected[end:]
    path = directory / "current-without-crop-rule.py"
    path.write_bytes(projected)
    module = types.ModuleType("agent_tools._current_without_crop_rule")
    module.__file__, module.__package__ = str(path), "agent_tools"
    sys.modules[module.__name__] = module
    exec(compile(projected, str(path), "exec", dont_inherit=True), module.__dict__)
    return module


def _red_phases(test):
    red = red_gate.red_required(test, FIXTURE / "windows_uac_decision.py.before.source", FIXTURE / "provenance.json")
    return ((True,) if red else ()) + (False,)


def screen(profile):
    return {"width": profile["width"], "height": profile["height"], "crops": profile["crops"]}


def frame_facts(module, raw, profile):
    """What the decision reports for a refused frame, with the globals its packet binds (UAC_FIELD, UAC_DARK_LEVEL)."""
    with mock.patch.object(module, "UAC_FIELD", profile["field"], create=True), \
            mock.patch.object(module, "UAC_DARK_LEVEL", module.DARK_LEVEL, create=True):
        return module._uac_frame_facts(raw, screen(profile))


class CropEdgeReviewTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.roots = 0

    def root(self):
        self.roots += 1
        root = self.base / ("vm-%d" % self.roots)
        root.mkdir(mode=0o700)
        return root

    def build(self, module, crops, root=None):
        return module.reviewed_uac_profile(self.root() if root is None else root, DEPLOYMENT, "vpn-broker", REVIEWED, crops=crops,
                                           field=FIELD, max_dark_pixels=PROFILE["field"]["maxDarkPixels"])

    def test_the_fixture_frames_are_the_native_pair(self):
        """Only the corner pixel and the caret's column inside the field differ, and the v1 crops keep their native hashes."""
        width, _, reviewed = decision._frame_pixels(REVIEWED)
        _, _, refused = decision._frame_pixels(REFUSED)
        changed = {(at // 3 % width, at // 3 // width) for at in range(0, len(reviewed), 3) if reviewed[at:at + 3] != refused[at:at + 3]}
        self.assertEqual({CORNER} | {(446, y) for y in range(607, 626)}, changed)
        self.assertEqual((bytes.fromhex("e5ebf1"), bytes.fromhex("e4ebf0")),
                         tuple(pixels[(CORNER[1] * width + CORNER[0]) * 3:][:3] for pixels in (reviewed, refused)))
        self.assertEqual(PROFILE["crops"], [{"rect": rect, "sha256": hashlib.sha256(decision._region(reviewed, width, rect)).hexdigest()}
                                            for rect in V1])

    def test_a_crop_on_the_buttons_corner_RED_is_accepted_then_unmatched_GREEN_is_refused_at_review(self):
        for original in _red_phases(self):
            with self.subTest(original=original):
                if original:
                    before = _before_module()
                    profile = self.build(before, V1)
                    self.assertEqual(PROFILE["crops"], profile["crops"], "06c0be3e builds the native profile")
                    self.assertEqual(0, before._uac_find(REVIEWED, screen(profile), [FIELD]))
                    self.assertIsNone(before._uac_find(REFUSED, screen(profile), [FIELD]), "the decision's exact search refuses")
                    facts = frame_facts(before, REFUSED, profile)
                    self.assertEqual({"cropsMatched": [True] * 7 + [False], "fieldDarkPixels": 19, "offsetY": 0}, facts)
                    continue
                first_root = self.roots
                # The same seven accepted regions with crop 8 last: only crop 8 is refused, by a typed ValueError.
                with self.assertRaisesRegex(ValueError, r"^windows_uac_profile_crop_edge: crops\[7\] \[437, 697, 844, 733\] "
                                                        r"pixel \(\d+, \d+\) steps \d+ to \(\d+, \d+\)$") as refused:
                    self.build(decision, INSET[:7] + [ROW])
                error = refused.exception
                self.assertIsInstance(error, decision.CropOnEdge)
                self.assertEqual(("windows_uac_profile_crop_edge", "crops", 7, ROW), (error.reason, error.region, error.index, error.rect))
                width, height, pixels = decision._frame_pixels(REVIEWED)
                self.assertIn(CORNER, [pixel for pixel, _, _ in decision._edge_pixels(pixels, width, height, ROW)],
                              "the pixel that changed is on an edge of crop 8's band")
                # The native v1 plan is refused at its first region on an edge (crop 1's right band cuts a glyph).
                with self.assertRaisesRegex(ValueError, r"^windows_uac_profile_crop_edge: crops\[0\] ") as first:
                    self.build(decision, V1)
                self.assertEqual(("crops", 0), (first.exception.region, first.exception.index))
                written = [path for number in range(first_root + 1, self.roots + 1) for path in (self.base / ("vm-%d" % number)).rglob("*.json")]
                self.assertEqual([], written, "no profile is written")

    def test_the_inset_plan_is_built_and_matches_both_renders_exactly(self):
        root = self.root()
        profile = self.build(decision, INSET, root)
        self.assertTrue((root / ".runtime/windows-uac-profiles" / DEPLOYMENT / "vpn-broker.json").is_file())
        for raw in (REVIEWED, REFUSED):
            self.assertEqual(0, decision._uac_find(raw, screen(profile), [FIELD]))
            facts = frame_facts(decision, raw, profile)
            self.assertEqual([True] * 8, facts["cropsMatched"])
            self.assertLessEqual(facts["fieldDarkPixels"], profile["field"]["maxDarkPixels"])

    def test_a_new_account_identity_crop_has_the_same_boundary_check(self):
        root = self.root()
        with self.assertRaisesRegex(ValueError, r"^windows_uac_profile_crop_edge: account\[0\] "):
            decision.reviewed_uac_profile(root, DEPLOYMENT, "vpn-broker", REVIEWED, [INSET[0]], FIELD,
                                          PROFILE["field"]["maxDarkPixels"], account=ROW)
        self.assertFalse((root / ".runtime/windows-uac-profiles").exists())

    def test_the_v1_regions_the_rule_refuses(self):
        """Every native v1 region but the app name and the computer\\account line has text or a control in its band."""
        width, height, pixels = decision._frame_pixels(REVIEWED)
        refused = [index for index, rect in enumerate(V1) if next(decision._edge_pixels(pixels, width, height, rect), None)]
        self.assertEqual([0, 2, 3, 4, 5, 7], refused)
        self.assertEqual([], [rect for rect in INSET if next(decision._edge_pixels(pixels, width, height, rect), None)])

    def test_the_historical_profile_still_loads_and_matches_exactly(self):
        root = self.root()
        historical = self.build(_before_module(), V1, root)
        loaded, _ = decision._load_profile(root, DEPLOYMENT, "vpn-broker")
        self.assertEqual(historical, loaded)
        self.assertEqual(0, decision._uac_find(REVIEWED, screen(loaded), [FIELD]))
        self.assertIsNone(decision._uac_find(REFUSED, screen(loaded), [FIELD]))

    def test_review_only_rules_leave_all_four_uac_packets_byte_identical(self):
        """Only the crop-rule delta is absent from the baseline; all other current code stays current."""
        from agent_tools.tests import test_windows_uac_decision as fixtures
        without_crop = _current_without_crop_rule(self.base)
        operation = fixtures.CORRELATION
        binding = fixtures.binding()
        common = dict(attempt=1, answer="approve", prompt="vpn-broker", row=decision.ROWS[fixtures.SCENARIO],
                      context=fixtures.CONTEXT, scenario_operation=operation)
        for mode in ("uac-decide", "uac-status", "uac-review", "uac-review-status"):
            options = {}
            correlation = decision.decision_id(operation)
            if mode == "uac-decide":
                options = dict(common, profile=fixtures.profile_value(), profile_sha="a" * 64)
            elif mode == "uac-review":
                options = dict(common, decision_operation=correlation)
                correlation = decision.review_id(operation)
            elif mode == "uac-review-status":
                correlation = decision.review_id(operation)
            with self.subTest(mode=mode):
                self.assertEqual(without_crop.program(binding, mode, correlation, **options),
                                 decision.program(binding, mode, correlation, **options))


class EdgeBandTests(unittest.TestCase):
    """The band rule on small synthetic frames."""
    WIDTH, HEIGHT = 40, 30

    def frame(self, paint):
        pixels = bytearray(b"\xf3\xf3\xf3" * (self.WIDTH * self.HEIGHT))
        for (x, y), value in paint.items():
            pixels[(y * self.WIDTH + x) * 3:(y * self.WIDTH + x) * 3 + 3] = value
        return bytes(pixels)

    def edges(self, paint, rect):
        return list(decision._edge_pixels(self.frame(paint), self.WIDTH, self.HEIGHT, rect))

    def test_ink_three_pixels_in_is_fine_and_two_is_refused(self):
        glyph = {(x, y): b"\x10\x10\x10" for x in range(13, 18) for y in range(13, 18)}
        self.assertEqual([], self.edges(glyph, [10, 10, 21, 21]))
        self.assertEqual(((12, 13), (13, 13), 0xe3), self.edges(glyph, [11, 10, 21, 21])[0])

    def test_a_weak_step_is_flat_and_a_strong_one_is_an_edge(self):
        dot = {(20, 20): b"\xf3\xf3" + bytes((0xf3 - decision._EDGE_STEP + 1,))}
        self.assertEqual([], self.edges(dot, [18, 18, 30, 28]))
        dot = {(20, 20): b"\xf3\xf3" + bytes((0xf3 - decision._EDGE_STEP,))}
        self.assertEqual([((20, 19), (20, 20), decision._EDGE_STEP), ((19, 20), (20, 20), decision._EDGE_STEP)],
                         self.edges(dot, [18, 18, 30, 28]))

    def test_a_straight_drawn_line_across_the_band_is_fine_and_its_end_is_not(self):
        """A focused box's underline: straight where it crosses the band, but its end (a corner) is an edge."""
        line = {(x, 12): b"\x00\x67\xc0" for x in range(2, 38)}
        self.assertEqual([], self.edges(line, [10, 11, 30, 14]))
        self.assertEqual([], self.edges(line, [10, 12, 30, 13]))
        line[(37, 13)] = b"\x49\x92\xd0"  # an anti-aliased corner pixel under the line's end
        self.assertEqual([], self.edges(line, [10, 11, 30, 14]))
        self.assertNotEqual([], self.edges(line, [20, 11, 37, 14]))

    def test_the_frame_border_is_not_an_edge(self):
        self.assertEqual([], self.edges({}, [0, 0, self.WIDTH, self.HEIGHT]))


if __name__ == "__main__":
    unittest.main()

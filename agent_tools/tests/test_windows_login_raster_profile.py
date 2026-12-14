"""Actual native focus-border raster requires exact re-reviewed profile data."""
import copy
import hashlib
import io
import json
from pathlib import Path
import unittest
import zlib

from agent_tools import readiness_windows_login as login
from agent_tools import readiness_windows_registration as registration

FIXTURE = Path(__file__).parent / "fixtures/windows_login_raster_profile"


class NativeRasterProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.provenance = json.loads((FIXTURE / "provenance.json").read_text())
        before_raw = (FIXTURE / "before-profile.json").read_bytes()
        after_raw = (FIXTURE / "after-profile.json").read_bytes()
        assert hashlib.sha256(before_raw).hexdigest() == cls.provenance["beforeProfileSha256"]
        assert hashlib.sha256(after_raw).hexdigest() == cls.provenance["afterProfileSha256"]
        cls.before = json.loads(before_raw)
        cls.after = json.loads(after_raw)
        cls.frames = {}
        for name, row in cls.provenance["frames"].items():
            compressed = (FIXTURE / (name + ".crops.zlib")).read_bytes()
            assert hashlib.sha256(compressed).hexdigest() == row["compressedSha256"]
            crop_bytes = zlib.decompress(compressed)
            assert len(crop_bytes) == row["cropBytes"]
            assert hashlib.sha256(crop_bytes).hexdigest() == row["cropSha256"]
            profile = cls.after if name == "current-password" else cls.before
            width, height = row["width"], row["height"]
            plane = bytearray(width * height * 3)
            position = 0
            for crop in profile[row["kind"]]["crops"]:
                x0, y0, x1, y1 = crop["rect"]
                size = (x1 - x0) * (y1 - y0) * 3
                raw = crop_bytes[position:position + size]
                assert hashlib.sha256(raw).hexdigest() == crop["sha256"]
                position += size
                stride = (x1 - x0) * 3
                for index, y in enumerate(range(y0, y1)):
                    start = (y * width + x0) * 3
                    plane[start:start + stride] = raw[index * stride:(index + 1) * stride]
            assert position == len(crop_bytes)
            cls.frames[name] = f"P6\n{width} {height}\n255\n".encode() + plane

    def changed(self, points, color=None):
        raw = bytearray(self.frames["current-password"])
        width, height, pixels = login.ppm(bytes(raw))
        header = len(raw) - len(pixels)
        for x, y in points:
            start = header + (y * width + x) * 3
            raw[start:start + 3] = bytes(color) if color is not None else bytes(value ^ 255 for value in raw[start:start + 3])
        return bytes(raw)

    def test_actual_before_profile_red_exact_same_region_profile_green(self):
        class OriginalFrameOracle(unittest.TestCase):
            def __init__(self, profile):
                super().__init__()
                self.profile = profile
            def runTest(inner):
                try:
                    login.screen_gate(self.frames["current-password"], inner.profile["password"])
                    matched = True
                except ValueError as error:
                    inner.assertEqual(str(error), "instance_login_screen_unrecognized")
                    matched = False
                inner.assertTrue(matched, "the re-reviewed empty native field must match exactly")
        output = io.StringIO()
        red = unittest.TextTestRunner(stream=output).run(OriginalFrameOracle(self.before))
        self.assertEqual(red.testsRun, 1)
        self.assertEqual(len(red.failures), 1, output.getvalue())
        self.assertEqual(red.errors, [], output.getvalue())
        green = unittest.TextTestRunner(stream=output).run(OriginalFrameOracle(self.after))
        self.assertTrue(green.wasSuccessful(), output.getvalue())

    def test_actual_unchanged_builder_reproduces_both_profiles_without_crop_loss(self):
        self.assertEqual(registration.reviewed_profile(self.frames["lockscreen"], self.frames["before-password"]), self.before)
        self.assertEqual(registration.reviewed_profile(self.frames["lockscreen"], self.frames["current-password"]), self.after)
        self.assertEqual(self.before["lockscreen"], self.after["lockscreen"])
        self.assertEqual(self.before["password"]["crops"][:2], self.after["password"]["crops"][:2])
        self.assertEqual([x["rect"] for x in self.before["password"]["crops"]],
                         [x["rect"] for x in self.after["password"]["crops"]])

    def test_native_changed_pixels_are_only_the_two_focus_border_rows(self):
        _, _, before = login.ppm(self.frames["before-password"])
        _, _, after = login.ppm(self.frames["current-password"])
        changed = [(i // 3 % 1280, i // 3 // 1280) for i in range(0, len(before), 3)
                   if before[i:i + 3] != after[i:i + 3]]
        self.assertEqual(len(changed), 563)
        self.assertEqual({y for _, y in changed}, {476, 477})
        self.assertEqual((min(x for x, _ in changed), max(x for x, _ in changed)), (504, 785))

    def test_wrong_account_nonempty_field_focus_loss_and_third_border_refuse(self):
        cases = {
            "wrong-account-name": self.changed([(600, 395)]),
            "nonempty-password-glyph": self.changed([(507, 459)]),
            "focus-border-removed": self.changed([(x, y) for y in (476, 477) for x in range(504, 786)], (255, 255, 255)),
            "unreviewed-border-color": self.changed([(600, 477)], (0, 120, 211)),
            "placeholder-changed": self.changed([(525, 458)]),
        }
        for name, raw in cases.items():
            with self.subTest(case=name), self.assertRaisesRegex(ValueError, "^instance_login_screen_unrecognized$"):
                login.screen_gate(raw, self.after["password"])

    def test_old_raster_is_not_silently_tolerated_by_new_exact_profile(self):
        self.assertTrue(login.screen_gate(self.frames["before-password"], self.before["password"]))
        with self.assertRaisesRegex(ValueError, "^instance_login_screen_unrecognized$"):
            login.screen_gate(self.frames["before-password"], self.after["password"])
        foreign = copy.deepcopy(self.after["password"])
        foreign["crops"][-1]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "^instance_login_screen_unrecognized$"):
            login.screen_gate(self.frames["current-password"], foreign)


if __name__ == "__main__":
    unittest.main()

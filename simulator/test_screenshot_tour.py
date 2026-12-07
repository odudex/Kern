"""Regression tests for accepting only complete, usable tour artifacts."""

from pathlib import Path
from shutil import copyfile
import tempfile
import unittest

from PIL import Image

from screenshot_tour import FRAMES, validate


class TourValidation(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)
        self.size = (32, 48)
        for index, name in enumerate(FRAMES):
            image = Image.new("RGB", self.size)
            image.putpixel((0, 0), (index + 1, 0, 0))
            image.save(self.path / f"{name}.png")

    def test_complete_tour(self):
        validate(self.path, self.size)

    def test_missing_frame(self):
        (self.path / "13-psbt-review-scrolled.png").unlink()
        with self.assertRaisesRegex(ValueError, "missing.*13-psbt"):
            validate(self.path, self.size)

    def test_unexpected_frame(self):
        (self.path / "00-stray.png").touch()
        with self.assertRaisesRegex(ValueError, "unexpected.*00-stray"):
            validate(self.path, self.size)

    def test_wrong_resolution(self):
        Image.new("RGB", self.size[::-1]).save(self.path / "01-login.png")
        with self.assertRaisesRegex(ValueError, "expected.*got"):
            validate(self.path, self.size)

    def test_corrupt_png(self):
        target = self.path / "01-login.png"
        target.write_bytes(target.read_bytes()[:37])
        with self.assertRaises((OSError, SyntaxError)):
            validate(self.path, self.size)

    def test_blank_frame(self):
        Image.new("RGB", self.size).save(self.path / "01-login.png")
        with self.assertRaisesRegex(ValueError, "blank frame"):
            validate(self.path, self.size)

    def test_scroll_must_change_pixels(self):
        copyfile(self.path / "12-psbt-review.png", self.path / "13-psbt-review-scrolled.png")
        with self.assertRaisesRegex(ValueError, "duplicate pixels from 12-psbt-review"):
            validate(self.path, self.size)


if __name__ == "__main__":
    unittest.main()

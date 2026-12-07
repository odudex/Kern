#!/usr/bin/env python3
"""Capture and validate the Kern simulator's synthetic-wallet screenshots."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
BOARD_NAMES = ("wave_35", "wave_5", "wave_4b", "crowpanel")
FRAMES = (
    "01-login",
    "02-about",
    "03-login-settings",
    "04-new-wallet-menu",
    "05-load-wallet-menu",
    "06-home",
    "07-advanced-tools",
    "08-wallet-settings",
    "09-public-key",
    "10-public-key-details",
    "11-addresses",
    "12-psbt-review",
    "13-psbt-review-scrolled",
)


def board_sizes():
    boards = json.loads((ROOT / "boards.json").read_text())["boards"]
    sizes = {b["name"]: (b["width"], b["height"]) for b in boards}
    return {name: sizes[name] for name in BOARD_NAMES}


def validate(directory, size):
    expected = {f"{name}.png" for name in FRAMES}
    actual = {file.name for file in directory.iterdir()}
    if actual != expected:
        raise ValueError(
            f"{directory.name}: missing {sorted(expected - actual)}, "
            f"unexpected {sorted(actual - expected)}"
        )
    rendered = {}
    for name in FRAMES:
        path = directory / f"{name}.png"
        with Image.open(path, formats=["PNG"]) as image:
            if image.size != size:
                raise ValueError(f"{path}: expected {size}, got {image.size}")
            image.verify()
        with Image.open(path, formats=["PNG"]) as image:
            rgb = image.convert("RGB")
            if all(lo == hi for lo, hi in rgb.getextrema()):
                raise ValueError(f"{path}: blank frame")
            digest = hashlib.sha256(rgb.tobytes()).digest()
            if digest in rendered:
                raise ValueError(f"{path}: duplicate pixels from {rendered[digest]}")
            rendered[digest] = name


def board_dir(root, board, size):
    return root / f"{board}_{size[0]}x{size[1]}"


def main():
    boards = board_sizes()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--board", choices=boards)
    parser.add_argument("--simulator", type=Path)
    args = parser.parse_args()
    if bool(args.board) != bool(args.simulator):
        parser.error("--board and --simulator must be supplied together")
    if args.board:
        size = boards[args.board]
        dest = board_dir(args.output.resolve(), args.board, size)
        dest.mkdir(parents=True)  # Explicitly disallow previously written frames.
        with tempfile.TemporaryDirectory(prefix="kern-tour-") as work:
            subprocess.run(
                [
                    str(args.simulator.resolve()),
                    "--data-dir", work,
                    "--screenshot-tour", str(dest),
                ],
                cwd=work,
                env={**os.environ, "SDL_VIDEODRIVER": "dummy",
                     "SDL_RENDER_DRIVER": "software"},
                timeout=30,
                check=True,
            )
        validate(dest, size)
    else:
        expected = {board_dir(args.output, name, size).name for name, size in boards.items()}
        actual = {path.name for path in args.output.iterdir()}
        if actual != expected:
            raise ValueError(f"Expected only {sorted(expected)}, got {sorted(actual)}")
        for name, size in boards.items():
            validate(board_dir(args.output, name, size), size)


if __name__ == "__main__":
    main()

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path


class InstallationTests(unittest.TestCase):
    def test_native_import_from_source_directory(self) -> None:
        root = Path(__file__).resolve().parents[1]
        if not (root / "pyproject.toml").is_file():
            self.skipTest("Source directory is unavailable")
        result = subprocess.run(
            [sys.executable, "-c", (
                "from pathlib import Path; "
                "import fastudp; from fastudp import _native; "
                "assert Path(_native.__file__).parent == Path(fastudp.__file__).parent; "
                "assert _native.UDP_STREAM_VERSION == '0.0.13'"
            )],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()

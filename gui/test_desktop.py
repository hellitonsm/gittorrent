import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import desktop


class LauncherTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.script = self.root / "gui" / "desktop.py"
        self.name = "git_torrent.exe" if os.name == "nt" else "git_torrent"

    def binary(self, mode):
        binary = self.root / "target" / mode / self.name
        binary.parent.mkdir(parents=True)
        binary.touch()
        binary.chmod(0o700)
        return str(binary.resolve())

    def test_direct_launch_without_arguments_finds_local_binary(self):
        binary = self.binary("debug")
        with patch.object(desktop, "__file__", str(self.script)), \
                patch("sys.argv", ["desktop.py"]), \
                patch.object(desktop.tk, "Tk") as window, \
                patch.object(desktop, "Desktop") as app:
            desktop.main()
        app.assert_called_once_with(window.return_value, binary)
        window.return_value.mainloop.assert_called_once()

    def test_release_binary_is_found_relative_to_script(self):
        binary = self.binary("release")
        with patch.object(desktop, "__file__", str(self.script)):
            self.assertEqual(desktop.resolve_binary(), binary)

    def test_embedded_launch_uses_explicit_binary(self):
        binary = self.binary("debug")
        with patch.object(desktop, "__file__", None):
            self.assertEqual(desktop.resolve_binary(binary), binary)

    def test_missing_binary_explains_how_to_build(self):
        with patch.object(desktop, "__file__", str(self.script)), \
                patch.object(desktop.shutil, "which", return_value=None):
            with self.assertRaisesRegex(FileNotFoundError, "cargo build"):
                desktop.resolve_binary()


if __name__ == "__main__":
    unittest.main()

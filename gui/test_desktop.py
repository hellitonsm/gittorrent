import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import desktop


class SecretLifetimeTests(unittest.TestCase):
    def test_reads_password_into_mutable_bytes_and_clears_the_widget(self):
        field = Mock()
        field.get.return_value = "disposable é"
        candidate = desktop.take_password(field)
        self.assertEqual(candidate, bytearray("disposable é", "utf-8"))
        field.delete.assert_called_once_with(0, "end")
        candidate[:] = bytes(len(candidate))

    def test_wipes_retained_password_and_failed_candidate_buffers(self):
        client = desktop.Desktop.__new__(desktop.Desktop)
        retained = bytearray(b"disposable retained password")
        client.secret = retained
        client.clear_secret()
        self.assertEqual(retained, bytearray(len(retained)))
        self.assertFalse(client.secret)

        candidate = bytearray(b"disposable failed password")
        with patch.object(client, "call", side_effect=ValueError("invalid password")):
            with self.assertRaises(ValueError):
                client.call_with_candidate(["profile", "unlock"], candidate)
        self.assertEqual(candidate, bytearray(len(candidate)))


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

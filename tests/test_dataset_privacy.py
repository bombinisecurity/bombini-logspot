import importlib.util
import re
import tempfile
import unittest
from pathlib import Path

from tests.dataset import DATASET, ROOT

SCRIPTS = ROOT / "datasets" / "scripts"
HOME_PATH = re.compile(r"/home/([A-Za-z0-9_.-]+)")
RUNTIME_DIR = re.compile(r"byobu-([A-Za-z0-9_.]+)-")


def load_anonymizer():
    spec = importlib.util.spec_from_file_location("anonymize", SCRIPTS / "anonymize.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DatasetPrivacyTest(unittest.TestCase):
    """Real user names must not enter the repository through captured data."""

    def test_only_the_placeholder_home_directory_is_present(self) -> None:
        for path in (DATASET, SCRIPTS / "event_gen.sh"):
            with self.subTest(path=path.name):
                names = set(HOME_PATH.findall(path.read_text(encoding="utf-8")))

                self.assertLessEqual(names, {"user"})

    def test_runtime_directories_use_the_placeholder(self) -> None:
        names = set(RUNTIME_DIR.findall(DATASET.read_text(encoding="utf-8")))

        self.assertLessEqual(names, {"user"})


class AnonymizerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.module = load_anonymizer()

    def test_replaces_whole_tokens_only(self) -> None:
        text = "/home/alice/x byobu-alice-AbC malice alice2 alice"

        result, counts = self.module.anonymize(text, ["alice"], "user")

        self.assertEqual(result, "/home/user/x byobu-user-AbC malice alice2 user")
        self.assertEqual(counts, {"alice": 3})

    def test_replaces_several_names(self) -> None:
        result, counts = self.module.anonymize("/home/a /home/b", ["a", "b"], "user")

        self.assertEqual(result, "/home/user /home/user")
        self.assertEqual(counts, {"a": 1, "b": 1})

    def test_special_characters_in_names_are_literal(self) -> None:
        result, _ = self.module.anonymize("x.y xzy", ["x.y"], "user")

        self.assertEqual(result, "user xzy")

    def test_command_rewrites_json_lines_and_keeps_them_valid(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "in.log"
            target = Path(directory) / "out.log"
            source.write_text(
                '{"args": "/home/alice/a"}\n{"args": "plain"}\n',
                encoding="utf-8",
            )

            code = self.module.main([str(source), str(target), "--user", "alice"])
            result = target.read_text(encoding="utf-8")

        self.assertEqual(code, 0)
        self.assertEqual(result, '{"args": "/home/user/a"}\n{"args": "plain"}\n')

    def test_command_can_rewrite_a_file_in_place(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.log"
            path.write_text('{"a": "/home/alice/b"}\n', encoding="utf-8")

            self.module.main([str(path), str(path), "--user", "alice"])

            self.assertEqual(path.read_text(encoding="utf-8"), '{"a": "/home/user/b"}\n')

    def test_empty_user_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.log"
            path.write_text("{}\n", encoding="utf-8")

            with self.assertRaises(SystemExit):
                self.module.main([str(path), str(path), "--user", ""])


if __name__ == "__main__":
    unittest.main()

"""Guards against publishing private infrastructure details.

The checks are generic on purpose: they allow-list what is acceptable instead of listing
forbidden names, so this file does not contain any internal name itself.
"""

import re
import subprocess
import tomllib
import unittest
from pathlib import Path

from tests.dataset import ROOT

PUBLIC_INDEX_HOSTS = {"pypi.org", "files.pythonhosted.org"}
TEXT_SUFFIXES = {".py", ".md", ".toml", ".yml", ".yaml", ".sh", ".txt", ".example", ".cfg"}
URL = re.compile(r"https?://([A-Za-z0-9.-]+)")


def candidate_files() -> list[Path]:
    """Files that git would commit: tracked plus untracked, minus ignored."""

    try:
        result = subprocess.run(  # noqa: S603
            ["git", "ls-files", "--cached", "--others", "--exclude-standard"],  # noqa: S607
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return []

    return [ROOT / line for line in result.stdout.splitlines() if (ROOT / line).is_file()]


class PackageIndexTest(unittest.TestCase):
    def test_pyproject_defines_no_custom_index(self) -> None:
        config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))

        self.assertNotIn("index", config.get("tool", {}).get("uv", {}))
        self.assertNotIn("index-url", config.get("tool", {}).get("uv", {}))

    def test_lockfile_uses_only_the_public_index(self) -> None:
        lock = (ROOT / "uv.lock").read_text(encoding="utf-8")

        hosts = set(URL.findall(lock))

        self.assertLessEqual(hosts, PUBLIC_INDEX_HOSTS)
        self.assertTrue(hosts, "uv.lock should reference at least one package host")


class RepositoryContentTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.files = candidate_files()

        if not cls.files:
            raise unittest.SkipTest("not a git checkout")

    def test_no_personal_absolute_paths(self) -> None:
        offenders = []

        for path in self.files:
            if path.suffix not in TEXT_SUFFIXES or path == Path(__file__):
                continue

            text = path.read_text(encoding="utf-8", errors="ignore")

            if re.search(r"/Users/[A-Za-z0-9._-]+/", text):
                offenders.append(str(path.relative_to(ROOT)))

        self.assertEqual(offenders, [])

    def test_no_env_files_or_certificates(self) -> None:
        names = [path.name for path in self.files]

        self.assertNotIn(".env", names)
        self.assertEqual(
            [name for name in names if name.endswith((".pem", ".crt", ".cert", ".key"))], []
        )

    def test_workflows_do_not_override_the_package_index(self) -> None:
        for path in (ROOT / ".github" / "workflows").glob("*.yml"):
            with self.subTest(workflow=path.name):
                self.assertNotIn("UV_DEFAULT_INDEX", path.read_text(encoding="utf-8"))
                self.assertNotIn("UV_INDEX", path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

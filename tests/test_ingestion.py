import json
import tempfile
import unittest
from pathlib import Path

from bombini_logspot.ingestion.jsonl import load_jsonl


class LoadJsonlTest(unittest.TestCase):
    def test_loads_objects_and_skips_blank_lines(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text(
                '{"a": 1}\n\n{"b": 2}\n',
                encoding="utf-8",
            )

            self.assertEqual(load_jsonl(path), [{"a": 1}, {"b": 2}])

    def test_empty_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text("", encoding="utf-8")

            self.assertEqual(load_jsonl(path), [])

    def test_invalid_json_reports_line_number(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text('{"a": 1}\n{broken\n', encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "line 2"):
                load_jsonl(path)

    def test_non_object_reports_line_number(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text("[1, 2]\n", encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "line 1"):
                load_jsonl(path)

    def test_unicode_is_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text('{"args": "кот"}\n', encoding="utf-8")

            self.assertEqual(load_jsonl(path), [{"args": "кот"}])

    def test_reads_large_dataset(self) -> None:
        dataset = Path(__file__).resolve().parents[1] / "datasets" / "bombini.log"

        events = load_jsonl(dataset)

        self.assertEqual(len(events), 2509)
        self.assertTrue(all(isinstance(event, dict) for event in events))
        self.assertEqual(
            json.loads(json.dumps(events[0]))["type"],
            "ProcessClone",
        )


if __name__ == "__main__":
    unittest.main()

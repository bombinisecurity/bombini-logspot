import unittest

from tests.dataset import load_dataset


class DatasetTriageContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.store, cls.candidates, cls.groups = load_dataset()

    def test_dataset_shape(self) -> None:
        self.assertEqual(len(self.store), 2509)
        self.assertEqual(len(self.store.by_exec_id), 1328)
        self.assertEqual(len(self.candidates), 120)
        self.assertEqual(len(self.groups), 48)

    def test_trigger_rules(self) -> None:
        rules = {rule for candidate in self.candidates for rule in candidate["trigger_rules"]}

        self.assertEqual(len(rules), 29)
        self.assertIn("GtfobinsShellEscape", rules)
        self.assertIn("FileCreatedInDev", rules)

    def test_candidates_cover_every_rule_event_once(self) -> None:
        trigger_indexes = [
            index for candidate in self.candidates for index in candidate["trigger_event_indexes"]
        ]
        expected = [index for index, event in enumerate(self.store.events) if event.get("rule")]

        self.assertEqual(sorted(trigger_indexes), expected)
        self.assertEqual(len(trigger_indexes), 440)

    def test_candidate_invariants(self) -> None:
        for candidate in self.candidates:
            with self.subTest(root=candidate["root_exec_id"]):
                self.assertTrue(candidate["trigger_event_indexes"])
                self.assertEqual(
                    candidate["trigger_rules"],
                    sorted(candidate["trigger_rules"]),
                )
                self.assertEqual(
                    candidate["event_indexes"],
                    sorted(candidate["event_indexes"]),
                )
                self.assertEqual(
                    len(candidate["process_ids"]),
                    len(set(candidate["process_ids"])),
                )
                self.assertEqual(
                    len(candidate["event_indexes"]),
                    len(set(candidate["event_indexes"])),
                )
                self.assertIn(
                    candidate["root_exec_id"],
                    candidate["process_ids"],
                )
                self.assertNotIn(
                    candidate["root_exec_id"],
                    candidate["ancestors"],
                )
                self.assertNotIn(
                    candidate["root_exec_id"],
                    candidate["descendants"],
                )
                self.assertIsNotNone(
                    self.store.get_process(candidate["root_exec_id"]),
                )

                for index in candidate["trigger_event_indexes"]:
                    self.assertIn(index, candidate["event_indexes"])
                    self.assertIn(
                        self.store.events[index]["rule"],
                        candidate["trigger_rules"],
                    )

    def test_candidates_are_ordered_by_trigger(self) -> None:
        first_indexes = [candidate["trigger_event_indexes"][0] for candidate in self.candidates]

        self.assertEqual(first_indexes, sorted(first_indexes))

    def test_gtfobins_candidate_keeps_the_spawned_shell(self) -> None:
        candidate = next(
            candidate
            for candidate in self.candidates
            if candidate["trigger_rules"] == ["GtfobinsShellEscape"]
        )

        self.assertEqual(
            candidate["root_exec_id"],
            "MjgwNDY3OjY3NDc5Mjg5NjQ4MDA2Ng",
        )
        self.assertEqual(candidate["trigger_event_indexes"], [447])
        self.assertEqual(
            candidate["trigger_exec_ids"],
            ["MjgwNDY3OjY3NDc5Mjg5NTQ5NzI2OQ"],
        )

        root = self.store.get_process(candidate["root_exec_id"])

        self.assertEqual(root["filename"], "bash")
        self.assertEqual(root["args"], "-c true")

        # The exec image and its exit are part of the candidate even though
        # the rule fired on the pre-exec clone.
        self.assertIn(448, candidate["event_indexes"])
        self.assertIn(449, candidate["event_indexes"])

    def test_gtfobins_ancestor_chain_is_complete(self) -> None:
        candidate = next(
            candidate
            for candidate in self.candidates
            if candidate["trigger_rules"] == ["GtfobinsShellEscape"]
        )

        filenames = [
            self.store.get_process(exec_id)["filename"] for exec_id in candidate["ancestors"]
        ]

        self.assertEqual(
            filenames,
            ["xargs", "sudo", "sudo", "bash", "zsh"],
        )

    def test_writable_exec_candidate_keeps_the_executed_image(self) -> None:
        candidate = next(
            candidate for candidate in self.candidates if 387 in candidate["trigger_event_indexes"]
        )

        self.assertEqual(
            candidate["trigger_rules"],
            ["ExecFromWritablePath", "ExecutableMapOfWritablePath"],
        )
        self.assertEqual(candidate["trigger_event_indexes"], [387, 388])

        root = self.store.get_process(candidate["root_exec_id"])

        self.assertEqual(root["filename"], "bombini-demo-exec")
        self.assertEqual(root["args"], "0.1")
        self.assertIn(389, candidate["event_indexes"])
        self.assertIn(390, candidate["event_indexes"])

    def test_repeated_exec_of_one_pid_is_merged(self) -> None:
        candidate = next(
            candidate for candidate in self.candidates if 1500 in candidate["trigger_event_indexes"]
        )

        self.assertEqual(
            candidate["trigger_event_indexes"],
            [1500, 1586, 1601, 1602],
        )
        self.assertEqual(
            candidate["trigger_rules"],
            ["ExecFromWritablePath", "ExecutableMapOfWritablePath"],
        )
        self.assertEqual(len(candidate["trigger_exec_ids"]), 2)
        self.assertTrue(candidate["descendants"])

        root = self.store.get_process(candidate["root_exec_id"])

        self.assertTrue(
            root["filename"].startswith("bombini-demo-bpftrace."),
        )


class DatasetGroupingContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        _, cls.candidates, cls.groups = load_dataset()

    def test_group_counts_add_up(self) -> None:
        self.assertEqual(
            sum(group["count"] for group in self.groups),
            len(self.candidates),
        )
        self.assertEqual(
            [group["index"] for group in self.groups],
            list(range(1, len(self.groups) + 1)),
        )

    def test_byobu_noise_is_collapsed(self) -> None:
        byobu = [
            group
            for group in self.groups
            if group["process"]["filename"] == "dash"
            and group["process"]["args"].startswith("/usr/bin/byobu-status")
        ]

        self.assertEqual(len(byobu), 2)
        self.assertEqual(
            sorted(group["count"] for group in byobu),
            [36, 36],
        )
        self.assertTrue(
            all(group["rules"] == ["FileCreatedInDev"] for group in byobu),
        )

    def test_background_network_groups_are_present(self) -> None:
        by_filename = {group["process"]["filename"]: group for group in self.groups}

        for filename in ("xray", "sing-box", "Telegram", "NetworkManager"):
            with self.subTest(filename=filename):
                self.assertIn(filename, by_filename)
                self.assertIn(
                    "EgressOutsidePrivateNetwork",
                    by_filename[filename]["rules"],
                )

        self.assertIn("code", by_filename)
        self.assertIn(
            "CloudMetadataAccess",
            by_filename["code"]["rules"],
        )

    def test_gtfobins_group_has_one_candidate(self) -> None:
        group = next(group for group in self.groups if group["rules"] == ["GtfobinsShellEscape"])

        self.assertEqual(group["count"], 1)
        self.assertEqual(
            group["process"]["filename"],
            "xargs",
        )
        self.assertEqual(group["target_binary"], "/usr/bin/bash")

    def test_duplicate_deletion_is_grouped(self) -> None:
        group = next(group for group in self.groups if group["rules"] == ["LogFileDeleted"])

        self.assertEqual(group["count"], 2)


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))
import personal_profile  # noqa: E402
from test_personal_profile import compile_candidate, legacy_inputs, old_compact_group_id, profile_value, snapshots  # noqa: E402


CANARIES = (
    b"7h15.ru1353t.1s.m4d3.by.5ukk4w.skk.moe",
    b"7h15.rul353t.1s.m4d3.by.sukk4w.skk.moe",
)
EXPECTED_COMPACT_RENAMES = {
    "priority-lan-domain": "lan-direct",
    "priority-test-domain": "test",
    "priority-reject-classical": "reject-drop",
    "priority-reject-domain": "reject",
    "priority-reject-classical-2": "reject-rules",
    "priority-reject-domain-2": "reject-extra",
    "priority-reject-classical-3": "reject-no-drop",
    "priority-reject-classical-4": "reject-extra-rules",
    "priority-jp-classical": "jp-proxy",
    "priority-us-classical": "us-proxy",
    "priority-us-classical-2": "us-proxy-ext",
    "priority-cn-direct-domain": "cn-direct",
    "priority-cn-direct-classical": "cn-direct-extra",
    "priority-lan-ip-classical": "lan-direct-ip",
    "priority-reject-ip-classical": "reject-ip",
    "priority-jp-ip-classical": "jp-proxy-ip",
    "priority-us-ip-classical": "us-proxy-ip",
    "priority-direct-ip-classical": "direct-ip",
    "priority-us-ip-late-classical": "us-proxy-ip-late",
    "priority-cn-ip-classical": "cn-direct-ip",
}


def compact_groups(candidate, platform: str) -> list[dict]:
    return candidate.manifest["compact"]["groups"][platform]


def slot_groups(candidate, platform: str, slot: str) -> list[dict]:
    return [group for group in compact_groups(candidate, platform) if group["slot"] == slot]


def old_compact_id(group: dict, ordinals: dict[tuple[str, str], int]) -> str:
    slot, capability = group["slot"], group["capability"]
    key = (slot, capability)
    ordinals[key] = ordinals.get(key, 0) + 1
    group_id = f"priority-{slot}-{capability}"
    return group_id if ordinals[key] == 1 else f"{group_id}-{ordinals[key]}"


class PriorityProfileTests(unittest.TestCase):
    def test_compact_stages_follow_priority_order_and_keep_terminals_last(self) -> None:
        candidate = compile_candidate()
        expected = [
            "lan", "reject", "test", "jp", "us", "cn-direct", "us-late",
            "lan-ip", "reject-ip", "jp-ip", "us-ip", "direct-ip", "us-ip-late", "cn-ip",
        ]

        for platform in ("mihomo", "surge"):
            stages = candidate.compact_stages[platform]
            groups = compact_groups(candidate, platform)
            slots = [stage["slot"] for stage in stages if stage.get("slot") is not None]
            first_positions = {slot: slots.index(slot) for slot in expected}
            self.assertEqual(
                [first_positions[slot] for slot in expected],
                sorted(first_positions.values()),
            )
            self.assertEqual([stage["id"] for stage in stages[-2:]], ["geoip-cn", "default-us"])
            self.assertEqual([group["id"] for group in groups], [
                stage["group_by_platform"][platform]
                for stage in stages if stage["group_by_platform"].get(platform) is not None
            ])
            for group in groups:
                self.assertFalse(group["id"].startswith("priority-"))
                self.assertEqual(Path(group["path"]).stem, group["id"])
                self.assertEqual(Path(group["path"]).parent.name, "route")
                self.assertEqual(group["dns_path"], group["path"])
                self.assertEqual(group["dns_kind"], "route")
                self.assertEqual(group["kind"], "route")

    def test_canonical_names_replace_old_paths_and_manifest_closes_outputs(self) -> None:
        candidate = compile_candidate()
        self.assertEqual(personal_profile.LEGACY_COMPACT_GROUP_IDS, EXPECTED_COMPACT_RENAMES)
        canonical_paths: list[str] = []

        for platform in ("mihomo", "surge"):
            groups = compact_groups(candidate, platform)
            group_ids = [group["id"] for group in groups]
            paths = [group["path"] for group in groups]
            self.assertEqual(len(group_ids), len(set(group_ids)))
            self.assertEqual(len(paths), len(set(paths)))
            canonical_paths.extend(paths)
            ordinals: dict[tuple[str, str], int] = {}
            for group in groups:
                old_id = old_compact_group_id(group, ordinals)
                source_stages = set(group["stages"])
                if platform == "mihomo" and group["slot"] == "reject" and group["reject_mode"] == "drop":
                    self.assertEqual(group["id"], "reject-drop")
                elif platform == "mihomo" and group["slot"] == "reject" and group["reject_mode"] == "plain":
                    expected_name = {
                        "domain": "reject",
                        "classical": "reject-rules",
                        "domain-special": "reject-special",
                    }[group["capability"]]
                    self.assertEqual(group["id"], expected_name)
                elif group["slot"] == "reject" and source_stages == {"reject-drop"}:
                    self.assertEqual(group["id"], "reject-drop")
                elif platform == "surge" and group["slot"] == "reject" and {
                    "reject-domains", "reject-rules",
                } <= source_stages:
                    self.assertEqual(group["id"], "reject")
                elif platform == "surge" and group["slot"] == "reject" and "reject-extra" in source_stages:
                    self.assertEqual(group["id"], "reject-extra")
                elif (
                    platform == "surge" and group["slot"] == "cn-direct"
                    and group["capability"] == "classical" and "cn-direct-domain" in source_stages
                ):
                    self.assertEqual(group["id"], "cn-direct")
                elif old_id in EXPECTED_COMPACT_RENAMES:
                    self.assertEqual(group["id"], EXPECTED_COMPACT_RENAMES[old_id])
                self.assertNotIn("priority-", group["id"])
                self.assertNotIn("classical", group["id"])
                self.assertNotIn("domain", group["id"])
                self.assertEqual(group["path"].split("/")[-2], "route")
                self.assertIn(group["path"], candidate.manifest["outputs"])
                old_path = f"rules/personal/{platform}/{old_id}{Path(group['path']).suffix}"
                self.assertNotIn(old_path, candidate.files)
                self.assertNotIn(old_path, candidate.manifest["outputs"])
            referenced_ids = {
                stage["group_by_platform"][platform]
                for stage in candidate.manifest["compact"]["stages"][platform]
                if stage["group_by_platform"].get(platform) is not None
            }
            self.assertEqual(referenced_ids, set(group_ids))

        self.assertTrue(canonical_paths)
        self.assertEqual(len(canonical_paths), len(set(canonical_paths)))
        for path, metadata in candidate.manifest["outputs"].items():
            self.assertIn(path, candidate.files)
            self.assertEqual(metadata["bytes"], len(candidate.files[path]))
            self.assertEqual(metadata["sha256"], personal_profile.sha256(candidate.files[path]))

    def test_arbitrary_fixture_slot_names_are_generic_unique_and_capabilities_fail_closed(self) -> None:
        snapshot = snapshots()
        snapshot["mihomo.lan"] = (
            "".join(f"DOMAIN-SUFFIX,fixture-{number}.example\n" for number in range(1001))
            + "DOMAIN-KEYWORD,fixture-keyword\n"
        ).encode()
        profile = profile_value()
        next(slot for slot in profile["compact"]["slots"] if slot["id"] == "lan")["id"] = "fixture-lan"
        candidate = compile_candidate(snapshot, profile)
        fixture_groups = slot_groups(candidate, "mihomo", "fixture-lan")
        self.assertEqual([group["id"] for group in fixture_groups], [
            "fixture-lan-direct", "fixture-lan-direct-extra",
        ])
        self.assertTrue(all("priority-" not in group["id"] for group in fixture_groups))
        self.assertTrue(set(group["id"] for group in fixture_groups).isdisjoint(EXPECTED_COMPACT_RENAMES.values()))
        self.assertEqual(len({group["path"] for group in fixture_groups}), len(fixture_groups))
        self.assertEqual(
            personal_profile._compact_group_name("fixture-reject", "REJECT", "classical", 1),
            ("fixture-reject", False),
        )
        self.assertEqual(
            personal_profile._compact_group_name("fixture-test", "TEST", "domain", 1),
            ("fixture-test", False),
        )
        with self.assertRaisesRegex(personal_profile.ProfileError, "unsupported compact group capability"):
            personal_profile._compact_group_name("fixture-lan", "DIRECT", "unknown", 1)

    def test_legacy_name_migration_still_requires_interface_acceptance(self) -> None:
        candidate = compile_candidate()
        legacy = copy.deepcopy(candidate.manifest)
        old_id_by_new: dict[str, dict[str, str]] = {"mihomo": {}, "surge": {}}

        for platform in ("mihomo", "surge"):
            ordinals: dict[tuple[str, str], int] = {}
            for group in legacy["compact"]["groups"][platform]:
                new_id = group["id"]
                old_id = old_compact_id(group, ordinals)
                old_path = f"rules/personal/{platform}/{old_id}{Path(group['path']).suffix}"
                old_id_by_new[platform][new_id] = old_id
                group["id"] = old_id
                group["path"] = old_path
                group["dns_path"] = old_path
            for stage in legacy["compact"]["stages"][platform]:
                old_id = old_id_by_new[platform].get(stage["id"])
                if old_id is not None:
                    stage["id"] = old_id
                group_id = stage["group_by_platform"].get(platform)
                if group_id in old_id_by_new[platform]:
                    stage["group_by_platform"][platform] = old_id_by_new[platform][group_id]

        with self.assertRaisesRegex(personal_profile.ProfileError, "client resource interface changed"):
            personal_profile._require_stable_client_interface(legacy, candidate.manifest)
        personal_profile._require_stable_client_interface(
            legacy, candidate.manifest, accept_change=True,
        )

    def test_early_direct_test_and_canary_handling_emit_only_compact_route_outputs(self) -> None:
        new_canary = CANARIES[1]
        snapshot = snapshots()
        for platform in ("mihomo", "surge"):
            snapshot[f"{platform}.ai_ip"] = (
                b"IP-CIDR,192.0.2.0/24,no-resolve\nDOMAIN," + new_canary + b"\n"
            )
            snapshot[f"{platform}.cdn_domains"] = (
                new_canary + b"\n" + snapshot[f"{platform}.cdn_domains"]
            )
        candidate = compile_candidate(snapshot)
        self.assertNotIn("groups", candidate.manifest)

        for platform in ("mihomo", "surge"):
            lan = slot_groups(candidate, platform, "lan")
            test = slot_groups(candidate, platform, "test")
            self.assertEqual(len(lan), 1)
            self.assertEqual(lan[0]["action"], "DIRECT")
            self.assertEqual(lan[0]["dns"], "system")
            self.assertEqual(len(test), 1)
            self.assertEqual(test[0]["action"], "TEST")
            self.assertEqual(test[0]["dns"], "test")
            self.assertEqual(candidate.manifest["stages"][2]["dns"], "foreign")
            compact_text = b"".join(
                candidate.files[group["path"]]
                for group in compact_groups(candidate, platform)
            )
            for canary in CANARIES:
                self.assertNotIn(canary, compact_text)

            emitted_personal = [
                path for path in candidate.files
                if path.startswith(f"rules/personal/{platform}/")
            ]
            self.assertTrue(emitted_personal)
            self.assertTrue(all(
                path.startswith(f"rules/personal/{platform}/route/")
                for path in emitted_personal
            ))

        self.assertEqual(len(personal_profile.LEGACY_INPUT_PATHS), 17)

    def test_manual_reject_drop_rules_merge_into_reject_drop_before_plain_reject_on_both_platforms(self) -> None:
        profile = profile_value()
        snapshot = snapshots()
        snapshot["mihomo.reject_drop"] += b"DOMAIN-WILDCARD,f-log*.example\n"
        snapshot["surge.reject_drop"] += b"DOMAIN-WILDCARD,f-log*.example\n"
        snapshot["mihomo.reject_domains"] = b"+.t2.xiaohongshu.com\n"
        snapshot["surge.reject_domains"] = b".t2.xiaohongshu.com\n"
        legacy = legacy_inputs()
        legacy["rules/reject-drop.list"] = b"DOMAIN,t2.xiaohongshu.com\n"
        legacy["rules/surge/reject-drop.set"] = b"t2.xiaohongshu.com\n"
        candidate = personal_profile.compile(
            snapshot,
            legacy,
            profile,
            root=ROOT,
            mrs_converter=lambda text: b"MRS-fixture\n" + text,
        )
        for platform in ("mihomo", "surge"):
            groups = compact_groups(candidate, platform)
            drop_idx = next(i for i, g in enumerate(groups) if g["id"] == "reject-drop")
            reject_idx = next(i for i, g in enumerate(groups) if g["id"] == "reject")
            self.assertLess(drop_idx, reject_idx)
            self.assertTrue(groups[drop_idx]["path"].endswith("/route/reject-drop.list"))
            drop_lines = candidate.files[groups[drop_idx]["path"]].decode("utf-8").splitlines()
            self.assertIn("DOMAIN,t2.xiaohongshu.com", drop_lines)

    def test_manual_jp_member_matching_sukka_canary_pattern_is_preserved_on_both_platforms(self) -> None:
        manual_domain = "this.ruleset.is.made.by.sukkaw.skk.moe"
        profile = profile_value()
        profile["jp_members"] = [{
            "type": "DOMAIN",
            "value": manual_domain,
            "source": "manual-test",
            "reason": "explicit JP member must not be stripped by Sukka canary filtering",
        }]
        legacy = legacy_inputs()
        legacy["rules/mihomo/cn-direct-domain.txt"] += CANARIES[1] + b"\n"
        legacy["rules/surge/cn-direct.set"] += CANARIES[1] + b"\n"
        candidate = personal_profile.compile(
            snapshots(),
            legacy,
            profile,
            root=ROOT,
            mrs_converter=lambda text: b"MRS-fixture\n" + text,
        )
        expected_line = f"DOMAIN,{manual_domain}".encode()
        for platform in ("mihomo", "surge"):
            jp_group = slot_groups(candidate, platform, "jp")[0]
            self.assertIn(expected_line, candidate.files[jp_group["path"]].splitlines())
            non_jp_text = b"".join(
                candidate.files[group["path"]]
                for group in compact_groups(candidate, platform)
                if group["slot"] != "jp"
            )
            for canary in CANARIES:
                self.assertNotIn(canary, non_jp_text)

    def test_compatible_direct_and_us_sources_are_collected_by_slot(self) -> None:
        snapshot = snapshots()
        for platform in ("mihomo", "surge"):
            prefix = "+." if platform == "mihomo" else "."
            snapshot[f"{platform}.game_download"] = "".join(
                f"{prefix}download-{number}.example\n" for number in range(1100)
            ).encode()
        candidate = compile_candidate(snapshot)

        for platform in ("mihomo", "surge"):
            direct_domains = slot_groups(candidate, platform, "cn-direct")
            if platform == "mihomo":
                domain_group = next(group for group in direct_domains if group["capability"] == "domain")
                complex_group = next(group for group in direct_domains if group["capability"] == "classical")
                self.assertTrue(domain_group["path"].endswith(".mrs"))
                domain_data = candidate.files[domain_group["path"]]
                self.assertTrue(domain_data.startswith(b"MRS-fixture\n"))
                self.assertIn("cn-direct-process", complex_group["stages"])
                self.assertIn("cn-direct-special", complex_group["stages"])
                self.assertEqual(domain_group["dns_path"], domain_group["path"])
                self.assertEqual(complex_group["dns_path"], complex_group["path"])
            else:
                self.assertEqual(len(direct_domains), 1)
                complex_group = direct_domains[0]
                domain_lines = candidate.files[complex_group["path"]].decode().splitlines()
                self.assertTrue(domain_lines)
                self.assertTrue(all("," in line for line in domain_lines))
                self.assertEqual(complex_group["id"], "cn-direct")
                self.assertEqual(complex_group["capability"], "classical")
                self.assertTrue(complex_group["path"].endswith("/cn-direct.list"))
                self.assertIn("cn-direct-domain", complex_group["stages"])
                self.assertIn("cn-direct-process", complex_group["stages"])
                self.assertIn("cn-direct-special", complex_group["stages"])
                self.assertEqual(complex_group["dns_path"], complex_group["path"])

            us_groups = slot_groups(candidate, platform, "us")
            self.assertTrue(all(group["format"] == "text" for group in us_groups))
            if platform == "mihomo":
                self.assertEqual(len(us_groups), 1)
                self.assertEqual(us_groups[0]["stages"], [
                    "att-us", "ai-global", "apple-intelligence", "telegram",
                ])
            else:
                self.assertEqual([group["extended_matching"] for group in us_groups], [False, True])
                self.assertEqual(us_groups[0]["stages"], ["att-us", "ai-global", "ai-process", "telegram"])
                self.assertEqual(us_groups[1]["stages"], ["apple-intelligence"])

            us_late_groups = slot_groups(candidate, platform, "us-late")
            self.assertTrue(us_late_groups)
            self.assertTrue(all(group["action"] == "US" for group in us_late_groups))
            self.assertTrue(all(group["dns"] == "none" for group in us_late_groups))
            self.assertEqual(
                {stage for group in us_late_groups for stage in group["stages"]},
                {"cdn", "download-domains"},
            )

        game_stage = next(stage for stage in profile_value()["stages"] if stage["id"] == "game-download")
        self.assertEqual(game_stage["sources"], ["mihomo.game_download", "surge.game_download"])
        dl_stage = next(stage for stage in profile_value()["stages"] if stage["id"] == "download-domains")
        self.assertEqual(dl_stage["action"], "US")
        self.assertEqual(dl_stage["sources"], ["mihomo.download_domains", "surge.download_domains"])

    def test_reject_and_us_priority_precede_broad_cn_direct_overlap(self) -> None:
        snapshot = snapshots()
        snapshot["mihomo.reject"] += b"DOMAIN-SUFFIX,service.example\n"
        snapshot["surge.reject"] += b"DOMAIN-SUFFIX,service.example\n"
        legacy = legacy_inputs()
        legacy["rules/mihomo/cn-direct-domain.txt"] += b"+.service.example\n+.us-service.example\n"
        legacy["rules/surge/cn-direct.set"] += b".service.example\n.us-service.example\n"
        legacy["rules/us.list"] += b"DOMAIN-SUFFIX,us-service.example\n"
        legacy["rules/surge/us.set"] += b".us-service.example\n"
        candidate = personal_profile.compile(
            snapshot, legacy, profile_value(), root=ROOT,
            mrs_converter=lambda text: b"MRS-fixture\n" + text,
        )

        for platform in ("mihomo", "surge"):
            index = personal_profile.RuleIndex(candidate.compact_stages[platform], platform)
            rejected = index.first_match(domain="ad.service.example")
            self.assertIsNotNone(rejected)
            self.assertEqual(rejected.action, "REJECT")
            us_match = index.first_match(domain="ad.us-service.example")
            self.assertIsNotNone(us_match)
            self.assertEqual(us_match.action, "US")
            ordered_slots = [stage.get("slot") for stage in candidate.compact_stages[platform] if stage.get("slot")]
            self.assertLess(ordered_slots.index("us"), ordered_slots.index("cn-direct"))
            self.assertLess(ordered_slots.index("cn-direct"), ordered_slots.index("us-late"))
            self.assertLess(ordered_slots.index("us-late"), ordered_slots.index("lan-ip"))

    def test_cn_direct_precedes_us_late_cdn_and_download_domains_go_us(self) -> None:
        snapshot = snapshots()
        snapshot["mihomo.cdn_domains"] += b"+.cdn.nintendo.net\n+.only-cdn.example\n"
        snapshot["surge.cdn_domains"] += b".cdn.nintendo.net\n.only-cdn.example\n"
        snapshot["mihomo.game_download"] += b"+.cdn.nintendo.net\n"
        snapshot["surge.game_download"] += b".cdn.nintendo.net\n"
        snapshot["mihomo.download_domains"] += b"+.overseas-dl.example\n"
        snapshot["surge.download_domains"] += b".overseas-dl.example\n"
        candidate = compile_candidate(snapshot)

        for platform in ("mihomo", "surge"):
            index = personal_profile.RuleIndex(candidate.compact_stages[platform], platform)
            nintendo = index.first_match(domain="cdn.nintendo.net")
            self.assertIsNotNone(nintendo)
            self.assertEqual((nintendo.stage["slot"], nintendo.action, nintendo.dns), ("cn-direct", "DIRECT", "domestic"))
            cdn_only = index.first_match(domain="a.only-cdn.example")
            self.assertIsNotNone(cdn_only)
            self.assertEqual((cdn_only.stage["slot"], cdn_only.action, cdn_only.dns), ("us-late", "US", "none"))
            dl_only = index.first_match(domain="files.overseas-dl.example")
            self.assertIsNotNone(dl_only)
            self.assertEqual((dl_only.stage["slot"], dl_only.action, dl_only.dns), ("us-late", "US", "none"))

    def test_reject_modes_and_surge_extended_matching_keep_source_subrun_order(self) -> None:
        candidate = compile_candidate()
        mihomo_rejects = slot_groups(candidate, "mihomo", "reject")
        surge_rejects = slot_groups(candidate, "surge", "reject")

        self.assertEqual([group["reject_mode"] for group in mihomo_rejects], ["drop", "plain"])
        self.assertTrue(all(group["extended_matching"] is False for group in mihomo_rejects))
        self.assertEqual(mihomo_rejects[1]["stages"], [
            "reject-domains", "reject-extra", "reject-rules", "reject-no-drop", "sogouinput",
        ])
        self.assertEqual(
            next(stage for stage in candidate.manifest["stages"] if stage["id"] == "reject-no-drop")["reject_mode"],
            "no-drop",
        )
        self.assertEqual(
            [group["reject_mode"] for group in surge_rejects],
            ["drop", "plain", "plain", "no-drop", "plain"],
        )
        self.assertEqual(
            [group["extended_matching"] for group in surge_rejects],
            [False, True, False, True, False],
        )
        extended_reject = next(group for group in surge_rejects if "reject-domains" in group["stages"])
        self.assertEqual(extended_reject["id"], "reject")
        self.assertIn("reject-rules", extended_reject["stages"])
        self.assertEqual(
            next(group for group in surge_rejects if "reject-no-drop" in group["stages"])["reject_mode"],
            "no-drop",
        )

    def test_non_resolving_ip_rules_stay_in_their_original_priority_slots(self) -> None:
        snapshot = snapshots()
        snapshot["mihomo.reject"] += b"IP-CIDR,192.0.2.0/24,no-resolve\n"
        snapshot["surge.reject"] += b"IP-CIDR,192.0.2.0/24,no-resolve\n"
        snapshot["mihomo.apple_services"] += b"IP-CIDR6,2001:db8::/32,no-resolve\n"
        snapshot["surge.apple_services"] += b"IP-CIDR6,2001:db8::/32,no-resolve\n"
        candidate = compile_candidate(snapshot)

        for platform in ("mihomo", "surge"):
            reject_classical = next(
                group for group in slot_groups(candidate, platform, "reject")
                if group["capability"] == "classical" and "reject-rules" in group["stages"]
            )
            direct_classical = next(
                group for group in slot_groups(candidate, platform, "cn-direct")
                if group["capability"] == "classical"
            )
            self.assertIn(b"IP-CIDR,192.0.2.0/24,no-resolve", candidate.files[reject_classical["path"]])
            self.assertIn(b"IP-CIDR6,2001:db8::/32,no-resolve", candidate.files[direct_classical["path"]])
            if platform == "mihomo":
                self.assertEqual(reject_classical["id"], "reject-rules")
            self.assertEqual(slot_groups(candidate, platform, "reject-ip")[0]["stages"], ["reject-ip"])

    def test_small_mixed_run_uses_one_classical_resource_but_large_run_stays_split(self) -> None:
        small_snapshot = snapshots()
        small_snapshot["mihomo.lan"] = b"DOMAIN-SUFFIX,lan.example\nDOMAIN-KEYWORD,lan\n"
        small = compile_candidate(small_snapshot)
        small_lan = slot_groups(small, "mihomo", "lan")
        self.assertEqual(len(small_lan), 1)
        self.assertEqual(small_lan[0]["capability"], "classical")
        self.assertIn(b"DOMAIN-SUFFIX,lan.example", small.files[small_lan[0]["path"]])
        self.assertIn(b"DOMAIN-KEYWORD,lan", small.files[small_lan[0]["path"]])

        large_snapshot = snapshots()
        large_snapshot["mihomo.reject_drop"] = b"PROCESS-NAME,drop-list\n"
        large_snapshot["mihomo.reject"] += "".join(
            f"DOMAIN-SUFFIX,blocked-{index}.large.example\n" for index in range(1000)
        ).encode()
        large_snapshot["mihomo.reject"] += b"DOMAIN-KEYWORD,large-block-list\n"
        large_snapshot["mihomo.reject_no_drop"] += b"DOMAIN-KEYWORD,no-drop-block-list\n"
        large_snapshot["mihomo.sogouinput"] += b"DOMAIN-KEYWORD,sogou-block-list\n"
        large = compile_candidate(large_snapshot)
        large_reject = [
            group for group in slot_groups(large, "mihomo", "reject")
            if "reject-rules" in group["stages"]
        ]
        self.assertEqual(len(large_reject), 2)
        self.assertEqual({group["capability"] for group in large_reject}, {"domain", "classical"})
        self.assertTrue(any(group["path"].endswith(".mrs") for group in large_reject))
        self.assertTrue(any(group["path"].endswith(".list") for group in large_reject))
        classical = next(group for group in large_reject if group["capability"] == "classical")
        self.assertIn(b"DOMAIN-KEYWORD,large-block-list", large.files[classical["path"]])
        self.assertEqual(classical["id"], "reject-rules")
        self.assertEqual(classical["reject_mode"], "plain")
        self.assertIn("reject-no-drop", classical["stages"])
        self.assertIn("sogouinput", classical["stages"])
        self.assertEqual(
            next(stage for stage in large.manifest["stages"] if stage["id"] == "reject-no-drop")["reject_mode"],
            "no-drop",
        )

        large_surge_snapshot = snapshots()
        large_surge_snapshot["surge.reject_domains"] += "".join(
            f".extended-{index}.large.example\n" for index in range(1001)
        ).encode()
        large_surge_snapshot["surge.reject"] += b"DOMAIN-KEYWORD,extended-large-block-list\n"
        large_surge_snapshot["surge.reject_extra"] += "".join(
            f".pure-domain-{index}.large.example\n" for index in range(1001)
        ).encode()
        large_surge = compile_candidate(large_surge_snapshot)
        surge_reject = next(
            group for group in slot_groups(large_surge, "surge", "reject")
            if {"reject-domains", "reject-rules"} <= set(group["stages"])
        )
        self.assertEqual(surge_reject["id"], "reject")
        self.assertEqual(surge_reject["capability"], "classical")
        self.assertTrue(surge_reject["path"].endswith("/reject.list"))
        self.assertEqual(surge_reject["behavior"], "classical")
        self.assertTrue(surge_reject["extended_matching"])
        self.assertIn(b"DOMAIN-KEYWORD,extended-large-block-list", large_surge.files[surge_reject["path"]])

        pure_domain_reject = next(
            group for group in slot_groups(large_surge, "surge", "reject")
            if "reject-extra" in group["stages"]
        )
        self.assertEqual(pure_domain_reject["capability"], "domain")
        self.assertTrue(pure_domain_reject["path"].endswith(".set"))
        self.assertEqual(pure_domain_reject["behavior"], "domain-set")
        self.assertEqual(
            sum(group["reject_mode"] == "no-drop" for group in slot_groups(large_surge, "surge", "reject")),
            1,
        )

    def test_physical_groups_deduplicate_exact_rules_without_crossing_surge_boundaries(self) -> None:
        snapshot = snapshots()
        duplicate = b"DOMAIN-KEYWORD,duplicate-reject\n"
        snapshot["surge.reject"] += duplicate
        snapshot["surge.reject_no_drop"] += duplicate + duplicate
        candidate = compile_candidate(snapshot)

        plain = next(
            group for group in slot_groups(candidate, "surge", "reject")
            if "reject-rules" in group["stages"] and group["reject_mode"] == "plain"
        )
        no_drop = next(
            group for group in slot_groups(candidate, "surge", "reject")
            if "reject-no-drop" in group["stages"]
        )
        self.assertEqual(candidate.files[plain["path"]].count(duplicate.strip()), 1)
        self.assertEqual(candidate.files[no_drop["path"]].count(duplicate.strip()), 1)
        for group in (plain, no_drop):
            content = candidate.files[group["path"]]
            self.assertEqual(group["rule_count"], len(content.decode().splitlines()))
            compact_stage = next(
                stage for stage in candidate.manifest["compact"]["stages"]["surge"]
                if stage["id"] == group["id"]
            )
            self.assertEqual(compact_stage["rule_count"], group["rule_count"])
            output = candidate.manifest["outputs"][group["path"]]
            self.assertEqual(output["sha256"], personal_profile.sha256(content))
            self.assertEqual(output["bytes"], len(content))
            self.assertEqual(group["sha256"], output["sha256"])
            self.assertEqual(group["bytes"], output["bytes"])
        self.assertEqual(candidate.manifest["sources"]["surge.reject_no_drop"]["rules"], 3)
        fine_source_stage = next(
            stage for stage in candidate.manifest["stages"] if stage["id"] == "reject-no-drop"
        )
        self.assertEqual(fine_source_stage["reject_mode"], "no-drop")
        self.assertEqual(fine_source_stage["rule_count_by_platform"]["surge"], 3)

    def test_post_ip_slots_coalesce_by_priority_and_keep_empty_jp_ip_interface(self) -> None:
        candidate = compile_candidate()
        expected = {
            "lan-ip": ["lan-ip"],
            "reject-ip": ["reject-ip"],
            "jp-ip": [],
            "direct-ip": ["apple-ip", "download-ip"],
            "us-ip-late": ["cdn-ip"],
            "cn-ip": ["domestic-ip"],
        }

        for platform in ("mihomo", "surge"):
            us_expected = [["ai-ip", "telegram-ip"]] if platform == "mihomo" else [["ai-ip"], ["telegram-ip"]]
            expected_stages = {
                **expected,
                "us-ip": [stage for bucket in us_expected for stage in bucket],
            }
            expected_slots = ["lan-ip", "reject-ip", "jp-ip", *("us-ip" for _ in us_expected),
                              "direct-ip", "us-ip-late", "cn-ip"]
            ip_groups = [group for group in compact_groups(candidate, platform) if group["slot"] in expected_stages]
            self.assertEqual([group["slot"] for group in ip_groups], expected_slots)
            observed_us_groups = [group for group in ip_groups if group["slot"] == "us-ip"]
            self.assertEqual([group["stages"] for group in observed_us_groups], us_expected)
            for group in ip_groups:
                if group["slot"] != "us-ip":
                    self.assertEqual(group["stages"], expected_stages[group["slot"]])
                self.assertEqual(group["dns"], "none")
                self.assertFalse(group["extended_matching"])
                self.assertEqual(group["dns_path"], group["path"])

    def test_jp_route_and_ip_paths_are_stable_when_future_members_are_added(self) -> None:
        empty = compile_candidate()
        future_profile = profile_value()
        future_profile["jp_members"] = [
            {"type": "DOMAIN-SUFFIX", "value": "jp.example", "source": "review", "reason": "verified domain"},
            {"type": "IP-CIDR", "value": "198.51.100.0/24", "source": "review", "reason": "verified network"},
        ]
        populated = compile_candidate(profile=future_profile)

        for platform in ("mihomo", "surge"):
            empty_jp = slot_groups(empty, platform, "jp")[0]
            populated_jp = slot_groups(populated, platform, "jp")[0]
            empty_jp_ip = slot_groups(empty, platform, "jp-ip")[0]
            populated_jp_ip = slot_groups(populated, platform, "jp-ip")[0]
            self.assertEqual(empty_jp["path"], populated_jp["path"])
            self.assertEqual(Path(empty_jp["path"]).stem, "jp-proxy")
            self.assertEqual(empty_jp["dns_path"], empty_jp["path"])
            self.assertEqual(populated_jp["dns_path"], populated_jp["path"])
            self.assertEqual(empty_jp_ip["path"], populated_jp_ip["path"])
            self.assertEqual(Path(empty_jp_ip["path"]).stem, "jp-proxy-ip")
            self.assertEqual(populated_jp_ip["stages"], ["jp-manual"])
            self.assertIn("DOMAIN-SUFFIX,jp.example", populated.files[populated_jp["path"]].decode())
            self.assertIn("IP-CIDR,198.51.100.0/24", populated.files[populated_jp_ip["path"]].decode())
        personal_profile._require_stable_client_interface(empty.manifest, populated.manifest)

    def test_compact_profile_and_manifest_changes_are_interface_gated(self) -> None:
        baseline = compile_candidate()
        changed = copy.deepcopy(baseline.manifest)
        changed["compact"]["groups"]["mihomo"][0]["action"] = "REJECT"
        with self.assertRaisesRegex(personal_profile.ProfileError, "mihomo compact"):
            personal_profile._require_stable_client_interface(baseline.manifest, changed)
        personal_profile._require_stable_client_interface(baseline.manifest, changed, accept_change=True)

        old_manifest = copy.deepcopy(baseline.manifest)
        del old_manifest["compact"]
        with self.assertRaisesRegex(personal_profile.ProfileError, "compact"):
            personal_profile._require_stable_client_interface(old_manifest, baseline.manifest)
        personal_profile._require_stable_client_interface(old_manifest, baseline.manifest, accept_change=True)

        invalid = profile_value()
        test_slot = next(slot for slot in invalid["compact"]["slots"] if slot["id"] == "test")
        us_slot = next(slot for slot in invalid["compact"]["slots"] if slot["id"] == "us")
        test_slot["dns"] = "jp"
        validated = personal_profile.validate_profile(invalid)
        self.assertEqual(
            next(slot for slot in validated["compact"]["slots"] if slot["id"] == "test")["dns"],
            "jp",
        )
        test_slot["dns"] = "test"
        test_slot["stages"] = ["att-us"]
        us_slot["stages"][0] = "network-test"
        with self.assertRaisesRegex(personal_profile.ProfileError, "dns=test"):
            personal_profile.validate_profile(invalid)


if __name__ == "__main__":
    unittest.main()

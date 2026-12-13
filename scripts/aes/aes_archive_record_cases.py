"""Static archive record consistency tests and their shared loader."""

from copy import deepcopy
import importlib.util
from pathlib import Path


SPEC = importlib.util.spec_from_file_location(
    "fault_emitted_sites", Path(__file__).with_name("check-aes-fault-emitted-sites.py"))
E = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(E)


class ArchiveRecordCases:
    def test_capture_families_are_distinct_and_pinned(self):
        for field, replacement in (
            ("family", "local-key-copy"), ("scope", "input"),
            ("phase", "use"), ("owner", ["cached"]),
            ("class", "C1"), ("expected_outcome", "bypass-obligation"),
        ):
            data = deepcopy(self.data)
            data["capture_families"][0][field] = replacement
            self.reject(data)
        data = deepcopy(self.data)
        data["capture_artifacts"][0]["binary_sha256"] = "0" * 64
        self.reject(data)
        data = deepcopy(self.data)
        data["capture_artifacts"][0]["status"] = "fault-passed"
        self.reject(data)
        capture = deepcopy(self.capture_observation)
        capture["artifacts"][0]["capture"]["events"]["first_call"] += 1
        with self.assertRaises(ValueError):
            self.validate(self.data, self.inventory, self.observation,
                       capture, self.retained_observation)
        capture = deepcopy(self.capture_observation)
        capture["case_matrix"]["count_per_artifact"] -= 1
        with self.assertRaises(ValueError):
            self.validate(self.data, self.inventory, self.observation,
                       capture, self.retained_observation)

    def test_retained_call_map_cannot_be_promoted_or_shrunk(self):
        for name, replacement in (
            ("family", "block-capture"), ("class", "C1"),
            ("phase", "use"), ("owner", ["cached"]),
            ("expected_outcome", "bypass-obligation"),
        ):
            data = deepcopy(self.data)
            data["retained_family"][name] = replacement
            self.reject(data)
        data = deepcopy(self.data)
        data["retained_artifacts"][0]["status"] = "fault-passed"
        self.reject(data)
        retained = deepcopy(self.retained_observation)
        retained["artifacts"][0]["call_offsets"] = [88]
        with self.assertRaises(ValueError):
            self.validate(self.data, self.inventory, self.observation,
                       self.capture_observation, retained)
        retained = deepcopy(self.retained_observation)
        retained["artifacts"][0]["baseline_cases"].pop()
        with self.assertRaises(ValueError):
            self.validate(self.data, self.inventory, self.observation,
                          self.capture_observation, retained)

    def test_result_boundaries_remain_open_and_pinned(self):
        for name, replacement in (("class", "C1"), ("phase", "release"),
                                  ("expected_outcome", "passed")):
            data = deepcopy(self.data)
            data["result_families"][0][name] = replacement
            self.reject(data)
        data = deepcopy(self.data)
        data["result_artifacts"][0]["status"] = "fault-passed"
        self.reject(data)
        for field, value in (("primary_return_offset", 0),
                             ("secondary_return_offset", 0),
                             ("baseline_cases", [])):
            result = deepcopy(self.result_observation)
            result["artifacts"][0][field] = value
            with self.assertRaises(ValueError):
                E.validate(self.data, self.inventory, self.observation,
                           self.capture_observation, self.retained_observation, result,
                           self.completion_observation,
                           self.outer_completion_observation, self.permit_observation,
                           self.readbacks_observation,
                           self.secret_destination_observation,
                           self.secret_result_observation,
                           self.secret_caller_observation)

    def test_inner_completion_is_not_promoted_to_full_lifecycle(self):
        for name, replacement in (("classes", ["L1"]),
                                  ("expected_outcome", "passed"),
                                  ("phase", "release")):
            data = deepcopy(self.data)
            data["completion_family"][name] = replacement
            self.reject(data)
        data = deepcopy(self.data)
        data["completion_artifacts"][0]["status"] = "fault-passed"
        self.reject(data)
        for field, replacement in (("store_offset", 0),
                                   ("return_offset", 0),
                                   ("baseline_cases", [])):
            completion = deepcopy(self.completion_observation)
            completion["artifacts"][0][field] = replacement
            with self.assertRaises(ValueError):
                E.validate(self.data, self.inventory, self.observation,
                           self.capture_observation, self.retained_observation,
                           self.result_observation, completion,
                           self.outer_completion_observation, self.permit_observation,
                           self.readbacks_observation,
                           self.secret_destination_observation,
                           self.secret_result_observation,
                           self.secret_caller_observation)

    def test_outer_completion_handoff_stays_baseline_only(self):
        data = deepcopy(self.data)
        data["outer_completion_artifacts"][0]["status"] = "fault-passed"
        self.reject(data)
        for field, replacement in (("outer_inner_call_offset", 0),
                                   ("outer_store_offset", 0),
                                   ("baseline_cases", [])):
            outer = deepcopy(self.outer_completion_observation)
            outer["artifacts"][0][field] = replacement
            with self.assertRaises(ValueError):
                E.validate(self.data, self.inventory, self.observation,
                           self.capture_observation, self.retained_observation,
                           self.result_observation, self.completion_observation, outer,
                           self.permit_observation, self.readbacks_observation,
                           self.secret_destination_observation,
                           self.secret_result_observation,
                           self.secret_caller_observation)

    def test_permit_map_is_not_a_bypass_pass(self):
        for name, replacement in (("classes", ["L1"]),
                                  ("phase", "use"),
                                  ("expected_outcome", "passed")):
            data = deepcopy(self.data)
            data["permit_family"][name] = replacement
            self.reject(data)
        data = deepcopy(self.data)
        data["permit_artifacts"][0]["status"] = "fault-passed"
        self.reject(data)
        for field, replacement in (("deny_store_offset", 0),
                                   ("guarded_call_offset", 0),
                                   ("baseline_cases", [])):
            permit = deepcopy(self.permit_observation)
            permit["artifacts"][0][field] = replacement
            with self.assertRaises(ValueError):
                E.validate(self.data, self.inventory, self.observation,
                           self.capture_observation, self.retained_observation,
                           self.result_observation, self.completion_observation,
                           self.outer_completion_observation, permit,
                           self.readbacks_observation,
                           self.secret_destination_observation,
                           self.secret_result_observation,
                           self.secret_caller_observation)

    def test_readbacks_map_does_not_claim_actual_secret_destination(self):
        for name, replacement in (("classes", ["L1"]),
                                  ("phase", "use"),
                                  ("expected_outcome", "passed")):
            data = deepcopy(self.data)
            data["readbacks_family"][name] = replacement
            self.reject(data)
        data = deepcopy(self.data)
        data["readbacks_artifacts"][0]["status"] = "fault-passed"
        self.reject(data)
        for field, replacement in (("call_offsets", []),
                                   ("selector_offsets", []),
                                   ("baseline_cases", [])):
            readbacks = deepcopy(self.readbacks_observation)
            readbacks["artifacts"][0][field] = replacement
            with self.assertRaises(ValueError):
                E.validate(self.data, self.inventory, self.observation,
                           self.capture_observation, self.retained_observation,
                           self.result_observation, self.completion_observation,
                           self.outer_completion_observation, self.permit_observation,
                           readbacks, self.secret_destination_observation,
                           self.secret_result_observation,
                           self.secret_caller_observation)

    def test_actual_secret_destination_stays_baseline_only(self):
        for name, replacement in (("classes", ["L1"]),
                                  ("phase", "use"),
                                  ("expected_outcome", "passed")):
            data = deepcopy(self.data)
            data["secret_destination_family"][name] = replacement
            self.reject(data)
        data = deepcopy(self.data)
        data["secret_destination_artifacts"][0]["status"] = "fault-passed"
        self.reject(data)
        for field, replacement in (("validate_check_offsets", []),
                                   ("owners", {}), ("baseline_cases", [])):
            secret = deepcopy(self.secret_destination_observation)
            secret["artifacts"][0][field] = replacement
            with self.assertRaises(ValueError):
                E.validate(self.data, self.inventory, self.observation,
                           self.capture_observation, self.retained_observation,
                           self.result_observation, self.completion_observation,
                           self.outer_completion_observation,
                           self.permit_observation, self.readbacks_observation,
                           secret, self.secret_result_observation,
                           self.secret_caller_observation)

    def test_secret_result_construction_stays_baseline_only(self):
        data = deepcopy(self.data)
        data["secret_result_artifacts"][0]["status"] = "fault-passed"
        self.reject(data)
        for field, replacement in (("complete_address", 0),
                                   ("complete_symbol", "other::complete"),
                                   ("owners", {}), ("baseline_cases", []),
                                   ("qualification", "qualified")):
            result = deepcopy(self.secret_result_observation)
            result["artifacts"][0][field] = replacement
            with self.assertRaises(ValueError):
                E.validate(self.data, self.inventory, self.observation,
                           self.capture_observation, self.retained_observation,
                           self.result_observation, self.completion_observation,
                           self.outer_completion_observation,
                           self.permit_observation, self.readbacks_observation,
                           self.secret_destination_observation, result,
                           self.secret_caller_observation)

    def test_secret_fixture_caller_return_stays_baseline_only(self):
        data = deepcopy(self.data)
        data["secret_caller_artifacts"][0]["status"] = "fault-passed"
        self.reject(data)
        for field, replacement in (("callers", {}),
                                   ("baseline_cases", []),
                                   ("qualification", "qualified")):
            caller = deepcopy(self.secret_caller_observation)
            caller["artifacts"][0][field] = replacement
            with self.assertRaises(ValueError):
                E.validate(self.data, self.inventory, self.observation,
                           self.capture_observation, self.retained_observation,
                           self.result_observation, self.completion_observation,
                           self.outer_completion_observation,
                           self.permit_observation, self.readbacks_observation,
                           self.secret_destination_observation,
                           self.secret_result_observation, caller)

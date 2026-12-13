"""Exact reader inventory and isolated graph for the unpacked CER consumer."""
from pathlib import Path

ENDPOINTS = ('1.90.0', '1.100.1')
SHARED = 'brynja-encoding-asn1'
LEAVES = ('brynja-encoding-ber', 'brynja-encoding-cer', 'brynja-encoding-der')
TESTS = {
    'cer_consumer': {
        'lengths_and_minimal_integer',
        'every_boolean',
        'short_and_long_octets',
        'choice_orders_are_not_interchangeable',
        'nested_collection_preserves_received_spans',
        'utc_offsets_and_fractional_seconds',
    },
    'cer_framing': {
        'every_split_preserves_spans_and_terminators',
        'rejects_ber_and_der_length_alternatives_and_latches_error',
        'high_tags_and_lengths_at_representation_boundaries',
        'cumulative_limits_exact_and_one_short',
        'every_two_octet_frame_has_a_short_primitive_identifier',
    },
    'cer_values': {
        'boolean_and_null_exact_forms',
        'signed_integer_and_enumerated_keep_full_width',
        'oid_groups_wide_arcs_and_iris',
        'canonical_real_never_rounds',
        'utc_and_generalized_time_are_canonical_not_local',
        'time_intervals_and_useful_types_enforce_canonical_notation',
    },
    'cer_strings': {
        'string_thresholds_and_universal_octet_segments',
        'long_generalized_time_fragments_but_numeric_types_do_not',
        'bit_string_includes_unused_octet_at_each_boundary',
        'all_final_padding_and_named_bit_shortening',
        'malformed_segments_do_not_start_assembly',
        'implicit_bits_and_text_keep_base_fragment_tags',
        'complete_repertoire_is_checked_after_the_split',
        'japanese_agreement_is_explicit_across_fragment_boundaries',
        'videotex_reserves_replay_once_per_value',
    },
    'cer_schema': {
        'x690_nested_untagged_choice_orders_by_lowest_possible_tag',
        'nested_choice_leaf_is_local_to_each_explicit_wrapper',
        'children_skip_subtrees_with_omissions_and_reused_slots',
        'set_order_compares_tag_class_then_number_not_pc_bit',
        'construction_rejects_overlaps_through_nested_choices',
        'untagged_depth_bound_is_checked_before_input',
        'default_comparison_follows_entire_chosen_value',
        'set_of_uses_full_tlvs_and_preserves_duplicates',
    },
    'cer_associated': {
        'open_pairs_require_a_unique_matching_wire_selector',
        'enum_and_oid_discriminators_check_syntax_and_membership',
        'external_and_instance_of_require_the_bound_transfer',
        'pdv_and_character_string_bind_all_six_identifications',
    },
    'cer_stream': {
        'every_typed_split_and_truncated_prefix',
        'traversal_size_tracks_const_capacity_not_the_runtime_limit',
        'nested_choice_and_sibling_indices_are_stable_across_feeds',
        'every_ceiling_is_cumulative_across_chunks',
        'retained_input_slots_and_assembly_are_independent',
        'failure_is_terminal_until_a_new_reader_is_built',
        'consecutive_joined_values_keep_distinct_scratch_ranges',
    },
}
SUITES = {name: len(names) for name, names in TESTS.items()}


def graph(info, root):
    """The test binary imports all codecs; no codec may import a sibling."""
    expected = {name: root / 'vendor' / name / 'Cargo.toml' for name in (SHARED, *LEAVES)}
    expected['cer-consumer'] = root / 'Cargo.toml'
    packages = {p['id']: p for p in info['packages']}
    nodes = {n['id']: n for n in info['resolve']['nodes']}
    if (nodes.keys() != packages.keys() or len(packages) != len(expected)
            or {p['name'] for p in packages.values()} != expected.keys()):
        raise ValueError('unexpected CER consumer package graph')
    for key, package in packages.items():
        name = package['name']
        if package['source'] is not None or Path(package['manifest_path']).resolve() != expected[name]:
            raise ValueError(f'not an unpacked local manifest: {name}')
        allowed = set(LEAVES) if name == 'cer-consumer' else set() if name == SHARED else {SHARED}
        if ({packages[dep]['name'] for dep in nodes[key]['dependencies']} != allowed
                or set(nodes[key]['features']) - {'default'}):
            raise ValueError(f'wrong CER consumer edges or features: {name}')

def passed(suites, output):
    expected = [name for suite in suites for name in TESTS[suite]]
    lines = output.splitlines()
    tests = [line[5:-7] for line in lines if line.startswith('test ') and line.endswith(' ... ok')]
    summaries = [line.split('; finished in')[0] for line in lines if line.startswith('test result:')]
    markers = [f'test result: ok. {SUITES[s]} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out'
               for s in suites]
    if sorted(tests) != sorted(expected) or sorted(summaries) != sorted(markers):
        raise ValueError(f'incomplete CER results: {set(expected) ^ set(tests)}, {summaries}')

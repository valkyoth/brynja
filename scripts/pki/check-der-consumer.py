"""Replay the v0.20/v0.21 corpora unchanged against the packaged compatibility API."""
import argparse
import json
from pathlib import Path
import shutil
import sys
import tarfile
import tomllib
import asn1_value_policy
import ber_interop
import ber_progress
import der_progress

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'cryptography'))
from math_archive import ENDPOINTS, ROOT, archived_math, require_archive_graph

SCHEMA_LIBRARY = {
    'schema::tests::nested_open_pair_keeps_its_value_policy_and_identifier',
    'schema::tests::nested_schema_preserves_original_and_limits_depth',
    'schema::tests::set_of_all_small_permutations_and_fixed_commit',
    'schema::tests::schema_budget_shared_across_children',
    'schema::tests::constants_follow_the_selected_codec_at_construction',
    'schema::tests::replay_reservation_is_shared_by_reader_and_writer',
    'schema::tests::replay_ceiling_covers_default_and_agreed_profiles',
}
SCHEMA_CONSUMER = {
    'isolation::boolean_value_and_der_membership_are_independent',
    'isolation::ber_scalar_alternatives_do_not_relax_der',
    'isolation::ber_only_lengths_never_cross_the_der_or_pki_boundary',
    'isolation::framing_does_not_infer_a_type_or_an_agreement',
    'schema::conformance::primitive_examples_check_contents_independently_of_round_trips',
    'schema::conformance::numeric_constructors_match_signed_widths_and_exact_real_octets',
    'schema::conformance::tagged_choice_in_set_omits_default_inside_bounded_sequence',
    'schema::acceptance::record_ranges_and_explicit_extension_boundary',
    'schema::acceptance::finite_unrolling_does_not_authorize_another_level',
    'schema::acceptance::all_two_byte_signed_contents_match_the_minimal_width_rule',
    'schema::acceptance::generated_octets_match_independent_length_headers',
    'schema::acceptance::large_octets_cross_both_long_length_boundaries',
    'schema::acceptance::oid_octet_and_numeric_profiles_have_distinct_bounds',
    'schema::enumeration_and_named_bit_constraints',
    'schema::external_and_instance_of_bind_identifier_and_encoding',
    'schema::embedded_pdv_and_character_string_identifications',
    'schema::sequence_optional_defaults_and_declared_field_identity',
    'schema::ambiguous_schemas_are_rejected_before_use',
    'schema::tagged_values_keep_original_bytes_and_selected_alternatives',
    'schema::sets_order_by_selected_tag_and_count_choice_once',
    'schema::collection_cardinality_sort_work_and_reader_limits',
    'schema::strings::registered_opt_in_is_field_local_even_after_tagging',
    'schema::strings::agreements_are_not_inferred_by_open_types',
}
SECRET_LIBRARY = {
    'schema::secret::tests::private_set_orders_fields_by_tag_not_declaration',
    'schema::secret::tests::omitted_private_default_requires_exact_shorter_destination',
    'schema::secret::tests::explicit_wrapper_validates_child_before_release',
    'schema::secret::tests::child_limit_clears_destination_without_consuming_children',
    'schema::secret::tests::public_child_cannot_expand_the_binary_leaf_profile',
    'schema::secret::tests::choice_rejects_children_and_primitive_inputs',
    'schema::secret::tests::cancel_replace_transfer_and_drop_clear_only_the_owned_range',
    'schema::secret::tests::adjacent_cleanup_unwind_clears_partial_and_complete_values',
    'schema::secret::tests::failure_before_during_and_after_initialization_clears_capacity',
    'schema::secret::tests::nested_sort_and_late_slot_failure_preserve_child_owners',
    'schema::secret::tests::selected_leaf_policy_survives_choice_and_implicit_tagging',
}
SECRET_CONSUMER = {
    'schema::conformance::guarded_collection_matches_public_order_and_clears_after_late_error',
    'schema::acceptance::guarded_binary_leaf_encodings_match_public_examples',
    'secret::tests::nested_private_octets_and_public_version',
    'secret::tests::long_form_and_late_failure',
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--export', type=Path, metavar='NEW_TAR', help='export this verified offline consumer for hosted tests')
    parser.add_argument('--ber-interop', action='store_true', help='also compare offline packaged BER output with installed pyasn1')
    parser.add_argument('--require-complete', action='store_true', help='also require every v0.34.3 rule closed')
    args = parser.parse_args()
    if args.ber_interop:
        ber_interop.verified_version()
    destination = args.export
    # Source check on ordinary CI; the named registry check executes the solver.
    asn1_value_policy.validate(ROOT)
    codec_tests = ber_progress.load()
    checkpoints = der_progress.load(ROOT, strict=args.require_complete)
    leaf, direct = ber_progress.PKI, ber_progress.DER
    fixture = ROOT / 'assurance/der-foundation/consumer'
    core = 'brynja-core'
    shared, ber = ber_progress.ASN1, ber_progress.BER
    with archived_math(leaf, fixture, 'der-foundation-consumer', companion=direct,
                       extra=(core, shared, ber)) as (helpers, consumer, env, patches, manifests):
        run = helpers['run']
        tests = consumer / 'tests'
        tests.mkdir()
        shutil.copytree(manifests[ber].parent / 'tests/encode', tests / 'encode')
        for target, (name, suite, _) in ber_progress.SUITES.items():
            package = manifests[name].parent
            shutil.copyfile(package / 'tests' / (suite + '.rs'), tests / (target + '.rs'))
            if name == shared and (package / 'LICENSE-UNICODE').read_bytes() != (
                    ROOT / 'crates' / name / 'LICENSE-UNICODE').read_bytes():
                raise ValueError('missing or changed Unicode data license in ASN.1 archive')
        # PKI has historically excluded its integration tests from its archive.
        # Only the test inputs come from the checkout, never the implementations.
        for suite in ('asn1.rs', 'der_reader.rs'):
            shutil.copyfile(ROOT / 'crates' / leaf / 'tests' / suite, tests / suite)
            # Use the exact same corpus source, changing only the crate binding.
            source = (tests / suite).read_text()
            imports = source.index('use brynja_pki::')
            (tests / ('direct_' + suite)).write_text(
                source[:imports] + 'use brynja_encoding_der as brynja_pki;\n' + source[imports:])
        run(['cargo', '+' + ENDPOINTS[0], *patches, 'generate-lockfile', '--offline'], consumer, env)
        # Isolate direct crate tests from the enclosing checkout's workspace
        # without modifying either unpacked package manifest.
        standalone = manifests[direct].parent
        if (standalone / 'REFERENCE.md').read_bytes() != (ROOT / 'crates' / direct / 'REFERENCE.md').read_bytes():
            raise ValueError('missing or changed DER encoding reference')
        if (standalone / 'LICENSE-UNICODE').read_bytes() != (ROOT / 'crates' / direct / 'LICENSE-UNICODE').read_bytes():
            raise ValueError('missing or changed Unicode data license in DER archive')
        (standalone.parent / 'Cargo.toml').write_text(
            f'[workspace]\nmembers = ["{standalone.name}"]\nresolver = "3"\n')
        run(['cargo', '+' + ENDPOINTS[0], *patches, 'generate-lockfile', '--offline'], standalone, env)
        standalone_archives = {name: manifests[name] for name in (direct, shared, core)}
        versions = {name: tomllib.loads(path.read_text())['package']['version']
                    for name, path in standalone_archives.items()}
        der_progress.check_standalone_lock(tomllib.loads((standalone.parent / 'Cargo.lock').read_text()), versions)
        # Run isolated packages without feature unification or edits to exported locks.
        for name in (shared, ber):
            package = consumer.parent / ('standalone-' + name) / name
            shutil.copytree(manifests[name].parent, package)
            (package.parent / 'Cargo.toml').write_text(f'[workspace]\nmembers = ["{name}"]\nresolver = "3"\n')
            local = {name: package / 'Cargo.toml'}
            if name == ber:
                local[shared] = manifests[shared]
            run(['cargo', '+' + ENDPOINTS[0], *patches, 'generate-lockfile', '--offline'], package, env)
            for version in ENDPOINTS:
                cargo = ['cargo', '+' + version, *patches]
                flags = ['--locked', '--offline']
                info = run(cargo + ['metadata', '--format-version=1', *flags], package, env)
                require_archive_graph(json.loads(info.stdout), local)
                for target, (owner, suite, count) in ber_progress.SUITES.items():
                    if name != owner:
                        continue
                    extra = ber_progress.suite_flags(target)
                    output = run(cargo + ['test', *flags, *extra, '--release', '--test', suite], package, env)
                    der_progress.require_passes(codec_tests[target], output.stdout.splitlines())
                    if f'test result: ok. {count} passed; 0 failed; 0 ignored;' not in output.stdout:
                        raise ValueError(f'incomplete standalone {name} {suite} suite: {version}')
                run(cargo + ['test', *flags, '--doc'], package, env)
                run(cargo + ['check', *flags, '--target', 'thumbv7em-none-eabi'], package, env)
                if name == ber:
                    guarded = [*flags, '--features', 'secret-output']
                    info = run(cargo + ['metadata', '--format-version=1', *guarded], package, env)
                    require_archive_graph(json.loads(info.stdout), {**local, core: manifests[core]})
                    unit = run(cargo + ['test', *guarded, '--release', '--lib'], package, env)
                    der_progress.require_passes({'schema::secret::partial_initialization_and_join_scratch_clear_on_unwind'},
                                                unit.stdout.splitlines())
                    run(cargo + ['test', *guarded, '--doc'], package, env)
                    run(cargo + ['check', *guarded, '--target', 'thumbv7em-none-eabi'], package, env)
        for version in ENDPOINTS:
            cargo = ['cargo', '+' + version, *patches]
            flags = ['--locked', '--offline']
            info = run(cargo + ['metadata', '--format-version=1', *flags], consumer, env)
            graph = json.loads(info.stdout)
            require_archive_graph(graph, {k: v for k, v in manifests.items() if k != core})
            packages = {p['name']: p for p in graph['packages']}
            for name, expected in ((direct, [(core, True), (shared, False)]), (leaf, [(direct, False)]),
                                   (ber, [(core, True), (shared, False)]), (shared, [])):
                if sorted((d['name'], d['optional']) for d in packages[name]['dependencies']) != expected:
                    raise ValueError(f'packaged codec boundary changed: {name}')
            secret = ['--features', 'secret-output']
            for features, expected in (([], {n: manifests[n] for n in (direct, shared)}), (secret, standalone_archives)):
                info = run(cargo + ['metadata', '--format-version=1', *flags, *features], standalone, env)
                require_archive_graph(json.loads(info.stdout), expected)
            enabled = json.loads(run(cargo + ['metadata', '--format-version=1', *flags, *secret], consumer, env).stdout)
            require_archive_graph(enabled, manifests)
            # Run the leaf's own test target in the unpacked crate, not from a
            # checkout copy. A missing/ignored target must fail the same gate.
            properties = run(cargo + ['test', *flags, '--release', '--test', 'reader_contract'],
                             manifests[direct].parent, env).stdout
            for name in ('all_two_octet_inputs_and_structured_prefixes_are_transactional',
                         'work_is_per_reader_and_framing_is_not_value_validation',
                         'text_and_time_keep_profile_boundaries_visible'):
                if f'test {name} ... ok' not in properties.splitlines():
                    raise ValueError(f'missing standalone DER property: {version} {name}')
            writer = run(cargo + ['test', *flags, '--release', '--lib'],
                         manifests[direct].parent, env).stdout.splitlines()
            der_progress.require_passes(checkpoints | SCHEMA_LIBRARY, writer)
            for name in ('literal_high_tag_and_long_length',
                         'planned_root_shares_work_and_late_errors_preserve_output',
                         'rejects_depth_larger_than_static_stack', 'header_cursor_cannot_move_backwards',
                         'framing_does_not_choose_set_order'):
                if f'test writer::tests::{name} ... ok' not in writer:
                    raise ValueError(f'missing standalone DER writer test: {version} {name}')
            for name in ('x690_literal_answers_both_directions', 'strict_type_form_and_canonical_contents',
                         'wide_values_and_explicit_integer_normalization', 'all_two_octet_integer_and_oid_contents',
                         'unsigned_magnitudes_preserve_value_and_workspace_on_error',
                         'oid_profiles_agree_until_packed_group_exceeds_u64',
                         'profile_provenance_survives_planning_but_not_wire_encoding'):
                if f'test asn1::basic::tests::{name} ... ok' not in writer:
                    raise ValueError(f'missing standalone DER basic test: {version} {name}')
            for name in ('text_and_time_pairs_match_literal_encodings', 'malformed_text_and_times_are_never_repaired',
                         'text_controls_do_not_switch_charsets_or_treat_data_as_signatures'):
                if f'test asn1::basic::text_tests::{name} ... ok' not in writer:
                    raise ValueError(f'missing packaged DER text/time test: {version} {name}')
            for name in ('exact_components_match_wire_in_both_directions', 'ber_alternatives_and_invalid_parts_fail_closed',
                         'exponent_width_and_magnitude_are_not_machine_limited', 'all_short_binary_headers_and_magnitudes'):
                if f'test asn1::basic::real::tests::{name} ... ok' not in writer:
                    raise ValueError(f'missing packaged DER REAL test: {version} {name}')
            for name in ('iri_wire_types_preserve_spelling', 'labels_and_root_bounds_are_context_sensitive',
                         'all_non_ascii_scalars_through_public_constructor'):
                if f'test asn1::basic::iri::tests::{name} ... ok' not in writer:
                    raise ValueError(f'missing packaged DER OID-IRI test: {version} {name}')
            for name in ('x680_examples_and_midnights_match_wire', 'rejects_text_notation_and_keeps_old_profiles_separate',
                         'calendar_cycle_and_every_six_digit_clock'):
                if f'test asn1::time::useful::tests::{name} ... ok' not in writer:
                    raise ValueError(f'missing packaged DER useful time test: {version} {name}')
            for name in ('x680_duration_accuracy_and_literal_der', 'strict_wire_unbounded_digits_and_atomic_errors',
                         'all_component_subsets_and_zero_placements'):
                if f'test asn1::basic::duration::tests::{name} ... ok' not in writer:
                    raise ValueError(f'missing packaged DER duration test: {version} {name}')
            for name in ('clock_and_duration_wire_examples', 'precision_and_noncanonical_spellings',
                         'all_short_and_extended_offset_spellings', 'date_precision_signs_and_calendar_boundaries',
                         'gregorian_cycle_matches_independent_reference',
                         'all_month_edges_match_calendar_ordinal_and_week_reference'):
                if f'test asn1::basic::general_time::tests::{name} ... ok' not in writer:
                    raise ValueError(f'missing packaged DER TIME test: {version} {name}')
            for name in ('interval_shapes_offsets_and_recurrence_limits',
                         'every_endpoint_zone_pair_with_and_without_recurrence'):
                if f'test asn1::basic::general_time::interval::tests::{name} ... ok' not in writer:
                    raise ValueError(f'missing packaged DER TIME interval test: {version} {name}')
            for name in ('graphic_profiles_keep_tag_state_and_output_boundaries', 'all_initial_octets_and_designated_graphic_cells',
                         'ansel::ansel_single_marks_require_a_letter_in_the_invoked_alphabet',
                         'ansel::ansel_spanning_marks_require_matching_halves_and_two_bases',
                         'ansel::ansel_two_marks_follow_visual_order_without_crossing_a_base',
                         'ansel::ansel_two_above_marks_bind_their_ascii_letter',
                         'ansel::ansel_below_marks_preserve_each_spanning_half_and_base',
                         'escapes_are_scoped_and_never_treated_as_text', 'supplementary_positions_controls_and_g0_switches',
                         'katakana_cells_and_videotex_attributes_are_set_scoped', 'greek_primary_cells_and_extended_designation',
                         'japanese_cells_distinguish_editions', 'japanese_designation_and_pair_boundaries',
                         'japanese::supplementary_japanese_grid_matches_euc_jp_plane_two',
                         'japanese::japanese_designations_preserve_pair_boundaries',
                         'japanese::x0213_registered_grids_and_pair_boundaries',
                         'national::national_graphics_and_replacement_are_type_scoped',
                         'national::national_backspace_forms_do_not_pass_as_spacing_punctuation',
                         'national::national_single_accents_use_the_active_chart_in_either_order',
                         'national::extended_g0_charts_and_designations_are_type_scoped',
                         'spacing_charts::machine_readable_charts_at_first_and_subsequent_use',
                         'spacing_charts::machine_readable_designations_keep_identity_and_require_a_graphic',
                         'spacing_charts::inis_charts_at_first_and_subsequent_use',
                         'spacing_charts::inis_designations_keep_identity_and_require_a_graphic',
                         'spacing_charts::cyrillic_charts_preserve_assignments_and_designation_identity',
                         'spacing_charts::nats_primary_and_additional_charts_keep_separate_designations',
                         'spacing_charts::greek_charts_keep_their_own_assignments',
                         'spacing_charts::teletext_and_mosaic_spacing_cells_follow_each_chart',
                         'spacing_charts::supplementary_teletext_marks_are_distinct_from_holes',
                         'spacing_charts::bibliographic_greek_marks_are_not_unassigned_cells',
                         'greek_numbers::greek_numeric_signs_follow_their_own_chart_and_operand_order',
                         'ir31::ir31_capital_breathings_use_their_own_case_and_cells',
                         'ir55::ir55_mark_clusters_require_an_eligible_base_in_the_selected_chart',
                         'spacing_charts::bibliographic_latin_and_african_cells_match_their_charts',
                         'spacing_charts::bibliographic_nonspacing_marks_are_not_chart_holes',
                         'din31624::single_marks_require_the_witnessed_letter_in_ir21',
                         'din31624::unfinished_marks_and_direct_umlaut_letters_are_distinct',
                         'spacing_charts::bibliographic_spans_bind_both_halves_to_the_original_chart',
                         'spacing_charts::iso5426_single_accents_require_their_companion_letter',
                         'spacing_charts::iso5426_stacks_preserve_visual_order_and_chart_identity',
                         'spacing_charts::codar_and_apl_graphics_follow_their_own_charts',
                         'controls::primary_controls_follow_the_current_registration',
                         'controls::primary_registration_charts_and_immediate_use',
                         'controls::primary_escape_first_use_rechecks_registers_and_operands',
                         'controls::newspaper_type_controls_preserve_graphic_state_and_bytes',
                         'areas::newspaper_instructions_bind_delimiters_to_the_active_primary_set',
                         'controls::t101_addresses_consume_exactly_two_set_specific_operands',
                         't101_reset::ir135_reset_address_and_interruptions_use_the_restored_sets',
                         't101_reset::ir135_resets_picture_width_at_each_reset',
                         't101_reset::ir135_single_shifts_use_one_restored_cell',
                         't101_reset::ir135_shape_operands_follow_domain_width_in_gr_only',
                         't101_picture::all_post_reset_picture_opcodes_have_a_bounded_operand_witness',
                         't101_picture::post_reset_attributes_and_incremental_data_end_at_the_right_byte',
                         't101_picture::post_reset_locks_change_only_one_area_until_the_next_reset',
                         't101_definition::registered_names_and_counts_are_octets_not_seven_bit_fields',
                         't101_definition::stored_bodies_restore_state_before_end_or_next_definition',
                         't101_definition::definition_delimiters_do_not_nest_or_supply_graphic_operands',
                         't101_definition::primary_snapshot_and_c1_delimiters_follow_the_definition_kind',
                         't101_definition::directly_invoked_operands_use_the_live_half_and_stop_before_controls',
                         't101_macro_items::photo_commands_use_their_own_selector_and_a_whole_graphic',
                         't101_macro_controls::photo_collection_and_presentation_must_agree_on_the_delimiter',
                         't101_macro_controls::primary_switches_bind_operands_and_preserve_macro_scope',
                         't101_macro_controls::syntax_three_stored_definitions_reject_each_foreign_raw_boundary',
                         't101_macro_controls::text_definition_reset_uses_the_picture_domain_until_its_own_boundary',
                         't101_macro_controls::definition_reset_and_top_level_reset_agree_on_complete_picture_items',
                         't101_macro_controls::photo_reset_changes_charts_not_the_definition_grammar',
                         't101_macro_items::graphic_changes_have_definition_local_or_presented_lifetimes',
                         't101_macro_items::each_graphic_after_a_boundary_uses_the_retained_chart',
                         't101_macro_items::photo_shifts_require_live_slots_and_cannot_turn_picture_data_into_text',
                         't101_macro_items::backwards_repeat_cannot_borrow_a_name_selector_or_previous_definition',
                         't101_marks::accent_and_underline_follow_the_live_registers_and_edition',
                         't101_marks::companion_designations_and_spanning_marks_survive_the_reset',
                         't101_marks::directly_invoked_text_and_single_repeat_operands_have_distinct_grammars',
                         't101_designation::graphic_changes_use_the_lowest_slot_and_need_a_complete_graphic',
                         't101_controls::c1_changes_use_the_selected_set_until_reset',
                         't101_primary::primary_changes_preserve_graphics_and_use_the_new_control_meaning',
                         't101_primary::each_single_shift_uses_its_own_introducer_and_operand_area',
                         't101_controls::post_reset_spans_require_characters_from_the_live_registers',
                         't101_designation::stored_and_presented_bodies_treat_graphic_designations_differently',
                         't101_reset::ir134_address_does_not_infer_screen_size_from_remaining_input',
                         'controls::ir134_repeat_needs_a_complete_preceding_graphic_and_one_count',
                         'controls::primary_single_shifts_cannot_borrow_a_lower_graphic_register',
                         'national::national_overstrikes_depend_on_the_decoded_control',
                         'japanese::jis_control_extension_is_not_a_separator_or_graphic_prefix',
                         'japanese::japan_marc_cex_consumes_only_the_six_parameterless_controls',
                         'japanese::japan_marc_cex_requires_ir74_and_ir168_in_the_live_left_area',
                         'japanese::japan_marc_cex_obeys_saved_and_presented_definition_state',
                         'controls::locking_shifts_belong_to_the_active_primary_set',
                         'controls::supplementary_controls_follow_the_current_registration',
                         'supplementary::c1_charts_are_scoped_at_first_and_subsequent_use',
                         'supplementary::ir77_cursor_sequences_require_the_selected_set_and_complete_parameters',
                         'supplementary::ir77_edit_and_scroll_separate_counts_selectors_and_intermediates',
                         'supplementary::ir77_page_and_position_functions_keep_their_own_parameter_rules',
                         'ir77::selector_domains_match_the_registered_edition',
                         'ir77::all_58_table_entries_have_a_witness_and_no_unassigned_final_does',
                         'ir77::command_strings_require_the_registered_bytes_and_exact_terminator',
                         'ir77::command_strings_do_not_reassign_registers_or_finish_pending_graphics',
                         'ir77::cancel_requires_a_complete_graphic_not_a_control_or_partial_character',
                         'ir77::typesetting_fields_and_registry_boundaries',
                         'ir77::repeat_needs_a_complete_preceding_graphic_and_never_expands',
                         'supplementary::ir105_has_no_designated_single_shift_operand_in_general_string',
                         't101_c1::syntax_i_parameter_domains_and_forward_repeat',
                         't101_c1::photo_definitions_keep_names_bodies_and_delimiters_separate',
                         't101_c1::forward_repeat_requires_a_complete_operand_in_its_invoked_set',
                         't101_c1::syntax_iii_definitions_use_local_names_and_an_explicit_end',
                         't101_c1::syntax_iii_repeat_needs_a_spacing_byte_from_the_registered_repertoire',
                         't101_c1::repeat_checks_primary_supplementary_and_both_mosaic_areas',
                         't101_c1::glyph_continuations_are_nameless_and_only_follow_a_glyph',
                         't101_c1::next_definition_is_a_delimiter_and_must_be_valid_in_its_own_right',
                         't101_c1::switching_syntax_does_not_transfer_an_operand_or_a_control_meaning',
                         'supplementary::bibliographic_spans_and_revisions_do_not_bypass_graphic_validation',
                         'areas::span_graphics_obey_the_designated_chart_in_both_invocation_areas',
                         'areas::span_switches_consume_graphics_and_preserve_the_outer_state',
                         'areas::long_span_requires_its_last_delimiter_and_the_full_contents_budget',
                         'areas::filing_join_and_cyclic_permutation_require_two_complete_sides',
                         'controls::teletex_defaults_lists_and_optional_page_commands',
                         'chinese::chinese_cells_match_converter_and_chart', 'chinese::chinese_pairs_and_designations_are_indivisible',
                         'regional::gb2312_and_korean_registered_cells_are_type_scoped',
                         'cns::cns_historical_charts_are_scoped_to_three_tags',
                         'bliss_kps::bliss_and_kps_grids_at_first_and_subsequent_use',
                         'bliss_kps::bliss_indicators_and_kps_boundaries_do_not_pass_through',
                         'cns::cns_designations_require_complete_gl_pairs',
                         'regional::gb2312_and_korean_do_not_accept_transfer_aliases_or_partial_pairs'):
                if f'test asn1::basic::registered::tests::{name} ... ok' not in writer:
                    raise ValueError(f'missing packaged DER registered string test: {version} {name}')
            for name in ('all_latin_letter_and_spacing_accent_pairs', 'underline_and_accent_require_a_complete_graphic',
                         'greek_primary_accent_pairs_follow_t61_figure_e2',
                         'ir90_prefixes_cannot_be_dropped_or_reinterpreted_in_another_set',
                         'ir142_accent_requires_its_base_across_invocations',
                         'ir156_pending_mark_cannot_be_dropped_or_completed_in_the_wrong_set'):
                if f'test asn1::basic::registered::marks_tests::{name} ... ok' not in writer:
                    raise ValueError(f'missing packaged DER Teletex modifier test: {version} {name}')
            for name in ('mosaic_arabic_and_supplementary_cells_match_register_charts', 'videotex_designations_preserve_boundaries',
                         'videotex_marks_require_a_complete_repertoire_character', 'ir73_c1_designation_is_local_to_general_string',
                         'csi_parameter_and_final_matrix_is_scoped_to_ir73', 'csi_scrolling_rows_and_stream_boundaries',
                         'csi_scrolling_compares_row_values_independently_of_padding',
                         'ir108_primary_text_and_standard_return'):
                if f'test asn1::basic::registered::videotex_tests::{name} ... ok' not in writer:
                    raise ValueError(f'missing packaged DER Videotex graphics test: {version} {name}')
            for name in ('all_g1_graphics_at_first_use_and_after_replacement', 'gl_and_gr_are_independent_and_reset_per_value',
                         'unknown_finals_marks_and_holes_stay_distinct', 'ir142_underline_needs_one_complete_graphic',
                         'ir234_directional_graphics_do_not_change_decoder_state',
                         'ir167_vocalization_marks_are_characters_not_prefixes',
                         'ir180_direct_uppercase_tones_are_not_bare_two_byte_composites',
                         'ir158_spacing_signs_use_the_invoked_chart',
                         'locking_shift_uses_the_designated_chart_in_gl', 'locking_shifts_restore_g0_and_require_a_real_graphic',
                         'inactive_registers_require_the_matching_shift_and_graphic'):
                if f'test asn1::basic::registered::g1::tests::{name} ... ok' not in writer:
                    raise ValueError(f'missing packaged DER G1 test: {version} {name}')
            for name in ('simultaneous_locks_preserve_the_same_chart_in_both_areas',
                         'replacing_a_shared_chart_updates_both_halves_and_keeps_g0',
                         'only_a_real_shift_with_a_matching_operand_is_accepted',
                         'prefixes_do_not_disappear_when_the_invocation_area_changes',
                         'post_reset_underline_needs_the_same_live_chart_for_its_operand',
                         'stored_definitions_and_coding_systems_restore_invocations_not_just_designations'):
                if f'test asn1::basic::registered::g1::tests::transitions::{name} ... ok' not in writer:
                    raise ValueError(f'missing packaged DER G1 transition test: {version} {name}')
            for name in ('single_shifts_check_every_operand_in_the_selected_set',
                         'supplementary_accents_and_mosaics_do_not_leak_shift_state',
                         'right_locking_shifts_use_the_selected_chart_until_replaced',
                         'left_locks_select_only_the_left_area_and_si_restores_primary',
                         'active_position_set_consumes_exactly_two_address_bytes',
                         'repeats_require_a_spacing_predecessor_and_never_expand_it',
                         'reset_restores_both_inner_charts_but_not_the_outer_registers',
                         'successive_segments_require_unambiguous_invocation_and_complete_items',
                         'wait_requires_pdi_numeric_data_and_does_not_make_an_operand_repeatable',
                         'selective_reset_checks_the_operand_count_without_resetting_graphic_locks'):
                if f'test asn1::basic::registered::ir108::tests::{name} ... ok' not in writer:
                    raise ValueError(f'missing packaged DER IR 108 test: {version} {name}')
            for name in ('all_names_and_slots_resolve_direct_and_escaped_definitions',
                         'reference_uses_callers_locks_slots_and_picture_widths',
                         'definitions_cannot_hide_unchecked_bytes_or_outlive_deletion',
                         'calls_are_local_bounded_and_do_not_splice_operands',
                         'macro_clear_uses_only_the_second_consumed_reset_operand'):
                if f'test asn1::basic::registered::ir108::macro_tests::{name} ... ok' not in writer:
                    raise ValueError(f'missing packaged DER Videotex macro test: {version} {name}')
            for name in ('all_96_names_can_nest_and_share_completed_transitions',
                         'cached_calls_follow_redefinitions_cancellations_and_domain_changes',
                         'the_dictionary_is_validated_scoped_and_charged_at_each_entry',
                         'replay_ceiling_uses_actual_sizes_once_per_value',
                         'standard_return_preserves_the_outer_decoder_not_an_implicit_session',
                         'presented_definitions_hide_the_name_being_installed_but_no_other_name',
                         'three_name_call_graphs_agree_with_reachability'):
                if f'test asn1::basic::registered::ir108::macro_sessions::{name} ... ok' not in writer:
                    raise ValueError(f'missing packaged DER Videotex session test: {version} {name}')
            for name in ('transport_is_transparent_inside_commands_not_in_the_outer_string',
                         'raw_limits_do_not_discount_ignored_bytes_or_padding',
                         'both_domain_dimensions_keep_all_instruction_and_address_boundaries',
                         'supplementary_mark_checks_the_invoked_base_in_every_slot',
                         'presentation_invocations_and_table_27_overlays_are_opt_in'):
                if f'test asn1::basic::registered::ir108::wire_tests::{name} ... ok' not in writer:
                    raise ValueError(f'missing packaged DER Videotex wire test: {version} {name}')
            for name in ('domain_header_controls_its_own_pel_width',
                         'geometry_operands_at_all_widths_and_instruction_boundaries',
                         'coordinate_width_resets_only_at_the_defined_boundaries',
                         'curved_and_closed_shapes_keep_their_own_operand_boundaries',
                         'packed_points_use_six_payload_bits_and_only_assigned_counts',
                         'text_and_texture_check_fixed_fields_before_optional_dimensions',
                         'incremental_moves_consume_modifiers_across_bytes_but_not_across_opcodes'):
                if f'test asn1::basic::registered::ir108::geometry_tests::{name} ... ok' not in writer:
                    raise ValueError(f'missing packaged DER Videotex coordinate test: {version} {name}')
            for name in ('c1_spellings_share_operands_not_just_the_opcode',
                         'named_clears_and_chained_definitions_validate_the_next_command',
                         'graphic_definitions_stream_text_shifts_and_controls_without_leaking_boundaries',
                         'alternate_right_locks_select_the_same_set_and_cannot_relock_it',
                         'graphic_definitions_use_the_active_picture_grammar_and_keep_domain'):
                if f'test asn1::basic::registered::ir108::control_tests::{name} ... ok' not in writer:
                    raise ValueError(f'missing packaged DER Videotex control test: {version} {name}')
            for name in ('designation_table_checks_every_final_and_requires_immediate_use',
                         'references_are_stored_or_resolved_with_the_defp_self_exception',
                         'active_designation_updates_both_halves_and_accent_base_selection',
                         'single_shifted_pictures_and_saved_designations_do_not_leak'):
                if f'test asn1::basic::registered::ir108::designation_tests::{name} ... ok' not in writer:
                    raise ValueError(f'missing packaged DER Videotex designation test: {version} {name}')
            for name in ('all_picture_opcodes_have_the_same_grammar_in_either_half',
                         'shift_out_preserves_independent_graphics_and_operand_boundaries',
                         'interrupted_reset_dispatches_its_control_in_the_restored_state',
                         'macro_boundaries_restore_stored_state_but_keep_presented_state',
                         'macro_definitions_check_name_text_and_explicit_end_without_expansion'):
                if f'test asn1::basic::registered::ir108::invocation_tests::{name} ... ok' not in writer:
                    raise ValueError(f'missing packaged DER Videotex invocation test: {version} {name}')
            for name in ('palette_controls_follow_address_width_not_coordinate_width',
                         'palette_width_obeys_selective_and_nonselective_resets',
                         'right_pdi_lock_requires_use_and_preserves_left_chart_and_domain'):
                if f'test asn1::basic::registered::ir108::colour_tests::{name} ... ok' not in writer:
                    raise ValueError(f'missing packaged DER Videotex palette test: {version} {name}')
            run(cargo + ['test', *flags, '--doc'], standalone, env)
            private = run(cargo + ['test', *flags, *secret, '--release', '--lib'], standalone, env)
            der_progress.check_der_baseline(private.stdout)
            der_progress.require_passes(SECRET_LIBRARY, private.stdout.splitlines())
            run(cargo + ['test', *flags, *secret, '--doc'], standalone, env)
            private_api = run(cargo + ['test', *flags, *secret, '--release', '--lib'], consumer, env)
            der_progress.require_passes(SECRET_CONSUMER | SCHEMA_CONSUMER, private_api.stdout.splitlines())
            run(cargo + ['check', *flags, *secret, '--lib', '--target', 'thumbv7em-none-eabi'], consumer, env)
            external = 11 + len(SCHEMA_CONSUMER)
            if f'test result: ok. {external + len(SECRET_CONSUMER)} passed; 0 failed; 0 ignored;' not in private_api.stdout:
                raise ValueError(f'incomplete packaged DER secret-output suite: {version}')
            for target, count in ((['--lib'], external), (['--test', 'der_reader'], 14), (['--test', 'asn1'], 9),
                                  (['--test', 'direct_der_reader'], 14), (['--test', 'direct_asn1'], 9),
                                  *((['--test', n], count) for n, (_, _, count) in ber_progress.SUITES.items())):
                extra = ber_progress.suite_flags(target[-1])
                result = run(cargo + ['test', *flags, *extra, '--release', *target], consumer, env)
                if target[-1] in codec_tests:
                    der_progress.require_passes(codec_tests[target[-1]], result.stdout.splitlines())
                if target == ['--lib']:
                    der_progress.require_passes({der_progress.EXTERNAL} | SCHEMA_CONSUMER, result.stdout.splitlines())
                if f'test result: ok. {count} passed; 0 failed; 0 ignored;' not in result.stdout:
                    raise ValueError(f'missing packaged DER result: {version} {target}')
            run(cargo + ['check', *flags, '--lib', '--target', 'thumbv7em-none-eabi'], consumer, env)
            if args.ber_interop:
                ber_interop.compare(run, cargo, consumer, env, flags, version)
            registered = sum(line.startswith('test asn1::basic::registered::') and line.endswith(' ... ok') for line in writer)
            passed = sum(line.startswith('test ') and line.endswith(' ... ok') for line in writer)
            ber_count = sum(count for name, _, count in ber_progress.SUITES.values() if name == ber)
            asn1_count = ber_progress.SUITES['asn1_contents'][2]
            print(f'Codec archives {version}: ASN.1 {asn1_count} + BER {ber_count} and guarded unwind, DER framing 14 + values 9 per route, external {external}; Cortex-M PASS; '
                  f'standalone reader 3 and {passed} library tests (including {registered} registered strings); '
                  f'plus secret-output {len(SECRET_LIBRARY)} library and {len(SECRET_CONSUMER)} consumer cases; doctests PASS')
        if destination is not None:
            # Use paths relative to this external manifest, never back into the checkout.
            with (consumer / 'Cargo.toml').open('a') as manifest:
                manifest.write('\n[patch.crates-io]\n')
                for name in (leaf, direct, core, shared, ber):
                    manifest.write(f'{name} = {{ path = "vendor/{name}" }}\n')
            with tarfile.open(destination, 'x:') as archive:
                for item in ('Cargo.toml', 'Cargo.lock', 'src', 'tests'):
                    archive.add(consumer / item, arcname=item)
                for name in (leaf, direct, core, shared, ber):
                    archive.add(manifests[name].parent, arcname=f'vendor/{name}')
                archive.add(Path(__file__).with_name('der_hosted.py'), arcname='der_hosted.py')


if __name__ == '__main__':
    main()

"""Owned BER framing and typed decoding inventory. Only the package runner certifies test execution."""
from pathlib import Path
import re
import tomllib

ROOT = Path(__file__).resolve().parents[2]
FOLDER = ROOT / 'assurance/ber-foundation'
ASN1 = 'brynja-encoding-asn1'
BER = 'brynja-encoding-ber'
DER = 'brynja-encoding-der'
PKI = 'brynja-pki'
FRAMING = {
    '8.1.1.1–3': 'Reader::finish',
    '8.1.1.4–5': 'Reader::advance',
    '8.1.2.1–3': 'Header::begin',
    '8.1.2.4': 'Header::extend',
    '8.1.2.5': 'Reader::begin',
    '8.1.3.1–2': 'Header::extend',
    '8.1.3.3–4': 'Reader::enter',
    '8.1.3.5': 'Header::extend',
    '8.1.3.6': 'Reader::advance',
    '8.1.4': 'Reader::admit',
    '8.1.5': 'Reader::close',
    'limits': 'Reader::consume',
    'stack': 'Reader::close',
}
# The two alternative syntaxes and useful types do not have a one-to-one
# correspondence with tags. In particular 8, 16 and 17 all have two owners.
TYPED = {
    '8.1.2.6–7': 'schema',
    '8.2': '1', '8.3': '2', '8.4': '10', '8.5': '9', '8.6': '3',
    '8.7': '4', '8.8': '5', '8.9': '16', '8.10': '16', '8.11': '17',
    '8.12': '17', '8.13': 'schema', '8.14': 'schema', '8.15': 'schema',
    '8.16': '8', '8.17': '11', '8.18': '8', '8.19': '6', '8.20': '13',
    '8.21': '35', '8.22': '36', '8.23': '12,18,19,20,21,22,25,26,27,28,30',
    '8.24': '29', '8.25': '7,23,24', '8.26.1': '14', '8.26.2': '31',
    '8.26.3': '32', '8.26.4': '33', '8.26.5': '34',
}
READERS = {
    '8.1.2.6–7': ('Schema::choice',
                   'universal_numbers_and_constructed_bit_are_not_inferred',
                   'implicit_tag_keeps_the_selected_value_contract',
                   'ambiguous_schemas_are_rejected_before_receiving_data'),
    '8.2': ('BasicValue::boolean',
             'boolean_all_octets_and_padded_lengths'),
    '8.3': ('BasicValue::integer',
             'signed_integer_boundaries_and_machine_projection'),
    '8.4': ('Schema::enumerated',
             'enumerated_membership_and_extensions'),
    '8.5': ('BasicValue::real',
             'binary_real_uses_base_scale_and_signed_exponent',
             'real_special_values',
             'decimal_real_field_grammar_and_signs'),
    '8.6': ('BasicValue::bits',
             'bit_string_segments_align_recursively_and_ignore_padding',
             'named_bits_accept_trailing_zeros_but_not_unknown_positions'),
    '8.7': ('BasicValue::payload',
             'nested_octets_keep_payload_and_original_terminators'),
    '8.8': ('BasicType::Null',
             'null_is_always_empty'),
    '8.9': ('Schema::sequence',
             'sequence_tracks_omission_and_explicit_default',
              'extensions_preserve_unknowns_but_not_invalid_known_fields'),
    '8.10': ('Schema::sequence_of',
              'collection_ordinal_order_and_count_bounds'),
    '8.11': ('Schema::set',
              'set_accepts_every_order_but_not_duplicate_alternatives',
              'extensible_sets_keep_membership_and_disjoint_identifiers'),
    '8.12': ('Schema::set_of',
              'collection_ordinal_order_and_count_bounds'),
    '8.13': ('Schema::choice',
              'choice_never_falls_back_to_unlisted_universal_types',
              'opaque_and_extensible_choice_keep_frame_limits'),
    '8.14': ('Schema::explicit',
              'prefixes_preserve_forms_and_explicit_cardinality',
              'implicit_tag_keeps_the_selected_value_contract'),
    '8.15': ('Schema::bind_open_pair',
              'open_pair_requires_one_binding_and_the_same_wire_selector',
              'open_table_selects_from_completed_wire_discriminator'),
    '8.16': ('External::instance_of',
              'instance_of_matches_type_id_and_explicit_value'),
    '8.17': ('Identification::embedded_pdv',
              'embedded_pdv_identification_and_data'),
    '8.18': ('External::new',
              'external_reference_combinations_and_encoding_alternatives'),
    '8.19': ('BasicValue::arcs',
              'absolute_oid_root_pairs_and_large_arcs'),
    '8.20': ('BasicValue::arcs',
              'relative_oid_unpacked_and_minimal'),
    '8.21': ('BasicType::OidIri',
              'oid_iri_absolute_labels'),
    '8.22': ('BasicType::RelativeOidIri',
              'relative_oid_iri_labels'),
    '8.23': ('BasicType::CharacterString',
              'every_restricted_repertoire_joins_octets_before_validation',
              'noncanonical_designations_locks_and_single_shifts',
              'japan_marc_is_explicit_and_limited_to_six_selectors',
              'videotex_replay_is_bounded_across_fragment_boundaries',
              'announcers_require_an_exact_caller_agreement',
              'c1_and_single_shift_forms_stay_consistent'),
    '8.24': ('Identification::character_string',
              'unrestricted_character_string_syntax_and_transfer_octets'),
    '8.25': ('BasicValue::temporal',
              'legacy_clocks_offsets_precision_and_calendar',
              'projections_keep_offset_precision_and_short_year',
              'useful_types_can_split_across_any_octet'),
    '8.26.1': ('BasicType::Time',
                'time_intervals_and_noncanonical_spellings'),
    '8.26.2': ('BasicType::Date',
                'compact_date_boundaries'),
    '8.26.3': ('BasicType::TimeOfDay',
                'compact_clock_boundaries'),
    '8.26.4': ('BasicType::DateTime',
                'compact_date_time_boundaries',
                'compact_views_keep_end_of_day_and_leap_seconds'),
    '8.26.5': ('BasicValue::visit_duration',
                'duration_order_fractions_and_zeroes',
                'duration_visits_original_units_without_converting_to_seconds'),
}
SUITES = {
    'asn1_contents': (ASN1, 'contents', 5),
    'ber_framing': (BER, 'framing', 12),
    'ber_values': (BER, 'values', 11),
    'ber_strings': (BER, 'strings', 10),
    'ber_schema': (BER, 'schema', 11),
    'ber_associated': (BER, 'associated', 4),
    'ber_stream': (BER, 'stream', 6),
    'ber_temporal': (BER, 'temporal', 9),
    'ber_tags': (BER, 'tags', 2),
}


def test_names(source):
    return set(re.findall(r'^#\[test\]\nfn (\w+)\(', source, re.MULTILINE))


def inventory(document, witnesses):
    """Match the published clause tables to the reviewed reader boundary."""
    active, typed, covered, cases = {}, {}, set(), set()
    for line in document.splitlines():
        if not line.startswith('| ') or line.startswith(('| X.690 ', '| --- ')):
            continue
        cells = [field.strip() for field in line.strip('|').split('|')]
        clause = cells[0]
        if not all(cells) or clause in active or clause in typed:
            raise ValueError(f'empty or repeated BER rule: {clause}')
        if len(cells) == 5:
            _, _, reader, witness, _ = cells
            active[clause] = reader
            covered.add(witness)
        elif len(cells) == 6:
            _, tags, _, reader, tests, _ = cells
            typed[clause] = tags
            names = tests.split(', ')
            if (reader, *names) != READERS.get(clause):
                raise ValueError(f'wrong BER operation or tests: {clause}')
            cases.update(names)
        else:
            raise ValueError(f'unrecognized BER obligation: {clause}')
    if active != FRAMING or typed != TYPED:
        raise ValueError('BER framing or typed ownership changed')
    expected = set().union(*(names for target, names in witnesses.items()
                             if target.startswith('ber_') and target not in ('ber_stream', 'ber_framing')))
    stream = set(re.findall(r'^- `(\w+)`$', document, re.MULTILINE))
    if covered != witnesses['ber_framing'] or cases != expected or stream != witnesses['ber_stream']:
        raise ValueError('BER rule and packaged test inventory disagree')


def boundaries(packages, root):
    """Reject optional, target-only and build edges, even when inactive."""
    deps = {'workspace': True}
    for name, edges in ((ASN1, {}), (BER, {ASN1: deps}), (DER, {ASN1: deps,
                         'brynja-core': {'workspace': True, 'optional': True}}), (PKI, {DER: deps})):
        manifest = packages[name]
        features = {'default': []}
        if name == DER:
            features['secret-output'] = ['dep:brynja-core']
        if (manifest.get('dependencies', {}) != edges or manifest['features'] != features
                or {'target', 'build-dependencies', 'dev-dependencies'} & manifest.keys()
                or 'build' in manifest['package']):
            raise ValueError(f'codec boundary changed: {name}')
        if name in (DER, ASN1):
            required = {'path': f'crates/{name}', 'version': '=' + manifest['package']['version']}
            if root['workspace']['dependencies'].get(name) != required:
                raise ValueError(f'expected exact local codec owner: {name}')


def load():
    manifests = {}
    for name in (ASN1, BER, DER, PKI):
        folder = ROOT / 'crates' / name
        manifests[name] = tomllib.loads((folder / 'Cargo.toml').read_text())
        if (folder / 'build.rs').exists():
            raise ValueError(f'implicit codec build script: {name}')
        if name in (ASN1, BER):
            lib = (folder / 'src/lib.rs').read_text()
            if not {'#![no_std]', '#![forbid(unsafe_code)]'} <= set(lib.splitlines()):
                raise ValueError(f'no_std contract changed: {name}')
    boundaries(manifests, tomllib.loads((ROOT / 'Cargo.toml').read_text()))
    required = {}
    for target, (name, suite, count) in SUITES.items():
        path = ROOT / 'crates' / name / 'tests' / (suite + '.rs')
        required[target] = test_names(path.read_text())
        if len(required[target]) != count:
            raise ValueError(f'check packaged {suite} test inventory')
    inventory((FOLDER / 'README.md').read_text(), required)
    return required

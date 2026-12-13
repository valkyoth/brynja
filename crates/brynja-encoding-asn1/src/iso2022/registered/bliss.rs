//! ISO-IR 169 sheets 3.627–729. Apply at most one row-3 indicator
//! immediately after its base. This attachment order is a profile choice:
//! the name list defines applicability, not a byte ordering for composites.

use super::RegisteredError;

// Note 2, rows 16–40. Bit zero denotes column 1. Blank notes and the
// explicit prohibition (note 10) do not license a composite.
const BASES: [u128; 25] = [
    0x2f77_ddff_fef7_7bfa_f99d_7fff, // 16
    0x13ee_ff6f_bbff_fbb7_feff_e6ff, // 17
    0x01fc_f92e_6dff_ff3f_9f3f_3ffb, // 18
    0x30ef_ebfb_7dfd_3beb_adfb_fbff, // 19
    0x3fff_d771_15ff_2c8b_3f73_47ff, // 20
    0x177b_c57c_c7c3_f9fc_ef7e_5a58, // 21
    0x33a0_e79e_affc_7d7e_19ca_73f3, // 22
    0x3f4b_5be9_3b69_95df_dff8_939f, // 23
    0x17fc_fef7_dbff_ca7f_8bf3_bf26, // 24
    0x2f9e_fc83_ebb4_7fff_e800_3fff, // 25
    0x17be_f6a7_d318_effe_4fe7_e7f4, // 26
    0x038f_3da7_e37a_6cef_fe56_e5b9, // 27
    0x2f6f_ffee_3f6e_97ec_fbd9_7248, // 28
    0x25fb_7df6_e7ae_47f7_fcd9_f567, // 29
    0x3fff_bb7e_d7fd_fd5e_ff1d_ffe5, // 30
    0x2795_9d25_99ef_bf7d_f3df_7fff, // 31
    0x2fed_4fbb_e53f_7783_cbfc_f9e9, // 32
    0x1f3f_dd9e_9aff_bbff_fbfa_cc4f, // 33
    0x211a_ff70_007e_56ff_556f_bff1, // 34
    0x25f7_bf5c_fbbf_3636_f79b_febc, // 35
    0x372f_fbf3_fcfb_4dcd_8efc_c533, // 36
    0x3b5e_f6fe_fdfd_efad_eb90_2f0b, // 37
    0x078f_1fda_efff_ff2e_f96f_736d, // 38
    0x15ff_6cf9_fc77_c5fe_7ffc_d7a1, // 39
    0x0000_0000_0000_0000_0000_0751, // 40
];

// Notes 3–9 prohibit an otherwise permitted pair where the registration
// specifies a direct coding. Indices count from row 16 column 1, in cells.
fn excluded(indicator: u8, index: u16) -> bool {
    let positions: &[u16] = match indicator {
        6 => &[
            0, 14, 20, 76, 359, 378, 398, 476, 501, 556, 560, 609, 625, 635, 659, 728, 779, 793,
            873, 896, 911, 917, 987, 1009, 1090, 1111, 1273, 1303, 1321, 1352, 1379, 1400, 1476,
            1503, 1529, 1546, 1557, 1569, 1615, 1617, 1731, 1771, 1820, 1843, 1852, 1901, 1945,
            2053, 2063, 2177, 2212, 2222, 2232,
        ], // note 3
        1 => &[
            12, 14, 18, 24, 33, 72, 86, 93, 101, 130, 175, 177, 216, 239, 255, 267, 314, 327, 344,
            368, 397, 409, 411, 421, 434, 466, 467, 476, 514, 518, 527, 536, 548, 558, 560, 564,
            565, 576, 588, 601, 641, 642, 656, 659, 673, 677, 681, 709, 728, 736, 760, 773, 811,
            831, 888, 896, 917, 925, 950, 964, 991, 1011, 1014, 1041, 1049, 1056, 1059, 1095, 1100,
            1103, 1134, 1159, 1175, 1177, 1197, 1205, 1238, 1245, 1273, 1275, 1321, 1340, 1341,
            1352, 1354, 1374, 1389, 1398, 1399, 1401, 1402, 1403, 1429, 1435, 1448, 1473, 1494,
            1519, 1525, 1529, 1569, 1597, 1625, 1648, 1696, 1726, 1771, 1780, 1793, 1815, 1817,
            1839, 1856, 1888, 1890, 1894, 1901, 1914, 1926, 1945, 1956, 1972, 2022, 2062, 2098,
            2105, 2174, 2208, 2212, 2226, 2232, 2233,
        ], // note 4
        4 => &[193, 426, 514, 635, 665, 728, 793, 1137], // note 5
        11 => &[327],                                    // note 6
        17 => &[462, 709, 925, 1103, 1111, 1205, 1245, 2009, 2174], // note 7
        5 => &[514, 728, 1134],                          // note 8
        19 => &[976, 977, 1259, 1260, 2260, 2262, 2264], // note 9
        _ => return false,
    };
    positions.binary_search(&index).is_ok()
}

pub(super) fn suffix(row: u8, column: u8, rest: &[u8]) -> Result<&[u8], RegisteredError> {
    let [0x23, mark @ 0x21..=0x33, tail @ ..] = rest else {
        return Ok(rest);
    };
    // Only assigned direct cells reach here, including punctuation/digits.
    let Some(r) = row.checked_sub(0x30) else {
        return Err(RegisteredError::UnsupportedRepertoire);
    };
    let c = column.checked_sub(0x21).ok_or(super::INVALID)?;
    let index = u16::from(r)
        .checked_mul(94)
        .and_then(|start| start.checked_add(u16::from(c)))
        .ok_or(super::INVALID)?;
    let indicator = mark.checked_sub(0x20).ok_or(super::INVALID)?;
    if BASES
        .get(usize::from(r))
        .is_some_and(|mask| mask & (1 << c) != 0)
        && !excluded(indicator, index)
    {
        Ok(tail)
    } else {
        Err(RegisteredError::UnsupportedRepertoire)
    }
}

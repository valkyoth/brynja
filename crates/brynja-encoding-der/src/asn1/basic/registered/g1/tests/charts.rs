use crate::BasicType;
use crate::BasicType::{TeletexString, VideotexString};

// Each register chart transcribed by column (bit zero = first row).
pub(super) const IR142_SPACING: [u16; 6] = [0xfebf, 0xffff, 0, 0xf0ff, 0xffdf, 0xffff];
pub(super) const CHARTS: [(u8, [u16; 6]); 43] = [
    (b'A', [0xffff; 6]),
    (b'B', [0xffff; 6]),
    (b'C', [0xbfdf, 0xbfff, 0xfff7, 0xfffe, 0xfff7, 0xfffe]),
    (b'D', [0xffff; 6]),
    (b'M', [0xffff; 6]),
    (b'V', [0xffff; 6]),
    (b'Y', [0xffff; 6]),
    (b'_', [0xffff; 6]),
    (b'b', [0xffff; 6]),
    (b'f', [0xffff; 6]),
    (b'F', [0xbbcf, 0xffff, 0xffff, 0xfffb, 0xffff, 0x7fff]),
    (b'}', [0xffff, 0xffff, 0, 0x8000, 0xffff, 0xffff]),
    (b'L', [0xffff; 6]),
    (b'O', [0x2003, 0xffff, 0xffff, 0xffff, 0xffff, 0x0002]),
    // IR 156 spacing cells only; a nonspacing mark alone must fail.
    (b'R', [0xffaf, 0xffff, 0, 0xf0ff, 0xffdf, 0xffff]),
    (b'S', [0, 0, 0, 0, 0xffff, 0x07ff]),
    (b'G', [0x3011, 0x8800, 0xfffe, 0x07ff, 0xffff, 0x0007]),
    (b'H', [0xfffd, 0x7fff, 0, 0x8000, 0xffff, 0x07ff]),
    (b'^', [0xfffd, 0x7fff, 0, 0x8000, 0xffff, 0x67ff]),
    (b'T', [0xffff, 0xffff, 0xffff, 0x87ff, 0xffff, 0x0fff]),
    (b'i', [0xbfff, 0xffff, 0xffff, 0xfffb, 0xffff, 0x7fff]),
    (b'@', [0xffff; 6]), // 111
    (b'E', [0xffff; 6]), // 123
    (b'I', [0xffff; 6]), // 139
    (b'J', IR142_SPACING),
    (b'K', [0xffff; 6]),                                      // 143
    (b'N', [0xf400, 0x0400, 0, 0xf030, 0xf4c1, 0x34c0]),      // 152
    (b'P', [0xffdc, 0xfffc, 0xfffe, 0xffff, 0xffff, 0xffff]), // 154
    (b'Q', [0, 0, 0x7fff, 0x3fff, 0, 0]),                     // 155
    (b'X', [1, 1, 0xffff, 0, 0xffff, 0]),                     // 158
    (b'U', [0xff11, 0xffff, 0xffff, 0xffff, 0xffff, 0xf807]), // 167
    (b'Z', [0xffff, 0xffe0, 0xffff, 0xffff, 0xffff, 0xffff]), // 180 precomposed
    (b'[', [0x7fff, 0xffff, 0x4ffb, 0xffeb, 0x7ffe, 0x1ffb]), // 181
    (b'\\', [0xffff; 6]),                                     // 182
    (b']', [0xffff; 6]),                                      // 197
    (b'`', [0xffff; 6]),                                      // 200
    (b'a', [0xffff; 6]),                                      // 201
    (b'c', [0xffff; 6]),                                      // 204
    (b'd', [0xffff; 6]),                                      // 205
    (b'e', [0xffff; 6]),                                      // 206
    (b'g', [0, 0, 0, 0, 0xffff, 0x1fff]),                     // 208
    (b'h', [0xffff; 6]),                                      // 209
    (b'j', [0xfffd, 0x7fff, 0, 0xbe00, 0xffff, 0x7fff]), // 234, including its seven directional characters
];

// Most charts admit E0, but that position is reserved in IR 155 and 181.
pub(super) fn seed(selector: u8) -> u8 {
    match selector {
        b'Q' => 0xc0,
        b'[' => 0xe1,
        _ => 0xe0,
    }
}

// X.680 Table 8 gives finite lists for these two tags, not "all G sets".
pub(super) fn admits(kind: BasicType, selector: u8) -> bool {
    match kind {
        TeletexString => b"FLORS".contains(&selector),
        VideotexString => b"F}LOS".contains(&selector),
        _ => true,
    }
}

#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| brynja_codec_fuzz::ber::frames(data));

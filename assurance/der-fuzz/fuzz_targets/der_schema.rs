#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| brynja_der_fuzz::schema(data));

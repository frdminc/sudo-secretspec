#![no_main]

use libfuzzer_sys::fuzz_target;
use secretspec_peer::decode_outer_bytes;

fuzz_target!(|data: &[u8]| {
    // Must not panic on arbitrary input.
    let _ = decode_outer_bytes(data);
});

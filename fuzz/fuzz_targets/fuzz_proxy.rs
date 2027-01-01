#![no_main]
use libfuzzer_sys::fuzz_target;

use scrip::proxy_protocol::{parse, Parsed, MAX_LEN};

fuzz_target!(|data: &[u8]| {
    // Invariant: parse never panics on arbitrary input (implicit: the
    // fuzzer catches a panic here as a crash).
    match parse(data) {
        Parsed::Header { len, source } => {
            // An accepted header never claims more bytes than it was given,
            // nor more than the longest header there is.
            assert!(len <= data.len(), "{len} > {}", data.len());
            assert!(len <= MAX_LEN);
            // The header alone parses the same: nothing after it counted.
            assert_eq!(parse(&data[..len]), Parsed::Header { len, source });
            if let Some(ip) = source {
                assert_eq!(ip, ip.to_canonical());
            }
        }
        // A reader waiting for more never holds a full header's worth.
        Parsed::NeedMore => assert!(data.len() < MAX_LEN),
        Parsed::Invalid => {}
    }
});

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &str| {
    // fuzzed code goes here
    assert_eq!(ammonia::clean(data), old_ammonia::clean(data));
});

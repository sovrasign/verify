//! Pattern compilation and whole-value matching over arbitrary UTF-8.
#![no_main]
use libfuzzer_sys::fuzz_target;
use signpdf_core::pattern::Pattern;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (source, value) = text.split_once('\n').unwrap_or((text, ""));
    match Pattern::new(source) {
        Ok(pattern) => {
            let _ = pattern.is_match(value);
        }
        Err(error) => assert!(matches!(
            error.code(),
            "empty_pattern"
                | "pattern_too_long"
                | "control_character_in_pattern"
                | "pattern_too_complex"
                | "unsupported_group"
                | "unsupported_backreference"
                | "unsupported_escape"
                | "unsupported_quantifier"
                | "invalid_repeat"
                | "invalid_pattern_syntax"
        )),
    }
});

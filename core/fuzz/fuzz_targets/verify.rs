//! Full document verification over arbitrary bytes, and the certificate of completion of what
//! verifies, which reads the drawings of the document's letters: must never panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use signpdf_core::{completion_certificate, TrustStore};

fuzz_target!(|data: &[u8]| {
    let _ = completion_certificate(data, &TrustStore::insecure_dev());
});

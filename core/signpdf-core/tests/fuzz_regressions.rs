//! Inputs that once made a cargo-fuzz target in `core/fuzz` fail, replayed on stable Rust on
//! every check with the target's own property. Each lives in `core/fuzz/regressions/<target>/`,
//! which also seeds that target's ClusterFuzzLite corpus (`.clusterfuzzlite/build.sh`).

use std::path::PathBuf;

use signpdf_core::schema::{decode_envelope, encode_envelope};

fn inputs(target: &str) -> Vec<(String, Vec<u8>)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fuzz/regressions")
        .join(target);
    let mut out: Vec<(String, Vec<u8>)> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            (name, std::fs::read(&path).unwrap())
        })
        .collect();
    out.sort();
    out
}

/// The `envelope_json` property: what decodes encodes, and reads back the same.
#[test]
fn envelope_json_inputs_round_trip() {
    let inputs = inputs("envelope_json");
    assert!(!inputs.is_empty());
    for (name, data) in &inputs {
        let Ok(env) = decode_envelope(data) else {
            continue;
        };
        let bytes = encode_envelope(&env)
            .unwrap_or_else(|e| panic!("{name}: an envelope that decoded must encode: {e}"));
        let back = decode_envelope(&bytes)
            .unwrap_or_else(|e| panic!("{name}: an encoded envelope must decode: {e}"));
        assert_eq!(back, env, "{name}: envelope changed in a write and read");
    }
}

/// ClusterFuzzLite, 2026-11-28 (sovrasign/verify#7): a typed signature's coordinate written as a
/// 65-digit number read as an infinite `f32`, wrote back as `null`, and the envelope no longer
/// read. Such an envelope no longer decodes, and says why.
#[test]
fn a_typed_coordinate_too_large_for_f32_does_not_decode() {
    let data = inputs("envelope_json")
        .into_iter()
        .find(|(name, _)| name.starts_with("crash-c0681fe2"))
        .expect("the saved input")
        .1;
    let err = decode_envelope(&data).unwrap_err().to_string();
    assert!(err.contains("not a finite 32-bit number"), "{err}");
}

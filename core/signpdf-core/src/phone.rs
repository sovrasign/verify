//! Phone attestations (envelope schema 17): the evidence that a signer entered a code sent by
//! text message to the phone number the sender gave for their slot ([`Method::Phone`]).
//!
//! The sender's signing service never puts the number in the document. When the sender saves it,
//! the service keeps a random 16-byte salt and writes into the slot's [`IdentityPolicy`] only a
//! commitment, base64url (no padding) of SHA-256(salt ‖ E.164 number), and the number's last two
//! digits ([`IdentityPolicy::phone_commitment`], [`IdentityPolicy::phone_hint`]). After the
//! signer enters the right code, the service's identity provider issues a **phone attestation**:
//! a compact JWS (`typ` [`PHONE_ATTESTATION_TYP`], ES256, signed with the key of its ID tokens)
//! whose claims repeat the slot's commitment and hint and carry the signature's binding `nonce`,
//! the one the record's ID token carries. The signer's record keeps it in
//! [`crate::model::SignatureRecord::attestations`].
//!
//! A verifier accepts an attestation ([`check_attestation`]) when its issuer is in the trust store
//! with the capability `attests: ["phone"]` ([`crate::trust::TrustedIssuer::attests`]), its
//! signature verifies under a key of that issuer valid when it was issued, and its nonce, times,
//! commitment and hint fit the record and the slot. It then adds a [`Basis`] of method `phone` to
//! the signer's assessment. The trust rests on the attesting service's key: the verifier cannot
//! check the number itself, since only the service holds the salt.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::algorithms::AlgorithmUse;
use crate::attestation::{self, RecordContext};
use crate::oidc::{self, Basis, IdentityPolicy, Method};
use crate::trust::TrustStore;

pub use crate::attestation::ATTESTATION_WINDOW_SECS;

/// The JWS header `typ` of a phone attestation.
pub const PHONE_ATTESTATION_TYP: &str = "signpdf-phone+jwt";

/// The trust-store capability an issuer needs for its phone attestations to count
/// ([`crate::trust::TrustedIssuer::attests`]).
pub const ATTESTS_PHONE: &str = "phone";

/// The only `channel` an attestation names today: a code sent by text message.
pub const CHANNEL_SMS: &str = "sms";

/// The length of a commitment: a SHA-256 digest.
const COMMITMENT_BYTES: usize = 32;

/// A slot's `phone_commitment` is base64url without padding of exactly 32 bytes, in its one
/// canonical spelling.
pub fn check_commitment(c: &str) -> Result<(), String> {
    let bytes = URL_SAFE_NO_PAD
        .decode(c)
        .map_err(|_| "its phone_commitment is not base64url without padding".to_string())?;
    if bytes.len() != COMMITMENT_BYTES || URL_SAFE_NO_PAD.encode(&bytes) != c {
        return Err(format!(
            "its phone_commitment must encode {COMMITMENT_BYTES} bytes (a SHA-256 digest)"
        ));
    }
    Ok(())
}

/// A slot's `phone_hint` is the number's last two digits (ASCII `0`-`9`).
pub fn check_hint(h: &str) -> Result<(), String> {
    if h.len() == 2 && h.bytes().all(|b| b.is_ascii_digit()) {
        Ok(())
    } else {
        Err("its phone_hint must be the number's last two digits".into())
    }
}

/// The commitment a signing service writes for `e164` (`+15095550142`) under its `salt`:
/// base64url (no padding) of SHA-256(salt ‖ number). For services and tests; a verifier only
/// compares commitments.
pub fn commitment_of(salt: &[u8], e164: &str) -> String {
    let mut h = Sha256::new();
    h.update(salt);
    h.update(e164.as_bytes());
    URL_SAFE_NO_PAD.encode(h.finalize())
}

/// What a phone attestation claims, besides what every attestation does.
#[derive(Debug, Deserialize)]
struct Claims {
    channel: String,
    phone_commitment: String,
    phone_hint: String,
}

/// What a phone attestation is called and needs ([`attestation::check`]).
const KIND: attestation::Kind = attestation::Kind {
    typ: PHONE_ATTESTATION_TYP,
    capability: ATTESTS_PHONE,
    what: "phone codes",
};

/// The `nonce` of an attestation, read **without** checking its signature (for `sign`, which
/// refuses an attestation made for another signature).
pub fn peek_nonce(jws: &str) -> Option<String> {
    oidc::peek_nonce(jws)
}

/// The phone evidence a sign request's attestations **claim** for a slot, read without checking
/// their signatures: a [`Basis`] when one of them names the slot's commitment and hint. The
/// signing engine has no trust store; it lets the signer fill a phone slot with such a claim,
/// and the verifier decides ([`check_attestation`]).
pub fn claimed_for(attestations: &[String], policy: &IdentityPolicy) -> Option<Basis> {
    let (Some(c), Some(h)) = (&policy.phone_commitment, &policy.phone_hint) else {
        return None;
    };
    attestations.iter().find_map(|a| {
        let (issuer, claims) = attestation::peek::<Claims>(a, PHONE_ATTESTATION_TYP)?;
        (&claims.phone_commitment == c && &claims.phone_hint == h).then(|| phone_basis(issuer, h))
    })
}

fn phone_basis(issuer: String, hint: &str) -> Basis {
    Basis {
        method: Method::Phone,
        issuer,
        organization: None,
        phone_hint: Some(hint.to_string()),
        sign_in: None,
        shown_by: None,
    }
}

/// What a record's attestation is checked against.
#[derive(Debug, Clone, Copy)]
pub struct AttestationContext<'a> {
    /// The slot the record fills: its commitment and hint.
    pub policy: &'a IdentityPolicy,
    /// The `nonce` of the record's ID token (already verified).
    pub id_token_nonce: &'a str,
    /// The `iat` of the record's ID token.
    pub id_token_issued_at: i64,
    /// The record's `signed_at` (the signer's device clock), Unix seconds.
    pub signed_at: i64,
    /// The signing time the ID token is judged at (a trusted signature timestamp, else
    /// `signed_at`).
    pub signing_time: i64,
    /// The record's archived ID-token key (`idp_jwk`), the attestation key when the same issuer
    /// made both.
    pub record_jwk: Option<&'a str>,
    /// The earliest trusted timestamp covering the signature, for the key's validity window.
    pub existed_before: Option<i64>,
    /// The record was confirmed at opening (`opening-v1`): its ID token (whose nonce the
    /// attestation carries) may be up to the opening window older than the signature, so the
    /// attestation is held to the signature's time instead of the token's.
    pub opening: bool,
}

/// A valid attestation: the evidence it adds and the algorithms it relies on.
#[derive(Debug, Clone, PartialEq)]
pub struct CheckedAttestation {
    pub basis: Basis,
    pub algorithms: Vec<AlgorithmUse>,
}

/// Check one phone attestation of a record (envelope schema 17). `Err` says, in a phrase, why it
/// does not count; it then adds nothing.
pub fn check_attestation(
    jws: &str,
    ctx: &AttestationContext<'_>,
    trust: &TrustStore,
) -> Result<CheckedAttestation, String> {
    let record = RecordContext {
        id_token_nonce: ctx.id_token_nonce,
        id_token_issued_at: ctx.id_token_issued_at,
        signed_at: ctx.signed_at,
        signing_time: ctx.signing_time,
        record_jwk: ctx.record_jwk,
        existed_before: ctx.existed_before,
        opening: ctx.opening,
    };
    let checked = attestation::check::<Claims>(jws, &KIND, &record, trust)?;
    let claims = checked.claims;
    if claims.channel != CHANNEL_SMS {
        return Err(format!("its channel '{}' is not sms", claims.channel));
    }
    let (Some(c), Some(hint)) = (&ctx.policy.phone_commitment, &ctx.policy.phone_hint) else {
        return Err("the signer's slot names no phone number".into());
    };
    if &claims.phone_commitment != c {
        return Err("it confirms another phone number than the slot's".into());
    }
    if &claims.phone_hint != hint {
        return Err("its last two digits are not the slot's".into());
    }
    Ok(CheckedAttestation {
        basis: phone_basis(checked.issuer, hint),
        algorithms: checked.algorithms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oidc::testing::TestIssuer;
    use crate::oidc::DEV_ISSUER;

    const ISS: &str = "https://id.example.test";
    const AUD: &str = "signpdf-client";
    const NOW: i64 = 1_900_000_000;
    const NONCE: &str = "a1b2c3";

    fn commitment() -> String {
        commitment_of(b"0123456789abcdef", "+15095550142")
    }

    fn policy() -> IdentityPolicy {
        IdentityPolicy {
            required_methods: vec![Method::Phone],
            phone_commitment: Some(commitment()),
            phone_hint: Some("42".into()),
            ..Default::default()
        }
    }

    fn claims(extra: serde_json::Value) -> serde_json::Value {
        let mut c = serde_json::json!({
            "iss": ISS, "aud": AUD, "iat": NOW, "exp": NOW + 600, "nonce": NONCE,
            "jti": "6f1c1f0e-1b2c-4c4e-9d55-3c7d2c1a0b9e", "channel": "sms",
            "phone_commitment": commitment(), "phone_hint": "42",
        });
        for (k, v) in extra.as_object().unwrap() {
            if v.is_null() {
                c.as_object_mut().unwrap().remove(k);
            } else {
                c[k] = v.clone();
            }
        }
        c
    }

    fn store(issuer: &TestIssuer, attests: &[&str]) -> TrustStore {
        let mut t = TrustStore::empty();
        t.add_jwks(ISS, &issuer.jwks());
        t.add_audience(ISS, AUD);
        t.set_attests(ISS, attests.iter().map(|s| s.to_string()).collect())
            .unwrap();
        t
    }

    fn check(jws: &str, trust: &TrustStore) -> Result<CheckedAttestation, String> {
        let policy = policy();
        let ctx = AttestationContext {
            policy: &policy,
            id_token_nonce: NONCE,
            id_token_issued_at: NOW - 30,
            signed_at: NOW + 20,
            signing_time: NOW + 20,
            record_jwk: None,
            existed_before: None,
            opening: false,
        };
        check_attestation(jws, &ctx, trust)
    }

    #[test]
    fn a_valid_attestation_adds_phone_evidence() {
        let issuer = TestIssuer::es256();
        let jws = issuer.mint_typed(PHONE_ATTESTATION_TYP, claims(serde_json::json!({})));
        let ok = check(&jws, &store(&issuer, &["phone"])).unwrap();
        assert_eq!(ok.basis.method, Method::Phone);
        assert_eq!(ok.basis.issuer, ISS);
        assert_eq!(ok.basis.phone_hint.as_deref(), Some("42"));
        assert!(!ok.algorithms.is_empty());
        // An audience list works as for ID tokens.
        let jws = issuer.mint_typed(
            PHONE_ATTESTATION_TYP,
            claims(serde_json::json!({"aud": ["other", AUD]})),
        );
        assert!(check(&jws, &store(&issuer, &["phone"])).is_ok());
    }

    #[test]
    fn an_attestation_counts_only_from_an_issuer_trusted_to_attest() {
        let issuer = TestIssuer::es256();
        let jws = issuer.mint_typed(PHONE_ATTESTATION_TYP, claims(serde_json::json!({})));
        for attests in [&[][..], &["id-document"][..]] {
            let err = check(&jws, &store(&issuer, attests)).unwrap_err();
            assert!(err.contains("not one the verifier trusts"), "{err}");
        }
        // Trusted to attest, but for another application.
        let mut t = store(&issuer, &["phone"]);
        t.issuers[0].audiences.clear();
        assert!(check(&jws, &t).unwrap_err().contains("not trusted"));
        // The insecure dev opt-in accepts the dev issuer, and only it.
        let dev = TestIssuer::es256();
        let dev_jws = dev.mint_typed(
            PHONE_ATTESTATION_TYP,
            claims(serde_json::json!({"iss": DEV_ISSUER})),
        );
        let policy = policy();
        let jwk = serde_json::to_string(&dev.jwk()).unwrap();
        let ctx = AttestationContext {
            policy: &policy,
            id_token_nonce: NONCE,
            id_token_issued_at: NOW,
            signed_at: NOW,
            signing_time: NOW,
            record_jwk: Some(&jwk),
            existed_before: None,
            opening: false,
        };
        assert!(check_attestation(&dev_jws, &ctx, &TrustStore::insecure_dev()).is_ok());
        assert!(check_attestation(&dev_jws, &ctx, &TrustStore::empty()).is_err());
    }

    #[test]
    fn a_forged_or_mistyped_attestation_adds_nothing() {
        let issuer = TestIssuer::es256();
        let trust = store(&issuer, &["phone"]);
        let other = TestIssuer::es256();
        let forged = other.mint_typed(PHONE_ATTESTATION_TYP, claims(serde_json::json!({})));
        assert!(check(&forged, &trust)
            .unwrap_err()
            .contains("does not verify"));
        let good = issuer.mint_typed(PHONE_ATTESTATION_TYP, claims(serde_json::json!({})));
        let mut parts: Vec<&str> = good.split('.').collect();
        let altered = URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&claims(serde_json::json!({"phone_hint": "43"}))).unwrap());
        parts[1] = &altered;
        assert!(check(&parts.join("."), &trust)
            .unwrap_err()
            .contains("does not verify"));
        let id_token = issuer.mint(claims(serde_json::json!({})));
        assert!(check(&id_token, &trust).unwrap_err().contains("type"));
        let rs = TestIssuer::rs256();
        let rs_jws = rs.mint_typed(PHONE_ATTESTATION_TYP, claims(serde_json::json!({})));
        assert!(check(&rs_jws, &trust).unwrap_err().contains("ES256"));
        assert!(check("a.b", &trust).is_err());
        let missing = issuer.mint_typed(
            PHONE_ATTESTATION_TYP,
            claims(serde_json::json!({"phone_hint": null})),
        );
        assert!(check(&missing, &trust).unwrap_err().contains("claims"));
    }

    #[test]
    fn an_attestation_must_fit_the_signature_and_the_slot() {
        let issuer = TestIssuer::es256();
        let trust = store(&issuer, &["phone"]);
        for (extra, why) in [
            (serde_json::json!({"nonce": "other"}), "another signature"),
            (serde_json::json!({"channel": "voice"}), "channel"),
            (serde_json::json!({"exp": NOW + 601}), "life"),
            (serde_json::json!({"exp": NOW}), "life"),
            (
                serde_json::json!({"iat": NOW - 700, "exp": NOW - 100}),
                "from the ID token",
            ),
            (
                serde_json::json!({"iat": NOW + 640, "exp": NOW + 700}),
                "after the signature",
            ),
            (
                serde_json::json!({"iat": NOW - 600, "exp": NOW - 590}),
                "expired",
            ),
            (
                serde_json::json!({"phone_commitment": commitment_of(b"x", "+15095550142")}),
                "another phone number",
            ),
            (serde_json::json!({"phone_hint": "24"}), "last two digits"),
        ] {
            let jws = issuer.mint_typed(PHONE_ATTESTATION_TYP, claims(extra.clone()));
            let err = check(&jws, &trust).unwrap_err();
            assert!(err.contains(why), "{extra}: {err}");
        }
    }

    #[test]
    fn a_sign_request_claims_phone_evidence_only_for_its_slot() {
        let issuer = TestIssuer::es256();
        let jws = issuer.mint_typed(PHONE_ATTESTATION_TYP, claims(serde_json::json!({})));
        let basis = claimed_for(std::slice::from_ref(&jws), &policy()).unwrap();
        assert_eq!(basis.method, Method::Phone);
        let other = IdentityPolicy {
            phone_hint: Some("24".into()),
            ..policy()
        };
        assert!(claimed_for(std::slice::from_ref(&jws), &other).is_none());
        assert!(claimed_for(&[], &policy()).is_none());
        assert_eq!(peek_nonce(&jws).as_deref(), Some(NONCE));
    }
}

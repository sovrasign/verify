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
use crate::oidc::{self, Basis, IdentityPolicy, Jwk, Method, DEV_ISSUER};
use crate::trust::{SigningTimeEvidence, TrustStore};

/// The JWS header `typ` of a phone attestation.
pub const PHONE_ATTESTATION_TYP: &str = "signpdf-phone+jwt";

/// The trust-store capability an issuer needs for its phone attestations to count
/// ([`crate::trust::TrustedIssuer::attests`]).
pub const ATTESTS_PHONE: &str = "phone";

/// The only `channel` an attestation names today: a code sent by text message.
pub const CHANNEL_SMS: &str = "sms";

/// An attestation's life (`exp - iat`) is at most this, and its `iat` is within this of the ID
/// token's `iat` and at most this after the record's `signed_at`.
pub const ATTESTATION_WINDOW_SECS: i64 = 600;

/// Clock tolerance when the signing time is held against the attestation's `exp` (the same as for
/// the ID token at the signing time).
const EXPIRY_LEEWAY_SECS: i64 = 300;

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

#[derive(Debug, Deserialize)]
struct Header {
    alg: String,
    #[serde(default)]
    typ: Option<String>,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Audience {
    fn values(&self) -> Vec<&str> {
        match self {
            Audience::One(a) => vec![a.as_str()],
            Audience::Many(v) => v.iter().map(String::as_str).collect(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct Claims {
    iss: String,
    aud: Audience,
    iat: i64,
    exp: i64,
    nonce: String,
    #[allow(dead_code)]
    jti: String,
    channel: String,
    phone_commitment: String,
    phone_hint: String,
}

/// The three segments of a compact JWS, its header and its claims, **unverified**.
fn parse(jws: &str) -> Result<(Header, Claims, [&str; 3]), String> {
    let mut parts = jws.split('.');
    let (h, p, s) = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(h), Some(p), Some(s), None) => (h, p, s),
        _ => return Err("it is not a compact JWS".into()),
    };
    let decode = |seg: &str| URL_SAFE_NO_PAD.decode(seg.trim_end_matches('=')).ok();
    let header: Header = decode(h)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or("its header cannot be read")?;
    let claims: Claims = decode(p)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or("its claims cannot be read, or one is missing")?;
    Ok((header, claims, [h, p, s]))
}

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
        let (header, claims, _) = parse(a).ok()?;
        (header.typ.as_deref() == Some(PHONE_ATTESTATION_TYP)
            && &claims.phone_commitment == c
            && &claims.phone_hint == h)
            .then(|| phone_basis(claims.iss, h))
    })
}

fn phone_basis(issuer: String, hint: &str) -> Basis {
    Basis {
        method: Method::Phone,
        issuer,
        organization: None,
        phone_hint: Some(hint.to_string()),
        sign_in: None,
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
    let (header, claims, [h, p, s]) = parse(jws)?;
    if header.typ.as_deref() != Some(PHONE_ATTESTATION_TYP) {
        return Err(format!("its type is not {PHONE_ATTESTATION_TYP}"));
    }
    if header.alg != "ES256" {
        return Err(format!("it is signed with '{}', not ES256", header.alg));
    }
    let iss = claims.iss.as_str();
    let dev = trust.allow_insecure_dev_issuer && oidc::issuer_matches(DEV_ISSUER, iss, None);
    if !dev && !trust.attests(iss, ATTESTS_PHONE) {
        return Err(format!(
            "its issuer {iss} is not one the verifier trusts to attest phone codes"
        ));
    }

    // The key: one the trust store pins for the issuer, or the record's ID-token key when the
    // same issuer made both (the trust store then still has to pin it, below).
    let mut candidates = trust.attestation_keys(iss, header.kid.as_deref());
    if let Some(jwk) = ctx
        .record_jwk
        .and_then(|j| serde_json::from_str::<Jwk>(j).ok())
        .filter(|j| header.kid.is_none() || j.kid == header.kid)
    {
        candidates.push(jwk);
    }
    let signing_input = format!("{h}.{p}");
    let sig = URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .map_err(|_| "its signature cannot be read".to_string())?;
    let jwk = candidates
        .into_iter()
        .filter(|k| k.kty == "EC")
        .find(|k| oidc::verify_es256(k, signing_input.as_bytes(), &sig).is_ok())
        .ok_or_else(|| format!("its signature does not verify under a key of {iss}"))?;

    // The key must be one the trust store pins for the issuer and an audience it trusts, valid
    // when the attestation was issued.
    let time = SigningTimeEvidence {
        issued_at: Some(claims.iat),
        existed_before: ctx.existed_before,
    };
    let checks: Vec<_> = claims
        .aud
        .values()
        .into_iter()
        .map(|aud| trust.check_identity_at(iss, None, aud, &jwk, time))
        .collect();
    if !checks.iter().any(|c| c.trust.is_acceptable()) {
        return Err(checks.into_iter().next().map_or_else(
            || "it names no audience".to_string(),
            |c| format!("its key is not trusted: {}", c.reason),
        ));
    }

    if claims.channel != CHANNEL_SMS {
        return Err(format!("its channel '{}' is not sms", claims.channel));
    }
    if claims.nonce != ctx.id_token_nonce {
        return Err("it was issued for another signature (its nonce is not the ID token's)".into());
    }
    if claims.exp <= claims.iat || claims.exp - claims.iat > ATTESTATION_WINDOW_SECS {
        return Err(format!(
            "its life (exp - iat) is not between 1 and {ATTESTATION_WINDOW_SECS} seconds"
        ));
    }
    if claims.iat > ctx.signed_at + ATTESTATION_WINDOW_SECS {
        return Err("it was issued after the signature".into());
    }
    if ctx.opening {
        // Confirmed at opening: the code was entered for this signature, at most the window
        // before it (the opening nonce binds the attestation to the signature's key).
        if ctx.signed_at - claims.iat > ATTESTATION_WINDOW_SECS {
            return Err(format!(
                "it was issued more than {ATTESTATION_WINDOW_SECS} seconds before the signature"
            ));
        }
    } else if (claims.iat - ctx.id_token_issued_at).abs() > ATTESTATION_WINDOW_SECS {
        return Err(format!(
            "it was issued more than {ATTESTATION_WINDOW_SECS} seconds from the ID token"
        ));
    }
    if ctx.signing_time > claims.exp + EXPIRY_LEEWAY_SECS {
        return Err("it had expired when the document was signed".into());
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
        basis: phone_basis(claims.iss.clone(), hint),
        algorithms: oidc::token_algorithms(jws, &jwk),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oidc::testing::TestIssuer;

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

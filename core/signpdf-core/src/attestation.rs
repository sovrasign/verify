//! The checks every attestation of a signature record shares, whatever it attests: a phone code
//! ([`crate::phone`], envelope schema 17) or a payment ([`crate::payment`], envelope schema 18).
//!
//! An attestation is a compact JWS from a signing service's identity provider, signed with the
//! key of its ID tokens and bound to one signature by the binding `nonce` the record's ID token
//! carries. It counts only when its issuer is in the trust store with the capability it needs
//! ([`crate::trust::TrustedIssuer::attests`]), its signature verifies under a key of that issuer
//! valid when it was issued, for an audience the store trusts, and its times fit the record.
//! [`check`] is that one definition; each kind then checks its own claims.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::algorithms::AlgorithmUse;
use crate::oidc::{self, Jwk, DEV_ISSUER};
use crate::trust::{SigningTimeEvidence, TrustStore};

/// An attestation's life (`exp - iat`) is at most this, and its `iat` is within this of the ID
/// token's `iat` and at most this after the record's `signed_at`.
pub const ATTESTATION_WINDOW_SECS: i64 = 600;

/// Clock tolerance when the signing time is held against the attestation's `exp` (the same as for
/// the ID token at the signing time).
const EXPIRY_LEEWAY_SECS: i64 = 300;

#[derive(Debug, Deserialize)]
struct Header {
    alg: String,
    #[serde(default)]
    typ: Option<String>,
    #[serde(default)]
    kid: Option<String>,
}

/// The `aud` of a token: one audience or a list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Audience {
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

/// The claims every attestation has.
#[derive(Debug, Deserialize)]
struct CommonClaims {
    iss: String,
    aud: Audience,
    iat: i64,
    exp: i64,
    nonce: String,
    #[allow(dead_code)]
    jti: String,
}

/// What a kind of attestation is called and needs.
pub(crate) struct Kind {
    /// The JWS header `typ`.
    pub typ: &'static str,
    /// The trust-store capability its issuer needs.
    pub capability: &'static str,
    /// What it attests, in words: "phone codes".
    pub what: &'static str,
}

/// The signature record an attestation is checked against.
#[derive(Debug, Clone, Copy)]
pub struct RecordContext<'a> {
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

/// An attestation that passes the shared checks: its issuer, its own claims (`C`) and the
/// algorithms it relies on.
pub(crate) struct Checked<C> {
    pub issuer: String,
    pub claims: C,
    pub algorithms: Vec<AlgorithmUse>,
}

/// The three segments of a compact JWS, its header and its claims, **unverified**.
fn parse<C: DeserializeOwned>(
    jws: &str,
) -> Result<(Header, CommonClaims, C, [&str; 3]), &'static str> {
    let mut parts = jws.split('.');
    let (h, p, s) = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(h), Some(p), Some(s), None) => (h, p, s),
        _ => return Err("it is not a compact JWS"),
    };
    let decode = |seg: &str| URL_SAFE_NO_PAD.decode(seg.trim_end_matches('=')).ok();
    let header: Header = decode(h)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or("its header cannot be read")?;
    let payload = decode(p);
    let read = || "its claims cannot be read, or one is missing";
    let bytes = payload.as_deref().ok_or_else(read)?;
    let common: CommonClaims = serde_json::from_slice(bytes).map_err(|_| read())?;
    let own: C = serde_json::from_slice(bytes).map_err(|_| read())?;
    Ok((header, common, own, [h, p, s]))
}

/// The header `typ` of an attestation, read **without** checking its signature.
pub(crate) fn peek_typ(jws: &str) -> Option<String> {
    let bytes = URL_SAFE_NO_PAD
        .decode(jws.split('.').next()?.trim_end_matches('='))
        .ok()?;
    serde_json::from_slice::<Header>(&bytes).ok()?.typ
}

/// The issuer and own claims of an attestation of type `typ`, read **without** checking its
/// signature: what the signing engine, which has no trust store, can hold it to.
pub(crate) fn peek<C: DeserializeOwned>(jws: &str, typ: &str) -> Option<(String, C)> {
    let (header, common, own, _) = parse(jws).ok()?;
    (header.typ.as_deref() == Some(typ)).then_some((common.iss, own))
}

/// The checks shared by every attestation. `Err` says, in a phrase, why it does not count.
pub(crate) fn check<C: DeserializeOwned>(
    jws: &str,
    kind: &Kind,
    ctx: &RecordContext<'_>,
    trust: &TrustStore,
) -> Result<Checked<C>, String> {
    let (header, claims, own, [h, p, s]) = parse(jws)?;
    if header.typ.as_deref() != Some(kind.typ) {
        return Err(format!("its type is not {}", kind.typ));
    }
    if header.alg != "ES256" {
        return Err(format!("it is signed with '{}', not ES256", header.alg));
    }
    let iss = claims.iss.as_str();
    let dev = trust.allow_insecure_dev_issuer && oidc::issuer_matches(DEV_ISSUER, iss, None);
    if !dev && !trust.attests(iss, kind.capability) {
        return Err(format!(
            "its issuer {iss} is not one the verifier trusts to attest {}",
            kind.what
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

    if claims.nonce != ctx.id_token_nonce {
        return Err("it was issued for another signature (its nonce is not the ID token's)".into());
    }
    // Two far-apart claims must not overflow into an accepted life.
    let life = claims.exp.saturating_sub(claims.iat);
    if !(1..=ATTESTATION_WINDOW_SECS).contains(&life) {
        return Err(format!(
            "its life (exp - iat) is not between 1 and {ATTESTATION_WINDOW_SECS} seconds"
        ));
    }
    if claims.iat > ctx.signed_at.saturating_add(ATTESTATION_WINDOW_SECS) {
        return Err("it was issued after the signature".into());
    }
    if ctx.opening {
        // Confirmed at opening: the attestation was made for this signature, at most the window
        // before it (the opening nonce binds it to the signature's key).
        if ctx.signed_at.saturating_sub(claims.iat) > ATTESTATION_WINDOW_SECS {
            return Err(format!(
                "it was issued more than {ATTESTATION_WINDOW_SECS} seconds before the signature"
            ));
        }
    } else if claims
        .iat
        .saturating_sub(ctx.id_token_issued_at)
        .saturating_abs()
        > ATTESTATION_WINDOW_SECS
    {
        return Err(format!(
            "it was issued more than {ATTESTATION_WINDOW_SECS} seconds from the ID token"
        ));
    }
    if ctx.signing_time > claims.exp.saturating_add(EXPIRY_LEEWAY_SECS) {
        return Err("it had expired when the document was signed".into());
    }
    Ok(Checked {
        algorithms: oidc::token_algorithms(jws, &jwk),
        issuer: claims.iss,
        claims: own,
    })
}

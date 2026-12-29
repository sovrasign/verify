//! Confirmed at opening (envelope schema 14, binding mode `opening-v1`).
//!
//! A hosted service may let a signer confirm who they are **when they open the link**, before
//! anything of the document is shown, and sign at the end without a second sign-in. The identity
//! provider's ID token then names a one-time key K and a single-use service challenge
//! ([`opening_nonce`]) instead of the document; the service records the exchange
//! ([`OpeningExchange`]), and at *Sign this document* it issues a short grant: a manifest it signs
//! with its evidence key ([`OpeningManifestClaims`], typed `signpdf-opening+jws`) naming exactly
//! what the signer reviewed ([`IntentAction`], the intent digest) and the time limits. K signs the
//! revision, a trusted signature timestamp S proves when, and every verifier checks the whole chain
//! offline ([`crate::workflow::verify`]).
//!
//! The proof reads: "the provider issued a token naming key K at A; the service recorded that,
//! and authorized K to sign exactly this until the grant's end; K's signature was timestamped at
//! S". Old records, and `document` records of version 14, keep today's binding
//! (`nonce = H(public_key ‖ doc_digest)`).
//!
//! The byte formats here are the wire formats the service and the engine share: see
//! `spec/envelope-format.md` §5.4 and `spec/vectors/opening-v1.json`.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Result, SignPdfError};
use crate::oidc::{self, Jwk, Jwks, Validation, VerifiedIdentity};
use crate::trust::{IdentityTrust, SigningTimeEvidence, TrustStore};

pub use crate::workflow::{
    intent_digest_for_request, intent_digest_of_revision, signer_increment_check, ExternalSign,
    ExternalStep,
};

/// The binding mode of a confirmed-at-opening record.
pub const BINDING_OPENING_V1: &str = "opening-v1";
/// The binding mode of every other record (absent `binding`).
pub const BINDING_DOCUMENT: &str = "document";
/// The JWS `typ` of a grant's manifest.
pub const OPENING_MANIFEST_TYP: &str = "signpdf-opening+jws";
/// The `typ` of an exchange record.
pub const OPENING_EXCHANGE_TYP: &str = "signpdf.opening-exchange";
/// The sign window: at most this long after its start (the token's `iat`).
pub const OPENING_ABSOLUTE_SECS: i64 = 1800;
/// The idle limit between the signer's last interaction and the grant.
pub const OPENING_IDLE_SECS: i64 = 300;
/// A grant's longest life.
pub const OPENING_GRANT_SECS: i64 = 300;
/// A grant's shortest life: less than this left and the signer confirms again.
pub const OPENING_MIN_GRANT_SECS: i64 = 60;
/// A grant ends at least this long before the token's `exp`.
pub const OPENING_TOKEN_MARGIN_SECS: i64 = 60;
/// A challenge's longest life.
pub const OPENING_CHALLENGE_SECS: i64 = 600;
/// Clock leeway, only where two clocks are compared, never above a hard limit.
pub const OPENING_SKEW_SECS: i64 = 60;
/// How far before the challenge a Microsoft ID token's `iat` may be: Microsoft's identity
/// platform sets `iat` and `nbf` about 5 minutes early (Sovrasign prod, 2026-12-09).
pub const OPENING_MICROSOFT_IAT_SLACK_SECS: i64 = 360;
const _: () = assert!(OPENING_MICROSOFT_IAT_SLACK_SECS < OPENING_CHALLENGE_SECS);
/// The `max_age` the service asks providers for at opening (30 days).
pub const OPENING_MAX_AGE_SECS: i64 = 2_592_000;
/// What a version-1 manifest attests, exactly.
pub const OPENING_ATTESTED_V1: [&str; 5] = ["idle", "device", "account", "recovery", "review"];

const NONCE_DOMAIN: &[u8] = b"signpdf/identity-binding";
const POP_DOMAIN: &[u8] = b"signpdf/opening-pop-v1";
const IDENTITY_DOMAIN: &[u8] = b"signpdf-opening-identity-v1";
const INTENT_DOMAIN: &[u8] = b"signpdf-intent-v1";
const APPEARANCE_DOMAIN: &[u8] = b"signpdf-appearance-v1";

fn err(msg: impl Into<String>) -> SignPdfError {
    SignPdfError::Oidc(msg.into())
}

/// Append `u32_be(len(b)) ‖ b`.
pub(crate) fn lp(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

pub(crate) fn b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Strict base64url without padding.
pub(crate) fn from_b64url(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).ok()
}

/// A public key as SignPDF writes it: base64 (standard alphabet, padded) of the 65-byte SEC1 form.
fn public_key_bytes(b64: &str) -> Option<Vec<u8>> {
    let bytes = STANDARD.decode(b64).ok()?;
    (STANDARD.encode(&bytes) == b64).then_some(bytes)
}

/// Lowercase hex SHA-256.
fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A public key K is accepted only as a valid P-256 point in uncompressed SEC1 form (65 bytes,
/// first byte `0x04`, on the curve).
pub fn p256_sec1_check(public_key: &[u8]) -> Result<()> {
    if public_key.len() != 65 || public_key[0] != 0x04 {
        return Err(err(
            "the public key must be an uncompressed P-256 point (65 bytes, 0x04 first)",
        ));
    }
    p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
        .map(|_| ())
        .map_err(|_| err("the public key is not a point on P-256"))
}

/// The inputs of an opening nonce: the service's records of the link session, never the page's.
#[derive(Debug, Clone, Copy)]
pub struct OpeningTuple<'a> {
    pub tenant: &'a str,
    pub envelope_id: &'a str,
    pub signer_id: &'a str,
    pub public_key_sec1: &'a [u8],
    pub challenge: &'a [u8; 32],
    pub challenge_expires_at: i64,
}

/// The canonical tuple an opening nonce hashes.
pub fn opening_tuple(t: &OpeningTuple) -> Result<Vec<u8>> {
    p256_sec1_check(t.public_key_sec1)?;
    let expires = u64::try_from(t.challenge_expires_at)
        .map_err(|_| err("challenge_expires_at is before 1970"))?;
    let mut out = Vec::with_capacity(256);
    lp(&mut out, NONCE_DOMAIN);
    lp(&mut out, BINDING_OPENING_V1.as_bytes());
    lp(&mut out, t.tenant.as_bytes());
    lp(&mut out, t.envelope_id.as_bytes());
    lp(&mut out, t.signer_id.as_bytes());
    lp(&mut out, t.public_key_sec1);
    lp(&mut out, t.challenge);
    out.extend_from_slice(&expires.to_be_bytes());
    Ok(out)
}

/// The opening nonce: lowercase hex SHA-256 of [`opening_tuple`] (checks the point).
pub fn opening_nonce(t: &OpeningTuple) -> Result<String> {
    Ok(sha256_hex(&opening_tuple(t)?))
}

/// The message K signs to prove possession at the exchange.
pub fn opening_pop_message_exchange(
    attempt_id: &str,
    challenge: &[u8; 32],
    flow_handle: &str,
) -> Vec<u8> {
    let mut out = Vec::new();
    lp(&mut out, POP_DOMAIN);
    lp(&mut out, b"exchange");
    lp(&mut out, attempt_id.as_bytes());
    lp(&mut out, challenge);
    lp(&mut out, flow_handle.as_bytes());
    out
}

/// The message K signs to prove possession at *Sign this document*.
pub fn opening_pop_message_finish(
    session_id: &str,
    pop_nonce: &[u8; 32],
    intent_sha256: &str,
    action: &str,
) -> Vec<u8> {
    let mut out = Vec::new();
    lp(&mut out, POP_DOMAIN);
    lp(&mut out, b"finish");
    lp(&mut out, session_id.as_bytes());
    lp(&mut out, pop_nonce);
    lp(&mut out, intent_sha256.as_bytes());
    lp(&mut out, action.as_bytes());
    out
}

/// Check a key proof: K's ECDSA P-256 signature (`r ‖ s`, 64 bytes, as WebCrypto gives it) over
/// `msg`. A high-S signature is accepted (WebCrypto makes them) and normalized first.
pub fn opening_pop_verify(public_key_sec1: &[u8], msg: &[u8], sig_p1363: &[u8]) -> Result<()> {
    p256_sec1_check(public_key_sec1)?;
    let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key_sec1)
        .map_err(|_| err("the public key is not a point on P-256"))?;
    crate::crypto::p1363_checked(&vk, msg, sig_p1363)
        .map(|_| ())
        .map_err(|_| err("the key proof does not verify"))
}

/// The service's exchange record (§10.1 of the design), as exact bytes: compact JSON, members in
/// this order, no others. [`OpeningExchange::from_bytes`] refuses anything that does not encode
/// back to the same bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpeningExchange {
    pub v: u32,
    pub typ: String,
    pub attestor: String,
    pub tenant: String,
    pub envelope: String,
    pub recipient: String,
    pub attempt: String,
    pub public_key: String,
    pub key_proof: String,
    pub challenge: String,
    pub challenge_issued_at: i64,
    pub challenge_expires_at: i64,
    pub nonce: String,
    pub method: String,
    pub via: String,
    pub id_token_sha256: String,
    pub idp_iss: String,
    pub idp_sub: String,
    pub idp_aud: String,
    pub idp_azp: Option<String>,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub token_iat: i64,
    pub token_nbf: Option<i64>,
    pub token_exp: i64,
    pub token_auth_time: Option<i64>,
    pub token_amr: Option<Vec<String>>,
    #[serde(rename = "match")]
    pub match_rule: String,
    pub browser: String,
    pub exchanged_at: i64,
}

/// How a token matched the invited recipient.
pub const MATCH_SUBJECT: &str = "subject";
pub const MATCH_EMAIL: &str = "email";

/// The ways the service accepted an opening token (`via`).
pub const VIA_CODE_EXCHANGE: &str = "code-exchange";
pub const VIA_EMAIL_CODE: &str = "email-code";
pub const VIA_CODE_PASS: &str = "code-pass";
pub const VIA_PASSKEY: &str = "passkey";
/// "Sign it myself": the service issued the token from the member's live app session in the same
/// browser ([`crate::oidc::ACR_ACCOUNT_SESSION`]); only for the slot of the account that prepared
/// the document (§13 check 10).
pub const VIA_APP_SESSION: &str = "app-session";
/// Every `via` an exchange record may hold, with the envelope schema version it came with.
///
/// **A new word needs a new schema version**, here and wherever the engine accepts a fixed word: an
/// engine that does not know it must answer "made by a newer version", and it reads the version
/// before anything else. Added to a version already in use, the word makes the engines in people's
/// hands call a good document not valid. (`app-session` came that way, days after version 14; no
/// word may again. `opening_binding::a_new_word_comes_with_a_new_version` holds the list.)
pub const VIAS: [(&str, u32); 5] = [
    (VIA_CODE_EXCHANGE, 14),
    (VIA_EMAIL_CODE, 14),
    (VIA_CODE_PASS, 14),
    (VIA_PASSKEY, 14),
    (VIA_APP_SESSION, 14),
];
/// The oldest app sign-in an app-session token may stand on: its `auth_time` at most this before
/// its `iat` (the preparer token's rule, chapter 07 §5.4.3 of the hosted service).
pub const APP_SESSION_MAX_AGE_SECS: i64 = 43_200;

impl OpeningExchange {
    /// The exact bytes: compact JSON in the member order above.
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("an exchange record always serializes")
    }

    /// Strict decoding: every member present (the nullable ones as `null` when absent), no other
    /// member, no duplicate, the right types and literals, and bytes that encode back exactly.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let x: OpeningExchange = serde_json::from_slice(b)
            .map_err(|e| err(format!("the exchange record is malformed: {e}")))?;
        if x.to_bytes() != b {
            return Err(err(
                "the exchange record is not in its exact form (member order, nulls, spacing)",
            ));
        }
        x.check_literals()?;
        Ok(x)
    }

    /// The `via` of an exchange record that is sound in everything but that word, one this build
    /// does not know. Only the service's signature over the record says that a service wrote it.
    pub(crate) fn unknown_via(b: &[u8]) -> Option<String> {
        let mut x: OpeningExchange = serde_json::from_slice(b).ok()?;
        if x.to_bytes() != b || VIAS.iter().any(|(v, _)| *v == x.via) {
            return None;
        }
        let word = std::mem::replace(&mut x.via, VIA_CODE_EXCHANGE.into());
        let plain = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
        (x.check_literals().is_ok() && (1..=32).contains(&word.len()) && word.chars().all(plain))
            .then_some(word)
    }

    fn check_literals(&self) -> Result<()> {
        let bad = |m: &str| Err(err(format!("the exchange record's {m} is not valid")));
        if self.v != 1 {
            return bad("v");
        }
        if self.typ != OPENING_EXCHANGE_TYP {
            return bad("typ");
        }
        if self.key_proof != "verified" {
            return bad("key_proof");
        }
        if public_key_bytes(&self.public_key).is_none_or(|k| p256_sec1_check(&k).is_err()) {
            return bad("public_key");
        }
        if from_b64url(&self.challenge).is_none_or(|c| c.len() != 32) {
            return bad("challenge");
        }
        if !is_hex64(&self.nonce) {
            return bad("nonce");
        }
        if !is_hex64(&self.id_token_sha256) {
            return bad("id_token_sha256");
        }
        if !VIAS.iter().any(|(v, _)| *v == self.via) {
            return bad("via");
        }
        if self.method.is_empty() {
            return bad("method");
        }
        match self.match_rule.as_str() {
            MATCH_SUBJECT => {}
            MATCH_EMAIL => {
                if self.email.as_deref().is_none_or(str::is_empty)
                    || self.email_verified != Some(true)
                {
                    return bad("email (a match on the email needs a verified one)");
                }
            }
            _ => return bad("match"),
        }
        for (name, value) in [
            ("attestor", &self.attestor),
            ("tenant", &self.tenant),
            ("envelope", &self.envelope),
            ("recipient", &self.recipient),
            ("attempt", &self.attempt),
            ("idp_iss", &self.idp_iss),
            ("idp_sub", &self.idp_sub),
            ("idp_aud", &self.idp_aud),
        ] {
            if value.is_empty() {
                return bad(name);
            }
        }
        Ok(())
    }

    /// The token profile its `via` names.
    pub fn profile(&self) -> TokenProfile {
        match self.via.as_str() {
            VIA_EMAIL_CODE => TokenProfile::EmailCode,
            VIA_CODE_PASS => TokenProfile::CodePass,
            VIA_PASSKEY => TokenProfile::Passkey,
            VIA_APP_SESSION => TokenProfile::AppSession,
            _ => TokenProfile::Provider,
        }
    }
}

/// The identity part of a grant (§10.5): what the service built from the exchange and hands the
/// engine, unread by the page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpeningIdentity {
    /// The provider's ID token, as redeemed.
    pub id_token: String,
    /// The issuer key the service verified it with, as exact JSON.
    pub idp_jwk: String,
    /// The exchange record's exact bytes.
    pub exchange: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OpeningIdentityJson {
    v: u32,
    id_token: String,
    idp_jwk: String,
    exchange: String,
}

impl OpeningIdentity {
    /// Its wire form: `{"v":1,"id_token":…,"idp_jwk":…,"exchange":<base64url>}`.
    pub fn to_json(&self) -> String {
        serde_json::to_string(&OpeningIdentityJson {
            v: 1,
            id_token: self.id_token.clone(),
            idp_jwk: self.idp_jwk.clone(),
            exchange: b64url(&self.exchange),
        })
        .expect("serializes")
    }

    /// Strict decoding of the wire form.
    pub fn from_json(s: &str) -> Result<Self> {
        let j: OpeningIdentityJson = serde_json::from_str(s)
            .map_err(|e| err(format!("the identity part is malformed: {e}")))?;
        if j.v != 1 {
            return Err(err("the identity part's v is not 1"));
        }
        let exchange = from_b64url(&j.exchange)
            .ok_or_else(|| err("the identity part's exchange is not base64url"))?;
        Ok(OpeningIdentity {
            id_token: j.id_token,
            idp_jwk: j.idp_jwk,
            exchange,
        })
    }
}

/// `identity_sha256` (§10.5). A verifier rebuilds it from the record's `id_token`, its `idp_jwk`
/// (kept as the exact string) and the binding's `exchange` bytes.
pub fn opening_identity_digest(i: &OpeningIdentity) -> String {
    let mut out = Vec::new();
    lp(&mut out, IDENTITY_DOMAIN);
    lp(&mut out, i.id_token.as_bytes());
    lp(&mut out, i.idp_jwk.as_bytes());
    lp(&mut out, &i.exchange);
    sha256_hex(&out)
}

/// The limits a version-1 manifest states, exactly [`OpeningLimits::V1`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpeningLimits {
    pub absolute: i64,
    pub idle: i64,
    pub grant: i64,
    pub token_margin: i64,
    pub min_grant: i64,
}

impl OpeningLimits {
    pub const V1: OpeningLimits = OpeningLimits {
        absolute: OPENING_ABSOLUTE_SECS,
        idle: OPENING_IDLE_SECS,
        grant: OPENING_GRANT_SECS,
        token_margin: OPENING_TOKEN_MARGIN_SECS,
        min_grant: OPENING_MIN_GRANT_SECS,
    };
}

/// A grant's manifest claims (§10.2): all required, no others.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpeningManifestClaims {
    pub v: u32,
    pub iss: String,
    pub mode: String,
    pub tenant: String,
    pub envelope: String,
    pub recipient: String,
    pub attempt: String,
    pub public_key: String,
    pub exchange_sha256: String,
    pub identity_sha256: String,
    pub id_token_sha256: String,
    pub idp_iss: String,
    pub idp_sub: String,
    #[serde(rename = "match")]
    pub match_rule: String,
    pub window_start: i64,
    pub exchanged_at: i64,
    pub previous_activity_at: i64,
    pub finish_authorized_at: i64,
    pub grant_expires_at: i64,
    pub limits: OpeningLimits,
    pub attested: Vec<String>,
    pub action: String,
    pub base_sha256: String,
    pub intent_sha256: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
}

impl OpeningManifestClaims {
    /// The literals and forms version 1 fixes.
    pub fn check_literals(&self) -> std::result::Result<(), String> {
        let bad = |m: &str| Err(format!("the manifest's {m} is not valid"));
        if self.v != 1 {
            return bad("v");
        }
        if self.mode != BINDING_OPENING_V1 {
            return bad("mode");
        }
        if self.limits != OpeningLimits::V1 {
            return bad("limits");
        }
        if self.attested != OPENING_ATTESTED_V1 {
            return bad("attested");
        }
        if IntentAction::parse(&self.action).is_none() {
            return bad("action");
        }
        if ![MATCH_SUBJECT, MATCH_EMAIL].contains(&self.match_rule.as_str()) {
            return bad("match");
        }
        for (name, v) in [
            ("exchange_sha256", &self.exchange_sha256),
            ("identity_sha256", &self.identity_sha256),
            ("id_token_sha256", &self.id_token_sha256),
            ("base_sha256", &self.base_sha256),
            ("intent_sha256", &self.intent_sha256),
        ] {
            if !is_hex64(v) {
                return bad(name);
            }
        }
        if public_key_bytes(&self.public_key).is_none_or(|k| p256_sec1_check(&k).is_err()) {
            return bad("public_key");
        }
        if self.jti.is_empty() || self.iss.is_empty() {
            return bad("jti or iss");
        }
        Ok(())
    }
}

/// The grant's end (§6.1): `min(finish + 300, window_start + 1800, token_exp − 60)`, with
/// saturating arithmetic.
pub fn opening_grant_expiry(finish_authorized_at: i64, window_start: i64, token_exp: i64) -> i64 {
    finish_authorized_at
        .saturating_add(OPENING_GRANT_SECS)
        .min(window_start.saturating_add(OPENING_ABSOLUTE_SECS))
        .min(token_exp.saturating_sub(OPENING_TOKEN_MARGIN_SECS))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestHeader {
    alg: String,
    kid: String,
    typ: String,
}

/// `base64url(header) . base64url(claims)`: what the service signs with its evidence key.
pub fn opening_manifest_signing_input(kid: &str, c: &OpeningManifestClaims) -> String {
    let header = serde_json::to_vec(&ManifestHeader {
        alg: "ES256".into(),
        kid: kid.into(),
        typ: OPENING_MANIFEST_TYP.into(),
    })
    .expect("serializes");
    let claims = serde_json::to_vec(c).expect("serializes");
    format!("{}.{}", b64url(&header), b64url(&claims))
}

/// The compact JWS: the signing input and the evidence key's `r ‖ s`.
pub fn opening_manifest_assemble(signing_input: &str, sig_p1363: &[u8; 64]) -> String {
    format!("{signing_input}.{}", b64url(sig_p1363))
}

/// Why a manifest is not accepted: an integrity failure (the document is invalid) or a trust
/// failure (the identity is untrusted, with the [`IdentityTrust`] that says why).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestFailure {
    Malformed(String),
    Invalid(String),
    Untrusted(IdentityTrust, String),
}

/// Decode a manifest strictly, without checking its signature.
pub fn opening_manifest_decode(
    jws: &str,
) -> std::result::Result<(String, OpeningManifestClaims), String> {
    let parts: Vec<&str> = jws.split('.').collect();
    let [h, p, s] = parts.as_slice() else {
        return Err("the manifest is not a compact JWS".into());
    };
    let header: ManifestHeader = from_b64url(h)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or("the manifest's header is malformed")?;
    if header.typ != OPENING_MANIFEST_TYP || header.alg != "ES256" {
        return Err("the manifest's header is not ES256 signpdf-opening+jws".into());
    }
    let claims: OpeningManifestClaims = from_b64url(p)
        .ok_or("the manifest's claims are not base64url")
        .and_then(|b| {
            serde_json::from_slice(&b).map_err(|_| "the manifest's claims are malformed")
        })?;
    if from_b64url(s).is_none_or(|b| b.len() != 64) {
        return Err("the manifest's signature is not 64 bytes".into());
    }
    claims.check_literals()?;
    Ok((header.kid, claims))
}

/// Check a manifest: strict decoding, then its ES256 signature under a key of the trust store's
/// attestor `attestor` only (never an issuer key), inside that key's window at `trusted_s` and at
/// `finish_authorized_at`. Without a trusted S the result is a trust failure (`no-trusted-time`)
/// after every other check.
pub fn opening_manifest_check(
    jws: &str,
    trust: &TrustStore,
    attestor: &str,
    trusted_s: Option<i64>,
) -> std::result::Result<OpeningManifestClaims, String> {
    manifest_check(jws, trust, attestor, trusted_s).map_err(|f| match f {
        ManifestFailure::Malformed(e) | ManifestFailure::Invalid(e) => e,
        ManifestFailure::Untrusted(t, e) => format!("{}: {e}", t.as_str()),
    })
}

pub(crate) fn manifest_check(
    jws: &str,
    trust: &TrustStore,
    attestor: &str,
    trusted_s: Option<i64>,
) -> std::result::Result<OpeningManifestClaims, ManifestFailure> {
    let (kid, claims) = opening_manifest_decode(jws).map_err(ManifestFailure::Malformed)?;
    let untrusted = |t: IdentityTrust, why: String| ManifestFailure::Untrusted(t, why);
    let Some(entry) = trust.attestors.iter().find(|a| a.id == attestor) else {
        return Err(untrusted(
            IdentityTrust::UnknownAttestor,
            format!("the attestor {attestor} is not in the trust store"),
        ));
    };
    let candidates: Vec<&crate::trust::PinnedKey> = entry
        .keys
        .iter()
        .filter(|k| k.jwk.kid.as_deref().is_none_or(|x| x == kid))
        .collect();
    let input = jws.rsplit_once('.').map(|(i, _)| i).unwrap_or_default();
    let sig = jws
        .rsplit('.')
        .next()
        .and_then(from_b64url)
        .unwrap_or_default();
    let Some(key) = candidates
        .into_iter()
        .find(|k| oidc::verify_es256(&k.jwk, input.as_bytes(), &sig).is_ok())
    else {
        // A listed key whose kid matches but whose signature fails is an integrity failure; no
        // such key is a trust failure.
        return if entry
            .keys
            .iter()
            .any(|k| k.jwk.kid.as_deref() == Some(kid.as_str()))
        {
            Err(ManifestFailure::Invalid(
                "the manifest's signature does not verify under the attestor's key".into(),
            ))
        } else {
            Err(untrusted(
                IdentityTrust::UnknownAttestor,
                format!("no evidence key of {attestor} signed the manifest"),
            ))
        };
    };
    if trust.is_issuer_key(&key.jwk) {
        return Err(untrusted(
            IdentityTrust::UnknownAttestor,
            "the manifest is signed by an identity provider's key".into(),
        ));
    }
    // The key's window at finish_authorized_at (held against its start) and at S (its end).
    let check = crate::trust::check_window(
        attestor,
        &key.window,
        true,
        SigningTimeEvidence {
            issued_at: Some(claims.finish_authorized_at),
            existed_before: trusted_s,
        },
    );
    if check.trust != IdentityTrust::Trusted {
        return Err(untrusted(check.trust, check.reason));
    }
    if trusted_s.is_none() {
        return Err(untrusted(
            IdentityTrust::NoTrustedTime,
            "no trusted signature timestamp".into(),
        ));
    }
    Ok(claims)
}

/// The kind of opening token (§6.3): a provider's, or one of the email-code issuer's three
/// profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenProfile {
    Provider,
    EmailCode,
    CodePass,
    Passkey,
    /// A token the service issued from the member's app session ([`VIA_APP_SESSION`]): `acr`
    /// [`crate::oidc::ACR_ACCOUNT_SESSION`], its `amr` the app sign-in's (any, but present) and
    /// its `auth_time` at most [`APP_SESSION_MAX_AGE_SECS`] before its `iat`.
    AppSession,
}

impl TokenProfile {
    /// The `amr` the profile requires (`None`: any, for a provider and an app session).
    pub fn amr(self) -> Option<&'static [&'static str]> {
        match self {
            TokenProfile::Provider | TokenProfile::AppSession => None,
            TokenProfile::EmailCode => Some(&["otp"]),
            TokenProfile::CodePass => Some(&["otp", "session"]),
            TokenProfile::Passkey => Some(&["hwk", "user"]),
        }
    }

    /// Whether the window starts at the earlier of `iat` and `auth_time` (a code's time). A
    /// provider's token and an app-session token start it at their `iat`: the app sign-in may be
    /// hours old, the token is not.
    pub fn is_email_code_issuer(self) -> bool {
        !matches!(self, TokenProfile::Provider | TokenProfile::AppSession)
    }
}

/// The rules an opening token is checked against (§6.4): the same at the exchange and in every
/// verifier.
#[derive(Debug, Clone)]
pub struct TokenRules<'a> {
    /// The expected issuer, exactly.
    pub issuer: &'a str,
    /// The expected client (the token's one audience), from authenticated configuration.
    pub expected_client: &'a str,
    /// The expected nonce ([`opening_nonce`]).
    pub nonce: &'a str,
    pub challenge_issued_at: i64,
    /// When the service accepted the token.
    pub exchanged_at: i64,
    pub profile: TokenProfile,
    /// [`OPENING_MAX_AGE_SECS`].
    pub max_age: i64,
}

/// What [`opening_token_check`] establishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOpeningToken {
    pub identity: VerifiedIdentity,
    /// The token's `email_verified` as given (`None` when absent).
    pub email_verified_claim: Option<bool>,
    pub email_claim: Option<String>,
    pub aud: String,
    pub azp: Option<String>,
    pub iat: i64,
    pub nbf: Option<i64>,
    pub exp: i64,
    pub auth_time: Option<i64>,
    pub amr: Option<Vec<String>>,
    /// `auth_time` (and for the email-code issuer `amr`) are present: the token may be used to
    /// sign. A missing claim allows opening only; a present but wrong one refuses the token.
    pub usable_for_signing: bool,
    /// The sign window's start (§6.1).
    pub window_start: i64,
}

/// Which part of an opening token failed (each maps to a verifier code).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenFailure {
    /// The JWS, its signature or its standard claims.
    Invalid(String),
    Nonce(String),
    Audience(String),
    AuthTime(String),
    /// The trust store does not accept the issuer or its key at these times.
    Untrusted(IdentityTrust, String),
}

impl TokenFailure {
    pub fn message(&self) -> String {
        match self {
            TokenFailure::Invalid(m)
            | TokenFailure::Nonce(m)
            | TokenFailure::Audience(m)
            | TokenFailure::AuthTime(m) => m.clone(),
            TokenFailure::Untrusted(t, m) => format!("{}: {m}", t.as_str()),
        }
    }
}

#[derive(Deserialize)]
struct OpeningClaims {
    iss: String,
    #[allow(dead_code)]
    sub: String,
    aud: serde_json::Value,
    exp: i64,
    iat: i64,
    #[serde(default)]
    nbf: Option<serde_json::Value>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    azp: Option<serde_json::Value>,
    #[serde(default)]
    auth_time: Option<serde_json::Value>,
    #[serde(default)]
    amr: Option<serde_json::Value>,
    #[serde(default)]
    email: Option<serde_json::Value>,
    #[serde(default)]
    email_verified: Option<serde_json::Value>,
}

/// Check an opening token (§6.4, §6.3), shared by the service at the exchange and by both
/// verifiers. `trusted_s`: the verifier's trusted signature time; the service passes `None` and
/// vouches for its own clock, so the issuer key's window is judged at `exchanged_at`. The trust
/// store must pin `jwk` for the issuer (with the expected client among its audiences).
pub fn opening_token_check(
    id_token: &str,
    jwk: &str,
    rules: &TokenRules,
    trust: &TrustStore,
    trusted_s: Option<i64>,
) -> Result<VerifiedOpeningToken> {
    token_check(id_token, jwk, rules, Some(trust), trusted_s).map_err(|f| err(f.message()))
}

pub(crate) fn token_check(
    id_token: &str,
    jwk_json: &str,
    rules: &TokenRules,
    trust: Option<&TrustStore>,
    trusted_s: Option<i64>,
) -> std::result::Result<VerifiedOpeningToken, TokenFailure> {
    use TokenFailure::*;
    let jwk: Jwk = serde_json::from_str(jwk_json)
        .map_err(|e| Invalid(format!("the token's key is not a JWK: {e}")))?;
    // Signature, algorithm, issuer pattern, `typ` refused for grants, nonce: the engine's
    // validator. Time claims are checked below, exactly.
    let mut v = Validation::new(
        vec![rules.issuer.to_string()],
        rules.expected_client,
        rules.exchanged_at,
    );
    v.leeway_secs = i64::MAX / 4;
    let jwks = Jwks {
        keys: vec![jwk.clone()],
    };
    let identity = oidc::verify_id_token(id_token, &jwks, &v).map_err(|e| {
        let e = e.to_string();
        if e.contains("audience") {
            Audience(e)
        } else {
            Invalid(e)
        }
    })?;
    let payload = id_token
        .split('.')
        .nth(1)
        .and_then(from_b64url)
        .ok_or_else(|| Invalid("the token's claims are not base64url".into()))?;
    let c: OpeningClaims = serde_json::from_slice(&payload)
        .map_err(|e| Invalid(format!("the token's claims are malformed: {e}")))?;
    if c.iss != rules.issuer {
        return Err(Invalid(format!(
            "the token's issuer is not {}",
            rules.issuer
        )));
    }
    let aud = match &c.aud {
        serde_json::Value::String(a) => a.clone(),
        serde_json::Value::Array(a) if a.len() == 1 && a[0].is_string() => {
            a[0].as_str().unwrap_or_default().to_string()
        }
        _ => return Err(Audience("the token must have exactly one audience".into())),
    };
    if aud != rules.expected_client {
        return Err(Audience(
            "the token's audience is not the expected client".into(),
        ));
    }
    let azp = match &c.azp {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(a)) => Some(a.clone()),
        Some(_) => return Err(Audience("the token's azp is not a string".into())),
    };
    if azp.as_deref().is_some_and(|a| a != rules.expected_client) {
        return Err(Audience(
            "the token's azp is not the expected client".into(),
        ));
    }
    if c.nonce.as_deref() != Some(rules.nonce) {
        return Err(Nonce("the token's nonce is not the opening nonce".into()));
    }
    let skew = OPENING_SKEW_SECS;
    if rules.exchanged_at >= c.exp {
        return Err(Invalid(
            "the token had expired when it was exchanged".into(),
        ));
    }
    let nbf = match &c.nbf {
        None | Some(serde_json::Value::Null) => None,
        Some(n) => Some(
            n.as_i64()
                .ok_or_else(|| Invalid("the token's nbf is not an integer".into()))?,
        ),
    };
    if nbf.is_some_and(|n| n > rules.exchanged_at.saturating_add(skew)) {
        return Err(Invalid(
            "the token was not yet valid when it was exchanged".into(),
        ));
    }
    // Valid at S too (R3-07): S before exp (the grant formula keeps S below exp − 59) and not
    // before nbf.
    if let Some(s) = trusted_s {
        if s >= c.exp {
            return Err(Invalid(
                "the token had expired when the signature was made".into(),
            ));
        }
        if nbf.is_some_and(|n| n > s) {
            return Err(Invalid(
                "the token was not yet valid when the signature was made".into(),
            ));
        }
    }
    // Microsoft's identity platform dates `iat` (and `nbf`) about 5 minutes early: its tokens
    // get [`OPENING_MICROSOFT_IAT_SLACK_SECS`] below the challenge, other issuers the skew. The
    // nonce binds the token to this challenge; this floor is defence in depth.
    let iat_slack = if rules.profile == TokenProfile::Provider
        && c.iss.starts_with("https://login.microsoftonline.com/")
    {
        OPENING_MICROSOFT_IAT_SLACK_SECS
    } else {
        skew
    };
    if c.iat < rules.challenge_issued_at.saturating_sub(iat_slack)
        || c.iat > rules.exchanged_at.saturating_add(skew)
    {
        return Err(Invalid(
            "the token was not issued between the challenge and the exchange".into(),
        ));
    }
    // auth_time and amr (§6.3): missing → opening only; present and wrong → refused.
    let auth_time = match &c.auth_time {
        None | Some(serde_json::Value::Null) => None,
        Some(a) => Some(
            a.as_i64()
                .ok_or_else(|| AuthTime("the token's auth_time is not an integer".into()))?,
        ),
    };
    let amr: Option<Vec<String>> = match &c.amr {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::Array(a)) => Some(
            a.iter()
                .map(|x| x.as_str().map(str::to_string))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| AuthTime("the token's amr is not a list of strings".into()))?,
        ),
        Some(_) => return Err(AuthTime("the token's amr is not a list".into())),
    };
    if let Some(at) = auth_time {
        if at > c.iat.saturating_add(iat_slack) {
            return Err(AuthTime("the token's auth_time is after its iat".into()));
        }
        if at > rules.exchanged_at.saturating_add(skew) {
            return Err(AuthTime("the token's auth_time is in the future".into()));
        }
        if rules.exchanged_at.saturating_sub(at) > rules.max_age {
            return Err(AuthTime("the sign-in is older than max_age".into()));
        }
        let limit = match rules.profile {
            TokenProfile::EmailCode => Some(600),
            TokenProfile::Passkey => Some(60),
            _ => None,
        };
        if limit.is_some_and(|l| c.iat.saturating_sub(at) > l) {
            return Err(AuthTime(
                "the code or assertion is too old for its token".into(),
            ));
        }
    }
    if let (Some(want), Some(have)) = (rules.profile.amr(), &amr) {
        if have.iter().map(String::as_str).ne(want.iter().copied()) {
            return Err(AuthTime(format!(
                "the token's amr is not {want:?} for its profile"
            )));
        }
    }
    // An app-session token (and only it) carries the app-session `acr`, says how the member
    // signed in (`amr`) and stands on a sign-in at most 12 hours old.
    let session = identity.acr.as_deref() == Some(crate::oidc::ACR_ACCOUNT_SESSION);
    if session != (rules.profile == TokenProfile::AppSession) {
        return Err(Invalid(if session {
            "an app-session token confirms only as an app session".into()
        } else {
            "an app-session confirmation needs an app-session token".into()
        }));
    }
    if session {
        let Some(at) = auth_time else {
            return Err(AuthTime("an app-session token has no auth_time".into()));
        };
        if amr
            .as_ref()
            .is_none_or(|a| a.is_empty() || !a.iter().all(|v| crate::oidc::is_amr_value(v)))
        {
            return Err(AuthTime(
                "an app-session token does not say how the member signed in (amr)".into(),
            ));
        }
        if c.iat.saturating_sub(at) > APP_SESSION_MAX_AGE_SECS {
            return Err(AuthTime(
                "the app sign-in is more than 12 hours older than the token".into(),
            ));
        }
    }
    let usable_for_signing =
        auth_time.is_some() && (rules.profile.amr().is_none() || amr.is_some());
    let window_start = match (rules.profile.is_email_code_issuer(), auth_time) {
        (true, Some(at)) => c.iat.min(at),
        _ => c.iat,
    };
    if let Some(trust) = trust {
        let check = trust.check_identity_at(
            &identity.issuer,
            identity.tenant_id.as_deref(),
            &aud,
            &jwk,
            SigningTimeEvidence {
                issued_at: Some(c.iat),
                existed_before: trusted_s.or(Some(rules.exchanged_at)),
            },
        );
        if !check.trust.is_acceptable() {
            return Err(Untrusted(check.trust, check.reason));
        }
        // An app session is a signing service's own statement about its member: only an issuer the
        // trust store knows as a service's own sign-in (an email-code issuer) may make it, never an
        // account or organization provider, even the one the preparer signed in with.
        if session
            && trust.issuer_kind(&identity.issuer, identity.tenant_id.as_deref())
                != crate::oidc::IssuerKind::EmailCode
        {
            return Err(Invalid(
                "an app-session token comes only from a signing service's own sign-in".into(),
            ));
        }
    }
    let email_claim = match &c.email {
        Some(serde_json::Value::String(e)) => Some(e.clone()),
        _ => None,
    };
    let email_verified_claim = match &c.email_verified {
        Some(serde_json::Value::Bool(b)) => Some(*b),
        Some(serde_json::Value::String(s)) if s.eq_ignore_ascii_case("true") => Some(true),
        Some(serde_json::Value::String(s)) if s.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    };
    Ok(VerifiedOpeningToken {
        identity,
        email_verified_claim,
        email_claim,
        aud,
        azp,
        iat: c.iat,
        nbf,
        exp: c.exp,
        auth_time,
        amr,
        usable_for_signing,
        window_start,
    })
}

/// What the signer is about to do, in a grant and an intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntentAction {
    Sign,
    Decline,
    Approve,
}

impl IntentAction {
    pub fn as_str(self) -> &'static str {
        match self {
            IntentAction::Sign => "sign",
            IntentAction::Decline => "decline",
            IntentAction::Approve => "approve",
        }
    }

    pub fn parse(s: &str) -> Option<IntentAction> {
        [
            IntentAction::Sign,
            IntentAction::Decline,
            IntentAction::Approve,
        ]
        .into_iter()
        .find(|a| a.as_str() == s)
    }
}

/// One attachment of an intent: its field, the name it is shown under, and its bytes' SHA-256.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentAttachment {
    pub field_id: String,
    pub name: String,
    pub sha256: [u8; 32],
}

/// The inputs of an intent digest (§10.3, with the attachment's displayed name, review 3 R3-02).
#[derive(Debug, Clone)]
pub struct Intent<'a> {
    pub tenant: &'a str,
    pub envelope_id: &'a str,
    pub signer_id: &'a str,
    pub action: IntentAction,
    pub base_sha256: [u8; 32],
    pub values: Vec<(String, String)>,
    pub attachments: Vec<IntentAttachment>,
    pub appearance_sha256: [u8; 32],
    pub decline_reason: &'a str,
}

/// `intent_sha256` (lowercase hex).
pub fn intent_sha256(i: &Intent) -> String {
    let mut out = Vec::new();
    lp(&mut out, INTENT_DOMAIN);
    lp(&mut out, i.tenant.as_bytes());
    lp(&mut out, i.envelope_id.as_bytes());
    lp(&mut out, i.signer_id.as_bytes());
    lp(&mut out, i.action.as_str().as_bytes());
    lp(&mut out, &i.base_sha256);
    out.extend_from_slice(&(i.values.len() as u32).to_be_bytes());
    for (id, value) in &i.values {
        lp(&mut out, id.as_bytes());
        lp(&mut out, value.as_bytes());
    }
    out.extend_from_slice(&(i.attachments.len() as u32).to_be_bytes());
    for a in &i.attachments {
        lp(&mut out, a.field_id.as_bytes());
        lp(&mut out, a.name.as_bytes());
        lp(&mut out, &a.sha256);
    }
    lp(&mut out, &i.appearance_sha256);
    lp(&mut out, i.decline_reason.as_bytes());
    sha256_hex(&out)
}

/// `appearance_sha256`: the digest of the signature the signer adopted (its drawing as the record
/// keeps it, or nothing for the caption alone), and 32 zero bytes for a decline. What the box
/// shows around it (the verified name, the time, the provider) is fixed by the engine and checked
/// by regenerating the revision ([`signer_increment_check`]).
pub fn appearance_sha256(
    action: IntentAction,
    drawing: Option<&crate::ink::SignatureDrawing>,
) -> [u8; 32] {
    if action == IntentAction::Decline {
        return [0u8; 32];
    }
    let mut out = Vec::new();
    lp(&mut out, APPEARANCE_DOMAIN);
    let body = drawing
        .map(|d| serde_json::to_vec(d).expect("a drawing serializes"))
        .unwrap_or_default();
    lp(&mut out, &body);
    Sha256::digest(&out).into()
}

/// `SignatureRecord.binding` (§12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityBinding {
    pub mode: String,
    pub tenant: String,
    /// base64url, 32 bytes.
    pub challenge: String,
    /// RFC 3339 `YYYY-MM-DDTHH:MM:SSZ`.
    pub challenge_expires_at: String,
    /// base64url of the exchange record's exact bytes.
    pub exchange: String,
    /// The manifest (compact JWS).
    pub manifest: String,
}

/// A client registration: the `client_id` the service uses with an issuer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientRegistration {
    pub iss: String,
    pub client_id: String,
}

/// The prepared terms of confirming at opening (envelope `opening`, §12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpeningTerms {
    pub tenant: String,
    pub attestor: String,
    pub confirm_first: bool,
    #[serde(default)]
    pub clients: Vec<ClientRegistration>,
}

/// The opening part of a sign request: the identity part and the manifest, both opaque to the
/// page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpeningSigningInput {
    pub identity: String,
    pub manifest: String,
}

/// RFC 3339 `YYYY-MM-DDTHH:MM:SSZ` of `t`, as a binding writes `challenge_expires_at`.
pub fn rfc3339_seconds(t: i64) -> String {
    let Ok(d) = time::OffsetDateTime::from_unix_timestamp(t) else {
        return String::new();
    };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        d.year(),
        u8::from(d.month()),
        d.day(),
        d.hour(),
        d.minute(),
        d.second()
    )
}

/// The Unix seconds of a binding's `challenge_expires_at`, which must be in exactly the form
/// [`rfc3339_seconds`] writes.
pub fn parse_rfc3339_seconds(s: &str) -> Option<i64> {
    let t = crate::util::unix_from_rfc3339(s)?;
    (rfc3339_seconds(t) == s).then_some(t)
}

/// What the report says about how a signature's identity is bound (§13).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingReport {
    /// `document` or `opening-v1` (empty for the preparer's revision).
    pub mode: String,
    /// A (the attestor's `exchanged_at`), RFC 3339; only when every check passed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_at: Option<String>,
    /// `attestor`: A is the service's record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_at_basis: Option<String>,
    /// The provider (its issuer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_with: Option<String>,
    /// S, only when trusted and every check passed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamped_at: Option<String>,
    /// Whole minutes from A to S, rounded down; only when S is at or after A.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minutes_between: Option<i64>,
    /// `after` (S at or after A) or `within-clock-tolerance` (S before A, inside the leeway:
    /// the times do not show an order).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timing: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestor: Option<String>,
    /// `trusted`, `unknown-attestor`, `outside-key-window`, `distrusted-key`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestor_trust: Option<String>,
    /// `trusted` or `no-trusted-time`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_trust: Option<String>,
}

impl BindingReport {
    pub fn is_empty(&self) -> bool {
        self.mode.is_empty()
    }

    pub fn document() -> Self {
        BindingReport {
            mode: BINDING_DOCUMENT.into(),
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const G: &str =
        "BGsX0fLhLEJH+Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfU=";

    #[test]
    fn the_design_vector() {
        let pk = STANDARD.decode(G).unwrap();
        let t = OpeningTuple {
            tenant: "0f0e0d0c-0b0a-4908-8706-050403020100",
            envelope_id: "ENV-7F3K-2Q9D",
            signer_id: "s1",
            public_key_sec1: &pk,
            challenge: &[0xA5; 32],
            challenge_expires_at: parse_rfc3339_seconds("2026-12-07T09:10:00Z").unwrap(),
        };
        assert_eq!(t.challenge_expires_at, 1796634600);
        assert_eq!(opening_tuple(&t).unwrap().len(), 218);
        assert_eq!(
            opening_nonce(&t).unwrap(),
            "0585688ab984297d1b81c904ea2b83ff2c4496b6489830ea151ec40bb7529db2"
        );
        assert_eq!(
            b64url(&[0xA5; 32]),
            "paWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaU"
        );
    }

    #[test]
    fn bad_points_are_refused() {
        let pk = STANDARD.decode(G).unwrap();
        let mut off = pk.clone();
        off[64] ^= 1;
        assert!(p256_sec1_check(&off).is_err());
        // The compressed form of G.
        let mut compressed = vec![0x02 | (pk[64] & 1)];
        compressed.extend_from_slice(&pk[1..33]);
        assert!(p256_sec1_check(&compressed).is_err());
        assert!(p256_sec1_check(&pk).is_ok());
        assert!(p256_sec1_check(&[0x04; 65]).is_err());
    }

    #[test]
    fn grant_expiry_takes_each_limit() {
        // The idle grant.
        assert_eq!(opening_grant_expiry(1000, 900, 10_000), 1300);
        // The 30 minutes.
        assert_eq!(opening_grant_expiry(1000, -700, 10_000), 1100);
        // The token's exp minus 60.
        assert_eq!(opening_grant_expiry(1000, 900, 1200), 1140);
    }

    #[test]
    fn pop_messages_cannot_be_a_record_payload() {
        let m = opening_pop_message_exchange("a", &[1; 32], "");
        assert_eq!(&m[..4], &[0, 0, 0, 0x16]);
        let f = opening_pop_message_finish("s", &[2; 32], &"0".repeat(64), "sign");
        assert_eq!(&f[..4], &[0, 0, 0, 0x16]);
        let key = crate::crypto::KeyPair::generate();
        let sig = key.sign_message(&f, false).to_bytes();
        assert!(opening_pop_verify(&key.public_sec1(), &f, &sig).is_ok());
        assert!(opening_pop_verify(&key.public_sec1(), &m, &sig).is_err());
        // A high-S form of the same signature is accepted (WebCrypto makes them).
        let s = p256::ecdsa::Signature::from_slice(&sig).unwrap();
        let (r, s_) = s.split_scalars();
        let high = p256::ecdsa::Signature::from_scalars(r.to_bytes(), (-*s_).to_bytes()).unwrap();
        assert!(opening_pop_verify(&key.public_sec1(), &f, &high.to_bytes()).is_ok());
    }

    pub(crate) fn exchange() -> OpeningExchange {
        OpeningExchange {
            v: 1,
            typ: OPENING_EXCHANGE_TYP.into(),
            attestor: "https://app.example".into(),
            tenant: "0f0e0d0c-0b0a-4908-8706-050403020100".into(),
            envelope: "ENV-1".into(),
            recipient: "s1".into(),
            attempt: "6f1c0d2e-1111-4222-8333-944455556666".into(),
            public_key: G.into(),
            key_proof: "verified".into(),
            challenge: b64url(&[0xA5; 32]),
            challenge_issued_at: 1796634000,
            challenge_expires_at: 1796634600,
            nonce: "0".repeat(64),
            method: "microsoft".into(),
            via: VIA_CODE_EXCHANGE.into(),
            id_token_sha256: "1".repeat(64),
            idp_iss: "https://issuer.example".into(),
            idp_sub: "sub-1".into(),
            idp_aud: "client".into(),
            idp_azp: None,
            email: Some("b@example.com".into()),
            email_verified: Some(true),
            token_iat: 1796634012,
            token_nbf: None,
            token_exp: 1796637612,
            token_auth_time: Some(1796500000),
            token_amr: None,
            match_rule: MATCH_SUBJECT.into(),
            browser: "chrome/windows".into(),
            exchanged_at: 1796634013,
        }
    }

    #[test]
    fn exchange_round_trip_and_strictness() {
        let x = exchange();
        let b = x.to_bytes();
        assert!(b.starts_with(br#"{"v":1,"typ":"signpdf.opening-exchange","attestor""#));
        assert!(std::str::from_utf8(&b)
            .unwrap()
            .contains(r#""idp_azp":null"#));
        assert_eq!(OpeningExchange::from_bytes(&b).unwrap(), x);
        let s = String::from_utf8(b).unwrap();
        // Spacing, a missing nullable member, an unknown member, a duplicate, a wrong literal.
        for bad in [
            s.replacen(",", ", ", 1),
            s.replace(r#""idp_azp":null,"#, ""),
            s.replace(r#""exchanged_at""#, r#""extra":1,"exchanged_at""#),
            s.replace(r#""v":1,"#, r#""v":1,"v":1,"#),
            s.replace(r#""key_proof":"verified""#, r#""key_proof":"skipped""#),
            s.replace(r#""v":1"#, r#""v":2"#),
            s.replace(r#""match":"subject""#, r#""match":"any""#),
            s.replace(r#""token_iat":1796634012"#, r#""token_iat":"1796634012""#),
        ] {
            assert!(
                OpeningExchange::from_bytes(bad.as_bytes()).is_err(),
                "{bad}"
            );
        }
        // An email match needs a verified email.
        let mut e = exchange();
        e.match_rule = MATCH_EMAIL.into();
        e.email_verified = None;
        assert!(OpeningExchange::from_bytes(&e.to_bytes()).is_err());
    }

    #[test]
    fn identity_digest_and_wire_form() {
        let i = OpeningIdentity {
            id_token: "a.b.c".into(),
            idp_jwk: r#"{"kty":"EC"}"#.into(),
            exchange: b"{}".to_vec(),
        };
        let back = OpeningIdentity::from_json(&i.to_json()).unwrap();
        assert_eq!(back, i);
        assert_eq!(opening_identity_digest(&back), opening_identity_digest(&i));
        let mut j = i.clone();
        j.idp_jwk = r#"{"kty": "EC"}"#.into();
        assert_ne!(opening_identity_digest(&j), opening_identity_digest(&i));
        assert!(OpeningIdentity::from_json(
            r#"{"v":1,"id_token":"","idp_jwk":"","exchange":"","x":1}"#
        )
        .is_err());
    }

    #[test]
    fn rfc3339_seconds_form() {
        assert_eq!(rfc3339_seconds(1796634600), "2026-12-07T09:10:00Z");
        assert!(parse_rfc3339_seconds("2026-12-07T09:10:00+00:00").is_none());
        assert!(parse_rfc3339_seconds("2026-12-07T09:10:00.0Z").is_none());
    }
}

#[cfg(test)]
mod vectors {
    use super::*;

    fn h32(s: &str) -> [u8; 32] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    /// `spec/vectors/opening-v1.json` is what this module computes.
    #[test]
    fn the_published_vectors() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../../spec/vectors/opening-v1.json")).unwrap();
        let s = |x: &serde_json::Value| x.as_str().unwrap().to_string();
        let n = &v["nonce"];
        let pk = STANDARD.decode(s(&n["public_key"])).unwrap();
        let ch: [u8; 32] = from_b64url(&s(&n["challenge"]))
            .unwrap()
            .try_into()
            .unwrap();
        let t = OpeningTuple {
            tenant: &s(&n["tenant"]),
            envelope_id: &s(&n["envelope_id"]),
            signer_id: &s(&n["signer_id"]),
            public_key_sec1: &pk,
            challenge: &ch,
            challenge_expires_at: n["challenge_expires_at"].as_i64().unwrap(),
        };
        assert_eq!(
            parse_rfc3339_seconds(&s(&n["challenge_expires_at_rfc3339"])),
            Some(t.challenge_expires_at)
        );
        assert_eq!(hex::encode(opening_tuple(&t).unwrap()), s(&n["tuple_hex"]));
        assert_eq!(opening_nonce(&t).unwrap(), s(&n["nonce"]));

        let p = &v["pop_exchange"];
        let c: [u8; 32] = from_b64url(&s(&p["challenge"]))
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            hex::encode(opening_pop_message_exchange(
                &s(&p["attempt_id"]),
                &c,
                &s(&p["flow_handle"])
            )),
            s(&p["message_hex"])
        );

        let i = &v["intent"];
        let intent = Intent {
            tenant: &s(&i["tenant"]),
            envelope_id: &s(&i["envelope_id"]),
            signer_id: &s(&i["signer_id"]),
            action: IntentAction::parse(&s(&i["action"])).unwrap(),
            base_sha256: h32(&s(&i["base_sha256"])),
            values: i["values"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| (s(&p[0]), s(&p[1])))
                .collect(),
            attachments: i["attachments"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| IntentAttachment {
                    field_id: s(&a["field_id"]),
                    name: s(&a["name"]),
                    sha256: h32(&s(&a["sha256"])),
                })
                .collect(),
            appearance_sha256: h32(&s(&i["appearance_sha256"])),
            decline_reason: &s(&i["decline_reason"]),
        };
        assert_eq!(intent_sha256(&intent), s(&i["intent_sha256"]));

        let f = &v["pop_finish"];
        let pn: [u8; 32] = from_b64url(&s(&f["pop_nonce"]))
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            hex::encode(opening_pop_message_finish(
                &s(&f["session_id"]),
                &pn,
                &s(&f["intent_sha256"]),
                &s(&f["action"])
            )),
            s(&f["message_hex"])
        );

        let d = &v["identity"];
        assert_eq!(
            opening_identity_digest(&OpeningIdentity {
                id_token: s(&d["id_token"]),
                idp_jwk: s(&d["idp_jwk"]),
                exchange: from_b64url(&s(&d["exchange_b64url"])).unwrap(),
            }),
            s(&d["identity_sha256"])
        );

        assert_eq!(
            hex::encode(appearance_sha256(IntentAction::Sign, None)),
            s(&v["appearance_caption_only"]["appearance_sha256"])
        );
        for g in v["grant_expiry"].as_array().unwrap() {
            let n = |k: &str| g[k].as_i64().unwrap();
            assert_eq!(
                opening_grant_expiry(n("finish_authorized_at"), n("window_start"), n("token_exp")),
                n("grant_expires_at")
            );
        }
    }

    /// Microsoft dates `iat` about 5 minutes early (Sovrasign prod, 2026-12-09): its token opens
    /// and may sign; the same token from any other issuer, or 361 s early, is still refused.
    #[test]
    fn a_microsoft_token_dated_five_minutes_early_passes() {
        let ms = "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0";
        let issuer = crate::oidc::testing::shared_es256();
        let jwk = serde_json::to_string(&issuer.jwk()).unwrap();
        let (challenge, exchanged) = (1_800_000_000_i64, 1_800_000_030_i64);
        let token = |iss: &str, iat: i64, auth_time: i64| {
            issuer.mint(serde_json::json!({
                "iss": iss, "sub": "s", "aud": "c", "nonce": "n",
                "iat": iat, "nbf": iat, "exp": iat + 3600, "auth_time": auth_time,
                "email": "a@example.com", "email_verified": true,
            }))
        };
        let check = |iss: &str, iat: i64, auth_time: i64| {
            let rules = TokenRules {
                issuer: iss,
                expected_client: "c",
                nonce: "n",
                challenge_issued_at: challenge,
                exchanged_at: exchanged,
                profile: TokenProfile::Provider,
                max_age: OPENING_MAX_AGE_SECS,
            };
            token_check(&token(iss, iat, auth_time), &jwk, &rules, None, None)
                .map(|_| ())
                .map_err(|f| f.message())
        };
        assert_eq!(check(ms, challenge - 300, exchanged - 5), Ok(()));
        assert!(check(ms, challenge - 361, exchanged - 5).is_err());
        assert!(check("https://issuer.test", challenge - 300, exchanged - 5).is_err());
        assert_eq!(
            check("https://issuer.test", challenge - 60, challenge),
            Ok(())
        );
        // A future auth_time is refused for every issuer.
        assert!(check(ms, challenge - 300, exchanged + OPENING_SKEW_SECS + 1).is_err());
    }
}

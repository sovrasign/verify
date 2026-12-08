//! Cryptographic services for the SignPDF engine.
//!
//! v1 uses NIST P-256 ECDSA (SHA-256) — a curve/algorithm pair supported by the PAdES
//! ecosystem and by Adobe Acrobat — implemented in pure Rust (no OpenSSL/C toolchain).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};

use crate::error::{Result, SignPdfError};

/// Algorithm identifier recorded in signature records.
pub const ALGORITHM: &str = "ECDSA_P256_SHA256";

/// SHA-256 over `data`, hex-encoded (hashed in chunks: [`crate::digest::sha256`]).
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(crate::digest::sha256(data))
}

/// The OS CSPRNG, as the infallible RNG that key generation takes. Like the rand_core 0.6
/// `OsRng` it replaces, it panics if the OS cannot provide randomness.
pub(crate) fn os_rng() -> rand_core::UnwrapErr<getrandom::SysRng> {
    rand_core::UnwrapErr(getrandom::SysRng)
}

/// A fresh P-256 signing key from the OS CSPRNG.
pub(crate) fn generate_signing_key() -> SigningKey {
    use p256::elliptic_curve::Generate;
    SigningKey::generate_from_rng(&mut os_rng())
}

/// Fill `buf` from the OS CSPRNG (panics if the OS cannot provide randomness).
pub(crate) fn fill_random(buf: &mut [u8]) {
    getrandom::fill(buf).expect("OS random number generator failed");
}

/// A random lowercase-hex identifier (128 bits).
pub fn random_id() -> String {
    let mut bytes = [0u8; 16];
    fill_random(&mut bytes);
    hex::encode(bytes)
}

/// Fingerprint of a base64-encoded SEC1 public key (hex SHA-256 of the raw key bytes).
pub fn fingerprint_of_public(public_b64: &str) -> Result<String> {
    Ok(sha256_hex(&b64_decode(public_b64)?))
}

pub(crate) fn b64_encode(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

pub(crate) fn b64_decode(s: &str) -> Result<Vec<u8>> {
    B64.decode(s)
        .map_err(|e| SignPdfError::Encoding(e.to_string()))
}

/// Standard-alphabet base64 encode (public helper for hosts and tests).
pub fn b64_encode_pub(bytes: &[u8]) -> String {
    b64_encode(bytes)
}

/// Standard-alphabet base64 decode (public helper for hosts and tests).
pub fn b64_decode_pub(s: &str) -> Result<Vec<u8>> {
    b64_decode(s)
}

/// A P-256 signing key pair plus the convenience accessors the engine needs.
///
/// Inside the engine a key pair may also be a **host key**: only the public half is here, and
/// the host signs each message itself (a browser's non-extractable WebCrypto key, envelope schema
/// 14's confirmed-at-opening binding). Host keys never leave the engine: they exist only for the
/// external signing steps ([`crate::workflow::ExternalSign`]) and the verifier's regeneration of
/// a revision, which hand them the signatures they replay.
pub struct KeyPair {
    inner: KeyInner,
}

enum KeyInner {
    Local(SigningKey),
    Host(HostKey),
}

/// The public half of a host-held key, and the signatures the host gave so far.
pub(crate) struct HostKey {
    public: VerifyingKey,
    state: std::sync::Mutex<HostState>,
}

/// What a host key knows during one signing run.
#[derive(Default)]
pub(crate) struct HostState {
    /// Signatures the host gave, each with the exact message it signed.
    pub(crate) answers: Vec<(Vec<u8>, Signature)>,
    /// Signatures to hand out in order, whatever the message (the verifier's regeneration of a
    /// revision from its recorded signatures). `None`: answer from `answers` by message.
    pub(crate) replay: Option<std::collections::VecDeque<Signature>>,
    /// Messages the engine asked for that have no answer yet, in the order asked.
    pub(crate) pending: Vec<Vec<u8>>,
    /// A placeholder signature was handed out in this run: what depends on it is not final.
    pub(crate) placeholder: bool,
}

/// A syntactically valid signature that verifies nothing (r = s = 1), handed out while the host
/// has not signed a message yet.
fn placeholder_signature() -> Signature {
    let one = p256::FieldBytes::from([
        0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 1,
    ]);
    Signature::from_scalars(one, one).expect("1 is a valid scalar")
}

impl KeyPair {
    /// Generate a fresh key pair using the OS CSPRNG.
    pub fn generate() -> Self {
        Self {
            inner: KeyInner::Local(generate_signing_key()),
        }
    }

    /// A host key for the uncompressed SEC1 public key `public_sec1` (checked:
    /// [`crate::opening::p256_sec1_check`]).
    pub(crate) fn host(public_sec1: &[u8], state: HostState) -> Result<Self> {
        crate::opening::p256_sec1_check(public_sec1)?;
        let public = VerifyingKey::from_sec1_bytes(public_sec1)
            .map_err(|e| SignPdfError::Crypto(e.to_string()))?;
        Ok(Self {
            inner: KeyInner::Host(HostKey {
                public,
                state: std::sync::Mutex::new(state),
            }),
        })
    }

    /// The host key's state after a run (`None` for a local key).
    pub(crate) fn host_state(self) -> Option<HostState> {
        match self.inner {
            KeyInner::Local(_) => None,
            KeyInner::Host(h) => Some(h.state.into_inner().unwrap_or_else(|e| e.into_inner())),
        }
    }

    /// Sign `msg` (SHA-256 inside). `dependent`: the message is built over signatures made
    /// earlier in the same run (the CMS signed attributes cover the record and audit signatures
    /// and the certificate): while a host key has handed out a placeholder, such a message is not
    /// final and is not asked for.
    pub(crate) fn sign_message(&self, msg: &[u8], dependent: bool) -> Signature {
        match &self.inner {
            KeyInner::Local(k) => k.sign(msg),
            KeyInner::Host(h) => {
                let mut st = h.state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(queue) = st.replay.as_mut() {
                    return match queue.pop_front() {
                        Some(sig) => sig,
                        None => {
                            st.placeholder = true;
                            placeholder_signature()
                        }
                    };
                }
                if let Some((_, sig)) = st.answers.iter().find(|(m, _)| m == msg) {
                    return *sig;
                }
                if !(dependent && st.placeholder) && !st.pending.iter().any(|m| m == msg) {
                    st.pending.push(msg.to_vec());
                }
                st.placeholder = true;
                placeholder_signature()
            }
        }
    }

    /// Reconstruct a key pair from a base64-encoded 32-byte private scalar.
    pub fn from_secret_b64(secret_b64: &str) -> Result<Self> {
        let bytes = b64_decode(secret_b64)?;
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| SignPdfError::Crypto("private key must be 32 bytes".into()))?;
        let field = p256::FieldBytes::from(arr);
        let signing =
            SigningKey::from_bytes(&field).map_err(|e| SignPdfError::Crypto(e.to_string()))?;
        Ok(Self {
            inner: KeyInner::Local(signing),
        })
    }

    /// Base64 of the 32-byte private scalar (store this in a secure keystore). Empty for a host
    /// key, whose private half the engine never sees.
    pub fn secret_b64(&self) -> String {
        match &self.inner {
            KeyInner::Local(k) => {
                let scalar: [u8; 32] = k.to_bytes().into();
                b64_encode(&scalar)
            }
            KeyInner::Host(_) => String::new(),
        }
    }

    /// Base64 of the uncompressed SEC1 public key.
    pub fn public_b64(&self) -> String {
        b64_encode(&self.public_sec1())
    }

    /// Raw uncompressed SEC1 public key bytes (`0x04 ‖ x ‖ y`), the form hashed by the
    /// OIDC key/document binding [`crate::oidc::compute_nonce`].
    pub fn public_sec1(&self) -> Vec<u8> {
        self.verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec()
    }

    /// The public key.
    pub(crate) fn verifying_key(&self) -> VerifyingKey {
        match &self.inner {
            KeyInner::Local(k) => *k.verifying_key(),
            KeyInner::Host(h) => h.public,
        }
    }

    /// Hex SHA-256 fingerprint of the public key (links a PAdES signature to its envelope
    /// record; its first 8 hex digits are the human-comparable verification code).
    pub fn fingerprint(&self) -> String {
        sha256_hex(&self.public_sec1())
    }

    /// Sign `payload`, returning a base64 DER ECDSA signature.
    pub fn sign(&self, payload: &[u8]) -> String {
        let sig: Signature = self.sign_message(payload, false);
        b64_encode(sig.to_der().as_bytes())
    }
}

/// A [`KeyPair`] as the PAdES CMS and X.509 builders take a signer: `dependent` says whether
/// what it signs covers earlier signatures of the run ([`KeyPair::sign_message`]).
pub(crate) struct BuilderSigner<'a> {
    pub(crate) key: &'a KeyPair,
    pub(crate) dependent: bool,
}

impl signature::Keypair for BuilderSigner<'_> {
    type VerifyingKey = VerifyingKey;
    fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }
}

impl spki::SignatureAlgorithmIdentifier for BuilderSigner<'_> {
    type Params = der::AnyRef<'static>;
    const SIGNATURE_ALGORITHM_IDENTIFIER: spki::AlgorithmIdentifier<Self::Params> =
        <SigningKey as spki::SignatureAlgorithmIdentifier>::SIGNATURE_ALGORITHM_IDENTIFIER;
}

impl signature::Signer<p256::ecdsa::DerSignature> for BuilderSigner<'_> {
    fn try_sign(
        &self,
        msg: &[u8],
    ) -> std::result::Result<p256::ecdsa::DerSignature, signature::Error> {
        Ok(self.key.sign_message(msg, self.dependent).to_der())
    }
}

/// An ECDSA P-256 signature in the fixed `r ‖ s` form (64 bytes, as WebCrypto returns it) as the
/// engine uses it: normalized to low S, after checking it verifies `msg` under `public`.
pub(crate) fn p1363_checked(public: &VerifyingKey, msg: &[u8], sig: &[u8]) -> Result<Signature> {
    let sig = Signature::from_slice(sig)
        .map_err(|_| SignPdfError::Crypto("a signature must be 64 bytes (r ‖ s)".into()))?;
    let sig = sig.normalize_s();
    public
        .verify(msg, &sig)
        .map_err(|_| SignPdfError::Crypto("the host's signature does not verify".into()))?;
    Ok(sig)
}

/// Verify a base64 DER ECDSA signature over `payload` against a base64 SEC1 public key.
pub fn verify(public_b64: &str, payload: &[u8], signature_b64: &str) -> Result<()> {
    let pub_bytes = b64_decode(public_b64)?;
    let vk = VerifyingKey::from_sec1_bytes(&pub_bytes)
        .map_err(|e| SignPdfError::Crypto(e.to_string()))?;
    let der = b64_decode(signature_b64)?;
    let sig = Signature::from_der(&der).map_err(|e| SignPdfError::Crypto(e.to_string()))?;
    vk.verify(payload, &sig)
        .map_err(|_| SignPdfError::Verification("signature does not verify".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_roundtrip() {
        let kp = KeyPair::generate();
        let msg = b"hello signpdf";
        let sig = kp.sign(msg);
        assert!(verify(&kp.public_b64(), msg, &sig).is_ok());
    }

    #[test]
    fn tampered_message_fails() {
        let kp = KeyPair::generate();
        let sig = kp.sign(b"original");
        assert!(verify(&kp.public_b64(), b"tampered", &sig).is_err());
    }

    #[test]
    fn secret_roundtrip_preserves_identity() {
        let kp = KeyPair::generate();
        let restored = KeyPair::from_secret_b64(&kp.secret_b64()).unwrap();
        assert_eq!(kp.public_b64(), restored.public_b64());
        assert_eq!(kp.fingerprint(), restored.fingerprint());
    }

    #[test]
    fn fingerprint_matches_public_key() {
        let kp = KeyPair::generate();
        assert_eq!(
            kp.fingerprint(),
            fingerprint_of_public(&kp.public_b64()).unwrap()
        );
    }
}

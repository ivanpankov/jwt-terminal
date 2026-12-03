//! Public keys for verifying asymmetric signatures (RS*, PS*, ES256/384,
//! EdDSA), parsed from PEM, bare base64 DER, a JWK or a JWK Set.

use base64::Engine;
use rsa::{
    BoxedUint, PublicKey as RsaPublicKey, pkcs1::DecodeRsaPublicKey, pkcs8::DecodePublicKey,
    signature::Verifier,
};
use serde_json::Value;
use sha2::{Sha256, Sha384, Sha512};

use crate::jwt::{Alg, ENGINE};

pub enum PublicKey {
    Rsa(RsaPublicKey),
    P256(p256::ecdsa::VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
    Ed25519(ed25519_dalek::VerifyingKey),
}

/// A key and its JWK `kid`, if it came from one.
pub struct Key {
    pub kid: Option<String>,
    pub key: PublicKey,
}

impl PublicKey {
    pub fn kind(&self) -> &'static str {
        match self {
            PublicKey::Rsa(_) => "RSA",
            PublicKey::P256(_) => "EC P-256",
            PublicKey::P384(_) => "EC P-384",
            PublicKey::Ed25519(_) => "Ed25519",
        }
    }

    /// Checks `sig` over `input`. `None` when this key cannot be used
    /// with `alg` (e.g. an EC key for RS256).
    pub fn verify(&self, alg: &Alg, input: &[u8], sig: &[u8]) -> Option<bool> {
        macro_rules! rsa {
            ($scheme:ident, $digest:ty, $key:expr) => {{
                let key = rsa::$scheme::VerifyingKey::<$digest>::new($key.clone());
                rsa::$scheme::Signature::try_from(sig).is_ok_and(|s| key.verify(input, &s).is_ok())
            }};
        }
        Some(match (alg, self) {
            (Alg::Rs256, PublicKey::Rsa(k)) => rsa!(pkcs1v15, Sha256, k),
            (Alg::Rs384, PublicKey::Rsa(k)) => rsa!(pkcs1v15, Sha384, k),
            (Alg::Rs512, PublicKey::Rsa(k)) => rsa!(pkcs1v15, Sha512, k),
            (Alg::Ps256, PublicKey::Rsa(k)) => rsa!(pss, Sha256, k),
            (Alg::Ps384, PublicKey::Rsa(k)) => rsa!(pss, Sha384, k),
            (Alg::Ps512, PublicKey::Rsa(k)) => rsa!(pss, Sha512, k),
            (Alg::Es256, PublicKey::P256(k)) => {
                p256::ecdsa::Signature::from_slice(sig).is_ok_and(|s| k.verify(input, &s).is_ok())
            }
            (Alg::Es384, PublicKey::P384(k)) => {
                p384::ecdsa::Signature::from_slice(sig).is_ok_and(|s| k.verify(input, &s).is_ok())
            }
            (Alg::EdDsa, PublicKey::Ed25519(k)) => {
                ed25519_dalek::Signature::from_slice(sig).is_ok_and(|s| k.verify(input, &s).is_ok())
            }
            _ => return None,
        })
    }
}

/// Parses every public key in `text`: a PEM block (SPKI, PKCS#1 or X.509
/// certificate, line breaks optional), bare base64 DER, a JWK or a JWKS.
pub fn parse(text: &str) -> Result<Vec<Key>, String> {
    let text = text.trim();
    if text.starts_with('{') {
        return parse_jwk_text(text);
    }
    let key = if let Some(rest) = text.strip_prefix("-----BEGIN ") {
        let (label, rest) = rest.split_once("-----").ok_or("malformed PEM header")?;
        let body = rest.split("-----END").next().unwrap_or_default();
        let der = base64_lenient(body).map_err(|e| format!("PEM body is not base64: {e}"))?;
        match label {
            "PUBLIC KEY" => from_spki(&der)?,
            "RSA PUBLIC KEY" => PublicKey::Rsa(
                RsaPublicKey::from_pkcs1_der(&der).map_err(|e| format!("bad RSA key: {e}"))?,
            ),
            "CERTIFICATE" => from_spki(spki_of_certificate(&der).ok_or("malformed certificate")?)?,
            l if l.contains("PRIVATE KEY") => {
                return Err("this is a private key; paste the public key".to_string());
            }
            l => return Err(format!("unsupported PEM block \"{l}\"")),
        }
    } else {
        let der = base64_lenient(text)
            .map_err(|_| "expected a PEM public key, a certificate or a JWK".to_string())?;
        from_spki(&der).or_else(|_| {
            spki_of_certificate(&der)
                .ok_or("not a public key or certificate".to_string())
                .and_then(from_spki)
        })?
    };
    Ok(vec![Key { kid: None, key }])
}

/// Decodes base64 or base64url, ignoring whitespace and padding.
pub fn base64_lenient(text: &str) -> Result<Vec<u8>, base64::DecodeError> {
    let cleaned: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=')
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            c => c,
        })
        .collect();
    ENGINE.decode(cleaned)
}

fn from_spki(der: &[u8]) -> Result<PublicKey, String> {
    if let Ok(k) = RsaPublicKey::from_public_key_der(der) {
        return Ok(PublicKey::Rsa(k));
    }
    if let Ok(k) = p256::ecdsa::VerifyingKey::from_public_key_der(der) {
        return Ok(PublicKey::P256(k));
    }
    if let Ok(k) = p384::ecdsa::VerifyingKey::from_public_key_der(der) {
        return Ok(PublicKey::P384(k));
    }
    if let Ok(k) = ed25519_dalek::VerifyingKey::from_public_key_der(der) {
        return Ok(PublicKey::Ed25519(k));
    }
    Err("unsupported public key type (RSA, P-256, P-384 and Ed25519 are supported)".to_string())
}

/// One DER element split off the front of a byte string.
struct Der<'a> {
    tag: u8,
    /// The whole element, header included.
    whole: &'a [u8],
    contents: &'a [u8],
    rest: &'a [u8],
}

fn der_element(input: &[u8]) -> Option<Der<'_>> {
    let (&tag, rest) = input.split_first()?;
    let (&first, mut rest) = rest.split_first()?;
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let (bytes, after) = rest.split_at(n);
        rest = after;
        bytes.iter().fold(0, |acc, b| (acc << 8) | usize::from(*b))
    };
    let header = input.len() - rest.len();
    if rest.len() < len {
        return None;
    }
    let (contents, rest) = rest.split_at(len);
    Some(Der {
        tag,
        whole: &input[..header + len],
        contents,
        rest,
    })
}

/// Finds the SubjectPublicKeyInfo inside an X.509 certificate.
fn spki_of_certificate(der: &[u8]) -> Option<&[u8]> {
    const SEQUENCE: u8 = 0x30;
    let sequence = |input| der_element(input).filter(|e| e.tag == SEQUENCE);
    let cert = sequence(der)?;
    let tbs = sequence(cert.contents)?;
    let mut rest = tbs.contents;
    // Optional [0] version, then serial, signature, issuer, validity,
    // subject and the key info.
    if rest.first() == Some(&0xa0) {
        rest = der_element(rest)?.rest;
    }
    for _ in 0..5 {
        rest = der_element(rest)?.rest;
    }
    Some(sequence(rest)?.whole)
}

fn parse_jwk_text(text: &str) -> Result<Vec<Key>, String> {
    let json: Value =
        serde_json::from_str(text).map_err(|e| format!("key is not valid JSON: {e}"))?;
    let Some(list) = json.get("keys").and_then(Value::as_array) else {
        return Ok(vec![parse_jwk(&json)?]);
    };
    let mut errors = Vec::new();
    let keys: Vec<Key> = list
        .iter()
        .filter_map(|jwk| parse_jwk(jwk).map_err(|e| errors.push(e)).ok())
        .collect();
    if keys.is_empty() {
        return Err(errors
            .pop()
            .unwrap_or_else(|| "the JWK Set has no keys".to_string()));
    }
    Ok(keys)
}

fn parse_jwk(jwk: &Value) -> Result<Key, String> {
    let field = |name: &str| -> Result<Vec<u8>, String> {
        let value = jwk
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("JWK has no \"{name}\""))?;
        base64_lenient(value).map_err(|e| format!("JWK \"{name}\" is not base64url: {e}"))
    };
    let kty = jwk.get("kty").and_then(Value::as_str).unwrap_or_default();
    let crv = jwk.get("crv").and_then(Value::as_str).unwrap_or_default();
    let key = match (kty, crv) {
        ("RSA", _) => {
            let n = BoxedUint::from_be_slice_vartime(&field("n")?);
            let e = BoxedUint::from_be_slice_vartime(&field("e")?);
            PublicKey::Rsa(RsaPublicKey::new(n, e).map_err(|e| format!("bad RSA JWK: {e}"))?)
        }
        ("EC", "P-256" | "P-384") => {
            let point = [&[0x04][..], &field("x")?, &field("y")?].concat();
            let bad = |e| format!("bad {crv} JWK: {e}");
            if crv == "P-256" {
                PublicKey::P256(p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).map_err(bad)?)
            } else {
                PublicKey::P384(p384::ecdsa::VerifyingKey::from_sec1_bytes(&point).map_err(bad)?)
            }
        }
        ("OKP", "Ed25519") => {
            let x: [u8; 32] = field("x")?
                .try_into()
                .map_err(|_| "Ed25519 JWK \"x\" must be 32 bytes")?;
            PublicKey::Ed25519(
                ed25519_dalek::VerifyingKey::from_bytes(&x)
                    .map_err(|e| format!("bad Ed25519 JWK: {e}"))?,
            )
        }
        _ => return Err(format!("unsupported JWK kty \"{kty}\" crv \"{crv}\"")),
    };
    Ok(Key {
        kid: jwk.get("kid").and_then(Value::as_str).map(str::to_string),
        key,
    })
}

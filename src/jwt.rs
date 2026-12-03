use base64::{
    Engine,
    alphabet::URL_SAFE,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::{Sha256, Sha384, Sha512};

use crate::keys;

pub const ENGINE: GeneralPurpose = GeneralPurpose::new(
    &URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Alg {
    Hs256,
    Hs384,
    Hs512,
    Rs256,
    Rs384,
    Rs512,
    Ps256,
    Ps384,
    Ps512,
    Es256,
    Es384,
    EdDsa,
    None,
    Unsupported(String),
}

impl Alg {
    pub fn from_header(header: &Value) -> Result<Alg, String> {
        Ok(match header.get("alg").and_then(Value::as_str) {
            Some("HS256") => Alg::Hs256,
            Some("HS384") => Alg::Hs384,
            Some("HS512") => Alg::Hs512,
            Some("RS256") => Alg::Rs256,
            Some("RS384") => Alg::Rs384,
            Some("RS512") => Alg::Rs512,
            Some("PS256") => Alg::Ps256,
            Some("PS384") => Alg::Ps384,
            Some("PS512") => Alg::Ps512,
            Some("ES256") => Alg::Es256,
            Some("ES384") => Alg::Es384,
            Some("EdDSA" | "Ed25519") => Alg::EdDsa,
            Some(a) if a.eq_ignore_ascii_case("none") => Alg::None,
            Some(other) => Alg::Unsupported(other.to_string()),
            None => return Err("header has no string \"alg\" field".to_string()),
        })
    }

    /// True for the HMAC algorithms, which use a shared secret; the others
    /// are verified with a public key.
    pub fn is_hmac(&self) -> bool {
        matches!(self, Alg::Hs256 | Alg::Hs384 | Alg::Hs512)
    }

    /// Text of the signature formula shown in the "Verify Signature" section.
    pub fn formula(&self) -> String {
        let (name, key) = match self {
            Alg::Hs256 => ("HMACSHA256", "secret"),
            Alg::Hs384 => ("HMACSHA384", "secret"),
            Alg::Hs512 => ("HMACSHA512", "secret"),
            Alg::Rs256 => ("RSASHA256", "publicKey"),
            Alg::Rs384 => ("RSASHA384", "publicKey"),
            Alg::Rs512 => ("RSASHA512", "publicKey"),
            Alg::Ps256 => ("RSAPSSSHA256", "publicKey"),
            Alg::Ps384 => ("RSAPSSSHA384", "publicKey"),
            Alg::Ps512 => ("RSAPSSSHA512", "publicKey"),
            Alg::Es256 => ("ECDSASHA256", "publicKey"),
            Alg::Es384 => ("ECDSASHA384", "publicKey"),
            Alg::EdDsa => ("Ed25519", "publicKey"),
            Alg::None => return "alg \"none\": the signature is empty".to_string(),
            Alg::Unsupported(a) => {
                return format!(
                    "Algorithm {a} is not supported (HS*, RS*, PS*, ES256, ES384, EdDSA are)"
                );
            }
        };
        format!("{name}(base64UrlEncode(header) + \".\" + base64UrlEncode(payload), {key})")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verification {
    Verified,
    Invalid,
    NoSecret,
    NoneAlg,
    MissingAlg,
    Unsupported(String),
    /// The secret or public key could not be used, and why.
    BadKey(String),
}

#[derive(Debug, Clone)]
pub struct Decoded {
    pub header: Value,
    pub payload: Value,
    signing_input: String,
    signature: Vec<u8>,
}

fn decode_json(part: &str, what: &str) -> Result<Value, String> {
    let bytes = ENGINE
        .decode(part)
        .map_err(|e| format!("{what} is not valid base64url: {e}"))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("{what} is not valid JSON: {e}"))
}

pub fn decode(token: &str) -> Result<Decoded, String> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(format!(
            "a JWT has 3 dot-separated parts, found {}",
            parts.len()
        ));
    }
    let header = decode_json(parts[0], "header")?;
    let payload = decode_json(parts[1], "payload")?;
    let signature = ENGINE
        .decode(parts[2])
        .map_err(|e| format!("signature is not valid base64url: {e}"))?;
    Ok(Decoded {
        header,
        payload,
        signing_input: format!("{}.{}", parts[0], parts[1]),
        signature,
    })
}

/// The HMAC key bytes: the secret as typed, or base64-decoded.
fn hmac_key(secret: &str, base64: bool) -> Result<Vec<u8>, String> {
    if base64 {
        keys::base64_lenient(secret).map_err(|e| format!("secret is not valid base64: {e}"))
    } else {
        Ok(secret.as_bytes().to_vec())
    }
}

fn hmac_sign<M: Mac + KeyInit>(input: &[u8], key: &[u8]) -> Vec<u8> {
    let mut mac = <M as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(input);
    mac.finalize().into_bytes().to_vec()
}

/// Signs with an HMAC algorithm or `none`; `None` for the others.
fn sign(alg: &Alg, input: &str, key: &[u8]) -> Option<Vec<u8>> {
    let input = input.as_bytes();
    match alg {
        Alg::Hs256 => Some(hmac_sign::<Hmac<Sha256>>(input, key)),
        Alg::Hs384 => Some(hmac_sign::<Hmac<Sha384>>(input, key)),
        Alg::Hs512 => Some(hmac_sign::<Hmac<Sha512>>(input, key)),
        Alg::None => Some(Vec::new()),
        _ => None,
    }
}

/// Checks the signature. For HMAC algorithms `secret` is the shared secret
/// (base64-decoded first when `secret_base64` is set); for the others it is
/// a public key as PEM, certificate, JWK or JWK Set.
pub fn verify(decoded: &Decoded, secret: &str, secret_base64: bool) -> Verification {
    let alg = match Alg::from_header(&decoded.header) {
        Ok(alg) => alg,
        Err(_) => return Verification::MissingAlg,
    };
    match &alg {
        Alg::None => return Verification::NoneAlg,
        Alg::Unsupported(a) => return Verification::Unsupported(a.clone()),
        _ => {}
    }
    if alg.is_hmac() {
        if secret.is_empty() {
            return Verification::NoSecret;
        }
        let key = match hmac_key(secret, secret_base64) {
            Ok(key) => key,
            Err(e) => return Verification::BadKey(e),
        };
        return match sign(&alg, &decoded.signing_input, &key) {
            Some(expected) if constant_time_eq(&expected, &decoded.signature) => {
                Verification::Verified
            }
            _ => Verification::Invalid,
        };
    }
    if secret.trim().is_empty() {
        return Verification::NoSecret;
    }
    verify_asymmetric(decoded, &alg, secret)
}

fn verify_asymmetric(decoded: &Decoded, alg: &Alg, key_text: &str) -> Verification {
    let mut keys = match keys::parse(key_text) {
        Ok(keys) => keys,
        Err(e) => return Verification::BadKey(e),
    };
    // In a JWK Set, prefer the key the token names.
    let kid = decoded.header.get("kid").and_then(Value::as_str);
    if keys
        .iter()
        .any(|k| k.kid.is_some() && k.kid.as_deref() == kid)
    {
        keys.retain(|k| k.kid.as_deref() == kid);
    }
    let input = decoded.signing_input.as_bytes();
    let results: Vec<bool> = keys
        .iter()
        .filter_map(|k| k.key.verify(alg, input, &decoded.signature))
        .collect();
    if results.is_empty() {
        let kinds: Vec<&str> = keys.iter().map(|k| k.key.kind()).collect();
        let alg_name = decoded.header["alg"].as_str().unwrap_or_default();
        return Verification::BadKey(format!(
            "{alg_name} cannot be verified with a {} key",
            kinds.join("/")
        ));
    }
    if results.contains(&true) {
        Verification::Verified
    } else {
        Verification::Invalid
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Builds a signed token from header and payload. Fails when the algorithm
/// is not HMAC or `none` (re-signing would need a private key), or when the
/// secret is empty or not valid base64.
pub fn encode(
    header: &Value,
    payload: &Value,
    secret: &str,
    secret_base64: bool,
) -> Result<String, String> {
    let alg = Alg::from_header(header)?;
    let key = match &alg {
        Alg::Unsupported(a) => return Err(format!("cannot sign with {a}")),
        Alg::None => Vec::new(),
        a if !a.is_hmac() => {
            let name = header["alg"].as_str().unwrap_or_default();
            return Err(format!(
                "cannot re-sign {name} without its private key (only HS256/384/512 can be re-signed)"
            ));
        }
        _ if secret.is_empty() => return Err("enter a secret to generate the token".to_string()),
        _ => hmac_key(secret, secret_base64)?,
    };
    let h = ENGINE.encode(serde_json::to_vec(header).map_err(|e| e.to_string())?);
    let p = ENGINE.encode(serde_json::to_vec(payload).map_err(|e| e.to_string())?);
    let input = format!("{h}.{p}");
    let signature = sign(&alg, &input, &key).expect("HMAC or none");
    Ok(format!("{input}.{}", ENGINE.encode(signature)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const TOKEN: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

    #[test]
    fn decodes_and_verifies_reference_token() {
        let d = decode(TOKEN).unwrap();
        assert_eq!(d.header, json!({"alg": "HS256", "typ": "JWT"}));
        assert_eq!(d.payload["name"], "John Doe");
        assert_eq!(
            verify(&d, "your-256-bit-secret", false),
            Verification::Verified
        );
        assert_eq!(verify(&d, "wrong", false), Verification::Invalid);
        assert_eq!(verify(&d, "", false), Verification::NoSecret);
    }

    #[test]
    fn encode_reproduces_reference_token() {
        let d = decode(TOKEN).unwrap();
        let t = encode(&d.header, &d.payload, "your-256-bit-secret", false).unwrap();
        assert_eq!(t, TOKEN);
    }

    #[test]
    fn encode_requires_secret_and_supported_alg() {
        let p = json!({"a": 1});
        assert!(encode(&json!({"alg": "HS256"}), &p, "", false).is_err());
        assert!(encode(&json!({"alg": "RS256"}), &p, "x", false).is_err());
        assert!(
            encode(&json!({"alg": "none"}), &p, "", false)
                .unwrap()
                .ends_with('.')
        );
        assert!(encode(&json!({}), &p, "x", false).is_err());
    }

    #[test]
    fn rejects_malformed_tokens() {
        assert!(decode("abc").is_err());
        assert!(decode("a.b.c").is_err());
    }

    #[test]
    fn header_without_alg_is_reported() {
        // "e30" is base64url("{}").
        let d = decode("e30.e30.").unwrap();
        assert_eq!(verify(&d, "s", false), Verification::MissingAlg);
    }

    #[test]
    fn other_hmac_sizes_round_trip() {
        for alg in ["HS384", "HS512"] {
            let t = encode(&json!({"alg": alg}), &json!({"x": true}), "s", false).unwrap();
            assert_eq!(
                verify(&decode(&t).unwrap(), "s", false),
                Verification::Verified
            );
        }
    }

    fn fixture(name: &str) -> String {
        std::fs::read_to_string(format!("{}/testdata/{name}", env!("CARGO_MANIFEST_DIR")))
            .unwrap()
            .trim()
            .to_string()
    }

    fn check(token: &str, key: &str) -> Verification {
        verify(&decode(&fixture(token)).unwrap(), key, false)
    }

    #[test]
    fn verifies_asymmetric_tokens_with_pem_keys() {
        for (token, key) in [
            ("rs256.jwt", "rsa_public.pem"),
            ("ps256.jwt", "rsa_public.pem"),
            ("rs256.jwt", "rsa_public_pkcs1.pem"),
            ("rs256.jwt", "rsa_cert.pem"),
            ("es256.jwt", "ec256_public.pem"),
            ("es384.jwt", "ec384_public.pem"),
            ("eddsa.jwt", "ed25519_public.pem"),
        ] {
            assert_eq!(
                check(token, &fixture(key)),
                Verification::Verified,
                "{token} {key}"
            );
        }
    }

    #[test]
    fn pem_pasted_without_line_breaks_still_parses() {
        let flat = fixture("ec256_public.pem").replace('\n', "");
        assert_eq!(check("es256.jwt", &flat), Verification::Verified);
        let body: String = fixture("rsa_public.pem")
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        assert_eq!(check("rs256.jwt", &body), Verification::Verified);
    }

    #[test]
    fn jwks_picks_key_by_kid() {
        let jwks = fixture("jwks.json");
        for token in ["rs256.jwt", "ps256.jwt", "es256.jwt", "eddsa.jwt"] {
            assert_eq!(check(token, &jwks), Verification::Verified, "{token}");
        }
        let v: Value = serde_json::from_str(&jwks).unwrap();
        let single = v["keys"][0].to_string();
        assert_eq!(check("rs256.jwt", &single), Verification::Verified);
    }

    #[test]
    fn tampered_or_mismatched_asymmetric_tokens_fail() {
        let token = fixture("rs256.jwt");
        let (head, sig) = token.rsplit_once('.').unwrap();
        let other = fixture("ps256.jwt");
        let tampered = format!("{head}.{}", other.rsplit_once('.').unwrap().1);
        assert_ne!(sig, other.rsplit_once('.').unwrap().1);
        let pem = fixture("rsa_public.pem");
        assert_eq!(
            verify(&decode(&tampered).unwrap(), &pem, false),
            Verification::Invalid
        );
        assert!(matches!(
            check("rs256.jwt", &fixture("ec256_public.pem")),
            Verification::BadKey(_)
        ));
        assert!(matches!(
            check("rs256.jwt", "not a key"),
            Verification::BadKey(_)
        ));
        assert!(matches!(
            check("rs256.jwt", "-----BEGIN PRIVATE KEY-----abc-----END PRIVATE KEY-----"),
            Verification::BadKey(e) if e.contains("private")
        ));
        assert_eq!(check("rs256.jwt", "  "), Verification::NoSecret);
    }

    #[test]
    fn asymmetric_tokens_cannot_be_re_signed() {
        let err = encode(&json!({"alg": "RS256"}), &json!({}), "x", false).unwrap_err();
        assert!(err.contains("private key"));
    }

    #[test]
    fn base64_secret() {
        // "c2VjcmV0" is base64("secret").
        let t = encode(&json!({"alg": "HS256"}), &json!({"a": 1}), "c2VjcmV0", true).unwrap();
        let d = decode(&t).unwrap();
        assert_eq!(verify(&d, "secret", false), Verification::Verified);
        assert_eq!(verify(&d, "c2VjcmV0", true), Verification::Verified);
        assert_eq!(verify(&d, "c2VjcmV0", false), Verification::Invalid);
        assert!(matches!(
            verify(&d, "not base64!", true),
            Verification::BadKey(_)
        ));
        assert!(encode(&json!({"alg": "HS256"}), &json!({}), "!!", true).is_err());
    }
}

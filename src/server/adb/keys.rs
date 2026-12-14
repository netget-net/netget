//! ADB's RSA authentication: Android's public key format (what `adbkey.pub` holds and the
//! host sends in `AUTH RSAPUBLICKEY`), and the signature over a 20-byte token, which adb
//! computes as a PKCS#1 v1.5 signature of the token as if it were a SHA-1 digest.
use anyhow::{ensure, Context, Result};
use base64::Engine;
use md5::{Digest, Md5};
use rsa::traits::PublicKeyParts;
use rsa::{BigUint, Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};

/// ADB keys are RSA-2048: 64 words of 32 bits.
pub const KEY_WORDS: usize = 64;
/// The encoded key: length, n0inv, modulus, rr, exponent.
pub const ENCODED_KEY_LEN: usize = 4 + 4 + KEY_WORDS * 4 + KEY_WORDS * 4 + 4;
/// The longest `AUTH RSAPUBLICKEY` text accepted: the base64 key, a space, `user@host`.
pub const MAX_KEY_TEXT: usize = 2048;

/// DigestInfo for SHA-1, the prefix of the block adb signs.
const SHA1_PREFIX: [u8; 15] = [
    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
];

fn padding() -> Pkcs1v15Sign {
    Pkcs1v15Sign {
        hash_len: Some(crate::server::adb::wire::TOKEN_SIZE),
        prefix: SHA1_PREFIX.to_vec().into_boxed_slice(),
    }
}

/// A host's public key as adb writes it.
#[derive(Debug, Clone)]
pub struct PublicKey {
    pub key: RsaPublicKey,
    /// MD5 of the encoded key, colon-separated: what a device shows when it asks to trust it.
    pub fingerprint: String,
    /// The `user@host` after the key, when there is one.
    pub comment: String,
}

impl PublicKey {
    /// Parse `<base64 key>[ <comment>]`, with or without the trailing NUL the wire adds.
    pub fn parse(text: &[u8]) -> Result<Self> {
        ensure!(text.len() <= MAX_KEY_TEXT, "public key text is too long");
        let text = String::from_utf8_lossy(text);
        let text = text.trim_end_matches('\0').trim();
        let (encoded, comment) = match text.split_once(char::is_whitespace) {
            Some((encoded, comment)) => (encoded, comment.trim()),
            None => (text, ""),
        };
        let raw = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .ok()
            .context("public key is not base64")?;
        ensure!(
            raw.len() == ENCODED_KEY_LEN,
            "public key is {} bytes, not {ENCODED_KEY_LEN}",
            raw.len()
        );
        let word = |at: usize| u32::from_le_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]);
        ensure!(word(0) as usize == KEY_WORDS, "public key is not RSA-2048");
        let modulus = BigUint::from_bytes_le(&raw[8..8 + KEY_WORDS * 4]);
        let exponent = BigUint::from(word(ENCODED_KEY_LEN - 4));
        let key = RsaPublicKey::new(modulus, exponent).context("public key is not usable")?;
        let fingerprint = Md5::digest(&raw)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":");
        Ok(Self {
            key,
            fingerprint,
            comment: crate::utils::sanitize::token(comment, 128),
        })
    }

    /// Whether `signature` is this key's signature over `token`.
    pub fn verifies(&self, token: &[u8], signature: &[u8]) -> bool {
        self.key.verify(padding(), token, signature).is_ok()
    }
}

/// Sign a device's token with the host's private key.
pub fn sign(key: &RsaPrivateKey, token: &[u8]) -> Result<Vec<u8>> {
    key.sign(padding(), token)
        .context("could not sign the device's token")
}

/// The Android encoding of a private key's public half, base64, with a comment and the NUL
/// the wire carries.
pub fn encode_public(key: &RsaPrivateKey, comment: &str) -> Result<Vec<u8>> {
    let n = key.n();
    ensure!(n.bits() == KEY_WORDS * 32, "an ADB key is RSA-2048");
    let modulus = n.to_bytes_le();
    // n0inv = -1 / n[0] mod 2^32, by Newton's iteration on the low word.
    let n0 = u32::from_le_bytes([modulus[0], modulus[1], modulus[2], modulus[3]]);
    let mut inverse: u32 = 1;
    for _ in 0..5 {
        inverse = inverse.wrapping_mul(2u32.wrapping_sub(n0.wrapping_mul(inverse)));
    }
    let n0inv = inverse.wrapping_neg();
    // rr = (2^2048)^2 mod n.
    let rr = (BigUint::from(1u8) << (KEY_WORDS * 32 * 2)) % n;
    let mut rr = rr.to_bytes_le();
    rr.resize(KEY_WORDS * 4, 0);
    let exponent = key.e().to_bytes_le();
    ensure!(exponent.len() <= 4, "public exponent does not fit 32 bits");
    let mut exponent_word = [0u8; 4];
    exponent_word[..exponent.len()].copy_from_slice(&exponent);

    let mut raw = Vec::with_capacity(ENCODED_KEY_LEN);
    raw.extend_from_slice(&(KEY_WORDS as u32).to_le_bytes());
    raw.extend_from_slice(&n0inv.to_le_bytes());
    raw.extend_from_slice(&modulus);
    raw.extend_from_slice(&rr);
    raw.extend_from_slice(&exponent_word);
    let mut text = base64::engine::general_purpose::STANDARD
        .encode(raw)
        .into_bytes();
    text.push(b' ');
    text.extend_from_slice(comment.as_bytes());
    text.push(0);
    Ok(text)
}

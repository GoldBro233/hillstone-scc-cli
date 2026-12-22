use aes::Aes256;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use thiserror::Error;

/// Header prepended by `HSCEncrypt(0, ...)`: `kHSCCryID` ("HSCA") + key index ("0") + NUL terminator.
const HSC_HEADER: &[u8] = b"HSCA0\0";
/// `kAes256Key[0]` embedded in HillstoneSecureConnectService 5.7.1.
const HSC_AES256_KEY: &[u8; 32] = b"2022@hsclnt@2022abc@123@??#2@HIL";
/// `kAes256IV[0]` embedded in HillstoneSecureConnectService 5.7.1.
const HSC_AES256_IV: &[u8; 16] = b"FR22089R10202212";

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("base64 decode failed: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("invalid HSCA header (expected prefix 'HSCA0\\0')")]
    InvalidHeader,
    #[error("invalid ciphertext length or padding")]
    InvalidCiphertext,
    #[error("decrypted payload is not valid UTF-8: {0}")]
    InvalidUtf8(#[from] std::string::FromUtf8Error),
}

/// Encodes a sensitive IPC field (`encryptedPassword`, `encryptedPinCode`) matching
/// `hillstonesecureconnect::components::utils::EncodeSensitiveValue`.
pub fn encode_sensitive_value(plaintext: &str) -> Result<String, CryptoError> {
    if plaintext.is_empty() {
        return Ok(String::new());
    }

    let ciphertext = Aes256CbcEnc::new(HSC_AES256_KEY.into(), HSC_AES256_IV.into())
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext.as_bytes());

    let mut out = Vec::with_capacity(HSC_HEADER.len() + ciphertext.len());
    out.extend_from_slice(HSC_HEADER);
    out.extend_from_slice(&ciphertext);

    Ok(BASE64_STANDARD.encode(out))
}

/// Decodes a sensitive IPC field (`encryptedPassword`, `encryptedPinCode`) matching
/// `hillstonesecureconnect::components::utils::DecodeSensitiveValue`.
pub fn decode_sensitive_value(encoded: &str) -> Result<String, CryptoError> {
    if encoded.is_empty() {
        return Ok(String::new());
    }

    let raw = BASE64_STANDARD.decode(encoded)?;
    let ciphertext = raw
        .strip_prefix(HSC_HEADER)
        .ok_or(CryptoError::InvalidHeader)?;

    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(CryptoError::InvalidCiphertext);
    }

    let plaintext = Aes256CbcDec::new(HSC_AES256_KEY.into(), HSC_AES256_IV.into())
        .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
        .map_err(|_| CryptoError::InvalidCiphertext)?;

    Ok(String::from_utf8(plaintext)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_value_round_trips_empty() {
        assert_eq!(encode_sensitive_value("").unwrap(), "");
        assert_eq!(decode_sensitive_value("").unwrap(), "");
    }

    #[test]
    fn short_password_round_trips_with_hsca0_header() {
        let encoded = encode_sensitive_value("s3cr3t").unwrap();
        let raw = BASE64_STANDARD.decode(&encoded).unwrap();
        assert!(raw.starts_with(HSC_HEADER));
        assert_eq!((raw.len() - HSC_HEADER.len()) % 16, 0);
        assert_eq!(decode_sensitive_value(&encoded).unwrap(), "s3cr3t");
    }

    #[test]
    fn exact_block_boundary_adds_full_pkcs7_block() {
        let sixteen = "0123456789abcdef";
        let encoded = encode_sensitive_value(sixteen).unwrap();
        let raw = BASE64_STANDARD.decode(&encoded).unwrap();
        assert_eq!(raw.len() - HSC_HEADER.len(), 32);
        assert_eq!(decode_sensitive_value(&encoded).unwrap(), sixteen);
    }

    #[test]
    fn multiblock_unicode_password_round_trips() {
        let pw = "山石VPN-密码!@#1234567890-long-passphrase";
        let encoded = encode_sensitive_value(pw).unwrap();
        assert_eq!(decode_sensitive_value(&encoded).unwrap(), pw);
    }

    #[test]
    fn corrupted_prefix_returns_error() {
        let bad = BASE64_STANDARD.encode(b"BAD!\x00\x000123456789abcdef");
        assert!(matches!(
            decode_sensitive_value(&bad),
            Err(CryptoError::InvalidHeader)
        ));
    }

    #[test]
    fn invalid_ciphertext_length_returns_error() {
        let mut raw = Vec::from(HSC_HEADER);
        raw.extend_from_slice(b"short");
        let bad = BASE64_STANDARD.encode(raw);
        assert!(matches!(
            decode_sensitive_value(&bad),
            Err(CryptoError::InvalidCiphertext)
        ));
    }
}

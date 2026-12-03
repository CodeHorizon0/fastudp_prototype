#![deny(unsafe_op_in_unsafe_fn)]

use dryoc::constants::{
    CRYPTO_KEM_XWING_PUBLICKEYBYTES,
    CRYPTO_KEM_XWING_SECRETKEYBYTES,
};
use dryoc::types::ByteArray;
use dryoc::dryocsealedbox::{
    DryocSealedBox,
    PublicKey,
    SecretKey,
    StackKeyPair,
    VecBox,
    SEALBYTES,
};

const MAX_MESSAGE_BYTES: usize = 64 * 1024 * 1024;
const MAX_CIPHERTEXT_BYTES: usize = MAX_MESSAGE_BYTES + SEALBYTES;
const MAX_BASE64_BYTES: usize = ((MAX_CIPHERTEXT_BYTES + 2) / 3) * 4;

pub const PUBLIC_KEY_BYTES: usize = CRYPTO_KEM_XWING_PUBLICKEYBYTES;
pub const SECRET_KEY_BYTES: usize = CRYPTO_KEM_XWING_SECRETKEYBYTES;
pub const CIPHERTEXT_OVERHEAD: usize = SEALBYTES;

pub fn generate_keypair() -> (Vec<u8>, Vec<u8>) {
    generate_keypair_inner()
}

pub fn public_from_secret(secret: &[u8]) -> Result<Vec<u8>, &'static str> {
    public_key_from_secret_inner(secret).map_err(|error| error.message())
}

pub fn seal(public: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, &'static str> {
    encrypt_inner(public, plaintext).map_err(|error| error.message())
}

pub fn open(secret: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, &'static str> {
    decrypt_inner(secret, ciphertext).map_err(|error| error.message())
}

#[cfg(not(target_arch = "wasm32"))]
const STATUS_OK: i32 = 0;
#[cfg(not(target_arch = "wasm32"))]
const STATUS_INVALID_ARGUMENT: i32 = 1;
#[cfg(not(target_arch = "wasm32"))]
const STATUS_INVALID_LENGTH: i32 = 2;
#[cfg(not(target_arch = "wasm32"))]
const STATUS_INVALID_KEY: i32 = 3;
#[cfg(not(target_arch = "wasm32"))]
const STATUS_AUTHENTICATION_FAILED: i32 = 4;
#[cfg(not(target_arch = "wasm32"))]
const STATUS_INVALID_ENCODING: i32 = 5;
#[cfg(not(target_arch = "wasm32"))]
const STATUS_INTERNAL_ERROR: i32 = 6;

#[derive(Clone, Copy, Debug)]
enum PqcError {
    #[cfg(not(target_arch = "wasm32"))]
    InvalidArgument,
    InvalidLength,
    InvalidKey,
    AuthenticationFailed,
    InvalidEncoding,
    #[cfg(not(target_arch = "wasm32"))]
    Internal,
}

impl PqcError {
    #[cfg(not(target_arch = "wasm32"))]
    const fn status(self) -> i32 {
        match self {
            #[cfg(not(target_arch = "wasm32"))]
            Self::InvalidArgument => STATUS_INVALID_ARGUMENT,
            Self::InvalidLength => STATUS_INVALID_LENGTH,
            Self::InvalidKey => STATUS_INVALID_KEY,
            Self::AuthenticationFailed => STATUS_AUTHENTICATION_FAILED,
            Self::InvalidEncoding => STATUS_INVALID_ENCODING,
            #[cfg(not(target_arch = "wasm32"))]
            Self::Internal => STATUS_INTERNAL_ERROR,
        }
    }

    const fn message(self) -> &'static str {
        match self {
            #[cfg(not(target_arch = "wasm32"))]
            Self::InvalidArgument => "Invalid argument",
            Self::InvalidLength => "Invalid input length",
            Self::InvalidKey => "Invalid X-Wing key",
            Self::AuthenticationFailed => "Ciphertext authentication failed or ciphertext is invalid",
            Self::InvalidEncoding => "Invalid Base64 input",
            #[cfg(not(target_arch = "wasm32"))]
            Self::Internal => "Internal error",
        }
    }
}

fn generate_keypair_inner() -> (Vec<u8>, Vec<u8>) {
    let keypair = StackKeyPair::generate();
    (
        keypair.public_key.as_array().to_vec(),
        keypair.secret_key.as_array().to_vec(),
    )
}

fn public_key_from_secret_inner(secret_key_bytes: &[u8]) -> Result<Vec<u8>, PqcError> {
    let secret_key = SecretKey::try_from(secret_key_bytes).map_err(|_| PqcError::InvalidKey)?;
    let keypair = StackKeyPair::from_secret_key(secret_key);
    Ok(keypair.public_key.as_array().to_vec())
}

fn encrypt_inner(public_key_bytes: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, PqcError> {
    if plaintext.len() > MAX_MESSAGE_BYTES {
        return Err(PqcError::InvalidLength);
    }

    let public_key = PublicKey::try_from(public_key_bytes).map_err(|_| PqcError::InvalidKey)?;
    let sealed = DryocSealedBox::seal_to_vecbox(plaintext, &public_key)
        .map_err(|_| PqcError::InvalidKey)?;

    Ok(sealed.to_vec())
}

fn decrypt_inner(secret_key_bytes: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, PqcError> {
    if ciphertext.len() < SEALBYTES || ciphertext.len() > MAX_CIPHERTEXT_BYTES {
        return Err(PqcError::InvalidLength);
    }

    let secret_key = SecretKey::try_from(secret_key_bytes).map_err(|_| PqcError::InvalidKey)?;
    let keypair = StackKeyPair::from_secret_key(secret_key);
    let sealed = VecBox::from_bytes(ciphertext).map_err(|_| PqcError::InvalidLength)?;

    sealed
        .open_to_vec(&keypair)
        .map_err(|_| PqcError::AuthenticationFailed)
}

#[cfg(not(target_arch = "wasm32"))]
mod native;
#[cfg(not(target_arch = "wasm32"))]
pub use native::*;

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod wasm;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_round_trip() {
        let keypair = StackKeyPair::generate();
        let public_key = keypair.public_key.as_array().to_vec();
        let secret_key = keypair.secret_key.as_array().to_vec();
        let message = "Постквантовое сообщение".as_bytes();

        let ciphertext = encrypt_inner(&public_key, message).expect("encryption");
        assert_eq!(ciphertext.len(), message.len() + SEALBYTES);

        let decrypted = decrypt_inner(&secret_key, &ciphertext).expect("decryption");
        assert_eq!(decrypted, message);
    }

    #[test]
    fn modified_ciphertext_is_rejected() {
        let keypair = StackKeyPair::generate();
        let public_key = keypair.public_key.as_array().to_vec();
        let secret_key = keypair.secret_key.as_array().to_vec();

        let mut ciphertext = encrypt_inner(&public_key, b"test").expect("encryption");
        let last_index = ciphertext.len() - 1;
        ciphertext[last_index] ^= 0x01;

        assert!(matches!(
            decrypt_inner(&secret_key, &ciphertext),
            Err(PqcError::AuthenticationFailed)
        ));
    }

    #[test]
    fn invalid_key_sizes_are_rejected() {
        assert!(matches!(
            encrypt_inner(&[0u8; 32], b"test"),
            Err(PqcError::InvalidKey)
        ));
    }
}

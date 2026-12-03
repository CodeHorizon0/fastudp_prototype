use super::*;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, Zeroizing};

fn js_error(error: PqcError) -> JsValue {
    JsValue::from_str(error.message())
}

fn bounded(len: usize, max: usize) -> Result<(), JsValue> {
    if len > max {
        return Err(js_error(PqcError::InvalidLength));
    }
    Ok(())
}

#[wasm_bindgen]
pub struct KeyPair {
    public_key: Vec<u8>,
    secret_key: Zeroizing<Vec<u8>>,
}

#[wasm_bindgen]
impl KeyPair {
    #[wasm_bindgen(getter)]
    pub fn public_key(&self) -> Vec<u8> {
        self.public_key.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn secret_key(&self) -> Vec<u8> {
        self.secret_key.to_vec()
    }
}

#[wasm_bindgen]
pub fn generate_keypair() -> KeyPair {
    let (public_key, secret_key) = generate_keypair_inner();
    KeyPair { public_key, secret_key: Zeroizing::new(secret_key) }
}

#[wasm_bindgen]
pub fn public_key_from_secret(secret_key: Vec<u8>) -> Result<Vec<u8>, JsValue> {
    let secret_key = Zeroizing::new(secret_key);
    public_key_from_secret_inner(&secret_key).map_err(js_error)
}

#[wasm_bindgen]
pub fn encrypt(public_key: &[u8], plaintext: Vec<u8>) -> Result<Vec<u8>, JsValue> {
    let plaintext = Zeroizing::new(plaintext);
    encrypt_inner(public_key, &plaintext).map_err(js_error)
}

#[wasm_bindgen]
pub fn decrypt(secret_key: Vec<u8>, ciphertext: &[u8]) -> Result<Vec<u8>, JsValue> {
    let secret_key = Zeroizing::new(secret_key);
    decrypt_inner(&secret_key, ciphertext).map_err(js_error)
}

#[wasm_bindgen]
pub fn encrypt_base64(public_key: &[u8], plaintext: Vec<u8>) -> Result<String, JsValue> {
    encrypt(public_key, plaintext).map(|ciphertext| STANDARD.encode(ciphertext))
}

#[wasm_bindgen]
pub fn decrypt_base64(secret_key: Vec<u8>, ciphertext: &str) -> Result<Vec<u8>, JsValue> {
    let secret_key = Zeroizing::new(secret_key);
    bounded(ciphertext.len(), MAX_BASE64_BYTES)?;
    let ciphertext = STANDARD.decode(ciphertext).map_err(|_| js_error(PqcError::InvalidEncoding))?;
    decrypt_inner(&secret_key, &ciphertext).map_err(js_error)
}

#[wasm_bindgen]
pub fn base64_encode(input: Vec<u8>) -> Result<String, JsValue> {
    let input = Zeroizing::new(input);
    bounded(input.len(), MAX_CIPHERTEXT_BYTES)?;
    Ok(STANDARD.encode(&input[..]))
}

#[wasm_bindgen]
pub fn base64_decode(input: &str) -> Result<Vec<u8>, JsValue> {
    bounded(input.len(), MAX_BASE64_BYTES)?;
    let mut decoded = STANDARD.decode(input).map_err(|_| js_error(PqcError::InvalidEncoding))?;
    if decoded.len() > MAX_CIPHERTEXT_BYTES {
        decoded.zeroize();
        return Err(js_error(PqcError::InvalidLength));
    }
    Ok(decoded)
}

#[wasm_bindgen]
pub fn get_version() -> String {
    env!("CARGO_PKG_VERSION").into()
}

#[wasm_bindgen]
pub fn get_algorithm() -> String {
    "X-Wing (ML-KEM-768 + X25519), HPKE, HKDF-SHA256, ChaCha20-Poly1305".into()
}

#[wasm_bindgen]
pub fn public_key_size() -> usize { CRYPTO_KEM_XWING_PUBLICKEYBYTES }

#[wasm_bindgen]
pub fn secret_key_size() -> usize { CRYPTO_KEM_XWING_SECRETKEYBYTES }

#[wasm_bindgen]
pub fn ciphertext_overhead() -> usize { SEALBYTES }

#[wasm_bindgen]
pub fn max_message_size() -> usize { MAX_MESSAGE_BYTES }

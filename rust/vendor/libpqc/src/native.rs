use super::*;
use std::cell::RefCell;
use std::ffi::{c_char, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::{ptr, slice};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use zeroize::Zeroize;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PqcBuffer {
    pub data: *mut u8,
    pub len: usize,
}

impl PqcBuffer {
    const fn empty() -> Self {
        Self {
            data: ptr::null_mut(),
            len: 0,
        }
    }
}

thread_local! {
    static LAST_ERROR: RefCell<CString> = RefCell::new(
        CString::new("").expect("empty CString is valid")
    );
}

fn set_last_error(message: &'static str) {
    let value = CString::new(message).expect("static error messages contain no NUL bytes");
    LAST_ERROR.with(|last_error| {
        *last_error.borrow_mut() = value;
    });
}

fn clear_last_error() {
    set_last_error("");
}

fn fail(error: PqcError) -> i32 {
    set_last_error(error.message());
    error.status()
}

fn ffi_call<F>(operation: F) -> i32
where
    F: FnOnce() -> Result<(), PqcError>,
{
    match catch_unwind(AssertUnwindSafe(operation)) {
        Ok(Ok(())) => {
            clear_last_error();
            STATUS_OK
        }
        Ok(Err(error)) => fail(error),
        Err(_) => fail(PqcError::Internal),
    }
}

unsafe fn input_slice<'a>(
    data: *const u8,
    len: usize,
    max_len: usize,
) -> Result<&'a [u8], PqcError> {
    if len > max_len || len > isize::MAX as usize {
        return Err(PqcError::InvalidLength);
    }

    if len == 0 {
        return Ok(&[]);
    }

    if data.is_null() {
        return Err(PqcError::InvalidArgument);
    }

    // The caller must provide a readable allocation of at least len bytes.
    Ok(unsafe { slice::from_raw_parts(data, len) })
}

unsafe fn initialize_output(output: *mut PqcBuffer) -> Result<(), PqcError> {
    if output.is_null() {
        return Err(PqcError::InvalidArgument);
    }

    // The caller must provide a writable PqcBuffer.
    unsafe { ptr::write(output, PqcBuffer::empty()) };
    Ok(())
}

unsafe fn write_output(output: *mut PqcBuffer, bytes: Vec<u8>) {
    let boxed = bytes.into_boxed_slice();
    let len = boxed.len();
    let data = Box::into_raw(boxed) as *mut u8;

    // output was validated and initialized at the beginning of the call.
    unsafe {
        ptr::write(output, PqcBuffer { data, len });
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn pqc_get_version() -> *const c_char {
    c"0.1.0".as_ptr()
}

#[unsafe(no_mangle)]
pub extern "C" fn pqc_get_algorithm() -> *const c_char {
    c"X-Wing (ML-KEM-768 + X25519), HPKE, HKDF-SHA256, ChaCha20-Poly1305".as_ptr()
}

#[unsafe(no_mangle)]
pub extern "C" fn pqc_public_key_size() -> usize {
    CRYPTO_KEM_XWING_PUBLICKEYBYTES
}

#[unsafe(no_mangle)]
pub extern "C" fn pqc_secret_key_size() -> usize {
    CRYPTO_KEM_XWING_SECRETKEYBYTES
}

#[unsafe(no_mangle)]
pub extern "C" fn pqc_ciphertext_overhead() -> usize {
    SEALBYTES
}

#[unsafe(no_mangle)]
pub extern "C" fn pqc_max_message_size() -> usize {
    MAX_MESSAGE_BYTES
}

#[unsafe(no_mangle)]
pub extern "C" fn pqc_status_string(status: i32) -> *const c_char {
    match status {
        STATUS_OK => c"OK".as_ptr(),
        STATUS_INVALID_ARGUMENT => c"Invalid argument".as_ptr(),
        STATUS_INVALID_LENGTH => c"Invalid input length".as_ptr(),
        STATUS_INVALID_KEY => c"Invalid X-Wing key".as_ptr(),
        STATUS_AUTHENTICATION_FAILED => c"Authentication failed".as_ptr(),
        STATUS_INVALID_ENCODING => c"Invalid Base64 input".as_ptr(),
        STATUS_INTERNAL_ERROR => c"Internal error".as_ptr(),
        _ => c"Unknown status".as_ptr(),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn pqc_last_error_message() -> *const c_char {
    LAST_ERROR.with(|last_error| last_error.borrow().as_ptr())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_keypair_generate(
    out_public_key: *mut PqcBuffer,
    out_secret_key: *mut PqcBuffer,
) -> i32 {
    if out_public_key.is_null()
        || out_secret_key.is_null()
        || ptr::eq(out_public_key, out_secret_key)
    {
        return fail(PqcError::InvalidArgument);
    }

    if let Err(error) = unsafe { initialize_output(out_public_key) } {
        return fail(error);
    }
    if let Err(error) = unsafe { initialize_output(out_secret_key) } {
        return fail(error);
    }

    ffi_call(|| {
        let (public_key, secret_key) = generate_keypair_inner();

        unsafe {
            write_output(out_public_key, public_key);
            write_output(out_secret_key, secret_key);
        }

        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_public_key_from_secret(
    secret_key: *const u8,
    secret_key_len: usize,
    out_public_key: *mut PqcBuffer,
) -> i32 {
    if let Err(error) = unsafe { initialize_output(out_public_key) } {
        return fail(error);
    }

    ffi_call(|| {
        let secret_key_bytes = unsafe {
            input_slice(secret_key, secret_key_len, CRYPTO_KEM_XWING_SECRETKEYBYTES)?
        };
        let public_key = public_key_from_secret_inner(secret_key_bytes)?;

        unsafe {
            write_output(out_public_key, public_key);
        }

        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_encrypt(
    public_key: *const u8,
    public_key_len: usize,
    plaintext: *const u8,
    plaintext_len: usize,
    out_ciphertext: *mut PqcBuffer,
) -> i32 {
    if let Err(error) = unsafe { initialize_output(out_ciphertext) } {
        return fail(error);
    }

    ffi_call(|| {
        let public_key_bytes = unsafe {
            input_slice(public_key, public_key_len, CRYPTO_KEM_XWING_PUBLICKEYBYTES)?
        };
        let plaintext_bytes = unsafe {
            input_slice(plaintext, plaintext_len, MAX_MESSAGE_BYTES)?
        };
        let ciphertext = encrypt_inner(public_key_bytes, plaintext_bytes)?;

        unsafe {
            write_output(out_ciphertext, ciphertext);
        }

        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_decrypt(
    secret_key: *const u8,
    secret_key_len: usize,
    ciphertext: *const u8,
    ciphertext_len: usize,
    out_plaintext: *mut PqcBuffer,
) -> i32 {
    if let Err(error) = unsafe { initialize_output(out_plaintext) } {
        return fail(error);
    }

    ffi_call(|| {
        let secret_key_bytes = unsafe {
            input_slice(secret_key, secret_key_len, CRYPTO_KEM_XWING_SECRETKEYBYTES)?
        };
        let ciphertext_bytes = unsafe {
            input_slice(ciphertext, ciphertext_len, MAX_CIPHERTEXT_BYTES)?
        };
        let plaintext = decrypt_inner(secret_key_bytes, ciphertext_bytes)?;

        unsafe {
            write_output(out_plaintext, plaintext);
        }

        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_encrypt_base64(
    public_key: *const u8,
    public_key_len: usize,
    plaintext: *const u8,
    plaintext_len: usize,
    out_ciphertext_base64: *mut PqcBuffer,
) -> i32 {
    if let Err(error) = unsafe { initialize_output(out_ciphertext_base64) } {
        return fail(error);
    }

    ffi_call(|| {
        let public_key_bytes = unsafe {
            input_slice(public_key, public_key_len, CRYPTO_KEM_XWING_PUBLICKEYBYTES)?
        };
        let plaintext_bytes = unsafe {
            input_slice(plaintext, plaintext_len, MAX_MESSAGE_BYTES)?
        };
        let ciphertext = encrypt_inner(public_key_bytes, plaintext_bytes)?;
        let encoded = STANDARD.encode(ciphertext).into_bytes();

        unsafe {
            write_output(out_ciphertext_base64, encoded);
        }

        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_decrypt_base64(
    secret_key: *const u8,
    secret_key_len: usize,
    ciphertext_base64: *const u8,
    ciphertext_base64_len: usize,
    out_plaintext: *mut PqcBuffer,
) -> i32 {
    if let Err(error) = unsafe { initialize_output(out_plaintext) } {
        return fail(error);
    }

    ffi_call(|| {
        let secret_key_bytes = unsafe {
            input_slice(secret_key, secret_key_len, CRYPTO_KEM_XWING_SECRETKEYBYTES)?
        };
        let encoded = unsafe {
            input_slice(ciphertext_base64, ciphertext_base64_len, MAX_BASE64_BYTES)?
        };
        let ciphertext = STANDARD
            .decode(encoded)
            .map_err(|_| PqcError::InvalidEncoding)?;
        let plaintext = decrypt_inner(secret_key_bytes, &ciphertext)?;

        unsafe {
            write_output(out_plaintext, plaintext);
        }

        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_base64_encode(
    input: *const u8,
    input_len: usize,
    out_encoded: *mut PqcBuffer,
) -> i32 {
    if let Err(error) = unsafe { initialize_output(out_encoded) } {
        return fail(error);
    }

    ffi_call(|| {
        let input_bytes = unsafe { input_slice(input, input_len, MAX_CIPHERTEXT_BYTES)? };
        let encoded = STANDARD.encode(input_bytes).into_bytes();

        unsafe {
            write_output(out_encoded, encoded);
        }

        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_base64_decode(
    input: *const u8,
    input_len: usize,
    out_decoded: *mut PqcBuffer,
) -> i32 {
    if let Err(error) = unsafe { initialize_output(out_decoded) } {
        return fail(error);
    }

    ffi_call(|| {
        let input_bytes = unsafe { input_slice(input, input_len, MAX_BASE64_BYTES)? };
        let decoded = STANDARD
            .decode(input_bytes)
            .map_err(|_| PqcError::InvalidEncoding)?;

        if decoded.len() > MAX_CIPHERTEXT_BYTES {
            return Err(PqcError::InvalidLength);
        }

        unsafe {
            write_output(out_decoded, decoded);
        }

        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pqc_buffer_free(buffer: *mut PqcBuffer) {
    if buffer.is_null() {
        return;
    }

    // The pointer must be a buffer previously returned by this library.
    let owned = unsafe { &mut *buffer };
    let data = owned.data;
    let len = owned.len;
    *owned = PqcBuffer::empty();

    if data.is_null() {
        return;
    }

    let raw_slice = ptr::slice_from_raw_parts_mut(data, len);
    let mut boxed = unsafe { Box::from_raw(raw_slice) };
    boxed.as_mut().zeroize();
}


use super::*;

#[pyclass(module = "fastudp._native")]
struct PqcKeyPair {
    public: Vec<u8>,
    secret: Zeroizing<Vec<u8>>,
}

#[pymethods]
impl PqcKeyPair {
    #[new]
    #[pyo3(signature = (secret=None))]
    fn new(py: Python<'_>, secret: Option<&[u8]>) -> PyResult<Self> {
        let secret = secret.map(|bytes| Zeroizing::new(bytes.to_vec()));
        py.detach(move || {
            let (public, secret) = match secret {
                Some(secret) => {
                    let public =
                        libpqc::public_from_secret(&secret).map_err(PyValueError::new_err)?;
                    (public, secret)
                }
                None => {
                    let (public, secret) = libpqc::generate_keypair();
                    (public, Zeroizing::new(secret))
                }
            };
            Ok(Self { public, secret })
        })
    }

    fn public_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.public)
    }

    fn secret_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.secret)
    }

    fn open<'py>(&self, py: Python<'py>, ciphertext: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let plaintext = py
            .detach(|| libpqc::open(&self.secret, ciphertext))
            .map_err(PyValueError::new_err)?;
        let plaintext = Zeroizing::new(plaintext);
        Ok(PyBytes::new(py, &plaintext))
    }
}

#[pyfunction]
fn pqc_seal<'py>(
    py: Python<'py>,
    public: &[u8],
    plaintext: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let ciphertext = py
        .detach(|| libpqc::seal(public, plaintext))
        .map_err(PyValueError::new_err)?;
    Ok(PyBytes::new(py, &ciphertext))
}

pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<PqcKeyPair>()?;
    module.add_function(wrap_pyfunction!(pqc_seal, module)?)?;
    module.add("PQC_PUBLIC_KEY_SIZE", libpqc::PUBLIC_KEY_BYTES)?;
    module.add("PQC_SECRET_KEY_SIZE", libpqc::SECRET_KEY_BYTES)?;
    module.add("PQC_OVERHEAD", libpqc::CIPHERTEXT_OVERHEAD)?;
    module.add("PQC_ALGORITHM", "X-Wing (ML-KEM-768 + X25519)")?;
    Ok(())
}

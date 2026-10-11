use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

use pyo3::create_exception;
use pyo3::exceptions::{PyException, PyTypeError};
use pyo3::prelude::*;
use pyo3::types::{PyByteArray, PyModule};

use krypton_core as kr;

create_exception!(krypton, KryptonError, PyException);
create_exception!(krypton, KryptonIOError, KryptonError);
create_exception!(krypton, KryptonInvalidHeaderError, KryptonError);
create_exception!(krypton, KryptonUnsupportedVersionError, KryptonError);
create_exception!(krypton, KryptonRetiredFormatError, KryptonError);
create_exception!(krypton, KryptonAuthenticationError, KryptonError);
create_exception!(krypton, KryptonEncryptionError, KryptonError);
create_exception!(krypton, KryptonKeyDerivationError, KryptonError);
create_exception!(krypton, KryptonInvalidKdfParamsError, KryptonError);
create_exception!(krypton, KryptonInvalidVaultError, KryptonError);
create_exception!(krypton, KryptonVaultExistsError, KryptonError);
create_exception!(krypton, KryptonVaultNotFoundError, KryptonError);
create_exception!(krypton, KryptonVaultLockedError, KryptonError);
create_exception!(krypton, KryptonVaultUnlockedError, KryptonError);
create_exception!(krypton, KryptonInvalidEntryNameError, KryptonError);
create_exception!(krypton, KryptonEntryNotFoundError, KryptonError);
create_exception!(krypton, KryptonEntryExistsError, KryptonError);
create_exception!(krypton, KryptonMalformedPayloadError, KryptonError);
create_exception!(krypton, KryptonOperationError, KryptonError);

fn to_pyerr(e: kr::Error) -> PyErr {
    match e {
        kr::Error::Io(e) => KryptonIOError::new_err(format!("io error: {e}")),
        kr::Error::InvalidHeader => {
            KryptonInvalidHeaderError::new_err("invalid or corrupted container header")
        }
        kr::Error::UnsupportedVersion(v) => {
            KryptonUnsupportedVersionError::new_err(format!("unsupported container version: {v}"))
        }
        kr::Error::RetiredFormat => KryptonRetiredFormatError::new_err(
            "file uses a retired krypton format; re-encrypt or extract with krypton 0.3 first",
        ),
        kr::Error::Authentication => KryptonAuthenticationError::new_err(
            "authentication failed: wrong password or corrupted data",
        ),
        kr::Error::Encryption => KryptonEncryptionError::new_err("encryption failed"),
        kr::Error::KeyDerivation => KryptonKeyDerivationError::new_err("key derivation failed"),
        kr::Error::InvalidKdfParams => {
            KryptonInvalidKdfParamsError::new_err("invalid KDF parameters")
        }
        kr::Error::InvalidVault => KryptonInvalidVaultError::new_err("invalid vault structure"),
        kr::Error::VaultExists => KryptonVaultExistsError::new_err("vault already initialized"),
        kr::Error::VaultNotFound => KryptonVaultNotFoundError::new_err("vault not found"),
        kr::Error::VaultLocked => KryptonVaultLockedError::new_err("vault is locked"),
        kr::Error::VaultUnlocked => KryptonVaultUnlockedError::new_err("vault already unlocked"),
        kr::Error::InvalidEntryName(s) => {
            KryptonInvalidEntryNameError::new_err(format!("invalid entry name: {s}"))
        }
        kr::Error::EntryNotFound(s) => {
            KryptonEntryNotFoundError::new_err(format!("entry not found: {s}"))
        }
        kr::Error::EntryExists(s) => {
            KryptonEntryExistsError::new_err(format!("entry already exists: {s}"))
        }
        kr::Error::MalformedPayload => {
            KryptonMalformedPayloadError::new_err("malformed decrypted payload")
        }
        kr::Error::Operation(s) => KryptonOperationError::new_err(s),
        _ => KryptonError::new_err("unknown error"),
    }
}

fn path_from_any(py: Python<'_>, obj: &Bound<'_, PyAny>) -> PyResult<PathBuf> {
    let os = py.import("os")?;
    let fspath = os.call_method1("fspath", (obj,))?;
    if let Ok(s) = fspath.extract::<String>() {
        return Ok(PathBuf::from(s));
    }
    let bytes: Vec<u8> = fspath.extract()?;
    Ok(PathBuf::from(String::from_utf8_lossy(&bytes).into_owned()))
}

#[pyfunction]
#[pyo3(signature = (password, input, output=None))]
fn encrypt_file(
    py: Python<'_>,
    password: &str,
    input: &Bound<'_, PyAny>,
    output: Option<&Bound<'_, PyAny>>,
) -> PyResult<String> {
    let input_path = path_from_any(py, input)?;
    let output_path = match output {
        Some(o) => Some(path_from_any(py, o)?),
        None => None,
    };
    let out = kr::encrypt_file(password, &input_path, output_path.as_deref()).map_err(to_pyerr)?;
    Ok(out.to_string_lossy().into_owned())
}

#[pyfunction]
fn decrypt_file(
    py: Python<'_>,
    password: &str,
    input: &Bound<'_, PyAny>,
    output: &Bound<'_, PyAny>,
) -> PyResult<String> {
    let input_path = path_from_any(py, input)?;
    let output_path = path_from_any(py, output)?;
    kr::decrypt_file(password, &input_path, &output_path).map_err(to_pyerr)
}

#[pyclass(module = "krypton", name = "Key", frozen)]
#[derive(Clone)]
struct PyKey(kr::crypto::Key);

#[pymethods]
impl PyKey {
    #[staticmethod]
    fn generate() -> PyKey {
        PyKey(kr::crypto::Key::generate())
    }

    #[staticmethod]
    fn from_bytes(bytes: &[u8]) -> PyResult<PyKey> {
        if bytes.len() != kr::crypto::KEY_LEN {
            return Err(PyTypeError::new_err(format!(
                "key must be exactly {} bytes, got {}",
                kr::crypto::KEY_LEN,
                bytes.len()
            )));
        }
        let mut arr = [0u8; kr::crypto::KEY_LEN];
        arr.copy_from_slice(bytes);
        Ok(PyKey(kr::crypto::Key::from_bytes(arr)))
    }

    fn expose(&self) -> Vec<u8> {
        self.0.expose().to_vec()
    }

    fn __repr__(&self) -> &'static str {
        "Key([REDACTED])"
    }
}

#[pyclass(module = "krypton", name = "KdfParams", get_all, set_all)]
#[derive(Clone, Copy)]
struct PyKdfParams {
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
}

impl PyKdfParams {
    fn to_krypton(self) -> kr::kdf::KdfParams {
        kr::kdf::KdfParams {
            m_cost_kib: self.m_cost_kib,
            t_cost: self.t_cost,
            p_cost: self.p_cost,
        }
    }

    fn from_krypton(p: kr::kdf::KdfParams) -> Self {
        Self {
            m_cost_kib: p.m_cost_kib,
            t_cost: p.t_cost,
            p_cost: p.p_cost,
        }
    }
}

#[pymethods]
impl PyKdfParams {
    #[new]
    #[pyo3(signature = (m_cost_kib=65536, t_cost=4, p_cost=4))]
    fn new(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> PyResult<Self> {
        let inner = kr::kdf::KdfParams {
            m_cost_kib,
            t_cost,
            p_cost,
        };
        inner.validate().map_err(to_pyerr)?;
        Ok(Self {
            m_cost_kib,
            t_cost,
            p_cost,
        })
    }

    #[staticmethod]
    fn defaults() -> PyKdfParams {
        PyKdfParams::from_krypton(kr::kdf::KdfParams::new())
    }

    #[staticmethod]
    fn from_bytes(buf: &[u8]) -> PyResult<PyKdfParams> {
        Ok(PyKdfParams::from_krypton(
            kr::kdf::KdfParams::read_from(buf).map_err(to_pyerr)?,
        ))
    }

    fn validate(&self) -> PyResult<()> {
        self.to_krypton().validate().map_err(to_pyerr)
    }

    fn __repr__(&self) -> String {
        format!(
            "KdfParams(m_cost_kib={}, t_cost={}, p_cost={})",
            self.m_cost_kib, self.t_cost, self.p_cost
        )
    }
}

#[pyclass(module = "krypton", name = "EntryInfo", frozen, get_all)]
#[derive(Clone)]
struct PyEntryInfo {
    name: String,
    size: u64,
    is_directory: bool,
}

#[pymethods]
impl PyEntryInfo {
    fn __repr__(&self) -> String {
        format!(
            "EntryInfo(name={:?}, size={}, is_directory={})",
            self.name, self.size, self.is_directory
        )
    }
}

#[pyclass(module = "krypton", name = "IntegrityReport", frozen, get_all)]
#[derive(Clone)]
struct PyIntegrityReport {
    total_entries: usize,
    verified: usize,
    missing: Vec<String>,
    corrupted: Vec<String>,
}

#[pymethods]
impl PyIntegrityReport {
    fn __repr__(&self) -> String {
        format!(
            "IntegrityReport(total_entries={}, verified={}, missing={:?}, corrupted={:?})",
            self.total_entries, self.verified, self.missing, self.corrupted
        )
    }
}

#[pyclass(module = "krypton", name = "Vault")]
struct PyVault {
    inner: Mutex<kr::Vault>,
}

impl PyVault {
    fn lock_inner(&self) -> MutexGuard<'_, kr::Vault> {
        self.inner.lock().unwrap()
    }
}

#[pymethods]
impl PyVault {
    #[new]
    fn new(py: Python<'_>, path: &Bound<'_, PyAny>) -> PyResult<Self> {
        Ok(Self {
            inner: Mutex::new(kr::Vault::new(path_from_any(py, path)?)),
        })
    }

    fn path(&self) -> String {
        self.lock_inner().path().to_string_lossy().into_owned()
    }

    fn exists(&self) -> bool {
        self.lock_inner().exists()
    }

    fn is_unlocked(&self) -> bool {
        self.lock_inner().is_unlocked()
    }

    fn init(&self, password: &str) -> PyResult<()> {
        self.lock_inner().init(password).map_err(to_pyerr)
    }

    fn unlock(&self, password: &str) -> PyResult<()> {
        self.lock_inner().unlock(password).map_err(to_pyerr)
    }

    fn lock(&self) {
        self.lock_inner().lock();
    }

    #[pyo3(signature = (source, name=None))]
    fn add(&self, py: Python<'_>, source: &Bound<'_, PyAny>, name: Option<&str>) -> PyResult<()> {
        let source_path = path_from_any(py, source)?;
        self.lock_inner().add(&source_path, name).map_err(to_pyerr)
    }

    fn remove(&self, name: &str) -> PyResult<()> {
        self.lock_inner().remove(name).map_err(to_pyerr)
    }

    fn list(&self) -> PyResult<Vec<PyEntryInfo>> {
        let entries = self.lock_inner().list().map_err(to_pyerr)?;
        Ok(entries
            .into_iter()
            .map(|e| PyEntryInfo {
                name: e.name,
                size: e.size,
                is_directory: e.is_directory,
            })
            .collect())
    }

    fn extract(&self, py: Python<'_>, name: &str, dest: &Bound<'_, PyAny>) -> PyResult<String> {
        let dest_path = path_from_any(py, dest)?;
        let out = self
            .lock_inner()
            .extract(name, &dest_path)
            .map_err(to_pyerr)?;
        Ok(out.to_string_lossy().into_owned())
    }

    fn change_password(&self, old_password: &str, new_password: &str) -> PyResult<()> {
        self.lock_inner()
            .change_password(old_password, new_password)
            .map_err(to_pyerr)
    }

    fn verify(&self, password: &str) -> PyResult<PyIntegrityReport> {
        let report = self.lock_inner().verify(password).map_err(to_pyerr)?;
        Ok(PyIntegrityReport {
            total_entries: report.total_entries,
            verified: report.verified,
            missing: report.missing,
            corrupted: report.corrupted,
        })
    }

    fn __repr__(&self) -> String {
        let vault = self.lock_inner();
        format!(
            "Vault(path={:?}, unlocked={})",
            vault.path().to_string_lossy(),
            vault.is_unlocked()
        )
    }
}

#[pyfunction]
fn random_nonce() -> Vec<u8> {
    kr::crypto::random_nonce().to_vec()
}

#[pyfunction]
fn fill_random(buf: &Bound<'_, PyByteArray>) -> PyResult<()> {
    let data = unsafe { buf.as_bytes_mut() };
    kr::crypto::fill_random(data);
    Ok(())
}

#[pyfunction]
fn seal(plaintext: &[u8], key: &PyKey, aad: &[u8]) -> PyResult<(Vec<u8>, Vec<u8>)> {
    let (nonce, ciphertext) = kr::crypto::seal(plaintext, &key.0, aad).map_err(to_pyerr)?;
    Ok((nonce.to_vec(), ciphertext))
}

#[pyfunction]
fn open(ciphertext: &[u8], nonce: &[u8], key: &PyKey, aad: &[u8]) -> PyResult<Vec<u8>> {
    let nonce_array: [u8; 12] = nonce
        .try_into()
        .map_err(|_| PyTypeError::new_err("nonce must be exactly 12 bytes"))?;
    let plaintext = kr::crypto::open(ciphertext, &nonce_array, &key.0, aad).map_err(to_pyerr)?;
    Ok(plaintext.to_vec())
}

#[pyfunction]
fn derive_key(password: &[u8], salt: &[u8], params: &PyKdfParams) -> PyResult<PyKey> {
    let key = kr::crypto::derive_key(password, salt, params.to_krypton()).map_err(to_pyerr)?;
    Ok(PyKey(key))
}

#[pyfunction]
fn secure_compare(a: &[u8], b: &[u8]) -> bool {
    kr::crypto::secure_compare(a, b)
}

#[pyfunction]
fn validate_new_name(name: &str) -> PyResult<()> {
    kr::sanitize::validate_new_name(name).map_err(to_pyerr)
}

#[pyfunction]
fn sanitize_stored_name(name: &str) -> PyResult<String> {
    kr::sanitize::sanitize_stored_name(name).map_err(to_pyerr)
}

#[pymodule]
fn krypton(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyVault>()?;
    m.add_class::<PyKey>()?;
    m.add_class::<PyKdfParams>()?;
    m.add_class::<PyEntryInfo>()?;
    m.add_class::<PyIntegrityReport>()?;

    m.add_function(wrap_pyfunction!(encrypt_file, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt_file, m)?)?;
    m.add_function(wrap_pyfunction!(random_nonce, m)?)?;
    m.add_function(wrap_pyfunction!(fill_random, m)?)?;
    m.add_function(wrap_pyfunction!(seal, m)?)?;
    m.add_function(wrap_pyfunction!(open, m)?)?;
    m.add_function(wrap_pyfunction!(derive_key, m)?)?;
    m.add_function(wrap_pyfunction!(secure_compare, m)?)?;
    m.add_function(wrap_pyfunction!(validate_new_name, m)?)?;
    m.add_function(wrap_pyfunction!(sanitize_stored_name, m)?)?;

    for (name, ty) in [
        ("KryptonError", m.py().get_type::<KryptonError>()),
        ("KryptonIOError", m.py().get_type::<KryptonIOError>()),
        (
            "KryptonInvalidHeaderError",
            m.py().get_type::<KryptonInvalidHeaderError>(),
        ),
        (
            "KryptonUnsupportedVersionError",
            m.py().get_type::<KryptonUnsupportedVersionError>(),
        ),
        (
            "KryptonRetiredFormatError",
            m.py().get_type::<KryptonRetiredFormatError>(),
        ),
        (
            "KryptonAuthenticationError",
            m.py().get_type::<KryptonAuthenticationError>(),
        ),
        (
            "KryptonEncryptionError",
            m.py().get_type::<KryptonEncryptionError>(),
        ),
        (
            "KryptonKeyDerivationError",
            m.py().get_type::<KryptonKeyDerivationError>(),
        ),
        (
            "KryptonInvalidKdfParamsError",
            m.py().get_type::<KryptonInvalidKdfParamsError>(),
        ),
        (
            "KryptonInvalidVaultError",
            m.py().get_type::<KryptonInvalidVaultError>(),
        ),
        (
            "KryptonVaultExistsError",
            m.py().get_type::<KryptonVaultExistsError>(),
        ),
        (
            "KryptonVaultNotFoundError",
            m.py().get_type::<KryptonVaultNotFoundError>(),
        ),
        (
            "KryptonVaultLockedError",
            m.py().get_type::<KryptonVaultLockedError>(),
        ),
        (
            "KryptonVaultUnlockedError",
            m.py().get_type::<KryptonVaultUnlockedError>(),
        ),
        (
            "KryptonInvalidEntryNameError",
            m.py().get_type::<KryptonInvalidEntryNameError>(),
        ),
        (
            "KryptonEntryNotFoundError",
            m.py().get_type::<KryptonEntryNotFoundError>(),
        ),
        (
            "KryptonEntryExistsError",
            m.py().get_type::<KryptonEntryExistsError>(),
        ),
        (
            "KryptonMalformedPayloadError",
            m.py().get_type::<KryptonMalformedPayloadError>(),
        ),
        (
            "KryptonOperationError",
            m.py().get_type::<KryptonOperationError>(),
        ),
    ] {
        m.add(name, ty)?;
    }

    m.add("VERSION", kr::VERSION)?;
    m.add("KEY_LEN", kr::crypto::KEY_LEN)?;
    m.add("NONCE_LEN", kr::crypto::NONCE_LEN)?;
    m.add("TAG_LEN", kr::crypto::TAG_LEN)?;
    m.add("SALT_LEN", kr::crypto::SALT_LEN)?;
    m.add("MAX_NAME_LEN", kr::sanitize::MAX_NAME_LEN)?;

    Ok(())
}

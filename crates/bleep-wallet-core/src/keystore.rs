//! Custody backends for wallet signing keys.
//!
//! Signing keys reach a node from one of two places: a software keystore (the
//! Argon2id-encrypted wallet file in [`crate::wallet`]) or an external custody
//! provider (an HSM, a KMS, a signing service). [`KeyBackend`] is the seam
//! between those two, so the transaction path never has to care which one is in
//! use, and so a deployment can state a custody requirement that software key
//! material fails to satisfy.
//!
//! ## What is implemented here
//!
//! * [`SoftwareKeyBackend`] — signs transaction payloads from key material that
//!   was unlocked from an [`EncryptedWallet`]; the key bytes are `Zeroizing`, so
//!   they are wiped when the backend is dropped.
//! * [`enforce_custody_policy`] — the deployment control. When
//!   `BLEEP_WALLET_REQUIRE_HARDWARE_CUSTODY=1`, a software backend is refused
//!   instead of silently signing with hot keys.
//!
//! ## What is *not* implemented here
//!
//! There is no PKCS#11/HSM backend in this crate. A real one needs the vendor
//! module, a token/PIN ceremony and a FIPS-validated device to test against; the
//! repository does not vendor a PKCS#11 binding and cannot meaningfully test one
//! without hardware. [`HardwareKeyBackendRequirement`] is therefore a *contract*,
//! not an implementation: it lets a deployment plug its own backend into
//! [`KeyBackend`] and assert, through [`enforce_custody_policy`], that the node
//! will refuse to fall back to software custody. Until such a backend exists the
//! capability register keeps HSM support marked as missing — see
//! `docs/CAPABILITY_STATUS.md` and `PRODUCTION-READINESS-PLAN.md`.

use std::error::Error;
use std::fmt;

use zeroize::Zeroizing;

use crate::wallet::EncryptedWallet;

/// Where the signing key physically lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Custodian {
    /// Key material sits in this process, encrypted at rest by the wallet file.
    Software,
    /// Key material never leaves an external custody provider.
    Hardware,
}

impl Custodian {
    pub fn as_str(self) -> &'static str {
        match self {
            Custodian::Software => "software",
            Custodian::Hardware => "hardware",
        }
    }
}

/// Failure modes of a custody backend.
#[derive(Debug)]
pub enum KeyBackendError {
    /// The wallet has no signing key stored.
    NoKeyMaterial,
    /// The wallet password did not unlock the signing key.
    WrongPassword,
    /// The backend exists but the requested operation is not supported for it.
    Unsupported { detail: String },
    /// The external custody provider could not be reached or is not configured.
    ProviderUnavailable { detail: String },
    /// Signing failed inside the backend.
    Signing { detail: String },
    /// The deployment's custody policy forbids this backend.
    CustodyPolicy { detail: String },
}

impl fmt::Display for KeyBackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyBackendError::NoKeyMaterial => write!(f, "no signing key stored in this wallet"),
            KeyBackendError::WrongPassword => {
                write!(f, "wallet password does not unlock the signing key")
            }
            KeyBackendError::Unsupported { detail } => write!(f, "unsupported: {detail}"),
            KeyBackendError::ProviderUnavailable { detail } => {
                write!(f, "custody provider unavailable: {detail}")
            }
            KeyBackendError::Signing { detail } => write!(f, "signing failed: {detail}"),
            KeyBackendError::CustodyPolicy { detail } => write!(f, "custody policy: {detail}"),
        }
    }
}

impl Error for KeyBackendError {}

/// A source of signatures for one account.
pub trait KeyBackend: Send + Sync {
    /// Stable identifier for logs and telemetry, e.g. `software-keystore`.
    fn backend_id(&self) -> &'static str;

    /// Whether the private key ever exists in this process.
    fn custodian(&self) -> Custodian;

    /// The account address this backend signs for.
    fn address(&self) -> &str;

    /// Public key bytes used to verify this backend's signatures.
    fn public_key(&self) -> Result<Vec<u8>, KeyBackendError>;

    /// Sign a transaction payload (see `bleep_crypto::tx_signer::tx_payload_v2`).
    fn sign_payload(&self, payload: &[u8]) -> Result<Vec<u8>, KeyBackendError>;
}

/// Signs with key material unlocked from an encrypted wallet file.
pub struct SoftwareKeyBackend {
    address: String,
    public_key: Vec<u8>,
    signing_key: Zeroizing<Vec<u8>>,
}

impl SoftwareKeyBackend {
    /// Build a backend from already-unlocked key material.
    ///
    /// Prefer [`SoftwareKeyBackend::unlock`] in production code: this constructor
    /// exists for tests and for callers that manage unlocking themselves.
    pub fn new(
        address: impl Into<String>,
        public_key: Vec<u8>,
        signing_key: Zeroizing<Vec<u8>>,
    ) -> Self {
        Self {
            address: address.into(),
            public_key,
            signing_key,
        }
    }

    /// Unlock `wallet` with `password` and use its signing key.
    pub fn unlock(wallet: &EncryptedWallet, password: &str) -> Result<Self, KeyBackendError> {
        if !wallet.can_sign() {
            return Err(KeyBackendError::NoKeyMaterial);
        }
        let signing_key = wallet
            .unlock(password)
            .map_err(|_| KeyBackendError::WrongPassword)?;
        Ok(Self::new(
            wallet.address.clone(),
            wallet.falcon_keys.clone(),
            signing_key,
        ))
    }
}

impl KeyBackend for SoftwareKeyBackend {
    fn backend_id(&self) -> &'static str {
        "software-keystore"
    }

    fn custodian(&self) -> Custodian {
        Custodian::Software
    }

    fn address(&self) -> &str {
        &self.address
    }

    fn public_key(&self) -> Result<Vec<u8>, KeyBackendError> {
        if self.public_key.is_empty() {
            return Err(KeyBackendError::NoKeyMaterial);
        }
        Ok(self.public_key.clone())
    }

    fn sign_payload(&self, payload: &[u8]) -> Result<Vec<u8>, KeyBackendError> {
        if self.signing_key.is_empty() {
            return Err(KeyBackendError::NoKeyMaterial);
        }
        bleep_crypto::tx_signer::sign_tx_payload_for_address(
            payload,
            self.signing_key.as_slice(),
            &self.address,
        )
        .map_err(|detail| KeyBackendError::Signing { detail })
    }
}

/// Deployment-level custody requirement.
///
/// Set `BLEEP_WALLET_REQUIRE_HARDWARE_CUSTODY=1` on validator hosts whose policy
/// says keys must not sit in the node process. [`enforce_custody_policy`] then
/// refuses software backends, which turns "we forgot to configure the HSM" from a
/// silent downgrade into a startup error.
pub fn hardware_custody_required() -> bool {
    std::env::var("BLEEP_WALLET_REQUIRE_HARDWARE_CUSTODY")
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            )
        })
        .unwrap_or(false)
}

/// Refuse a backend that violates the custody requirement.
///
/// `hardware_required` is passed explicitly so the check is testable without
/// mutating the process environment; call [`hardware_custody_required`] for the
/// deployment default.
pub fn enforce_custody_policy(
    backend: &dyn KeyBackend,
    hardware_required: bool,
) -> Result<(), KeyBackendError> {
    if hardware_required && backend.custodian() == Custodian::Software {
        return Err(KeyBackendError::CustodyPolicy {
            detail: format!(
                "backend '{}' keeps key material in software but this deployment requires hardware custody",
                backend.backend_id()
            ),
        });
    }
    Ok(())
}

/// What a deployment must supply to use external custody.
///
/// This type documents the contract a PKCS#11/KMS backend has to satisfy; it is
/// deliberately not a backend itself (see the module documentation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareKeyBackendRequirement {
    /// Path to the vendor PKCS#11 shared object, or a KMS endpoint description.
    pub provider: String,
    /// Key label/handle inside the provider.
    pub key_label: String,
    /// Environment variable that holds the PIN or provider credential — never the
    /// credential itself, so it stays out of config files and logs.
    pub credential_env: String,
}

impl HardwareKeyBackendRequirement {
    /// Read the requirement from the environment.
    ///
    /// Returns `Ok(None)` when no provider is configured, and an error when the
    /// provider is named but its credential variable is empty — a half-configured
    /// HSM must not be mistaken for a working one.
    pub fn from_env() -> Result<Option<Self>, KeyBackendError> {
        let Ok(provider) = std::env::var("BLEEP_WALLET_HSM_PROVIDER") else {
            return Ok(None);
        };
        if provider.trim().is_empty() {
            return Ok(None);
        }
        let key_label = std::env::var("BLEEP_WALLET_HSM_KEY_LABEL").unwrap_or_default();
        if key_label.trim().is_empty() {
            return Err(KeyBackendError::ProviderUnavailable {
                detail: "BLEEP_WALLET_HSM_PROVIDER is set but BLEEP_WALLET_HSM_KEY_LABEL is empty"
                    .to_string(),
            });
        }
        let credential_env = std::env::var("BLEEP_WALLET_HSM_CREDENTIAL_ENV")
            .unwrap_or_else(|_| "BLEEP_WALLET_HSM_PIN".to_string());
        let credential_present = std::env::var(&credential_env)
            .map(|value| !value.trim().is_empty())
            .unwrap_or(false);
        if !credential_present {
            return Err(KeyBackendError::ProviderUnavailable {
                detail: format!("custody credential variable {credential_env} is empty"),
            });
        }
        Ok(Some(Self {
            provider,
            key_label,
            credential_env,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct StubHardwareBackend {
        address: String,
    }

    impl KeyBackend for StubHardwareBackend {
        fn backend_id(&self) -> &'static str {
            "stub-hsm"
        }

        fn custodian(&self) -> Custodian {
            Custodian::Hardware
        }

        fn address(&self) -> &str {
            &self.address
        }

        fn public_key(&self) -> Result<Vec<u8>, KeyBackendError> {
            Ok(vec![1, 2, 3])
        }

        fn sign_payload(&self, _payload: &[u8]) -> Result<Vec<u8>, KeyBackendError> {
            Err(KeyBackendError::ProviderUnavailable {
                detail: "stub".to_string(),
            })
        }
    }

    /// Real SPHINCS+ key material, so signing and verification exercise the
    /// production algorithms rather than placeholder bytes.
    fn software_backend() -> SoftwareKeyBackend {
        let (public_key, signing_key) =
            bleep_crypto::quantum_resistance::generate_sphincs_keypair().unwrap();
        let address = bleep_crypto::tx_signer::derive_account_address(&public_key);
        SoftwareKeyBackend::new(address, public_key, Zeroizing::new(signing_key))
    }

    #[test]
    fn software_backend_signs_payloads_that_verify() {
        let backend = software_backend();
        let payload = b"transaction payload";
        let signature = backend.sign_payload(payload).unwrap();
        let public_key = backend.public_key().unwrap();
        assert!(bleep_crypto::tx_signer::verify_tx_signature_for_address(
            payload,
            &signature,
            &public_key,
            backend.address()
        ));
    }

    #[test]
    fn unlocking_a_wallet_yields_a_backend_that_signs() {
        let (public_key, signing_key) =
            bleep_crypto::quantum_resistance::generate_sphincs_keypair().unwrap();
        let wallet =
            EncryptedWallet::with_signing_key_encrypted(public_key, &signing_key, vec![], "pw")
                .unwrap();

        let backend = SoftwareKeyBackend::unlock(&wallet, "pw").unwrap();
        let payload = b"unlocked payload";
        let signature = backend.sign_payload(payload).unwrap();
        assert!(bleep_crypto::tx_signer::verify_tx_signature_for_address(
            payload,
            &signature,
            &backend.public_key().unwrap(),
            backend.address()
        ));

        let wrong = SoftwareKeyBackend::unlock(&wallet, "not-pw");
        assert!(matches!(wrong, Err(KeyBackendError::WrongPassword)));
    }

    #[test]
    fn empty_key_material_is_refused() {
        let backend = SoftwareKeyBackend::new("BLEEP1empty", vec![1, 2, 3], Zeroizing::new(vec![]));
        assert!(matches!(
            backend.sign_payload(b"x"),
            Err(KeyBackendError::NoKeyMaterial)
        ));
        let backend = SoftwareKeyBackend::new("BLEEP1empty", vec![], Zeroizing::new(vec![1]));
        assert!(matches!(
            backend.public_key(),
            Err(KeyBackendError::NoKeyMaterial)
        ));
    }

    #[test]
    fn custody_policy_refuses_software_when_hardware_is_required() {
        let backend = software_backend();
        assert!(enforce_custody_policy(&backend, false).is_ok());
        let error = enforce_custody_policy(&backend, true).unwrap_err();
        assert!(matches!(error, KeyBackendError::CustodyPolicy { .. }));

        let hardware = StubHardwareBackend {
            address: "BLEEP1hsm".to_string(),
        };
        assert!(enforce_custody_policy(&hardware, true).is_ok());
    }

    #[test]
    fn backend_reports_its_custodian_and_id() {
        let backend = software_backend();
        assert_eq!(backend.backend_id(), "software-keystore");
        assert_eq!(backend.custodian(), Custodian::Software);
        assert_eq!(Custodian::Hardware.as_str(), "hardware");
    }
}

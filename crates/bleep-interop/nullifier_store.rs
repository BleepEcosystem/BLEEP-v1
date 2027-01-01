//! bleep-interop/src/nullifier_store.rs
//! SA-C1 fix: Nullifier uniqueness for Layer 3 bridge
//!
//! Prevents double-spend on the L3 bridge by tracking spent nullifier hashes
//! in a RocksDB column family (`nullifier_store`).  Each `spend()` call is an
//! atomic read-then-write inside a RocksDB `WriteBatch`, so concurrent callers
//! cannot race past the uniqueness check.
//!
//! ## Column-family layout
//! ```text
//! CF: "nullifier_store"
//!   key:   nullifier bytes   (32 bytes, big-endian)
//!   value: b"1"              (single sentinel byte; presence = spent)
//! ```
//!
//! ## Thread safety
//! `GlobalNullifierSet` owns an `Arc<rocksdb::DB>`.  Cloning it shares the
//! same underlying DB handle — safe for multi-threaded node startup.

use std::path::Path;
use std::sync::Arc;

use bleep_connect_types::{BleepConnectError, BleepConnectResult};
use rocksdb::{
    ColumnFamilyDescriptor, Options, TransactionDB, TransactionDBOptions, TransactionOptions,
    WriteOptions,
};

/// Name of the RocksDB column family used for nullifier storage.
pub const CF_NULLIFIERS: &str = "nullifier_store";

// ── Error type ────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NullifierError {
    /// The nullifier was already recorded as spent.
    AlreadySpent([u8; 32]),
    /// A RocksDB I/O or serialisation error occurred.
    Store(String),
}

impl std::fmt::Display for NullifierError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NullifierError::AlreadySpent(n) => {
                write!(f, "nullifier already spent: {}", hex::encode(n))
            }
            NullifierError::Store(msg) => write!(f, "nullifier store error: {}", msg),
        }
    }
}

impl std::error::Error for NullifierError {}

// ── GlobalNullifierSet ────────────────────────────────────────────────────────

/// Persistent nullifier set backed by a RocksDB column family.
///
/// Constructed once at node startup via [`GlobalNullifierSet::open`] and shared
/// (via `Arc`) across all components that submit L3 bridge proofs.
#[derive(Clone)]
pub struct GlobalNullifierSet {
    db: Arc<TransactionDB>,
}

impl std::fmt::Debug for GlobalNullifierSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "GlobalNullifierSet {{ cf: \"{}\" }}", CF_NULLIFIERS)
    }
}

impl GlobalNullifierSet {
    // ── Constructors ─────────────────────────────────────────────────────────

    /// Open (or create) the nullifier store at `path`.
    ///
    /// Creates the `nullifier_store` column family if it does not yet exist.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, NullifierError> {
        let mut opts = Options::default();
        opts.create_if_missing(true);
        opts.create_missing_column_families(true);

        let cf_desc = ColumnFamilyDescriptor::new(CF_NULLIFIERS, Options::default());
        let transaction_opts = TransactionDBOptions::default();

        let db = TransactionDB::open_cf_descriptors(&opts, &transaction_opts, path, vec![cf_desc])
            .map_err(|e| NullifierError::Store(e.to_string()))?;

        log::info!("[NullifierStore] Opened RocksDB at CF '{}'", CF_NULLIFIERS);
        Ok(Self { db: Arc::new(db) })
    }

    /// Open an in-memory (temp-dir) nullifier store.  Used in tests and devnet.
    pub fn open_temp() -> Self {
        let tmp = std::env::temp_dir().join(format!(
            "bleep-nullifiers-{}-{}",
            std::process::id(),
            rand_suffix()
        ));
        Self::open(&tmp).expect("failed to open temp nullifier store")
    }

    // ── Core operations ───────────────────────────────────────────────────────

    /// Atomically mark `nullifier` as spent.
    ///
    /// Returns `Ok(())` on the first call for a given nullifier.
    /// Returns `Err(NullifierError::AlreadySpent)` on any subsequent call
    /// with the same nullifier — this is the SA-C1 double-spend guard.
    ///
    /// ## Atomicity
    /// The check and write happen inside a single `WriteBatch` flushed with
    /// `WriteOptions { sync: true }`, so a crash between check and write will
    /// replay correctly on restart.
    pub fn spend(&self, nullifier: [u8; 32]) -> Result<(), NullifierError> {
        let cf = self
            .db
            .cf_handle(CF_NULLIFIERS)
            .ok_or_else(|| NullifierError::Store("nullifier_store CF missing".into()))?;
        let mut write_opts = WriteOptions::default();
        write_opts.set_sync(true);
        let transaction = self
            .db
            .transaction_opt(&write_opts, &TransactionOptions::default());

        // `get_for_update` takes the RocksDB transaction lock for this key.
        // The existence check, sentinel write, and synchronous commit therefore
        // form one compare-and-spend operation across threads and processes.
        match transaction.get_for_update_cf(&cf, nullifier, true) {
            Ok(Some(_)) => return Err(NullifierError::AlreadySpent(nullifier)),
            Ok(None) => {}
            Err(e) => return Err(NullifierError::Store(e.to_string())),
        }
        transaction
            .put_cf(&cf, nullifier, b"1")
            .map_err(|e| NullifierError::Store(e.to_string()))?;
        transaction
            .commit()
            .map_err(|e| NullifierError::Store(e.to_string()))?;

        log::debug!(
            "[NullifierStore] Nullifier spent: {}",
            hex::encode(nullifier)
        );
        Ok(())
    }

    /// Return `true` if `nullifier` has already been marked spent.
    pub fn is_spent(&self, nullifier: &[u8; 32]) -> bool {
        let cf = match self.db.cf_handle(CF_NULLIFIERS) {
            Some(c) => c,
            None => return false,
        };
        matches!(self.db.get_cf(&cf, nullifier), Ok(Some(_)))
    }

    /// Count the total number of spent nullifiers (full scan — use sparingly).
    pub fn len(&self) -> usize {
        let cf = match self.db.cf_handle(CF_NULLIFIERS) {
            Some(c) => c,
            None => return 0,
        };
        self.db
            .iterator_cf(&cf, rocksdb::IteratorMode::Start)
            .count()
    }

    /// Returns `true` if no nullifiers have been recorded yet.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl bleep_connect_layer4_instant::NullifierSet for GlobalNullifierSet {
    fn try_spend(&self, nullifier: [u8; 32]) -> bool {
        self.spend(nullifier).is_ok()
    }

    fn is_spent(&self, nullifier: &[u8; 32]) -> bool {
        GlobalNullifierSet::is_spent(self, nullifier)
    }

    fn try_spend_checked(&self, nullifier: [u8; 32]) -> BleepConnectResult<bool> {
        match self.spend(nullifier) {
            Ok(()) => Ok(true),
            Err(NullifierError::AlreadySpent(_)) => Ok(false),
            Err(NullifierError::Store(message)) => Err(BleepConnectError::DatabaseError(message)),
        }
    }

    fn is_spent_checked(&self, nullifier: &[u8; 32]) -> BleepConnectResult<bool> {
        let cf = self
            .db
            .cf_handle(CF_NULLIFIERS)
            .ok_or_else(|| BleepConnectError::DatabaseError("nullifier_store CF missing".into()))?;
        self.db
            .get_cf(&cf, nullifier)
            .map(|value| value.is_some())
            .map_err(|error| BleepConnectError::DatabaseError(error.to_string()))
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn rand_suffix() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0)
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> GlobalNullifierSet {
        GlobalNullifierSet::open_temp()
    }

    #[test]
    fn first_spend_succeeds() {
        let ns = store();
        assert!(ns.spend([0xAA; 32]).is_ok());
    }

    #[test]
    fn double_spend_rejected() {
        let ns = store();
        ns.spend([0xBB; 32]).unwrap();
        let err = ns.spend([0xBB; 32]).unwrap_err();
        assert!(matches!(err, NullifierError::AlreadySpent(_)));
    }

    #[test]
    fn different_nullifiers_both_succeed() {
        let ns = store();
        ns.spend([0x01; 32]).unwrap();
        ns.spend([0x02; 32]).unwrap();
        assert_eq!(ns.len(), 2);
    }

    #[test]
    fn is_spent_reflects_state() {
        let ns = store();
        let n = [0xCC; 32];
        assert!(!ns.is_spent(&n));
        ns.spend(n).unwrap();
        assert!(ns.is_spent(&n));
    }

    #[test]
    fn layer3_nullifier_uniqueness() {
        // Reproduce the SA-C1 scenario: same proof submitted twice.
        let ns = store();
        let nullifier = [0xDE; 32];
        ns.spend(nullifier)
            .expect("first proof submission must succeed");
        let result = ns.spend(nullifier);
        assert!(
            matches!(result, Err(NullifierError::AlreadySpent(_))),
            "second submission with same nullifier must be rejected (SA-C1)"
        );
    }

    #[test]
    fn clone_shares_same_db() {
        let ns = store();
        let ns2 = ns.clone();
        ns.spend([0x11; 32]).unwrap();
        // The clone should see the same spent nullifier.
        assert!(ns2.is_spent(&[0x11; 32]));
    }

    #[test]
    fn concurrent_clones_have_exactly_one_spender() {
        let ns = store();
        let nullifier = [0x77; 32];
        let mut handles = Vec::new();
        for _ in 0..8 {
            let clone = ns.clone();
            handles.push(std::thread::spawn(move || clone.spend(nullifier)));
        }
        let results: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert!(results.iter().all(|result| {
            result.is_ok() || matches!(result, Err(NullifierError::AlreadySpent(_)))
        }));
    }

    #[test]
    fn spent_nullifier_survives_reopen() {
        let path = std::env::temp_dir().join(format!(
            "bleep-nullifier-reopen-{}-{}",
            std::process::id(),
            rand_suffix()
        ));
        {
            let ns = GlobalNullifierSet::open(&path).unwrap();
            ns.spend([0x88; 32]).unwrap();
        }
        let reopened = GlobalNullifierSet::open(&path).unwrap();
        assert!(reopened.is_spent(&[0x88; 32]));
        assert!(matches!(
            reopened.spend([0x88; 32]),
            Err(NullifierError::AlreadySpent(_))
        ));
        drop(reopened);
        let _ = std::fs::remove_dir_all(path);
    }
}

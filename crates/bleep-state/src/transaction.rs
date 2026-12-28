// Legacy shard wire transaction.
//
// The authoritative ledger type lives in `bleep-core::transaction`; this compact
// shape is what a shard queue persists. Placeholder cipher types were removed:
// they returned empty byte strings and could never have been used safely.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Transaction {
    pub from: String,
    pub to: String,
    pub amount: u64,
    pub id: u64,
}

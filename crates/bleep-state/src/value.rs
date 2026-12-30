//! Canonical value representation and its narrow compatibility boundary.
//!
//! Ledger balances, shard projections, and transfer arithmetic use [`Value`]
//! (`u128` micro-BLEEP). Compact wire transactions and the legacy core balance
//! view still expose `u64`; conversion happens only at those explicit edges and
//! is checked rather than truncating.

/// Canonical value: micro-BLEEP in the ledger's wide integer representation.
pub type Value = u128;

/// Protocol supply cap in micro-BLEEP (200,000,000 BLEEP at eight decimals).
pub const MAX_SUPPLY: Value = 200_000_000 * 100_000_000;

/// A value that cannot be represented by the legacy `u64` compatibility API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValueRangeError {
    /// The value rejected by the compatibility conversion.
    pub value: Value,
}

impl std::fmt::Display for ValueRangeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "value {} does not fit the u64 compatibility representation",
            self.value
        )
    }
}

impl std::error::Error for ValueRangeError {}

/// Widen a compact wire amount without changing its value.
///
/// This is lossless because every `u64` is representable by `u128`.
pub fn widen_wire_amount(amount: u64) -> Value {
    u128::from(amount)
}

/// Narrow a ledger balance to the legacy `u64` compatibility representation.
///
/// Never use a truncating cast here: an out-of-range balance must be reported
/// to the caller instead of being wrapped into a different value.
pub fn narrow_balance(balance: Value) -> Result<u64, ValueRangeError> {
    u64::try_from(balance).map_err(|_| ValueRangeError { value: balance })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_widening_is_lossless_and_narrowing_is_checked() {
        assert_eq!(widen_wire_amount(u64::MAX), u128::from(u64::MAX));
        assert_eq!(narrow_balance(u128::from(u64::MAX)).unwrap(), u64::MAX);
        assert!(narrow_balance(u128::from(u64::MAX) + 1).is_err());
    }

    #[test]
    fn supply_cap_uses_the_same_eight_decimal_unit_as_the_ledger() {
        assert_eq!(MAX_SUPPLY, 200_000_000 * 100_000_000u128);
        assert!(MAX_SUPPLY < u128::from(u64::MAX));
    }
}

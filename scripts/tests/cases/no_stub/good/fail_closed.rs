// Must be accepted: unimplemented paths fail closed with a typed error.
pub fn verify_source_inclusion(chain: &str) -> Result<bool, String> {
    Err(format!("no inclusion verifier implemented for chain {chain}"))
}

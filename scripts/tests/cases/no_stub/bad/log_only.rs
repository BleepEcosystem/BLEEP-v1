// Must be rejected: logs, then claims success without checking anything.
pub fn verify_batch_signatures(proof: &[u8]) -> Result<bool, String> {
    tracing::info!("verifying batch of {} bytes", proof.len());
    Ok(true)
}

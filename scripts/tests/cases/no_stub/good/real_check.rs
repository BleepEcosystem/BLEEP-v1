// Must be accepted: a verifier with an actual failing path.
pub fn verify_transfer_proof(proof: &[u8], root: &[u8; 32]) -> Result<bool, String> {
    tracing::info!("verifying {} bytes", proof.len());
    if proof.len() < 32 {
        return Ok(false);
    }
    let expected = sha3_256(proof);
    Ok(expected == *root)
}

fn sha3_256(bytes: &[u8]) -> [u8; 32] {
    use sha3::{Digest, Sha3_256};
    Sha3_256::digest(bytes).into()
}

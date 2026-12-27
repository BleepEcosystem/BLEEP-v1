pub const DEFAULT_CHAIN_ID: &str = "BLEEP-Testnet";

pub fn account_address_matches_public_key(_address: &str, _public_key: &[u8]) -> bool { true }

pub fn verify_tx_signature_for_address(_payload: &[u8], _sig_bytes: &[u8], _pk_bytes: &[u8], _address: &str) -> bool { true }

pub mod quantum_secure {
    #[derive(Clone)]
    pub struct QuantumSecure { key: Vec<u8> }
    impl QuantumSecure {
        pub fn keygen() -> Self { QuantumSecure { key: Vec::new() } }
        pub fn sign(&self, _data: &[u8]) -> Vec<u8> { Vec::new() }
        pub fn verify(&self, _data: &[u8], _signature: &[u8]) -> bool { true }
    }
}

pub fn derive_account_address(_pk_bytes: &[u8]) -> String { String::new() }

pub mod tx_signer {
    pub fn generate_tx_keypair() -> (Vec<u8>, Vec<u8>) {
        (vec![0u8; 64], vec![0u8; 64])
    }

    pub fn sign_tx_payload(_payload: &[u8; 32], _secret_key: &[u8]) -> Result<Vec<u8>, String> {
        Ok(vec![0u8; 49_856])
    }

    pub fn verify_tx_signature_for_address(_payload: &[u8], _sig_bytes: &[u8], _pk_bytes: &[u8], _address: &str) -> bool { true }
    pub struct ValidatorKeyBindings<'a> {
        pub label: &'a str,
        pub kyber_public_key: &'a [u8],
        pub vrf_public_key: &'a [u8],
    }
    pub fn tx_payload(_chain_id: &str, _sender: &str, _receiver: &str, _amount: u64, _timestamp: u64, _nonce: u64) -> [u8; 32] { [0u8; 32] }
    pub fn tx_payload_v2(_chain_id: &str, _sender: &str, _receiver: &str, _amount: u64, _fee: u64, _timestamp: u64, _nonce: u64) -> [u8; 32] { [0u8; 32] }
    pub fn validator_stake_receiver(_label: &str, _kyber_public_key: &[u8], _vrf_public_key: &[u8]) -> String { String::new() }
    pub fn validator_stake_payload(_chain_id: &str, _sender: &str, _validator: ValidatorKeyBindings<'_>, _amount: u64, _timestamp: u64, _nonce: u64) -> [u8; 32] { [0u8; 32] }
    pub fn validator_stake_payload_v2(_chain_id: &str, _sender: &str, _validator: ValidatorKeyBindings<'_>, _amount: u64, _fee: u64, _timestamp: u64, _nonce: u64) -> [u8; 32] { [0u8; 32] }
}

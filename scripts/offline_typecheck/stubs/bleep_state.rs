pub mod state_manager {
    pub type StateResult<T> = Result<T, String>;
    pub struct StateManager;
    impl StateManager {
        pub fn new() -> Self { StateManager }
        pub fn get_balance(&self, _address: &str) -> u128 { 0 }
        pub fn get_nonce(&self, _address: &str) -> u64 { 0 }
        pub fn open(_path: std::path::PathBuf) -> StateResult<Self> {
            Ok(StateManager)
        }

        pub fn set_balance(&mut self, _address: &str, _balance: u128) -> StateResult<()> {
            Ok(())
        }

        pub fn validate_transaction_timestamp(&self, _timestamp: u64) -> StateResult<()> { Ok(()) }
    }
}

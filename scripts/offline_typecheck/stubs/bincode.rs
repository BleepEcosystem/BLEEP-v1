pub struct Configuration;
pub mod config {
    pub fn standard() -> super::Configuration { super::Configuration }
}
pub mod serde {
    #[derive(Debug)]
    pub struct EncodeError;
    impl std::fmt::Display for EncodeError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "stub encode error") }
    }
    pub fn encode_to_vec<T, C>(_value: T, _configuration: C) -> Result<Vec<u8>, EncodeError> { Ok(Vec::new()) }
}

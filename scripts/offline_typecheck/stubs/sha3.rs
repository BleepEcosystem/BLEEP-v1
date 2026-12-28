//! Stand-in for `sha3`.
//!
//! NOT SHA3-256: this is a deterministic, non-cryptographic accumulator. It keeps
//! the harness honest about *distinctness* (different byte streams give different
//! digests, so domain-separation and field-ordering bugs still show up) while
//! making no claim about real hash values. Any test that asserts a concrete digest
//! must not be run against this stub.
pub struct Output([u8; 32]);

impl From<Output> for [u8; 32] {
    fn from(output: Output) -> Self {
        output.0
    }
}

impl AsRef<[u8]> for Output {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

pub struct Sha3_256 {
    state: [u8; 32],
    length: u64,
}

pub trait Digest {
    fn new() -> Self;
    fn update(&mut self, data: impl AsRef<[u8]>);
    fn finalize(self) -> Output;
}

impl Digest for Sha3_256 {
    fn new() -> Self {
        Sha3_256 {
            state: [0u8; 32],
            length: 0,
        }
    }

    fn update(&mut self, data: impl AsRef<[u8]>) {
        for byte in data.as_ref() {
            let slot = (self.length % 32) as usize;
            // FNV-1a style mix, folded into the rolling state.
            self.state[slot] = self.state[slot]
                .wrapping_mul(167)
                .wrapping_add(*byte)
                .wrapping_add((self.length as u8).wrapping_mul(31));
            self.length = self.length.wrapping_add(1);
        }
        let length = self.length.to_le_bytes();
        for (slot, byte) in length.iter().enumerate() {
            self.state[24 + slot] ^= *byte;
        }
    }

    fn finalize(self) -> Output {
        Output(self.state)
    }
}

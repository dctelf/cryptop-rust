use crate::random::random_key;
use crate::padding;
use rand;
use base64::{engine::general_purpose::STANDARD, Engine as _};

pub struct SecretKeyOracle {
    key: [u8; 16],
    iv: [u8; 16],

}

impl SecretKeyOracle {
    pub fn new() -> Self {
        SecretKeyOracle { 
            key: random_key(),
            iv: random_key()
        }
    }

    #[cfg(test)]
    pub(crate) fn with_key() -> Self {
        // just use the same bytes for iv & key to test here
        let key = b"YELLOW SUBMARINE";
        SecretKeyOracle { 
            key: *key,
            iv: *key
        }

    }

    pub fn randmode_encrypt(&self, ptext: &[u8]) -> Vec<u8> {

        let pre_len: usize = rand::random_range(5..=10);
        let post_len: usize = rand::random_range(5..=10);

        let mut prefix = vec![0u8; pre_len];
        rand::fill(&mut prefix[..]);
        let mut suffix = vec![0u8; post_len];
        rand::fill(&mut suffix[..]);

        let oracle_ptext: Vec<u8> = padding::pkcs7_pad(&[prefix.as_slice(), ptext, suffix.as_slice()].concat(), 16);

        if rand::random::<bool>() {
            println!("invoked ecb mode");
            // ecb mode
            crate::aesmodes::aes_128_ecb_encrypt(self.key, &oracle_ptext)
        } else {
            println!("invoked cbc mode");
            crate::aesmodes::aes_128_cbc_encrypt(self.key, self.iv, &oracle_ptext)
        }

    }

    pub fn unknownsuffix_ecbencrypt(&self, ptext: &[u8]) -> Vec<u8> {

        let unknown = "Um9sbGluJyBpbiBteSA1LjAKV2l0aCBteSByYWctdG9wIGRvd24gc28gbXkgaGFpciBjYW4gYmxvdwpUaGUgZ2lybGllcyBvbiBzdGFuZGJ5IHdhdmluZyBqdXN0IHRvIHNheSBoaQpEaWQgeW91IHN0b3A/IE5vLCBJIGp1c3QgZHJvdmUgYnkK";
        let ctext_bytes: Vec<u8> = STANDARD.decode(unknown).unwrap();
        
        let oracle_ptext = padding::pkcs7_pad(&[ptext, ctext_bytes.as_slice()].concat(), 16);

        crate::aesmodes::aes_128_ecb_encrypt(self.key, &oracle_ptext)

    }

}


#[cfg(test)]
mod tests {
    use super::*;

    fn padded_len(n: usize) -> usize {
        (n / 16 + 1) * 16 // PKCS#7 always adds 1..=16 bytes
    }

    #[test]
    fn oracle_output_is_block_aligned_and_in_expected_range() {
        let oracle = SecretKeyOracle::with_key();
        let input = b"some test input";
        for _ in 0..100 {
            let ct = oracle.randmode_encrypt(input);
            assert_eq!(ct.len() % 16, 0);
            assert!(
                ct.len() >= padded_len(input.len() + 10) && ct.len() <= padded_len(input.len() + 20),
                "unexpected ciphertext length {}", ct.len()
            );
        }
    }

    #[test]
    fn oracle_handles_empty_input() {
        let oracle = SecretKeyOracle::with_key();
        for _ in 0..100 {
            let len = oracle.randmode_encrypt(&[]).len();
            assert!(len == 16 || len == 32, "unexpected length {}", len);
        }
    }

    #[test]
    fn new_oracles_get_random_keys() {
        let a = SecretKeyOracle::new();
        let b = SecretKeyOracle::new();
        assert_ne!(a.key, b.key);
        assert_ne!(a.key, a.iv);
    }
}
use std::fmt;

#[derive(Debug, PartialEq)]
pub enum FixedxorError {
    LengthMismatch
}

// 
impl fmt::Display for FixedxorError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            FixedxorError::LengthMismatch => write!(f, "inputs are of differing lengths"),
            
        }
    }    
}


pub fn fixed_xor(in1: &[u8], in2: &[u8]) -> Result<Vec<u8>, FixedxorError> {
    if in1.len() != in2.len() {
        return Err(FixedxorError::LengthMismatch);
    }

    Ok(in1.iter()
        .zip(in2.iter())
        .map(|(x, y) | x ^ y)
        .collect())


}

pub fn single_byte_xor(in1: &[u8], key: u8) -> Vec<u8> {
    in1.iter().map(|x| x ^ key).collect()
}

pub fn rkey_xor(ptext: &[u8], key: &[u8]) -> Vec<u8> {
    // 
    assert!(!key.is_empty());
    let keylen = key.len();
    let mut ctext = Vec::new();
    for (index, ptbyte) in ptext.iter().enumerate() {
        ctext.push(ptbyte ^ key[index%keylen]);

    }
    ctext
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xor_empty_inputs() {
        assert_eq!(fixed_xor(&[], &[]), Ok(vec![]));
    }

    #[test]
    fn xor_bit_patterns() {
        // each bit position: 1^1=0, 1^0=1, 0^1=1, 0^0=0
        assert_eq!(fixed_xor(&[0b1100_1100], &[0b1010_1010]), Ok(vec![0b0110_0110]));
    }

    #[test]
    fn xor_with_self_is_zero() {
        let a = b"abcdefghijklmnop";
        assert_eq!(fixed_xor(a, a), Ok(vec![0u8; 16]));
    }

    #[test]
    fn xor_with_zeros_is_identity() {
        let a = b"0123456789";
        assert_eq!(fixed_xor(a, &[0u8; 10]), Ok(a.to_vec()));
    }

    #[test]
    fn xor_with_ones_inverts() {
        let a: [u8; 5] = [0x00, 0x0f, 0xf0, 0xff, 0x5a];
        let expected: Vec<u8> = a.iter().map(|b| !b).collect();
        assert_eq!(fixed_xor(&a, &[0xff; 5]), Ok(expected));
    }

    #[test]
    fn xor_is_commutative() {
        let a = b"abcdefgh";
        let b = b"12345678";
        assert_eq!(fixed_xor(a, b), fixed_xor(b, a));
    }

    #[test]
    fn xor_twice_restores_original() {
        // (a ^ b) ^ b == a
        let a = b"abcdefgh";
        let b = b"12345678";
        let once = fixed_xor(a, b).unwrap();
        assert_eq!(fixed_xor(&once, b), Ok(a.to_vec()));
    }

    #[test]
    fn xor_rejects_length_mismatch() {
        // both directions, plus empty vs non-empty
        assert_eq!(fixed_xor(b"abc", b"ab"), Err(FixedxorError::LengthMismatch));
        assert_eq!(fixed_xor(b"ab", b"abc"), Err(FixedxorError::LengthMismatch));
        assert_eq!(fixed_xor(b"", b"a"), Err(FixedxorError::LengthMismatch));
    }

    #[test]
    fn single_byte_xor_empty_input() {
        assert_eq!(single_byte_xor(&[], 0x41), Vec::<u8>::new());
    }

    #[test]
    fn single_byte_xor_preserves_length() {
        let a = b"abcdefghij";
        assert_eq!(single_byte_xor(a, 0x5a).len(), a.len());
    }

    #[test]
    fn single_byte_xor_known_values() {
        // 0x61 ('a') ^ 0x20 = 0x41 ('A'), etc.: XOR with 0x20 flips ASCII letter case
        assert_eq!(single_byte_xor(b"abcXYZ", 0x20), b"ABCxyz".to_vec());
        assert_eq!(single_byte_xor(&[0b1100_1100, 0b0000_1111], 0b1010_1010),
                   vec![0b0110_0110, 0b1010_0101]);
    }

    #[test]
    fn single_byte_xor_zero_key_is_identity() {
        let a = b"abcdefgh";
        assert_eq!(single_byte_xor(a, 0x00), a.to_vec());
    }

    #[test]
    fn single_byte_xor_ff_key_inverts() {
        let a: [u8; 4] = [0x00, 0x0f, 0xf0, 0x5a];
        assert_eq!(single_byte_xor(&a, 0xff), vec![0xff, 0xf0, 0x0f, 0xa5]);
    }

    #[test]
    fn single_byte_xor_input_equal_to_key_gives_zeros() {
        assert_eq!(single_byte_xor(&[0x7e; 8], 0x7e), vec![0u8; 8]);
    }

    #[test]
    fn single_byte_xor_twice_restores_original_for_every_key() {
        // (a ^ k) ^ k == a, checked across all 256 possible keys
        let a = b"abcdefgh12345678";
        for key in 0..=255u8 {
            let once = single_byte_xor(a, key);
            assert_eq!(single_byte_xor(&once, key), a.to_vec(), "failed for key {:#04x}", key);
        }
    }

    #[test]
    fn single_byte_xor_matches_fixed_xor_with_repeated_key() {
        // cross-check: single-byte XOR == fixed XOR against a buffer of the key repeated
        let a = b"abcdefgh";
        let key = 0x3c;
        assert_eq!(single_byte_xor(a, key), fixed_xor(a, &[key; 8]).unwrap());
    }


}
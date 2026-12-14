use aes::Aes128;
use aes::cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use crate::xor;

pub fn aes_128_ecb_decrypt(key: [u8; 16], ctext: &[u8]) -> Vec<u8> {
    // works on the basis that the ctext must be a multiple of 16 bytes, or panic!
    assert_eq!(ctext.len() > 0, true, "Ciphertext cannot be 0 bytes");
    assert_eq!(ctext.len()%16, 0, "Ciphertext length must be a multiple of 128 bits (16 bytes)");
    
    
    // create the requisite Aes128 object
    let cipher = Aes128::new(&Array::from(key));

    /* code here to wok through the ctext in 16 byte blocks and push ptext onto return Vec */
    let mut ptext: Vec<u8> = Vec::with_capacity(ctext.len());
    for block in ctext.chunks_exact(16) {
        let block: &[u8; 16] = block.try_into().expect("chunks_exact(16) yields 16-byte blocks");
        ptext.extend_from_slice(&single_block_aes_128_decrypt(&cipher, block));
    }
    ptext


}

pub fn aes_128_ecb_encrypt(key: [u8; 16], ptext: &[u8]) -> Vec<u8> {
    // works on the basis that the ptext must already be padded to a multiple of 16 bytes, or panic!
    assert!(!ptext.is_empty(), "Plaintext cannot be 0 bytes");
    assert_eq!(ptext.len() % 16, 0, "Plaintext length must be a multiple of 128 bits (16 bytes)");

    // create the requisite Aes128 object
    let cipher = Aes128::new(&Array::from(key));

    // work through the ptext in 16 byte blocks and push ctext onto return Vec
    let mut ctext: Vec<u8> = Vec::with_capacity(ptext.len());
    for block in ptext.chunks_exact(16) {
        let block: &[u8; 16] = block.try_into().expect("chunks_exact(16) yields 16-byte blocks");
        ctext.extend_from_slice(&single_block_aes_128_encrypt(&cipher, block));
    }
    ctext
}


pub fn single_block_aes_128_decrypt(cipher: &Aes128, ctext: &[u8; 16]) -> [u8; 16] {
    
    let mut block = Array::from(*ctext);
    cipher.decrypt_block(&mut block);
    let mut out = [0u8; 16];
    out.copy_from_slice(&block);
    out

}

pub fn single_block_aes_128_encrypt(cipher: &Aes128, ptext: &[u8; 16]) -> [u8; 16] {
    
    let mut block = Array::from(*ptext);
    cipher.encrypt_block(&mut block);
    let mut out = [0u8; 16];
    out.copy_from_slice(&block);
    out

}

pub fn aes_128_cbc_encrypt(key: [u8; 16], iv: [u8; 16], ptext: &[u8]) -> Vec<u8> {
    // works on the basis that the ptext must be a multiple of 16 bytes, or panic!
    assert_eq!(ptext.len() > 0, true, "Plaintext cannot be 0 bytes");
    assert_eq!(ptext.len()%16, 0, "Plaintext length must be a multiple of 128 bits (16 bytes)");

    // create the requisite Aes128 object
    let cipher = Aes128::new(&Array::from(key));

    let mut ctext: Vec<u8> = Vec::with_capacity(ptext.len());
    let mut prior_block = iv;
    for block in ptext.chunks_exact(16) {
        let block: &[u8; 16] = block.try_into().expect("chunks_exact(16) yields 16-byte blocks");
        let encrypt_block: [u8; 16] = xor::fixed_xor(block, &prior_block).unwrap().try_into().expect("fixed xor of 16 byte array yields 16 bytes");
        let block_ctext = single_block_aes_128_encrypt(&cipher, &encrypt_block);
        ctext.extend_from_slice(&block_ctext);
        prior_block = block_ctext;
        
    }
    ctext

}

pub fn aes_128_cbc_decrypt(key: [u8; 16], iv: [u8; 16], ctext: &[u8]) -> Vec<u8> {
    // works on the basis that the ctext must be a multiple of 16 bytes, or panic!
    assert_eq!(ctext.len() > 0, true, "Ciphertext cannot be 0 bytes");
    assert_eq!(ctext.len()%16, 0, "Ciphertext length must be a multiple of 128 bits (16 bytes)");

    // create the requisite Aes128 object
    let cipher = Aes128::new(&Array::from(key));

    let mut ptext: Vec<u8> = Vec::with_capacity(ctext.len());
    let mut prior_block = iv;
    for block in ctext.chunks_exact(16) {
        let block: &[u8; 16] = block.try_into().expect("chunks_exact(16) yields 16-byte blocks");
        let block_aes_decrypt = single_block_aes_128_decrypt(&cipher, block);
        let block_ptext: [u8; 16] = xor::fixed_xor(&block_aes_decrypt, &prior_block).unwrap().try_into().expect("fixed xor of 16 byte array yields 16 bytes");
        ptext.extend_from_slice(&block_ptext);
        prior_block = *block;

    }
    ptext

}






#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::hex_to_bytes;
    use std::collections::HashSet;

    // NIST SP 800-38A, F.2.1 CBC-AES128.Encrypt
    const NIST_KEY: &str = "2b7e151628aed2a6abf7158809cf4f3c";
    const NIST_IV: &str = "000102030405060708090a0b0c0d0e0f";
    const NIST_PT: &str = concat!(
        "6bc1bee22e409f96e93d7e117393172a",
        "ae2d8a571e03ac9c9eb76fac45af8e51",
        "30c81c46a35ce411e5fbc1191a0a52ef",
        "f69f2445df4f9b17ad2b417be66c3710",
    );
    const NIST_CT: &str = concat!(
        "7649abac8119b246cee98e9b12e9197d",
        "5086cb9b507219ee95db113a917678b2",
        "73bed6b8e3c1743b7116e69e22229516",
        "3ff1caa1681fac09120eca307586e1a7",
    );

    fn arr16(hex: &str) -> [u8; 16] {
        hex_to_bytes(hex).unwrap().try_into().unwrap()
    }

    fn nist_inputs() -> ([u8; 16], [u8; 16], Vec<u8>) {
        (arr16(NIST_KEY), arr16(NIST_IV), hex_to_bytes(NIST_PT).unwrap())
    }

    #[test]
    fn cbc_encrypt_nist_vector() {
        let (key, iv, pt) = nist_inputs();
        assert_eq!(aes_128_cbc_encrypt(key, iv, &pt), hex_to_bytes(NIST_CT).unwrap());
    }

    #[test]
    fn cbc_encrypt_nist_first_block_only() {
        // a 1-block message must produce the first block of the 4-block vector
        let (key, iv, pt) = nist_inputs();
        let ct = hex_to_bytes(NIST_CT).unwrap();
        assert_eq!(aes_128_cbc_encrypt(key, iv, &pt[..16]), &ct[..16]);
    }

    #[test]
    fn cbc_encrypt_output_length_matches_input() {
        let (key, iv, _) = nist_inputs();
        for blocks in 1..=4 {
            let pt = vec![0x41u8; blocks * 16];
            assert_eq!(aes_128_cbc_encrypt(key, iv, &pt).len(), pt.len(), "{} blocks", blocks);
        }
    }

    #[test]
    fn cbc_encrypt_is_deterministic() {
        let (key, iv, pt) = nist_inputs();
        assert_eq!(aes_128_cbc_encrypt(key, iv, &pt), aes_128_cbc_encrypt(key, iv, &pt));
    }

    #[test]
    fn cbc_encrypt_identical_plaintext_blocks_give_distinct_ciphertext_blocks() {
        // the property that distinguishes CBC from ECB
        let (key, iv, _) = nist_inputs();
        let pt = [0x41u8; 64];
        let ct = aes_128_cbc_encrypt(key, iv, &pt);
        let unique: HashSet<&[u8]> = ct.chunks_exact(16).collect();
        assert_eq!(unique.len(), 4);
    }

    #[test]
    fn cbc_encrypt_iv_change_affects_every_block() {
        let (key, iv, pt) = nist_inputs();
        let mut iv2 = iv;
        iv2[0] ^= 0x01; // flip a single bit

        let a = aes_128_cbc_encrypt(key, iv, &pt);
        let b = aes_128_cbc_encrypt(key, iv2, &pt);
        for (i, (x, y)) in a.chunks_exact(16).zip(b.chunks_exact(16)).enumerate() {
            assert_ne!(x, y, "block {} unchanged after IV change", i);
        }
    }

    #[test]
    fn cbc_encrypt_change_propagates_forward_only() {
        // changing plaintext block 2 leaves blocks 0-1 alone, changes blocks 2 onwards
        let (key, iv, pt) = nist_inputs();
        let mut pt2 = pt.clone();
        pt2[32] ^= 0x01;

        let a = aes_128_cbc_encrypt(key, iv, &pt);
        let b = aes_128_cbc_encrypt(key, iv, &pt2);
        assert_eq!(&a[..32], &b[..32]);
        assert_ne!(&a[32..48], &b[32..48]);
        assert_ne!(&a[48..], &b[48..]);
    }

    #[test]
    fn cbc_encrypt_cross_check_with_ecb_decrypt() {
        // CBC definition: p[i] = D(c[i]) ^ c[i-1], with c[-1] = IV
        // checks the chaining using your independently tested ECB decrypt
        let (key, iv, pt) = nist_inputs();
        let ct = aes_128_cbc_encrypt(key, iv, &pt);
        let raw = aes_128_ecb_decrypt(key, &ct);

        let mut prev: &[u8] = &iv;
        for (i, (d, c)) in raw.chunks_exact(16).zip(ct.chunks_exact(16)).enumerate() {
            let p: Vec<u8> = d.iter().zip(prev).map(|(a, b)| a ^ b).collect();
            assert_eq!(p, &pt[i * 16..(i + 1) * 16], "block {}", i);
            prev = c;
        }
    }


    #[test]
    #[should_panic]
    fn cbc_encrypt_rejects_non_block_aligned_input() {
        let (key, iv, _) = nist_inputs();
        aes_128_cbc_encrypt(key, iv, &[0u8; 17]);
    }

    fn nist_ciphertext() -> Vec<u8> {
        hex_to_bytes(NIST_CT).unwrap()
    }

    #[test]
    fn cbc_decrypt_nist_vector() {
        // NIST SP 800-38A F.2.2 CBC-AES128.Decrypt (same values as F.2.1, reversed)
        let (key, iv, pt) = nist_inputs();
        assert_eq!(aes_128_cbc_decrypt(key, iv, &nist_ciphertext()), pt);
    }

    #[test]
    fn cbc_decrypt_nist_first_block_only() {
        let (key, iv, pt) = nist_inputs();
        let ct = nist_ciphertext();
        assert_eq!(aes_128_cbc_decrypt(key, iv, &ct[..16]), &pt[..16]);
    }

    #[test]
    fn cbc_round_trip_various_lengths() {
        let (key, iv, _) = nist_inputs();
        for blocks in 1..=5 {
            let pt: Vec<u8> = (0..(blocks * 16) as u8).collect();
            let ct = aes_128_cbc_encrypt(key, iv, &pt);
            assert_eq!(aes_128_cbc_decrypt(key, iv, &ct), pt, "{} blocks", blocks);
        }
    }

    #[test]
    fn cbc_decrypt_output_length_matches_input() {
        let (key, iv, _) = nist_inputs();
        let ct = nist_ciphertext();
        assert_eq!(aes_128_cbc_decrypt(key, iv, &ct).len(), ct.len());
    }

    #[test]
    fn cbc_decrypt_wrong_key_gives_garbage() {
        let (key, iv, pt) = nist_inputs();
        let mut wrong_key = key;
        wrong_key[0] ^= 0x01;
        let out = aes_128_cbc_decrypt(wrong_key, iv, &nist_ciphertext());
        for (i, (x, y)) in out.chunks_exact(16).zip(pt.chunks_exact(16)).enumerate() {
            assert_ne!(x, y, "block {} survived a wrong key", i);
        }
    }

    #[test]
    fn cbc_decrypt_wrong_iv_only_affects_first_block() {
        // p[0] = D(c[0]) ^ IV, so an IV error flips exactly the same bits in p[0]
        // and leaves every later block untouched
        let (key, iv, pt) = nist_inputs();
        let mut iv2 = iv;
        iv2[3] ^= 0x80;

        let out = aes_128_cbc_decrypt(key, iv2, &nist_ciphertext());

        let mut expected = pt.clone();
        expected[3] ^= 0x80;
        assert_eq!(out, expected);
    }

    #[test]
    fn cbc_decrypt_ciphertext_bit_flip_pattern() {
        // flipping a bit in c[1]:
        //  - p[0] unchanged
        //  - p[1] scrambled (whole block)
        //  - p[2] has exactly the same bit flipped (the basis of challenge 16)
        //  - p[3] unchanged
        let (key, iv, pt) = nist_inputs();
        let mut ct = nist_ciphertext();
        ct[16 + 5] ^= 0x01; // byte 5 of block 1

        let out = aes_128_cbc_decrypt(key, iv, &ct);

        assert_eq!(&out[..16], &pt[..16], "block 0 should be unaffected");
        assert_ne!(&out[16..32], &pt[16..32], "block 1 should be scrambled");

        let mut expected_block2 = pt[32..48].to_vec();
        expected_block2[5] ^= 0x01;
        assert_eq!(&out[32..48], &expected_block2[..], "block 2 should have exactly one bit flipped");

        assert_eq!(&out[48..], &pt[48..], "block 3 should be unaffected");
    }

    #[test]
    fn cbc_decrypt_cross_check_with_ecb_decrypt() {
        // p[i] = D(c[i]) ^ c[i-1] computed by hand from your ECB decrypt
        let (key, iv, _) = nist_inputs();
        let ct = nist_ciphertext();
        let raw = aes_128_ecb_decrypt(key, &ct);

        let mut expected = Vec::new();
        let mut prev: &[u8] = &iv;
        for (d, c) in raw.chunks_exact(16).zip(ct.chunks_exact(16)) {
            expected.extend(d.iter().zip(prev).map(|(a, b)| a ^ b));
            prev = c;
        }
        assert_eq!(aes_128_cbc_decrypt(key, iv, &ct), expected);
    }

    #[test]
    #[should_panic]
    fn cbc_decrypt_empty_input() {
        let (key, iv, _) = nist_inputs();
        aes_128_cbc_decrypt(key, iv, &[]);
    }

    #[test]
    #[should_panic]
    fn cbc_decrypt_rejects_non_block_aligned_input() {
        let (key, iv, _) = nist_inputs();
        aes_128_cbc_decrypt(key, iv, &[0u8; 33]);
    }

        // NIST SP 800-38A, F.1.1 ECB-AES128.Encrypt (same key and plaintext as the CBC vector)
    const NIST_ECB_CT: &str = concat!(
        "3ad77bb40d7a3660a89ecaf32466ef97",
        "f5d3d58503b9699de785895a96fdbaaf",
        "43b1cd7f598ece23881b00e3ed030688",
        "7b0c785e27e8ad3f8223207104725dd4",
    );

    #[test]
    fn ecb_encrypt_nist_vector() {
        let (key, _, pt) = nist_inputs();
        assert_eq!(aes_128_ecb_encrypt(key, &pt), hex_to_bytes(NIST_ECB_CT).unwrap());
    }

    #[test]
    fn ecb_encrypt_blocks_are_independent() {
        // encrypting each block on its own must give the same result as encrypting them together
        let (key, _, pt) = nist_inputs();
        let whole = aes_128_ecb_encrypt(key, &pt);
        for (i, block) in pt.chunks_exact(16).enumerate() {
            assert_eq!(aes_128_ecb_encrypt(key, block), &whole[i * 16..(i + 1) * 16], "block {}", i);
        }
    }

    #[test]
    fn ecb_encrypt_identical_blocks_give_identical_ciphertext() {
        // the property your challenge 8 / 11 detection relies on
        let (key, _, _) = nist_inputs();
        let ct = aes_128_ecb_encrypt(key, &[0x41u8; 64]);
        let first = &ct[..16];
        for (i, block) in ct.chunks_exact(16).enumerate() {
            assert_eq!(block, first, "block {}", i);
        }
    }

    #[test]
    fn ecb_encrypt_swapping_plaintext_blocks_swaps_ciphertext_blocks() {
        // no chaining: block position has no effect on its encryption
        let (key, _, pt) = nist_inputs();
        let mut swapped = pt.clone();
        swapped[..16].copy_from_slice(&pt[16..32]);
        swapped[16..32].copy_from_slice(&pt[..16]);

        let a = aes_128_ecb_encrypt(key, &pt);
        let b = aes_128_ecb_encrypt(key, &swapped);
        assert_eq!(&a[..16], &b[16..32]);
        assert_eq!(&a[16..32], &b[..16]);
        assert_eq!(&a[32..], &b[32..]);
    }

    #[test]
    fn ecb_encrypt_change_affects_only_its_own_block() {
        // contrast with CBC, where a change propagates to every later block
        let (key, _, pt) = nist_inputs();
        let mut pt2 = pt.clone();
        pt2[20] ^= 0x01; // a byte in block 1

        let a = aes_128_ecb_encrypt(key, &pt);
        let b = aes_128_ecb_encrypt(key, &pt2);
        assert_eq!(&a[..16], &b[..16]);
        assert_ne!(&a[16..32], &b[16..32]);
        assert_eq!(&a[32..], &b[32..]);
    }

    #[test]
    fn ecb_round_trip_various_lengths() {
        let (key, _, _) = nist_inputs();
        for blocks in 1..=5 {
            let pt: Vec<u8> = (0..(blocks * 16) as u8).collect();
            let ct = aes_128_ecb_encrypt(key, &pt);
            assert_eq!(ct.len(), pt.len(), "{} blocks", blocks);
            assert_eq!(aes_128_ecb_decrypt(key, &ct), pt, "{} blocks", blocks);
        }
    }

    #[test]
    fn ecb_encrypt_is_deterministic() {
        let (key, _, pt) = nist_inputs();
        assert_eq!(aes_128_ecb_encrypt(key, &pt), aes_128_ecb_encrypt(key, &pt));
    }

    #[test]
    fn ecb_first_block_matches_cbc_with_zero_iv() {
        // CBC block 0 is E(p0 ^ IV); with an all-zero IV that's just E(p0)
        let (key, _, pt) = nist_inputs();
        let ecb = aes_128_ecb_encrypt(key, &pt);
        let cbc = aes_128_cbc_encrypt(key, [0u8; 16], &pt);
        assert_eq!(&ecb[..16], &cbc[..16]);
        assert_ne!(&ecb[16..32], &cbc[16..32]); // after that, chaining makes them differ
    }

    #[test]
    #[should_panic]
    fn ecb_encrypt_rejects_empty_input() {
        let (key, _, _) = nist_inputs();
        aes_128_ecb_encrypt(key, &[]);
    }

    #[test]
    #[should_panic]
    fn ecb_encrypt_rejects_non_block_aligned_input() {
        let (key, _, _) = nist_inputs();
        aes_128_ecb_encrypt(key, &[0u8; 17]);
    }
}


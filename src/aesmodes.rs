use aes::Aes128;
use aes::cipher::{Array, BlockCipherDecrypt, KeyInit};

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

pub fn single_block_aes_128_decrypt(cipher: &Aes128, ctext: &[u8; 16]) -> [u8; 16] {
    
    let mut block = Array::from(*ctext);
    cipher.decrypt_block(&mut block);
    let mut out = [0u8; 16];
    out.copy_from_slice(&block);
    out

}


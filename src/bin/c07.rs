use cryptop_rust::{encoding, scoring, xor, xorbreak, aesmodes};
use base64::{engine::general_purpose::STANDARD, Engine as _};



fn main() {

    
    let text = include_str!("../../data/7.txt");
    let joined: String = text.lines().collect();
    let ctext_bytes: Vec<u8> = STANDARD.decode(joined).unwrap();
    let key: [u8; 16] = *b"YELLOW SUBMARINE";


    let ptext = aesmodes::aes_128_ecb_decrypt(key, &ctext_bytes);
    
    println!("{:?}", String::from_utf8(ptext));



}

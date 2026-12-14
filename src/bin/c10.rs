use cryptop_rust::aesmodes;
use base64::{engine::general_purpose::STANDARD, Engine as _};


fn main() {
    
    let text = include_str!("../../data/10.txt");
    let joined: String = text.lines().collect();
    let ctext_bytes: Vec<u8> = STANDARD.decode(joined).unwrap();

    let key = *b"YELLOW SUBMARINE";
    let iv = [0u8; 16];

    let ptext = aesmodes::aes_128_cbc_decrypt(key, iv, &ctext_bytes);


    println!("{}", String::from_utf8(ptext).unwrap())





}
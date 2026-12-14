use cryptop_rust::{encoding, aesmodes};
use std::collections::HashSet;

fn main() {

    let text = include_str!("../../data/8.txt");
    for (linenum, line) in text.lines().enumerate() {
        let line_bytes = encoding::hex_to_bytes(line).unwrap();

        let mut block_hash: HashSet<&[u8]> = HashSet::new();
        let mut match_found: bool = false;
        for block in line_bytes.chunks_exact(16) {

            if !block_hash.insert(block) {
                println!("line {} - duplicate blocks found", linenum+1);
                match_found = true;

               

            }
        }
        if match_found {
            // may as well attempt to decrypt the line - no idea what the key is though
            let key: [u8; 16] = *b"YELLOW SUBMARINE";
            // turns out this isn't the key!
            let ptext = aesmodes::aes_128_ecb_decrypt(key, &line_bytes);
            println!("{:?}", String::from_utf8(ptext));
        }


    }


}
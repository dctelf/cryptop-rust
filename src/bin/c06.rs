use cryptop_rust::{encoding, scoring, xor, xorbreak};
use base64::{engine::general_purpose::STANDARD, Engine as _};




fn main() {
    
    let s1 = "this is a test";
    let s2 = "wokka wokka!!!";

    let hamdist = scoring::hamming_dist_bytes(s1.as_bytes(), s2.as_bytes());
    
    println!("hamdist: {}", hamdist);

    let minkeysize = 2;
    let maxkeysize = 40;

     // turn file into Vec of Vec of bytes
    let text = include_str!("../../data/6.txt");
    let joined: String = text.lines().collect();
    let ctext_bytes: Vec<u8> = STANDARD.decode(joined).unwrap();

    let mut scores = xorbreak::keysize_hamming_scores(&ctext_bytes, minkeysize, maxkeysize);
    // sort this vec by the score value in the tuples (at position 0 in the tuple)
    scores.sort_by(|a, b| a.0.total_cmp(&b.0));

    // we'll try the 5 lowest scores
    for keysizeattempt in 0..5 {
        let keylen = scores[keysizeattempt].1;
        let mut key: Vec<u8> = Vec::new();
        for keyposition in 0..keylen {
            // find the single byte key for this position
            let every_keylength_bytes: Vec<u8> = ctext_bytes.iter().skip(keyposition as usize).step_by(keylen as usize).copied().collect();
            key.push(xorbreak::singlebyte_xor_break(&every_keylength_bytes).key);
        }
        println!("attempt: {}\nkeylen: {}\nkey: {:?}", keysizeattempt, keylen, key);
        let attempt_ptext = xor::rkey_xor(&ctext_bytes, &key);
        println!("key:\n{}", String::from_utf8(key).expect("ptext attempt contains non-UTF8 chars"));
        println!("ptext:\n{}", String::from_utf8(attempt_ptext).expect("ptext attempt contains non-UTF8 chars"));

    }



}

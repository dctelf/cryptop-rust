use cryptop_rust::encoding;
use cryptop_rust::xorbreak;


fn main() {

    //The hex encoded string:
    // 1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736
    // ... has been XOR'd against a single character. Find the key, decrypt the message.
    
    let input_hex = "1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736";
    let input_bytes = encoding::hex_to_bytes(input_hex).expect("invalid hex");

    let result = xorbreak::singlebyte_xor_break(&input_bytes);
    println!("{:#?}", result);
    let s: String = String::from_utf8(result.plaintext_bytes).unwrap();
    println!("{}", s);


}
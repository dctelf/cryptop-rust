use cryptop_rust::padding;



fn main() {
    
    let intext = b"YELLOW SUBMARINE";
    let blocklen: usize = 20;
    let expected = b"YELLOW SUBMARINE\x04\x04\x04\x04";

    assert_eq!(padding::pkcs7_pad(intext, blocklen), expected);

}

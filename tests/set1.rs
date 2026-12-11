// tests/set1.rs
use cryptop_rust::encoding;
use cryptop_rust::xor;

#[test]
fn c01_hex_to_base64() {
    let bytes = encoding::hex_to_bytes("49276d206b696c6c696e6720796f757220627261696e206c696b65206120706f69736f6e6f7573206d757368726f6f6d").unwrap();
    assert_eq!(encoding::bytes_to_b64(&bytes), "SSdtIGtpbGxpbmcgeW91ciBicmFpbiBsaWtlIGEgcG9pc29ub3VzIG11c2hyb29t");
}

#[test]
fn c02_fixed_xor() {
    let a = encoding::hex_to_bytes("1c0111001f010100061a024b53535009181c").unwrap();
    let b = encoding::hex_to_bytes("686974207468652062756c6c277320657965").unwrap();
    let result = xor::fixed_xor(&a, &b).unwrap();
    assert_eq!(encoding::bytes_to_hex(&result), "746865206b696420646f6e277420706c6179");
}
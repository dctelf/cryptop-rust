use cryptop_rust::encoding;
use cryptop_rust::xor;

fn main() {

    // take two equal-length buffers and produces their XOR combination.
    //
    // 1c0111001f010100061a024b53535009181c
    // ... after hex decoding, and when XOR'd against:
    // 686974207468652062756c6c277320657965
    // Should produce:
    // 746865206b696420646f6e277420706c6179
    
    let input_hex1 = "1c0111001f010100061a024b53535009181c";
    let input_hex2 = "686974207468652062756c6c277320657965";
    let expected_output = "746865206b696420646f6e277420706c6179";

    let input_bytes1 = encoding::hex_to_bytes(input_hex1).expect("invalid hex 1");
    let input_bytes2 = encoding::hex_to_bytes(input_hex2).expect("invalid hex 2");
    let output_bytes = xor::fixed_xor(&input_bytes1, &input_bytes2).expect("invalid inputs");
    let output_string = encoding::bytes_to_hex(&output_bytes);
    println!("input1: {}", input_hex1);
    println!("input2: {}", input_hex2);
    println!("output: {}", output_string);


    assert_eq!(expected_output, output_string);
    // assert_eq panics if it fails, so println below only executes on success
    println!("Challenge 02 passed")

}
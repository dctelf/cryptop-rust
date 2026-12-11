use cryptop_rust::encoding;

fn main() {

    // The string:
    //
    // 49276d206b696c6c696e6720796f757220627261696e206c696b65206120706f69736f6e6f7573206d757368726f6f6d
    // Should produce:
    //
    // SSdtIGtpbGxpbmcgeW91ciBicmFpbiBsaWtlIGEgcG9pc29ub3VzIG11c2hyb29t
    let input_string = "49276d206b696c6c696e6720796f757220627261696e206c696b65206120706f69736f6e6f7573206d757368726f6f6d";
    let expected_output = "SSdtIGtpbGxpbmcgeW91ciBicmFpbiBsaWtlIGEgcG9pc29ub3VzIG11c2hyb29t";

    let myvalue = encoding::hex_to_bytes(input_string).expect("invalid hex");
    let output = encoding::bytes_to_b64(&myvalue);
    println!("input: {}", input_string);
    println!("expout: {}", expected_output);
    println!("output: {}", output);


    assert_eq!(expected_output, output);
    // assert_eq panics if it fails, so println below only executes on success
    println!("Challenge 01 passed")

}
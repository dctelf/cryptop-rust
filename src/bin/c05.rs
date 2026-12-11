use cryptop_rust::encoding;
use cryptop_rust::xor;



fn main() {
    
    let intext = "Burning 'em, if you ain't quick and nimble\nI go crazy when I hear a cymbal";
    let key = "ICE";
    let expected = "0b3637272a2b2e63622c2e69692a23693a2a3c6324202d623d63343c2a26226324272765272a282b2f20430a652e2c652a3124333a653e2b2027630c692b20283165286326302e27282f";

    let ctext = xor::rkey_xor(&intext.as_bytes(), &key.as_bytes());
    let ctext_hex = encoding::bytes_to_hex(&ctext);


    println!("intext: {}", intext);
    println!("key: {}", intext);
    println!("expected: {}", expected);


    
    println!("ctext hex: {}", ctext_hex);

    assert_eq!(expected, ctext_hex);

}

use cryptop_rust::padding::pkcs7_unpad;

fn main() {

    const BLOCKLEN: usize = 16;
    assert_eq!(
            pkcs7_unpad(b"ICE ICE BABY\x04\x04\x04\x04", BLOCKLEN),
            Some(b"ICE ICE BABY".as_slice())
        );
    
    assert_eq!(pkcs7_unpad(b"ICE ICE BABY\x05\x05\x05\x05", BLOCKLEN), None);
    assert_eq!(pkcs7_unpad(b"ICE ICE BABY\x01\x02\x03\x04", BLOCKLEN), None);
}
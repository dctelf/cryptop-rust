use crate::oracles::SecretKeyOracle;

pub fn attack(oracle: &SecretKeyOracle) -> bool {
    
    

    // stuff we know:::
    // CBC and we don't know the key or the iv
    // we control the bytes between "comment1=cooking%20MCs;userdata=" and ";comment2=%20like%20a%20pound%20of%20bacon"
    // we're decrypting and testing the oracle encrypted string for exactly ";admin=true;"
    // we escape ; and = so we can't just pass these as inputs
    // the input is pkcs7 padded once concatenated with the prefix, control bytes and suffix
    // CBC on blocks of 16 bytes
    // 1 bit changes in a ctext block...
    //  - scrambles that block
    //  - flips/edits that bit of the next block
    // so - initial thoughts....
    // prefix is conveniently 32 bytes (/ 2 blocks) - suffix is 42 bytes, not sure it's that important here
    // ";admin=true;" is 12 bytes so fits inside 1 block with 4 bytes left over
    // we just need to have a block with ";admin=true;" somewhere in it within ou controlled area - what comes before and after isn't tested
    // goal is really to get past the ; and = escaping - the rest is fine to leave as is
    // as such the area we control we are free to both insert stuff and modify the ctext
    // e.g.
    // pass
    // [AAAAAAAAAAAAAAAA][AAAAA{some flip of ;}admin{some flip of =}true]
    // this concatenates to
    // [comment1=cooking][%20MCs;userdata=][AAAAAAAAAAAAAAAA][AAAAA{some flip of ;}admin{some flip of =}true][;comment2=%20lik][e%20a%20pound%20][of%20bacon{pad of 6 bytes}]
    // we get 7 blocks of ctext back
    // we keep blocks 1 & 2
    // block 3 we bit flip in specific places
    // block 4 we leave as is (but the decryption will flip the bits we aim for)
    // block 5, 6 & 7 we leave as is
    // we haven't changed the length so padding should still work
    // pass to decrypt and test and we should have success
    // not sure how careful we need to be with the chose "flip of ;" values 
    // ";" is 0x3b -> {0011}{1011}... flipping the last bit {0011}{1010} is 0x3a -> ":"
    // "=" is 0x3d -> {0011}{1101}... flipping the last bit {0011}{1100} is 0x3c -> "<"
    // so we pass
    // [AAAAA{A}AAAAA{A}AAAA][AAAAA:admin<true]
    // then in the ctext for block index 2 we flip the last bit of bytes 6 and 12 (0 indexed bytes 5 and 11)
    // then pass this whole thing back into the decrypt and detect function
    // interesitngly I guess there is a risk that the resultant ptext for block 2 is gibberish, and that gibberish might affect our detection (probably not given what we do, but in other scenarios it might)


    let mut ctext = oracle.cbc_bitflip_oracle("AAAAAAAAAAAAAAAAAAAAA:admin<true".as_bytes());

    const BLOCKLEN: usize = 16;

    // third block, 6th byte -> 0 indexed block 2 byte 5 = 2 * 16 + 5

    ctext[(2*BLOCKLEN)+5] ^= 0b0000_0001;

    // third block, 12th byte -> 0 indexed block 2 byte 11 = 2 * 16 + 11
    ctext[(2*BLOCKLEN)+11] ^= 0b0000_0001;




    if oracle.cbc_bitflip_oracle_decrypt_admin(&ctext) {
        println!("found admin key");
        true
    } else {
        println!("not found");
        false
    }
}
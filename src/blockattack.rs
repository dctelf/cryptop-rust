use crate::oracles::{self, SecretKeyOracle};

pub fn detect_ecbcbc() -> String {

    // note - calling this invokes a new key every time
    // to re-use an oracle key in multiple invocations, this would sit above those calls

    let oracle = SecretKeyOracle::new();

    // we know that the oracle will prefix between 5 and 10 bytes of random-ness
    // and will suffix bet ween 5 and 10 bytes of randomness
     // then pkcs7 pad.
     // we want to send a ptext that will be long enough to always know that
     // we will get 2 blocks (so, 32 characters) of the same plaintext regardless of pre and post randomness
    // if the ctext for these 2 blocks is equal, we are using ecb, if different, cbc
    // case: prefixed by 5 bytes => 11 bytes, then 32 bytes (43 bytes) - block 2 & 3 match
    // case: prefixed by 10 bytes => 6 bytes, then 32 bytes (38 bytes) - block 2 & 3 match
    // we can diregard what happens at the end - we just send 43 bytes of a know identical value (say, all "A"s)   
    // and test blocks 2 & 3 in the resultant ctext
 
    let ptext= [b'A'; 48];

    let ctext = oracle.encrypt(&ptext);

    if ctext[16..32] == ctext[32..48] {
        String::from("ecb")
    } else {
        String::from("cbc")
    }

}
use aes::cipher::block;

use crate::oracles::SecretKeyOracle;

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

    let ctext = oracle.randmode_encrypt(&ptext);

    if ctext[16..32] == ctext[32..48] {
        String::from("ecb")
    } else {
        String::from("cbc")
    }

}

pub fn detect_ecb_blocksize_blockmatch(oracle: &SecretKeyOracle) -> usize {
    

    // we don't know the suffix length or contents, and in theory we don't know the blocksize
    // assume we are supposed to know that our plaintext prefixes the unknown plaintext
    // so to detect block size. we want to feed in N bytes where n is a multiple of 2 as a block each
    // so, first block would be 1 byte (so, feed 2 blocks, 2 bytes), next would be 2 bytes (so, feed 2 blocks, 4 bytes)
    // and test whether we see a matching pair of output bytes
    // I'm curious on whether there's a probabilistic snag here - i.e. with aes and some key, is the probability extremely low
    // that the cipher text of a very short number of matching input bytes under some key ( i.e. 2 1 byte blocks "A" then "A") would be the same or different

    // try blocklens of 1 byte to 100 bytes
   
    for predict_len in 1..=100 {
            let block = vec![b'A'; predict_len*2];
            let ctext = oracle.unknownsuffix_ecbencrypt(&block);
            if ctext[0..predict_len] == ctext[predict_len..(predict_len*2)] {
                // ctext blocks of blocklen match
                return predict_len;
                
            }
    }

    panic!("no matching block size found");
    


}

pub fn detect_ecb_blocksize_bylength(oracle: &SecretKeyOracle) -> usize {

    // we don't know the suffix length or contents, and in theory we don't know the blocksize
    // assume we are supposed to know that our plaintext prefixes the unknown plaintext
    // let's assume a block size no greater than 1024 bytes
    const MAX_LENGTH: usize = 1024;

    // considering padding, there should be some sort of "snap" point where adding 1 byte 
    // to the plaintext suddenly makes the ctext length increase by a blocksize e.g. in a 16 byte blocklen
    // pass in 1 to 16 bytes, ctext stays at 16 bytes (or some multiple thereof given the oracle adds a suffix)
    // pass in 17 byte, ctext snaps to 32 bytes (or some multiple thereof given the oracle adds a suffix)
    // so the algorithm is:
    // pass 1 byte, measure the length
    // started extending byte at a time - when  the length of the ctext increases, that jump size is the blocklength
    let input = vec![b'A'; MAX_LENGTH];
    let initial_len = oracle.unknownsuffix_ecbencrypt(&[]).len();
    
    for i in 1..=MAX_LENGTH {
        let ctext_len = oracle.unknownsuffix_ecbencrypt(&input[..i]).len();
        if ctext_len > initial_len {
            // length has jumped
            return ctext_len - initial_len;
        }
    }
    panic!("no matching block size found");


}



pub fn is_ecb_mode(oracle: &SecretKeyOracle, blocksize: usize) -> bool {
    // the oracle adds a suffix only so all we need to do is feed 2 blocks of ptext
    // and the ctext should match

    let ptext= vec![b'A'; 2*blocksize];

    let ctext = oracle.unknownsuffix_ecbencrypt(&ptext);

    ctext[0..blocksize] == ctext[blocksize..(2*blocksize)]

}

pub fn paddedecb_recover_next_byte(oracle: &SecretKeyOracle, blocksize: usize, known: &[u8]) -> Option<u8> {

    // use the first block as the compare block - we control it's contents and it should target the block
    // we are trying to decrypt
    
    // the second block is a sliding block, it pulls back the ctext by the correct number of bytes

    // shape is something like
    // [compare block][variable length block][unknown block 1][unknown block 2][unknown block N]
    // ### for unknown 1 - byte 1
    // compare block [A*(15){0-255}]
    // variabl block [A*(15)/to detect/]
    // we get back
    // [compare block ctext][variabl block + 1/16 of unknown block 1][15/16 unkown block 1 + 1/16  unkown block 2][etc.
    // we compare ctext b1 & b2 - if they match, our first byte is in last ptext byte [compare block byte 16] or [variable block byte 16]
    //
    // ### for unknown 1 - byte 2
    // compare block [A*(14){byte 1}{0-255}]
    // variabl block [A*(14)/byte 1/to detect/]
    // we get back
    // [compare block ctext][variabl block + 2/16 of unknown block 1][14/16 unkown block 2 + 2/16  unkown block 3][etc.
    // we compare ctext b1 & b2 - if they match, our first byte is in last ptext byte [compare block byte 16] or [variable block byte 16]
    //
    // ## repeat 16 times until variabl block is 0 len, we then have
    // [compare block ctext][0 variable block + 16/16 of unknown block 1][unknown block 2][unknown block N]
    //
    // moving on to the next block...
    //
    // ### for unknown 2 - byte 1
    // [compare block][variable length block][KNOWN block 1][unknown block 2][unknown block N]
    // we want to start to pull back [unknown block 2] so the block we are wanting to comapre against is [KNOWN block 1] ....
    // but moved one byte to the left through sliding [unknown block 2] byte by byte
    // this would look like...
    // compare block [KNOWN block 1 << 1 byte{0-255}]
    // variabl block [A*(15)/to detect/]
    // we get back
    // [compare block ctext][variabl block + 1/16 of known block 1][15/16 known block 1 + 1/16  unkown block 2][15/16 of unknown block 2 + 1 block of unknown block 3][etc.
    //
    // so:
    // variabl block:
    // always runs in a cycle of 15 bytes down to 0 - I don't set any other bytes (but that block pulls in bytes from unknown block 1 with the first cycle)
    // compare block:
    // starts off as 15*A + {0..=255}
    // then 14*A + [1st byte detected] + {0..=255}
    // then then 13*A + [1st + 2nd byte detected] + {0..=255}
    // through to 0* A + [1 - 15 bytes detected] + {0.255}
    // then onto next block, it's the last 15 of blocks we know  (so known blocks[2..16]) + {0..=255}
    // then the last 14 of blocks we know + {0..=255}
    // and we compare against:
    // 1st 16 passes, it's against block 1 (the variabl block)
    // 2nd 16 passes, it's against block 2 that holds [15/16 known block 1 + 1/16  unkown block 2]
    // 3rd 16 passes, against block 3 etc.

    // our function here sets up the next byte only so we need to do all maths from the inputs of
    // recovered - a slice of all the bytes we know so far (and can also count these)
    // blocksize

    // curious how I know when to stop but can deal with that at the end

    let run = [vec![b'A'; blocksize - 1].as_slice(), known].concat();
    // e.g. in a 16 byte blocksize
    //
    // AAAAAAAAAAAAAAA + [bytes we know]
    let compare_block = &run[run.len() - (blocksize - 1)..];
    // always the last 15 bytes of the thing above, so when we know 0 bytes, it's 15 As
    // when we know 2 bytes it's 13As + the 2 bytes we know
    // when we know a full block (16 bytes) it's 0 * A + the last 15 bytes we know

    let variabl_block = vec![b'A'; ((blocksize - 1) - (known.len() % blocksize))];

    let which_block = known.len() / blocksize;  // integer division so in blocksize 16 example len 0 to 15 yields 0, 16 to 31 yields 1 etc.




    
    for testbyte in 0..=255 {
        let input = [compare_block, &[testbyte], &variabl_block[..]].concat();
        let candidate_ctext = oracle.unknownsuffix_ecbencrypt(&input);
        
        if candidate_ctext[0..blocksize] == candidate_ctext[((which_block + 1)*blocksize)..((which_block+1)*blocksize)+blocksize] {
            return Some(testbyte);
        }

    }
    None
    

}



pub fn byte_paddedecb_decrypt(oracle: &SecretKeyOracle, blocksize: usize) -> Vec<u8> {
    let mut recovered = Vec::new();
    while let Some(b) = paddedecb_recover_next_byte(oracle, blocksize, &recovered) {
        recovered.push(b);
    }
    recovered
}

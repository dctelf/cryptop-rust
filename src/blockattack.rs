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

    let variabl_block = vec![b'A'; (blocksize - 1) - (known.len() % blocksize)];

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

pub fn byte_randprefix_paddedecb_decrypt(oracle: &SecretKeyOracle, blocksize: usize) -> Vec<u8> {
    // want to follow the same model as paddedecb_recover_next_byte(oracle: &SecretKeyOracle, blocksize: usize, known: &[u8]) -> Option<u8> 
    // but with a bit of a change to cater for the random length prefix prepended to the ptext
    // the oracle is going to take our user controlled ptext and encrypt it as
    // [rand][length][prefix][our][controlled][blocks][target][blocks]
    // the prefix can be of any random length but we can diregard the content and focus on the length
    // more specifically if we can detect when the length is % 16 = 0 we can find the window position in much the same way
    // as the prefix will vary on every invocaton though we need to embed this detection in every call to the oracle
    // although every call to the oracle varies the position etc. the key remains the same and we are using ecb so 
    // if we can encrypt 2 known blocks and detect the repetition we can store that ptext -> ctext match
    // e.g. before starting a loop we can pass in
    // [AAAAAAAAAAAAAAAA][AAAAAAAAAAAAAAAA]
    // then loop until we detect 2 identical blocks of ctext
    // 2 potential issues arise:
    // 1 - the oracle may be prefixing somehing that ends with 1 or more A's or the suffic may start with 1 or more A's
    // 2 - there is a chance that there could be a collision in the unknown suffix or random prefix which we incorrectly detect
    // on issue 2, the likelihood is very very small so not going to worry - if it did become an issue we could always just add a 3rd or 4th block
    // on issue 1 it doesn't matter for the duplication detection - we still know the ptext/ctext pair even if one of the bytes is "inherited"
    // from the unknown blocks
    // issue 1 might occur in a different scenario when we are trying to do the byte detection though
    // if we loop until we find a block collision but the last byte (say, b'A' here as that's what we will use) of the 
    // random prefix happens to be of that value (P = 1/256 ) it might lead us to detect the window one byte out
    // e.g.
    // we aim to detect on a block boundary
    // [15 bytes prefix then A][AAAAAAAAAAAAAAAA][AAAAAAAAAAAAAAAA][etc.]
    // what we actually detect is
    // [15 bytes of the prefix][last byte of the prefix + 15 bytes of our data][16 bytes of our data][one byte left over...]
    // this is only an issues if we use repeating bytes though - if we use
    // [ABCDEFGHIJKLMNOP][ABCDEFGHIJKLMNOP]
    // then the oracle encrypts
    // [15 bytes prefix then A][ABCDEFGHIJKLMNOP][ABCDEFGHIJKLMNOP]
    // so - on reflection, this isn't a problem as the block mode is relevant - aes128 entails the whole block being succeptible to avalanche/diffusion
    // i.e. we aren't seeing the ctext of each byte one at a time, rather the whole block
    // having said this, can imagein having variation in the bytes being a useful mechanism to avoid unintended effects
    // so - let's go with [ABCDEFGHIJKLMNOP][ABCDEFGHIJKLMNOP] as the way to detect whether a particular oracle call has landed on a block boundary
    //
    // we want to test the same method extended with this namely
    // we pass
    // [ABCDEFGHIJKLMNOP][ABCDEFGHIJKLMNOP][compare block{test byte}][variabl block]
    // the oracle encrypts this as
    // [rand][prefix][ABCDEFGHIJKLMNOP][ABCDEFGHIJKLMNOP][compare block{test byte}][variabl block][unknown block 1][etc. ]
    // our first step is to loop and pass only [ABCDEFGHIJKLMNOP][ABCDEFGHIJKLMNOP] until we see 2 blocks of duplicate ctext
    // we then keep these 2 blocks of suplicate ctext as our markers to know we are operaitng on a block boundary
    // we then set up the same byte by byte approach as before but we pass in these marker ctext blocks
    // in the byte by byte approach we still loop through the 0..=255 
    // but inside that loop we check each ctext for the marker and continue if it's not found
    // if it is found we need to observe where these blocks land in the ctext as that let's us find our other blocks
    // as they aren't now necessarily starting from block 0
    
    
    let (_, matchblocks) = detect_known_blocks_randprefix_paddedecb(&oracle, blocksize).unwrap();

    let mut recovered = Vec::new();
    while let Some(b) = randprefix_paddedecb_recover_next_byte(oracle, blocksize, &recovered, &matchblocks) {
        recovered.push(b);
    }
    recovered

}

pub fn randprefix_paddedecb_recover_next_byte(oracle: &SecretKeyOracle, blocksize: usize, known: &[u8], matchblocks: &[u8]) -> Option<u8> {

    // known contains the 2 blocks of known ctext - we need to see these in the oracle ctext to know we are on a block boundary

    let run = [vec![b'A'; blocksize - 1].as_slice(), known].concat();
    // e.g. in a 16 byte blocksize
    //
    // AAAAAAAAAAAAAAA + [bytes we know]
    let compare_block = &run[run.len() - (blocksize - 1)..];
    // always the last 15 bytes of the thing above, so when we know 0 bytes, it's 15 As
    // when we know 2 bytes it's 13As + the 2 bytes we know
    // when we know a full block (16 bytes) it's 0 * A + the last 15 bytes we know

    let variabl_block = vec![b'A'; (blocksize - 1) - (known.len() % blocksize)];

    let which_block = known.len() / blocksize;  // integer division so in blocksize 16 example len 0 to 15 yields 0, 16 to 31 yields 1 etc.

    let boundary_detect_ptext = ["ABCDEFGH".as_bytes(), &vec![b'A' as u8; blocksize-8]].concat();


    
    for testbyte in 0..=255 {
        let input = [&boundary_detect_ptext, compare_block, &[testbyte], &variabl_block[..]].concat();

        // set up a loop to handle the random prefix length - about 1 in 16 times we will have a match

        const MAX_ATTEMPTS: usize = 1024;

        for _ in 0..MAX_ATTEMPTS {



            let candidate_ctext = oracle.randprefix_unknownsuffix_ecbencrypt(&input);

            let Some(i) = candidate_ctext.chunks_exact(blocksize).position(|c| c == matchblocks) else {
                // not on a block boundary, make another attempt
                continue;
            };

            let compare = (i + 1) * blocksize;
            let target = (i + 2 + which_block) * blocksize;

            if candidate_ctext[compare..compare + blocksize] == candidate_ctext[target..target + blocksize] {
                return Some(testbyte);
            }
            break;
        }

    }
    
    None
    
}



pub fn detect_known_blocks_randprefix_paddedecb(oracle: &SecretKeyOracle, blocksize: usize) -> Option<(usize, Vec<u8>)> {
    assert!(blocksize >= 8);
    // for convenience will use [ABCDEFGH + n*A] up to block size
    
    // throw in a guard "." on the start and end to avoid the scenario where the random prefix happens to match the last char
    // e.g. and "A" which would throw the whole window back a byte
    let known_ptext = ["ABCDEFGH".as_bytes(), &vec![b'A' as u8; blocksize-8]].concat();

    const MAX_ATTEMPTS: usize = 1024;

    for _ in 0..MAX_ATTEMPTS {
        let ctext = oracle.randprefix_unknownsuffix_ecbencrypt(&[".".as_bytes(), &known_ptext.repeat(2), ".".as_bytes(), ].concat());
    
        let pos = ctext
            .chunks_exact(blocksize)
            .zip(ctext.chunks_exact(blocksize).skip(1))
            .position(|(a, b)| a == b);

        if let Some(pos) = pos {
            return Some((pos, ctext[pos*blocksize..(pos+1)*blocksize].to_vec()));
        }

    }

    None


}




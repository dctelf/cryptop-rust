use crate::oracles::ProfileOracle;
use crate::padding::pkcs7_pad;

const BLOCK: usize = 16;
/*
 ok so we want to use the oracle to generate a valid cihpertext for a role=admin profile
but through the profile::profile_for function string only
 initial thoughts
 ECB so each block is independent - we can delete at block boundaries and still have valid ctext
 we can inject as many chars into the profile_for function as we want
 if we inject non-block-length amounts of bytes, the padding changes - if we stick to multiples of 16 it doesn't
 we can't inject & or = so we can't just inject a new full profile string in the email address and push out the blocks
 we can try to align the = on the role=user as the last byte in a block though then from earlier in the ctext acquire
 an encrypted block of admin+padding up to 16 bytes (11 bytes of padding), then drop that in place?

 on this theory we are aiming for the oracle to encrypt 
 [email=AAAAAAAAAA][admin\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b][AAAAAAAAAAA@bar.][com&uid=10&role=][user\x0c\x0c\x0c\x0c\x0c\x0c\x0c\x0c\x0c\x0c\x0c\x0c]
 we then take ctext block 1 and stick it on the end of ctext block 0, 2  & 3, discard block 4
 if we decrypt this new ctext it will look like a properly formed and padded admin profile for AAAAAAAAAAAAAAAAAAAAA@bar.com
 so the input would be 
 AAAAAAAAAAadmin\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0bAAAAAAAAAAA@bar.com

*/



/// Step 1: an email that makes the encoded profile line up as
/// [email=AAAAAAAAAA][admin + 11×0x0b][AAAAAAAAAAA@bar.][com&uid=10&role=][user + padding]
pub fn craft_email() -> String {
    let fill = "A".repeat(BLOCK - "email=".len());              // finish block 0
    let admin_block = String::from_utf8(pkcs7_pad(b"admin", BLOCK))
        .expect("admin + padding bytes are ASCII");              // a complete block 1
    let tail = "AAAAAAAAAAA@bar.com";                            // block 2 is 11 A's + "@bar.",
                                                                 // so block 3 is "com&uid=10&role="
    format!("{fill}{admin_block}{tail}")
}

/// Step 2: rearrange the ciphertext blocks [0][1][2][3][4] into [0][2][3][1]
pub fn splice_admin_block(ctext: &[u8]) -> Vec<u8> {
    let block = |i: usize| &ctext[i * BLOCK..(i + 1) * BLOCK];
    [block(0), block(2), block(3), block(1)].concat()
}

/// The whole attack, using only the oracle's public encrypt method.
pub fn forge_admin_profile(oracle: &ProfileOracle) -> Vec<u8> {
    let ctext = oracle.encrypted_profile_for(&craft_email());
    splice_admin_block(&ctext)
}
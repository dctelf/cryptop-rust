use cryptop_rust::blockattack;
use cryptop_rust::oracles::SecretKeyOracle;


fn main() {

    let oracle = SecretKeyOracle::new();

    let blocksize = blockattack::detect_ecb_blocksize_bylength(&oracle);
    println!("detected blocksize : {}", blocksize);

    if blockattack::is_ecb_mode(&oracle, blocksize) { println!("confirmed ECB");}

    println!("{:?}", String::from_utf8_lossy(&blockattack::byte_paddedecb_decrypt(&oracle, blocksize)));
    
    
}
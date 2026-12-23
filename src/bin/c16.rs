use cryptop_rust::bitflipattack;
use cryptop_rust::oracles::SecretKeyOracle;


fn main() {



    
    let oracle = SecretKeyOracle::new();
    bitflipattack::attack(&oracle);
    
    
}


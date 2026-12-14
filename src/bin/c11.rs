use cryptop_rust::blockattack;

fn main() {
    for i in 0..20 {
        println!("detected: {}\n", blockattack::detect_ecbcbc());
    }
    
}
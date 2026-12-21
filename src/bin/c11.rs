use cryptop_rust::blockattack;

fn main() {
    for _ in 0..20 {
        println!("detected: {}\n", blockattack::detect_ecbcbc());
    }
    
}
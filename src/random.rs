use rand;

pub fn random_key() -> [u8; 16] {
    let key: [u8; 16] =  rand::random();
    key
}


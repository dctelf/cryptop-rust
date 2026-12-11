use crate::xor;
use crate::scoring;

#[derive(Debug)]
pub struct SingleByteXorResult {
    pub ctext: Vec<u8>,
    pub key: u8,
    pub score: f64,
    pub plaintext_bytes: Vec<u8>,
}

pub fn singlebyte_xor_break(input_bytes: &[u8]) -> SingleByteXorResult {
    singlebyte_xor_results(input_bytes)
        .into_iter()
        .max_by(|a, b| a.score.total_cmp(&b.score))
        .expect("should never result in a None as we build results over 256 keys")

    
}

pub fn singlebyte_xor_results(input_bytes: &[u8]) -> Vec<SingleByteXorResult> {
    let mut results = Vec::<SingleByteXorResult>::new();
    for key in 0..=255 {
        let candidate = xor::single_byte_xor(input_bytes, key);
        let score = scoring::string_score(&candidate);
        let result = SingleByteXorResult {
            ctext: input_bytes.to_vec(),
            key,
            score,
            plaintext_bytes: candidate
        };
        results.push(result);
    }
    results
}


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

pub fn keysize_hamming_scores(ctext: &[u8], minkeysize: u32, maxkeysize: u32) -> Vec<(f64, u32)> {
    
    let mut scores: Vec<(f64, u32)> = Vec::new();
    for keysize in minkeysize..= maxkeysize {
        // want to get normalised edit distances for block 1 to 2 of keysize
        let dist1 = scoring::hamming_dist_bytes(&ctext[0..(keysize as usize)], &ctext[(keysize as usize)..(2*keysize as usize)]);
        let ndist1: f64 = dist1 as f64 / keysize as f64;
        // then block 2 to 3 of keysize
        let dist2 = scoring::hamming_dist_bytes(&ctext[(keysize as usize)..(2*keysize as usize)], &ctext[(2*keysize as usize)..(3*keysize as usize)]);
        let ndist2: f64 = dist2 as f64 / keysize as f64;
        // then block 3 to 4 of keysize
        let dist3 = scoring::hamming_dist_bytes(&ctext[(2*keysize as usize)..(3*keysize as usize)], &ctext[(3*keysize as usize)..(4*keysize as usize)]);
        let ndist3: f64 = dist3 as f64 / keysize as f64;

        let avg_ndist = ( ndist1 + ndist2 + ndist3 ) / 3.0;

        scores.push((avg_ndist, keysize));

    }

    scores
}


use cryptop_rust::encoding;
use cryptop_rust::xorbreak::{self, SingleByteXorResult};


fn main() {
    // turn file into Vec of Vec of bytes
    let text = include_str!("../../data/4.txt");
    let lines: Vec<Vec<u8>> = text
        .lines()
        .map(encoding::hex_to_bytes)
        .collect::<Result<Vec<Vec<u8>>, encoding::HexError>>().unwrap();

    // we're going to get the full set of all 256 xor potential plaintexts and their scores into one long Vec
    let mut results: Vec<SingleByteXorResult> = Vec::new();

    for line in lines {
        results.extend(xorbreak::singlebyte_xor_results(&line));
    }

    // now find the top scoring result in the big vec of 255 * lines.len() results
    // a bit memory wasteful but quick and clear
    let top_score = results
        .into_iter()
        .max_by(|a, b| a.score.total_cmp(&b.score))
        .expect("should never result in a None as we build results over 256 keys");
    
    println!("{:#?}", top_score);
    println!("{}", String::from_utf8(top_score.plaintext_bytes).unwrap())





}
    // iterate over these and create 1 vec of all the 
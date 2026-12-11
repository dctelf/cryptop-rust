



pub fn hamming_dist_bytes(input1: &[u8], input2: &[u8]) -> u32 {
    input1
        .iter()
        .zip(input2.iter())
        .map(|( a , b )| (a ^ b).count_ones() )
        .sum()

}

pub fn string_score(input: &[u8]) -> f64 {
    if input.is_empty() { return 0.0; }
    // working byte at a time we want a score that relfects the likelihood a string represents english text
    
    let mut cumulative_score: f64 = 0.0;

    for &c in input{
        cumulative_score += char_score(c);
    }
    // we then normalize by length to allow comparison independent of string length and return
    cumulative_score/input.len() as f64
    
    
}

fn char_score(b: u8) -> f64 {
    // - non-printable chars => 1
    // - we're doing byte at a time so can't guarantee we won't get things outside of ASCII range => -1
    match b.to_ascii_lowercase() {
        b'e' => 12.7,
        b't' => 9.06,
        b'a' => 8.17,
        b'o' => 7.51,
        b'i' => 6.97,
        b'n' => 6.75,
        b's' => 6.33,
        b'h' => 6.09,
        b'r' => 5.99,
        b'd' => 4.25,
        b'l' => 4.03,
        b'c' => 2.78,
        b'u' => 2.76,
        b'm' => 2.41,
        b'w' => 2.36,
        b'f' => 2.23,
        b'g' => 2.02,
        b'y' => 1.97,
        b'p' => 1.93,
        b'b' => 1.49,
        b'v' => 0.98,
        b'k' => 0.77,
        b'j' => 0.15,
        b'x' => 0.15,
        b'q' => 0.1,
        b'z' => 0.07,
        b' ' => 2.0,
        b'\'' => 1.0,
        b'\"' => 1.0,
        b'?' => 1.0,
        b'&' => 1.0,
        b'-' => 1.0,

        _ => -1.0


    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- char_score ---

    #[test]
    fn char_score_known_letters() {
        assert_eq!(char_score(b'e'), 12.7);
        assert_eq!(char_score(b'z'), 0.07);
    }

    #[test]
    fn char_score_is_case_insensitive() {
        for b in b'a'..=b'z' {
            assert_eq!(char_score(b), char_score(b.to_ascii_uppercase()), "letter {}", b as char);
        }
    }

    #[test]
    fn char_score_frequent_beats_rare() {
        assert!(char_score(b'e') > char_score(b't'));
        assert!(char_score(b't') > char_score(b'z'));
    }

    #[test]
    fn char_score_non_letters_score_ltzero() {
        for &b in b"\x00\x07\x1b\x7f" {
            assert_eq!(char_score(b), -1.0, "byte {:#04x}", b);
        }
        for b in 0x80..=0xffu8 {
            assert_eq!(char_score(b), -1.0, "byte {:#04x}", b);
        }
    }

    // --- string_score ---

    #[test]
    fn string_score_empty_is_not_nan() {
        assert!(!string_score(b"").is_nan());
    }

    #[test]
    fn string_score_is_case_insensitive() {
        assert_eq!(string_score(b"HELLO WORLD"), string_score(b"hello world"));
    }

    #[test]
    fn string_score_is_length_normalised() {
        let once = string_score(b"etaoin");
        let twice = string_score(b"etaoinetaoin");
        assert!((once - twice).abs() < 1e-9, "{} vs {}", once, twice);
    }

    #[test]
    fn string_score_english_beats_random_bytes() {
        let english = b"the quick brown fox jumps over the lazy dog";
        let random: [u8; 12] = [0x8f, 0x13, 0xc2, 0x00, 0x7e, 0xa1, 0x05, 0xff, 0x3b, 0x99, 0x14, 0xd0];
        assert!(string_score(english) > string_score(&random));
    }

    #[test]
    fn string_score_common_letters_beat_rare_letters() {
        assert!(string_score(b"the tea is hot") > string_score(b"zqx jvk qz zxq"));
    }


}
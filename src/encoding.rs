use std::fmt;

#[derive(Debug, PartialEq)]
pub enum HexError {
    // debated with myself whether odd-length hex strings are or aren't valid
    // I'm going to adopt the convention for these challenges that all hex strings must
    // fully and unambiguosly describe whole bytes rather than make an implementation
    // choice e.g. whether the string....
    // - 1a3 means 01a3 <- intuitive meaning to me
    // - 1a3 means 1a30
    // - 1a3 means 1a03 <- byte at a time could result in this interpretation
    // this still permits multi byte structures to represent large decmimal values
    // but doesn't infer things like endian-ness
    OddLength,
    InvalidChar { ch: char, index: usize }

}

// 
impl fmt::Display for HexError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            HexError::OddLength => write!(f, "hex string has odd length"),
            HexError::InvalidChar { ch, index } => {
                write!(f, "invalid hex character {:?} at position {}", ch, index)
            }
        }
    }    
}


pub fn hex_to_bytes(input: &str) -> Result<Vec<u8>, HexError> {
    // take the utf8 &str and generate a slice of bytes that contains the UTF-8 encodings
    let hex_character_encodings = input.as_bytes();
    // test for event number of characters (see note on error enum above)
    let input_length = hex_character_encodings.len();
    if !input_length.is_multiple_of(2) {
        return Err(HexError::OddLength);
    }
    // aware rust has hex::decode() but I'd prefer to do this by hand
    let mut out: Vec<u8> = Vec::with_capacity(input_length / 2);
    for (index, pair) in hex_character_encodings.chunks_exact(2).enumerate() {
        let h_nibble = nibble(pair[0]).ok_or(HexError::InvalidChar { ch: pair[0] as char, index: 2*index })?;
        let l_nibble = nibble(pair[1]).ok_or(HexError::InvalidChar { ch: pair[1] as char, index: 2*index + 1})?;
        // move the high nibble 4 bits to the left (multiply by 2^4 (16)) and add th elow nibble
        let resultant_byte = (h_nibble << 4) |  l_nibble;
        out.push(resultant_byte)
    }
    
    Ok(out)

}

fn nibble(b: u8) -> Option<u8> {
    // going to use the nice property of utf8 (which rust strings are encoded as)
    // all multi-byte UTF-8 characters have their high bit set, so have decimal
    // values > 127.  Therefore all byte values <= 127 are ASCII, and may be
    // valid hex characters.
    // 48 - 57 => 0-9
    // 65 - 70 => A-F
    // 97 - 102 => a-f
    match b {
        b'0'..=b'9' => Some(b-b'0'),
        b'a'..=b'f' => Some(b-b'a'+10),
        b'A'..=b'F' => Some(b-b'A'+10),
        _ => None
    }
}

pub fn bytes_to_hex(inbytes: &[u8]) -> String {
    // each byte becomes exactly 2 hex characters: high nibble first, then low nibble
    // lowercase to match the cryptopals expected outputs
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

    let mut out = String::with_capacity(inbytes.len() * 2);
    for &byte in inbytes {
        // upper 4 bits
        out.push(HEX_DIGITS[(byte >> 4) as usize] as char);
        // lower 4 bits
        out.push(HEX_DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

pub fn bytes_to_b64(inbytes: &[u8]) -> String {

    // base 64 works on inputs in blocks of 3 bytes
    // these 3 bytes are converted to 4 words of 6 bits in length, each 6-bit value
    // maps to a specific base64 alphabet character 
    const B64_ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    // where the input is a number of bytes 2 more than a multiple of 3 (e.g. length % 3 == 2)
    // the last block takes the first 2 bytes (16 bits), concatenates with 2 bits of 0 to make 18 bits (3 * 6 bit words)
    // and appends an = character on the end as a trailing pad

    // where the input is a number of bytes 1 more than a multiple of 3 (e.g. length % 3 == 1)
    // the last block takes that byte (8 bits), concatenates with 4 bits of 0 to make 12 bits (2 * 6 bit words)
    // and appends 2 = characters on the end as a trailing pad

    // nice rust approach here - chunks_exact returns an iterator of 3 byte sections
    let blocks = inbytes.chunks_exact(3);
    // and remainder() returns a slice on inbytes for any bytes that didn't end up in the iterator
    let rem = blocks.remainder();

    let numbytes = inbytes.len();
    let b64blockcount = numbytes.div_ceil(3);
    let mut out = String::with_capacity(b64blockcount * 4);

    for block in blocks {
        // full 3 byte blocks that can be eaten up 6 bits at a time
        // upper 6 bits of block 0
        out.push(B64_ALPHABET[(block[0] >> 2) as usize] as char);
        // lower 2 bits of block 0 then upper 4 bits of block 1
        out.push(B64_ALPHABET[((block[0] & 0b00000011) << 4 | (block[1] & 0b11110000) >> 4) as usize ] as char);
        // lower 4 bits of block 1 then upper 2 bits of block 2
        out.push(B64_ALPHABET[((block[1] & 0b00001111) << 2 | (block[2] & 0b11000000) >> 6) as usize ] as char);
        // remaining 6 bits of block 2
        out.push(B64_ALPHABET[(block[2] & 0b00111111) as usize] as char);
    }

    if let [a] = rem {
        // input is a number of bytes 1 more than a multiple of 3
        // the last block takes that byte (8 bits), concatenates with 4 bits of 0 to make 12 bits (2 * 6 bit words)
        // and appends 2 "=" characters on the end as a trailing pad
        out.push(B64_ALPHABET[(a >> 2) as usize] as char);
        // by moving 4 bits to the left, the lower 4 bits are populated as 0, as the b64 padding requires
        out.push(B64_ALPHABET[((a & 0b00000011) << 4)  as usize] as char);
        out.push('=');
        out.push('=');



    } else if let [a,b] = rem {
        // input is a number of bytes 2 more than a multiple of 3
        // the last block takes the first 2 bytes (16 bits), concatenates with 2 bits of 0 to make 18 bits (3 * 6 bit words)
        // and appends an "=" character on the end as a trailing pad
        out.push(B64_ALPHABET[(a >> 2) as usize] as char);
        
        out.push(B64_ALPHABET[((a & 0b00000011) << 4 | (b & 0b11110000) >> 4 ) as usize] as char);
        out.push(B64_ALPHABET[((b & 0b00001111) << 2) as usize] as char);
        out.push('=');


    }
    out

}

pub fn quoted_kvchars(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for &b in input {
        match b {
            b'%' => out.extend_from_slice(b"%25"),
            b';' => out.extend_from_slice(b"%3B"),
            b'=' => out.extend_from_slice(b"%3D"),
            _ => out.push(b),
        }
    }
    out
}





#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64_rfc4648_vectors() {
        let cases: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ];

        for &(input, expected) in cases {
            assert_eq!(
                bytes_to_b64(input),
                expected,
                "encoding {:?}",
                String::from_utf8_lossy(input)
            );
        }
    }

    #[test]
    fn hex_rejects_odd_length() {
        assert_eq!(hex_to_bytes("abc"), Err(HexError::OddLength));
    }

        #[test]
    fn hex_invalid_char_high_nibble() {
        // bad character in the first (high-nibble) position of a pair
        assert_eq!(
            hex_to_bytes("g0"),
            Err(HexError::InvalidChar { ch: 'g', index: 0 })
        );
    }

    #[test]
    fn hex_invalid_char_low_nibble() {
        // bad character in the second (low-nibble) position of a pair
        assert_eq!(
            hex_to_bytes("0g"),
            Err(HexError::InvalidChar { ch: 'g', index: 1 })
        );
    }

    #[test]
    fn hex_invalid_char_reports_position_in_later_pair() {
        // checks the 2 * chunk_index (+1) arithmetic, not just the first pair
        assert_eq!(
            hex_to_bytes("0011zz33"),
            Err(HexError::InvalidChar { ch: 'z', index: 4 })
        );
    }

    #[test]
    fn hex_invalid_char_first_error_wins() {
        // several bad chars: the earliest one is reported
        assert_eq!(
            hex_to_bytes("00x0y0"),
            Err(HexError::InvalidChar { ch: 'x', index: 2 })
        );
    }

    #[test]
    fn hex_rejects_0x_prefix_and_whitespace() {
        // common real-world input mistakes
        assert_eq!(
            hex_to_bytes("0xff"),
            Err(HexError::InvalidChar { ch: 'x', index: 1 })
        );
        assert_eq!(
            hex_to_bytes("ff 00 "),
            Err(HexError::InvalidChar { ch: ' ', index: 2 })
        );
    }

    #[test]
    fn hex_accepts_mixed_case() {
        // the positive control: valid chars in both cases must not error
        assert_eq!(hex_to_bytes("aBcD"), Ok(vec![0xab, 0xcd]));
    }

    #[test]
    fn hex_encode_vectors() {
        let cases: &[(&[u8], &str)] = &[
            (b"", ""),
            (&[0x00], "00"),
            (&[0x0f], "0f"),            // leading zero must be kept
            (&[0xf0], "f0"),            // trailing zero / high nibble only
            (&[0xff], "ff"),
            (&[0x01, 0x02, 0x03, 0x04], "01020304"),  // byte order preserved
            (b"foobar", "666f6f626172"),
        ];

        for &(input, expected) in cases {
            assert_eq!(bytes_to_hex(input), expected, "encoding {:02x?}", input);
        }
    }

    #[test]
    fn hex_round_trip_all_byte_values() {
        // every possible byte survives encode -> decode unchanged
        let all: Vec<u8> = (0..=255).collect();
        let encoded = bytes_to_hex(&all);
        assert_eq!(encoded.len(), 512);
        assert_eq!(hex_to_bytes(&encoded), Ok(all));
    }

    #[test]
    fn hex_encode_normalises_to_lowercase() {
        // decoder accepts either case, encoder always emits lowercase
        let bytes = hex_to_bytes("DEADbeef").unwrap();
        assert_eq!(bytes_to_hex(&bytes), "deadbeef");
    }
}
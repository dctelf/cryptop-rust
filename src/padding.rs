pub fn pkcs7_pad(blocks: &[u8], blockbytelen: usize) -> Vec<u8> {
    assert!((blockbytelen >= 1 && blockbytelen <= 255), "PKCS#7 block size must be 1..=255 ");
    let padlen: usize = blockbytelen - (blocks.len() % blockbytelen);
    let padbytes = vec![padlen as u8; padlen];
    let mut padtext = blocks.to_vec();
    padtext.extend(padbytes);

    padtext
}

pub fn pkcs7_unpad(padded: &[u8], blockbytelen: usize) -> Option<&[u8]> {
    assert!((1..=255).contains(&blockbytelen), "PKCS#7 block size must be 1..=255");

    // valid padded data is always a whole, non-zero number of blocks
    if padded.is_empty() || padded.len() % blockbytelen != 0 {
        return None;
    }

    // the last byte says how many padding bytes there are
    let padlen = *padded.last()? as usize;
    if padlen == 0 || padlen > blockbytelen {
        return None;
    }

    // every padding byte must equal padlen
    let (data, padding) = padded.split_at(padded.len() - padlen);
    if padding.iter().all(|&b| b as usize == padlen) {
        Some(data)
    } else {
        None
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkcs7_one_byte_short_adds_single_0x01() {
        let data = [0xaa; 15];
        let mut expected = data.to_vec();
        expected.push(0x01);
        assert_eq!(pkcs7_pad(&data, 16), expected);
    }

    #[test]
    fn pkcs7_single_byte_input() {
        let mut expected = vec![0xaa];
        expected.extend_from_slice(&[0x0f; 15]);
        assert_eq!(pkcs7_pad(&[0xaa], 16), expected);
    }

    #[test]
    fn pkcs7_exact_block_adds_full_block() {
        // already aligned: a whole extra block of 0x10 must be added, never zero padding
        let data = [0xaa; 16];
        let padded = pkcs7_pad(&data, 16);
        assert_eq!(padded.len(), 32);
        assert_eq!(&padded[..16], &data);
        assert_eq!(&padded[16..], &[0x10; 16]);
    }

    #[test]
    fn pkcs7_empty_input_gives_full_block() {
        assert_eq!(pkcs7_pad(&[], 16), vec![0x10; 16]);
    }

    #[test]
    fn pkcs7_block_size_one_always_adds_0x01() {
        assert_eq!(pkcs7_pad(b"abc", 1), b"abc\x01".to_vec());
        assert_eq!(pkcs7_pad(&[], 1), vec![0x01]);
    }

    #[test]
    fn pkcs7_max_block_size_255() {
        assert_eq!(pkcs7_pad(&[], 255), vec![0xff; 255]);
    }

    #[test]
    fn pkcs7_properties_hold_for_many_lengths() {
        // for every input length across three blocks, check the PKCS#7 invariants
        for len in 0..=48 {
            let data: Vec<u8> = (0..len as u8).collect();
            let padded = pkcs7_pad(&data, 16);

            // result is a whole number of blocks, strictly longer than the input
            assert_eq!(padded.len() % 16, 0, "len {}", len);
            assert!(padded.len() > data.len(), "len {}", len);

            // original data is preserved as the prefix
            assert_eq!(&padded[..len], &data[..], "len {}", len);

            // last byte says how many padding bytes there are, and they all equal it
            let n = *padded.last().unwrap() as usize;
            assert!((1..=16).contains(&n), "len {}: pad value {}", len, n);
            assert_eq!(padded.len() - n, len, "len {}", len);
            assert!(padded[len..].iter().all(|&b| b as usize == n), "len {}", len);
        }
    }

    #[test]
    #[should_panic]
    fn pkcs7_rejects_block_size_zero() {
        pkcs7_pad(b"abc", 0);
    }

    #[test]
    #[should_panic]
    fn pkcs7_rejects_block_size_over_255() {
        pkcs7_pad(b"abc", 256);
    }
}
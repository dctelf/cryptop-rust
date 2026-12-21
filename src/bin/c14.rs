/*

thinking about this problem...

the approach in ch12 was based on pulling back with a sliding window and cmoparing against an attacker controlled block
in ch14 this won't work directly for a few reasons
the attacker controlled block we stuck at the front and looped through - it would slide all over the place as the prefix is random
pulling back buyte by byte was based on us controlling the position of the pull back byte onto the end of a block we knew
    in this setup we would struggle to know the position of the byte we intended to pull back....

but.... 
maybe we could explore working back from the end, adapting to the different potential pad bytes (of which there is a finite set)
or.. randomness is really all about the length mod 16 which is a small probability to overcome - getting a hit on our window position is 1:16
so we could throw away matches that don't land?
we could determine a 'hit' through a known ctext block showing up which we could generate as a one off by just stuffing something like 2
known blocks of A's - get the ctext and then we use that as part of the attacker controlled submission - if we see our known ctext block show up in future
runs we know we are "in"  a usable window

*/

use cryptop_rust::blockattack;
use cryptop_rust::oracles::SecretKeyOracle;


fn main() {



    
    let oracle = SecretKeyOracle::new();
    let boundary_ctext = blockattack::detect_known_blocks_randprefix_paddedecb(&oracle, 16 as usize);
        
    println!("boundary ctext: {:?}", boundary_ctext);

    let recovered = blockattack::byte_randprefix_paddedecb_decrypt(&oracle, 16 as usize);

    println!("recovered: {:?}", recovered);
    println!("{:?}", String::from_utf8_lossy(&recovered));
    
}
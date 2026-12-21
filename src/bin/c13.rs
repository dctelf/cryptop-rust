use cryptop_rust::oracles::ProfileOracle;
use cryptop_rust::{encoding, profileattack};   // ← adjust to your attack module's name

fn main() {
    let oracle = ProfileOracle::new();

    let email = profileattack::craft_email();
    println!("1. crafted email:\n   {}\n", email.escape_debug());

    let ctext = oracle.encrypted_profile_for(&email);
    println!("2. ciphertext from the oracle:");
    for (i, block) in ctext.chunks(16).enumerate() {
        println!("   [{i}] {}", encoding::bytes_to_hex(block));
    }

    println!("\n3. decryption:\n{:#?}\n", oracle.decrypted_profile(&ctext));

    let forged = profileattack::splice_admin_block(&ctext);
    println!("4. cutnpaste ciphertext (blocks 0, 2, 3, 1):");
    for (i, block) in forged.chunks(16).enumerate() {
        println!("   [{i}] {}", encoding::bytes_to_hex(block));
    }

    match oracle.decrypted_profile(&forged) {
        Some(profile) => println!("\n5. cutnpaste profile:\n{profile:#?}"),
        None => println!("\n5. forged ciphertext did not decode"),
    }
}
use bech32::{ToBase32, Variant};
use secp256k1::{KeyPair, Secp256k1, XOnlyPublicKey};
use std::collections::HashSet;
use std::fmt;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    mpsc,
    Arc, Mutex,
};
use std::thread;
use std::time::Instant;

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

#[derive(Debug)]
pub enum VanikeyError {
    InvalidBech32Char(char),
    Encoding(bech32::Error),
    SearchFailed,
}

impl fmt::Display for VanikeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VanikeyError::InvalidBech32Char(c) => write!(f, "Invalid bech32 character: '{}'", c),
            VanikeyError::Encoding(e) => write!(f, "Bech32 encoding error: {}", e),
            VanikeyError::SearchFailed => write!(f, "Search terminated without finding a match"),
        }
    }
}

impl std::error::Error for VanikeyError {}

impl From<bech32::Error> for VanikeyError {
    fn from(e: bech32::Error) -> Self {
        VanikeyError::Encoding(e)
    }
}

pub struct VanityResult {
    pub npub: String,
    pub nsec: String,
    pub additional_matches: Vec<(String, String)>,
}

pub struct NostrKeyGenerator {
    thread_count: u32,
}

impl NostrKeyGenerator {
    pub fn new(thread_count: u32) -> Self {
        Self { thread_count }
    }

    pub fn thread_count(&self) -> u32 {
        self.thread_count
    }

    pub fn generate_key(secp: &Secp256k1<secp256k1::All>, rng: &mut impl rand::Rng) -> KeyPair {
        KeyPair::new(secp, rng)
    }

    pub fn prefix_to_base32_values(prefix: &str) -> Result<Vec<u8>, VanikeyError> {
        prefix
            .bytes()
            .map(|b| {
                BECH32_CHARSET
                    .iter()
                    .position(|&c| c == b)
                    .map(|pos| pos as u8)
                    .ok_or(VanikeyError::InvalidBech32Char(b as char))
            })
            .collect()
    }

    pub fn matches_prefix(pubkey_bytes: &[u8; 32], prefix_values: &[u8]) -> bool {
        for (i, &expected) in prefix_values.iter().enumerate() {
            let bit_offset = i * 5;
            let byte_idx = bit_offset / 8;
            let bit_in_byte = bit_offset % 8;

            let value = if bit_in_byte <= 3 {
                (pubkey_bytes[byte_idx] >> (3 - bit_in_byte)) & 0x1F
            } else {
                let bits_from_next = bit_in_byte - 3;
                ((pubkey_bytes[byte_idx] << bits_from_next)
                    | (pubkey_bytes[byte_idx + 1] >> (8 - bits_from_next)))
                    & 0x1F
            };

            if value != expected {
                return false;
            }
        }
        true
    }

    pub fn to_npub(pubkey: &XOnlyPublicKey) -> Result<String, VanikeyError> {
        Ok(bech32::encode("npub", pubkey.serialize().to_base32(), Variant::Bech32)?)
    }

    pub fn to_nsec(keypair: &KeyPair) -> Result<String, VanikeyError> {
        Ok(bech32::encode(
            "nsec",
            keypair.secret_key().secret_bytes().to_base32(),
            Variant::Bech32,
        )?)
    }

    pub fn find_vanity_key(
        &self,
        primary_prefix: &str,
        additional_prefixes: Option<&[String]>,
    ) -> Result<VanityResult, VanikeyError> {
        let (sender, receiver) = mpsc::channel();
        let found = Arc::new(AtomicBool::new(false));
        let total_count = Arc::new(AtomicU64::new(0));
        let last_log_secs = Arc::new(AtomicU64::new(0));
        let start_time = Instant::now();

        let primary_values = Self::prefix_to_base32_values(primary_prefix)?;
        let additional_values: Option<Vec<Vec<u8>>> = match additional_prefixes {
            Some(prefixes) => {
                let mut vals = Vec::new();
                for p in prefixes {
                    vals.push(Self::prefix_to_base32_values(p)?);
                }
                Some(vals)
            }
            None => None,
        };

        let seen_additional = Arc::new(Mutex::new(HashSet::<String>::new()));
        let collected_additional = Arc::new(Mutex::new(Vec::<(String, String)>::new()));

        let mut handles = vec![];
        for _ in 0..self.thread_count {
            let sender = sender.clone();
            let found = found.clone();
            let total_count = total_count.clone();
            let last_log_secs = last_log_secs.clone();
            let primary_values = primary_values.clone();
            let additional_values = additional_values.clone();
            let seen_additional = seen_additional.clone();
            let collected_additional = collected_additional.clone();

            let handle = thread::spawn(move || {
                let secp = Secp256k1::new();
                let mut rng = rand::thread_rng();

                let mut local_count: u64 = 0;
                while !found.load(Ordering::Relaxed) {
                    let keypair = Self::generate_key(&secp, &mut rng);
                    let (pubkey, _) = keypair.x_only_public_key();
                    let pubkey_bytes = pubkey.serialize();

                    local_count += 1;
                    if local_count % 10_000 == 0 {
                        let prev = total_count.fetch_add(10_000, Ordering::Relaxed);
                        let total = prev + 10_000;
                        let elapsed_secs = start_time.elapsed().as_secs();
                        let last = last_log_secs.load(Ordering::Relaxed);
                        if elapsed_secs >= last + 10 {
                            if last_log_secs
                                .compare_exchange(
                                    last,
                                    elapsed_secs,
                                    Ordering::Relaxed,
                                    Ordering::Relaxed,
                                )
                                .is_ok()
                            {
                                let elapsed = elapsed_secs as f64;
                                println!(
                                    "Keys generated: {} | Elapsed: {:.1}s | Rate: {:.0} keys/s",
                                    total, elapsed, total as f64 / elapsed
                                );
                            }
                        }
                    }

                    if let Some(ref add_values) = additional_values {
                        for values in add_values {
                            if Self::matches_prefix(&pubkey_bytes, values) {
                                let npub = Self::to_npub(&pubkey).expect("valid key encoding");
                                let nsec = Self::to_nsec(&keypair).expect("valid key encoding");

                                let mut seen = seen_additional.lock().unwrap();
                                if seen.insert(npub.clone()) {
                                    drop(seen);
                                    println!("\nFound additional match!");
                                    println!("Public Key (npub): {}", npub);
                                    println!("Private Key (nsec): {}", nsec);
                                    println!("\n Continuing search for primary prefix...");
                                    collected_additional.lock().unwrap().push((npub, nsec));
                                }
                            }
                        }
                    }

                    if Self::matches_prefix(&pubkey_bytes, &primary_values) {
                        let npub = Self::to_npub(&pubkey).expect("valid key encoding");
                        let nsec = Self::to_nsec(&keypair).expect("valid key encoding");

                        found.store(true, Ordering::Relaxed);
                        let _ = sender.send((npub, nsec));
                        break;
                    }
                }
            });
            handles.push(handle);
        }

        drop(sender);
        let (npub, nsec) = receiver.recv().map_err(|_| VanikeyError::SearchFailed)?;

        for handle in handles {
            let _ = handle.join();
        }

        let additional_matches = Arc::try_unwrap(collected_additional)
            .expect("all threads joined")
            .into_inner()
            .unwrap();

        Ok(VanityResult {
            npub,
            nsec,
            additional_matches,
        })
    }
}

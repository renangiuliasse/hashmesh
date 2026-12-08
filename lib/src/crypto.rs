/*!
 * Helpers for the **M**essage **A**uthentication **C**ode carried by every message.
 *
 * HashMesh does not encrypt anything for you: the cryptography used (and how keys are shared) is
 * decided out-of-band by the users. What the protocol does recommend is that every message
 * carries a MAC, so this module offers an HMAC-SHA512 (whose output is exactly [MAC_SIZE] bytes)
 * to compute and verify it.
 */

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha512;

use crate::{MAC_SIZE, client::p2p::MAC};

type HmacSha512 = Hmac<Sha512>;

/// Computes the HMAC-SHA512 of `data` (usually the encrypted message) using the shared `key`.
pub fn compute_mac(key: &[u8], data: &[u8]) -> MAC {
    let mut hmac = HmacSha512::new_from_slice(key).expect("HMAC accepts keys of any size");
    hmac.update(data);

    let mut mac = [0u8; MAC_SIZE];
    mac.copy_from_slice(&hmac.finalize().into_bytes());
    mac
}

/// Verifies, in constant time, that `mac` is the HMAC-SHA512 of `data` under `key`.
pub fn verify_mac(key: &[u8], data: &[u8], mac: &MAC) -> bool {
    let mut hmac = HmacSha512::new_from_slice(key).expect("HMAC accepts keys of any size");
    hmac.update(data);
    hmac.verify_slice(mac).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_roundtrip() {
        let mac = compute_mac(b"key", b"message");
        assert!(verify_mac(b"key", b"message", &mac));
    }

    #[test]
    fn mac_detects_tampering() {
        let mac = compute_mac(b"key", b"message");
        assert!(!verify_mac(b"key", b"messagE", &mac));
        assert!(!verify_mac(b"other key", b"message", &mac));

        let mut bad = mac;
        bad[0] ^= 1;
        assert!(!verify_mac(b"key", b"message", &bad));
    }

    #[test]
    fn mac_is_deterministic_and_matches_rfc4231_case_2() {
        // RFC 4231, test case 2 (HMAC-SHA-512)
        let mac = compute_mac(b"Jefe", b"what do ya want for nothing?");
        let expected = "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554\
                        9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737";
        let hex: String = mac.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, expected);
    }
}

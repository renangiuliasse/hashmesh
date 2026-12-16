/*!
 * Payloads shared by the architectures that are routed through Nodes or flooded through users.
 *
 * The encrypted message is always a fixed-size buffer ([MESSAGE_MAX_SIZE]) padded with null bytes,
 * the "length" of a message is therefore the position of its last non-null byte.
 */

use crate::USER_ID_SIZE;
use std::{
    collections::HashMap,
    hash::{DefaultHasher, Hash, Hasher},
    time::{Duration, Instant},
};

use rkyv::{Archive, Deserialize, Serialize};

use crate::client::p2p::{EncryptedMessage, MAC, UserID};

/// Length of the actual content of an encrypted message buffer (without the trailing null padding).
pub fn message_len(message: &EncryptedMessage) -> usize {
    message.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1)
}

/// Hash used by Nodes and users to recognize a message they already routed (loop prevention).
pub fn dedup_key(mac: &MAC, dest_id: &UserID) -> u64 {
    let mut hasher = DefaultHasher::new();
    mac.hash(&mut hasher);
    dest_id.hash(&mut hasher);
    hasher.finish()
}

/// Remembers, for a while, which messages were already seen so they are not routed twice.
/// Entries expire after `ttl` and the cache never holds more than `capacity` of them.
#[derive(Debug)]
pub struct SeenCache {
    seen: HashMap<u64, Instant>,
    capacity: usize,
    ttl: Duration,
}
impl SeenCache {
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        SeenCache {
            seen: HashMap::new(),
            capacity: capacity.max(1),
            ttl,
        }
    }

    /// Registers `key` as seen at `now`. Returns `true` if it was **not** seen before (still valid).
    pub fn insert(&mut self, key: u64, now: Instant) -> bool {
        if let Some(at) = self.seen.get(&key)
            && now.duration_since(*at) < self.ttl
        {
            return false;
        }

        if self.seen.len() >= self.capacity {
            self.seen.retain(|_, at| now.duration_since(*at) < self.ttl);
        }
        if self.seen.len() >= self.capacity
            && let Some(oldest) = self.seen.iter().min_by_key(|(_, at)| **at).map(|(k, _)| *k)
        {
            self.seen.remove(&oldest);
        }

        self.seen.insert(key, now);
        true
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// `{ encrypted_msg, MAC }` — what a Node delivers to a user (Shout and Neighbour), and what
/// users send to a Shout Node.
#[derive(Archive, Serialize, Deserialize, Debug, PartialEq, Clone)]
#[rkyv(compare(PartialEq), derive(Debug))]
pub struct EncryptedPayload {
    pub encrypted_message: EncryptedMessage,
    pub mac: MAC,
}
impl EncryptedPayload {
    pub fn new(encrypted_message: EncryptedMessage, mac: MAC) -> Self {
        EncryptedPayload {
            encrypted_message,
            mac,
        }
    }

    pub fn message_len(&self) -> usize {
        message_len(&self.encrypted_message)
    }
}

/// `{ encrypted_msg, MAC, sender }` — what a Node delivers to a user (Shout and Neighbour).
/// The sender is the ID the Node saw on the connection that sent the message.
#[derive(Archive, Serialize, Deserialize, Debug, PartialEq, Clone)]
#[rkyv(compare(PartialEq), derive(Debug))]
pub struct DeliveredPayload {
    pub encrypted_message: EncryptedMessage,
    pub mac: MAC,
    pub sender_id: UserID,
}
impl DeliveredPayload {
    pub fn new(encrypted_message: EncryptedMessage, mac: MAC, sender_id: UserID) -> Self {
        DeliveredPayload {
            encrypted_message,
            mac,
            sender_id,
        }
    }
}

/// `{ encrypted_msg, MAC, dest }` — what a user sends to a Neighbour Node, and what Nodes forward
/// to each other.
#[derive(Archive, Serialize, Deserialize, Debug, PartialEq, Clone)]
#[rkyv(compare(PartialEq), derive(Debug))]
pub struct RoutedPayload {
    pub encrypted_message: EncryptedMessage,
    pub mac: MAC,
    pub dest_id: UserID,
    /// Who sent it. Whatever a user puts here is replaced by the Node with the ID of the connection.
    pub sender_id: UserID,
}
impl RoutedPayload {
    pub fn new(encrypted_message: EncryptedMessage, mac: MAC, dest_id: UserID) -> Self {
        RoutedPayload {
            encrypted_message,
            mac,
            dest_id,
            sender_id: [0; USER_ID_SIZE],
        }
    }

    /// The same payload, marked as sent by `sender_id`.
    pub fn from_sender(mut self, sender_id: UserID) -> Self {
        self.sender_id = sender_id;
        self
    }

    pub fn message_len(&self) -> usize {
        message_len(&self.encrypted_message)
    }

    pub fn dedup_key(&self) -> u64 {
        dedup_key(&self.mac, &self.dest_id)
    }

    /// Drops the destination, which is what the destination itself receives.
    pub fn into_delivery(self) -> DeliveredPayload {
        DeliveredPayload::new(self.encrypted_message, self.mac, self.sender_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MAC_SIZE, MESSAGE_MAX_SIZE, USER_ID_SIZE};

    #[test]
    fn message_len_ignores_padding() {
        let mut msg = [0u8; MESSAGE_MAX_SIZE];
        assert_eq!(message_len(&msg), 0);
        msg[..5].copy_from_slice(b"hello");
        assert_eq!(message_len(&msg), 5);
        msg[MESSAGE_MAX_SIZE - 1] = 1;
        assert_eq!(message_len(&msg), MESSAGE_MAX_SIZE);
    }

    #[test]
    fn seen_cache_detects_repeats_until_they_expire() {
        let start = Instant::now();
        let mut cache = SeenCache::new(8, Duration::from_secs(10));
        assert!(cache.insert(1, start));
        assert!(!cache.insert(1, start + Duration::from_secs(5)));
        assert!(cache.insert(2, start + Duration::from_secs(5)));
        // expired
        assert!(cache.insert(1, start + Duration::from_secs(11)));
    }

    #[test]
    fn seen_cache_is_bounded() {
        let start = Instant::now();
        let mut cache = SeenCache::new(3, Duration::from_secs(60));
        for i in 0..10u64 {
            assert!(cache.insert(i, start + Duration::from_millis(i)));
            assert!(cache.len() <= 3);
        }
        // the newest ones are the ones remembered
        assert!(!cache.insert(9, start + Duration::from_millis(20)));
        assert!(!cache.is_empty());
    }

    #[test]
    fn dedup_key_depends_on_mac_and_destination() {
        let a = dedup_key(&[1; MAC_SIZE], &[1; USER_ID_SIZE]);
        assert_eq!(a, dedup_key(&[1; MAC_SIZE], &[1; USER_ID_SIZE]));
        assert_ne!(a, dedup_key(&[2; MAC_SIZE], &[1; USER_ID_SIZE]));
        assert_ne!(a, dedup_key(&[1; MAC_SIZE], &[2; USER_ID_SIZE]));
    }
}

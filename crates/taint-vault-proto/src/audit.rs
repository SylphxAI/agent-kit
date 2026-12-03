//! In-memory forward-integrity experiment. Seed and checkpoints belong in separate custody.
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub type Hash = [u8; 32];
pub type Tag = [u8; 32];

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Decision {
    Allowed,
    IntegrityDenied,
    ConfidentialityDenied,
    Invalid,
}

/// The target is a registry ID for an approved canonical hostname. Never persist URLs,
/// arbitrary hostname strings, headers, payloads, tokens, or authorization errors here.
#[derive(Clone, Copy)]
pub struct Entry {
    pub plan_hash: Hash,
    pub decision: Decision,
    pub chain_id: Hash,
    pub target_host_id: u32,
}

impl Entry {
    pub fn encode(self) -> [u8; 69] {
        let mut bytes = [0; 69];
        bytes[..32].copy_from_slice(&self.plan_hash);
        bytes[32] = self.decision as u8;
        bytes[33..65].copy_from_slice(&self.chain_id);
        bytes[65..].copy_from_slice(&self.target_host_id.to_be_bytes());
        bytes
    }
}

#[derive(Clone, Copy)]
pub struct Record {
    pub entry: Entry,
    pub hash: Hash,
    pub tag: Tag,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Checkpoint {
    pub count: u64,
    pub head: Hash,
}

fn hash(parts: &[&[u8]]) -> Hash {
    let mut sha = Sha256::new();
    for part in parts {
        sha.update(part);
    }
    sha.finalize().into()
}

fn mac(key: &Hash, index: u64, head: &Hash) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("fixed-length HMAC key");
    mac.update(b"audit/record/v1");
    mac.update(&index.to_be_bytes());
    mac.update(head);
    mac
}

pub struct Ledger {
    key: Zeroizing<Hash>,
    state: Checkpoint,
}

impl Ledger {
    /// A session uses a unique, high-entropy seed and a unique public session ID.
    pub fn new(seed: Zeroizing<Hash>, session: Hash) -> Self {
        Self {
            key: seed,
            state: Checkpoint {
                count: 0,
                head: hash(&[b"audit/genesis/v1", &session]),
            },
        }
    }

    pub fn checkpoint(&self) -> Checkpoint {
        self.state
    }

    /// The caller owns storage. A failed storage transaction must not publish the checkpoint.
    pub fn append(&mut self, entry: Entry) -> Option<Record> {
        let count = self.state.count.checked_add(1)?;
        let head = hash(&[&self.state.head, &entry.encode()]);
        let tag = mac(&self.key, self.state.count, &head)
            .finalize()
            .into_bytes()
            .into();
        self.advance(count, head);
        Some(Record {
            entry,
            hash: head,
            tag,
        })
    }

    fn advance(&mut self, count: u64, head: Hash) {
        let next = Zeroizing::new(hash(&[self.key.as_ref()]));
        // Assignment drops (and zeroizes) the previous retained key.
        self.key = next;
        self.state = Checkpoint { count, head };
    }
}

#[derive(PartialEq, Eq, Debug)]
pub enum Error {
    Checkpoint,
    Hash(usize),
    Tag(usize),
}

pub fn verify(
    seed: Zeroizing<Hash>,
    session: Hash,
    records: &[Record],
    trusted: Checkpoint,
) -> Result<(), Error> {
    if u64::try_from(records.len()) != Ok(trusted.count) {
        return Err(Error::Checkpoint);
    }
    let mut ledger = Ledger::new(seed, session);
    for (i, record) in records.iter().enumerate() {
        let index = ledger.state.count;
        let expected = hash(&[&ledger.state.head, &record.entry.encode()]);
        if record.hash != expected {
            return Err(Error::Hash(i));
        }
        mac(&ledger.key, index, &expected)
            .verify_slice(&record.tag)
            .map_err(|_| Error::Tag(i))?;
        ledger.advance(index + 1, expected);
    }
    if ledger.checkpoint() != trusted {
        return Err(Error::Checkpoint);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: Hash = [9; 32];
    const SESSION: Hash = [21; 32];
    fn entry(i: u32) -> Entry {
        Entry {
            plan_hash: [1; 32],
            chain_id: [2; 32],
            decision: Decision::Allowed,
            target_host_id: i,
        }
    }

    #[test]
    fn checkpoint_rejects_mutation_at_every_historical_index_and_truncation() {
        let mut ledger = Ledger::new(Zeroizing::new(SEED), SESSION);
        let mut records: Vec<_> = (0..256).map(|i| ledger.append(entry(i)).unwrap()).collect();
        let checkpoint = ledger.checkpoint();
        let check = |rs: &[Record]| verify(Zeroizing::new(SEED), SESSION, rs, checkpoint);
        assert_eq!(check(&records), Ok(()));
        assert_eq!(check(&records[..255]), Err(Error::Checkpoint));
        assert_eq!(
            verify(Zeroizing::new(SEED), [22; 32], &records, checkpoint),
            Err(Error::Hash(0))
        );
        for i in 0..records.len() {
            records[i].entry.target_host_id ^= 1;
            assert_eq!(check(&records), Err(Error::Hash(i)));
            records[i].entry.target_host_id ^= 1;
            records[i].tag[0] ^= 1;
            assert_eq!(check(&records), Err(Error::Tag(i)));
            records[i].tag[0] ^= 1;
        }
        records.swap(2, 3);
        assert_eq!(check(&records), Err(Error::Hash(2)));
    }

    #[test]
    fn captured_state_is_not_a_valid_prior_mac_key() {
        let mut ledger = Ledger::new(Zeroizing::new(SEED), SESSION);
        let records: Vec<_> = (0..64).map(|i| ledger.append(entry(i)).unwrap()).collect();
        let captured = &ledger.key;
        let mut historical = Ledger::new(Zeroizing::new(SEED), SESSION);
        for (i, record) in records.iter().enumerate() {
            let index = i as u64;
            let previous_tag = mac(captured, index, &record.hash).finalize().into_bytes();
            assert!(
                mac(&historical.key, index, &record.hash)
                    .verify_slice(&previous_tag)
                    .is_err()
            );
            historical.advance(index + 1, record.hash);
        }
    }
}

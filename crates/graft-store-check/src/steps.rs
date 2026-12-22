//! The operation stream.

pub const KEYSPACES: usize = 3;
/// The keyspace and key that hold the number of the last step.
pub const STEP_KEYSPACE: usize = 2;
pub const STEP_KEY: &[u8] = b"step";

/// One atomic write.
pub struct Write {
    pub ops: Vec<Op>,
    /// Written on its own, without a batch, if there is a single operation.
    pub batched: bool,
    /// Persisted with an fsync, as Graft does before it pushes a commit.
    pub synced: bool,
}

pub enum Op {
    Insert {
        keyspace: usize,
        key: Vec<u8>,
        value: Vec<u8>,
    },
    Remove {
        keyspace: usize,
        key: Vec<u8>,
    },
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// Step `step` of the stream `seed`; the first is 1.
pub fn write(seed: u64, step: u64) -> Write {
    let mut rng = Rng(seed.wrapping_mul(0xD6E8_FEB8_6659_FD93) ^ step);
    let mark = Op::Insert {
        keyspace: STEP_KEYSPACE,
        key: STEP_KEY.to_vec(),
        value: step.to_be_bytes().to_vec(),
    };
    if rng.below(8) == 0 {
        return Write {
            ops: vec![mark],
            batched: false,
            synced: false,
        };
    }
    let mut ops = Vec::new();
    for _ in 0..=rng.below(12) {
        let keyspace = rng.below(KEYSPACES as u64) as usize;
        let mut key = keyspace.to_be_bytes()[size_of::<usize>() - 1..].to_vec();
        key.extend_from_slice(&(rng.below(600) as u32).to_be_bytes());
        if rng.below(4) == 0 {
            ops.push(Op::Remove { keyspace, key });
            continue;
        }
        // Keyspace 1 separates large values into blob files.
        let max = [600, 6000, 40][keyspace];
        let len = rng.below(max) as usize;
        let filler = rng.next();
        let mut value = Vec::with_capacity(len + 8);
        while value.len() < len {
            // half compressible
            let word = if value.len() % 16 == 0 {
                filler
            } else {
                rng.next()
            };
            value.extend_from_slice(&word.to_le_bytes());
        }
        value.truncate(len);
        ops.push(Op::Insert { keyspace, key, value });
    }
    ops.push(mark);
    Write {
        ops,
        batched: true,
        synced: rng.below(5) == 0,
    }
}

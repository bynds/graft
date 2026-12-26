use assert_matches::assert_matches;
use bilrost::OwnedMessage;
use thin_vec::ThinVec;

use super::*;
use crate::core::{
    LogId, SegmentId,
    commit::{LeafHashIndex, SegmentFrameIdx, check_repeated_fields},
    pageidx::PageIdx,
    pageset::PageSet,
};
use crate::trust::{
    fixtures::{TestLog, key_without_secret, rehash, seal, with_pages},
    key::KeyId,
    payload::{Op, TrustPayload},
};

const ALG: SigAlg = SigAlg::PairMlDsa65Ed25519;

fn seal_test(commit: Commit) -> Commit {
    seal(commit, ALG, key_without_secret(1).key_id().unwrap())
}

/// A log with a genesis at LSN 1.
fn signed_log() -> TestLog {
    signed_log_with_id(LogId::random())
}

fn signed_log_with_id(log: LogId) -> TestLog {
    let mut log = TestLog::new(log);
    let genesis = log.genesis_record(vec![key_without_secret(1)]);
    log.append(seal_test(log.genesis(&genesis)));
    log
}

/// What production does with the bytes of a commit before it looks at what
/// kind of commit it is.
fn decode(bytes: impl Into<Bytes>) -> Result<Commit, String> {
    let bytes = bytes.into();
    match check_repeated_fields(bytes.clone()) {
        Ok(None) => {}
        other => return Err(format!("{other:?}")),
    }
    let mut commit = Commit::decode(bytes).map_err(|err| err.to_string())?;
    commit.validate_untrusted()?;
    Ok(commit)
}

/// Appends a field to an encoded message whose last field has the tag `last`.
fn append_field(message: &Commit, last: u32, tag: u32, value: &[u8]) -> Vec<u8> {
    let mut bytes = message.encode_to_vec();
    bytes.push(u8::try_from((tag - last) << 2 | 1).unwrap());
    bytes.push(u8::try_from(value.len()).unwrap());
    bytes.extend_from_slice(value);
    bytes
}

/// A commit whose fields of fixed size have any size.
#[derive(Message)]
struct RawCommit {
    #[bilrost(1)]
    log: Bytes,
    #[bilrost(2)]
    lsn: LSN,
    #[bilrost(4)]
    commit_hash: Option<Bytes>,
    #[bilrost(5)]
    segment_idx: Option<RawSegment>,
    #[bilrost(10)]
    parent: Option<Bytes>,
}

#[derive(Message)]
struct RawSegment {
    #[bilrost(1)]
    sid: Option<Bytes>,
    #[bilrost(2)]
    pageset: Bytes,
}

fn raw_commit() -> RawCommit {
    RawCommit {
        log: LogId::random().copy_to_bytes(),
        lsn: LSN::FIRST,
        commit_hash: None,
        segment_idx: None,
        parent: None,
    }
}

/// `value` one byte short, one byte long, and empty.
fn wrong_sizes(value: &[u8]) -> [Bytes; 3] {
    [
        Bytes::copy_from_slice(&value[..value.len() - 1]),
        [value, &[0]].concat().into(),
        Bytes::new(),
    ]
}

#[test]
fn decoder_fixed_size_exact() {
    let hash = <[u8; 32]>::from(CommitHash::testonly_random());
    let sid = SegmentId::random();
    let segment = |sid: Bytes| RawSegment { sid: Some(sid), pageset: Bytes::new() };
    let decodes = |raw: RawCommit| Commit::decode(raw.encode_to_bytes()).is_ok();

    assert!(decodes(raw_commit()));
    assert!(decodes(RawCommit {
        commit_hash: Some(Bytes::copy_from_slice(&hash)),
        segment_idx: Some(segment(sid.copy_to_bytes())),
        parent: Some(Bytes::copy_from_slice(&hash)),
        ..raw_commit()
    }));
    for bad in wrong_sizes(&LogId::random().copy_to_bytes()) {
        // An empty `log` that is a plain field is not written at all.
        if !bad.is_empty() {
            assert!(!decodes(RawCommit { log: bad, ..raw_commit() }));
        }
    }
    let empty_log = [1 << 2 | 1, 0];
    assert!(Commit::decode(&empty_log[..]).is_err());
    for bad in wrong_sizes(&sid.copy_to_bytes()) {
        let segment_idx = Some(segment(bad));
        assert!(!decodes(RawCommit { segment_idx, ..raw_commit() }));
    }
    for bad in wrong_sizes(&hash) {
        assert!(!decodes(RawCommit {
            commit_hash: Some(bad.clone()),
            ..raw_commit()
        }));
        assert!(!decodes(RawCommit { parent: Some(bad), ..raw_commit() }));
    }
    // The first byte of a hash has two valid values.
    for prefix in [0, b'B', b'E'] {
        let mut bad = hash;
        bad[0] = prefix;
        let parent = Some(Bytes::copy_from_slice(&bad));
        assert!(!decodes(RawCommit { parent, ..raw_commit() }));
    }
}

#[test]
fn decoder_pageset_no_panic() {
    use splinter_rs::Splinter;
    let decodes = |pageset: Bytes| {
        let sid = Some(SegmentId::random().copy_to_bytes());
        let segment_idx = Some(RawSegment { sid, pageset });
        Commit::decode(RawCommit { segment_idx, ..raw_commit() }.encode_to_bytes()).is_ok()
    };
    let encode = |pages: std::ops::RangeInclusive<u32>| {
        Splinter::from(pages)
            .encode_to_splinter_ref()
            .encode_to_bytes()
    };
    let valid = encode(1..=700);
    assert!(decodes(valid.clone()));
    assert!(!decodes(encode(0..=700)));
    for len in 1..valid.len() {
        assert!(!decodes(valid.slice(..len)), "{len} of {}", valid.len());
    }
}

/// Changes, inserts and removes bytes of valid commits, the same ones in each
/// run. Fuzzing goes further, this runs with the tests.
#[test]
fn decoder_fuzz_no_panic() {
    let mut log = signed_log_with_id(LogId::EMPTY);
    let pages: Vec<u32> = (1..=70).collect();
    log.append(seal_test(with_pages(
        log.data(70, &[]),
        SegmentId::EMPTY,
        &pages,
    )));
    log.append(seal_test(log.ops([
        Op::AddKey(p256_key()),
        Op::RevokeKey(key_without_secret(1).key_id().unwrap()),
    ])));
    let mut seeds: Vec<Vec<u8>> = log.commits.iter().map(Message::encode_to_vec).collect();
    let unsigned = with_pages(
        Commit::new(LogId::EMPTY, LSN::new(7), PageCount::new(2000)),
        SegmentId::EMPTY,
        &(1..=2000).step_by(9).collect::<Vec<_>>(),
    );
    seeds.push(unsigned.encode_to_vec());

    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let mut next = |bound: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state % bound as u64).unwrap()
    };
    let mut decoded = 0;
    for round in 0..100_000 {
        let mut bytes = seeds[round % seeds.len()].clone();
        for _ in 0..=next(3) {
            // Most of a signed commit is one signature, so half of the
            // changes go to the other end.
            let len = bytes.len();
            let end = if next(2) == 0 { len } else { len.min(160) };
            let at = next(end);
            match next(4) {
                0 => bytes[at] ^= 1 << next(8),
                1 => bytes[at] = u8::try_from(next(256)).unwrap(),
                2 => bytes.insert(at, u8::try_from(next(256)).unwrap()),
                _ => drop(bytes.drain(at..(at + 1 + next(8)).min(len))),
            }
        }
        if let Ok(commit) = decode(bytes) {
            decoded += 1;
            let _ = commit.verify_leaf_index(None);
            let _ = commit.verify_v2_standalone();
        }
    }
    // Neither nothing nor everything gets through.
    assert!((1000..99_000).contains(&decoded), "{decoded}");
}

fn p256_key() -> KeyRecord {
    let public_key = crate::trust::testdata::bytes(crate::trust::testdata::PAIR_16, "public_key");
    KeyRecord {
        alg: 16,
        public_key: public_key.into(),
        ..key_without_secret(1)
    }
}

#[test]
fn presence_matrix() {
    let signed = seal_test(signed_log().data(3, &[1, 3]));
    decode(signed.encode_to_bytes()).unwrap();

    let unsigned = Commit::new(LogId::random(), LSN::new(2), PageCount::new(9));
    let hashes = [
        None,
        Some(CommitHash::testonly_random()),
        // A real one, on a commit that must have it.
        Some(CommitHash::empty(
            unsigned.log.clone(),
            unsigned.lsn,
            unsigned.page_count,
        )),
    ];
    for hash in hashes {
        let base = Commit { commit_hash: hash, ..unsigned.clone() };
        let last = if base.commit_hash.is_some() { 4 } else { 3 };
        assert_eq!(decode(base.encode_to_bytes()), Ok(base.clone()));

        // An empty value that is spelled out means the same as none.
        for tag in [11, 12] {
            let bytes = append_field(&base, last, tag, &[]);
            assert_ne!(bytes, base.encode_to_vec());
            assert_eq!(decode(bytes), Ok(base.clone()));
        }
        // An empty hash does not decode, and an empty signature is one.
        assert!(Commit::decode(&append_field(&base, last, 10, &[])[..]).is_err());
        let reason = "an unsigned commit has fields of a signed one";
        let empty_signature = append_field(&base, last, 13, &[]);
        assert_eq!(decode(empty_signature), Err(reason.into()));

        let with_field: [fn(&mut Commit, &Commit); 4] = [
            |commit, signed| commit.parent = signed.commit_hash.clone(),
            |commit, _| commit.trust = Bytes::from_static(&[1]),
            |commit, signed| commit.trust_state = signed.trust_state.clone(),
            |commit, signed| commit.signature = signed.signature.clone(),
        ];
        for set in with_field {
            let mut commit = base.clone();
            set(&mut commit, &signed);
            assert_eq!(decode(commit.encode_to_bytes()), Err(reason.into()));
        }
    }

    // A signed commit must have all of them but `parent` and `trust`.
    let without_state = Commit {
        trust_state: Bytes::new(),
        ..signed.clone()
    };
    assert!(decode(without_state.encode_to_bytes()).is_err());
    let without_signature = Commit { signature: None, ..signed.clone() };
    assert!(decode(without_signature.encode_to_bytes()).is_err());
    let without_parent = Commit { parent: None, ..signed };
    assert!(decode(without_parent.encode_to_bytes()).is_ok());
}

fn frames(frames: &[(u64, u32)]) -> ThinVec<SegmentFrameIdx> {
    frames
        .iter()
        .map(|&(size, last)| SegmentFrameIdx::new(size, PageIdx::try_new(last).unwrap()))
        .collect()
}

/// Changes a commit, hashes it again, and returns what the check of its
/// structure says. The same must be said of its encoding.
fn structure(commit: &Commit, change: impl FnOnce(&mut Commit)) -> Result<(), &'static str> {
    let mut commit = commit.clone();
    change(&mut commit);
    let result = commit.check_v2_structure();
    match commit.v2_preimage() {
        // The hash is right, so only the structure can be wrong.
        Ok(_) => commit = rehash(commit),
        Err(err) => {
            assert_matches!(err, LogicalErr::InvalidSignedCommit { .. });
            assert!(result.is_err());
        }
    }
    let standalone = commit.verify_v2_standalone();
    if result.is_ok() {
        standalone.unwrap();
    } else {
        assert_matches!(standalone, Err(LogicalErr::InvalidSignedCommit { .. }));
    }
    assert_eq!(
        decode(commit.encode_to_bytes()).is_ok(),
        result.is_ok(),
        "{result:?}"
    );
    result
}

fn leaf_index(pages: &[u32]) -> LeafHashIndex {
    let leaves: Vec<_> = pages
        .iter()
        .map(|&page| (PageIdx::try_new(page).unwrap(), [page as u8; 32]))
        .collect();
    LeafHashIndex::new(&leaves)
}

#[test]
fn structural_rules_table() {
    type Change = fn(&mut Commit);
    let log = signed_log();
    let data = seal_test(log.data(9, &[2, 4, 7, 9]));
    let empty = seal_test(log.next());
    let trust = seal_test(log.ops([Op::AddKey(p256_key())]));
    for commit in [&data, &empty, &trust] {
        assert_eq!(structure(commit, |_| ()), Ok(()));
    }

    fn signature(commit: &mut Commit) -> &mut CommitSignature {
        commit.signature.as_mut().unwrap()
    }
    fn segment(commit: &mut Commit) -> &mut SegmentIdx {
        commit.segment_idx.as_mut().unwrap()
    }

    // Every signed commit.
    let common: &[(&str, Change)] = &[
        ("leaf hashes not required", |c| {
            c.leaf_hashes_required = false
        }),
        ("no state", |c| c.trust_state = Bytes::new()),
        ("short state", |c| c.trust_state = vec![0; 31].into()),
        ("long state", |c| c.trust_state = vec![0; 33].into()),
        ("no signature", |c| c.signature = None),
        ("reserved algorithm", |c| signature(c).alg = 1),
        ("no algorithm", |c| signature(c).alg = 0),
        ("algorithm over 16 bits", |c| signature(c).alg = 0x1_0011),
        ("short key id", |c| signature(c).key_id = vec![0; 31].into()),
        ("long key id", |c| signature(c).key_id = vec![0; 33].into()),
        ("no signature bytes", |c| signature(c).sig = Bytes::new()),
        ("short signature", |c| {
            signature(c).sig = vec![0; 3372].into()
        }),
        ("long signature", |c| {
            signature(c).sig = vec![0; 3374].into()
        }),
    ];
    for commit in [&data, &empty, &trust] {
        for (name, change) in common {
            assert!(structure(commit, change).is_err(), "{name}");
        }
    }

    // Frames and pages. 5 GiB in total are allowed, in frames that a writer
    // could have made.
    let accepted: &[(&str, Change)] = &[
        ("a frame for each page", |c| {
            segment(c).frames = frames(&[(1, 2), (1, 4), (1, 7), (1, 9)]);
        }),
        ("two frames", |c| {
            segment(c).frames = frames(&[(1, 4), (9, 9)])
        }),
        ("last page is the last of the volume", |c| {
            c.page_count = PageCount::new(9);
        }),
    ];
    for (name, change) in accepted {
        assert_eq!(structure(&data, change), Ok(()), "{name}");
    }
    let rejected: &[(&str, Change)] = &[
        ("no pages", |c| {
            segment(c).pageset = PageSet::EMPTY;
            segment(c).frames = ThinVec::new();
            c.leaf_hashes = LeafHashIndex::default();
        }),
        ("no frames", |c| segment(c).frames = ThinVec::new()),
        ("empty frame", |c| {
            segment(c).frames = frames(&[(1, 4), (0, 9)])
        }),
        ("frame ends between pages", |c| {
            segment(c).frames = frames(&[(1, 5), (1, 9)]);
        }),
        ("frame ends before the pages", |c| {
            segment(c).frames = frames(&[(1, 1), (1, 9)]);
        }),
        ("frame ends after the pages", |c| {
            segment(c).frames = frames(&[(1, 4), (1, 10)]);
        }),
        ("frames do not reach the last page", |c| {
            segment(c).frames = frames(&[(1, 4), (1, 7)]);
        }),
        ("frames out of order", |c| {
            segment(c).frames = frames(&[(1, 7), (1, 4), (1, 9)]);
        }),
        ("frame twice", |c| {
            segment(c).frames = frames(&[(1, 9), (1, 9)])
        }),
        ("more frames than pages", |c| {
            segment(c).frames = frames(&[(1, 2), (1, 4), (1, 5), (1, 7), (1, 9)]);
        }),
        ("sizes over 5 GiB", |c| {
            segment(c).frames = frames(&[(S3_SINGLE_PUT_LIMIT, 4), (1, 9)]);
        }),
        ("sizes over 64 bits", |c| {
            segment(c).frames = frames(&[(u64::MAX, 4), (1, 9)]);
        }),
        ("page beyond the page count", |c| {
            c.page_count = PageCount::new(8)
        }),
        ("no leaf index", |c| {
            c.leaf_hashes = LeafHashIndex::default()
        }),
        ("leaf missing", |c| c.leaf_hashes = leaf_index(&[2, 4, 7])),
        ("leaf left over", |c| {
            c.leaf_hashes = leaf_index(&[2, 4, 7, 8, 9])
        }),
        ("leaf of another page", |c| {
            c.leaf_hashes = leaf_index(&[2, 4, 8, 9])
        }),
        ("leaves without a segment", |c| c.segment_idx = None),
        ("leaf count above the page count", |c| {
            c.leaf_hashes = leaf_index(&(1..=10).collect::<Vec<_>>());
        }),
    ];
    for (name, change) in rejected {
        assert!(structure(&data, change).is_err(), "{name}");
    }
    let mut largest = data;
    segment(&mut largest).frames = frames(&[(S3_SINGLE_PUT_LIMIT - 1, 4), (1, 9)]);
    assert_eq!(largest.check_v2_structure(), Ok(()));

    // Trust commits.
    let rejected: &[(&str, Change)] = &[
        ("pages", |c| {
            c.page_count = PageCount::new(1);
            *c = with_pages(c.clone(), SegmentId::random(), &[1]);
        }),
        ("a segment without pages", |c| {
            c.segment_idx = Some(SegmentIdx::new(SegmentId::random(), PageSet::EMPTY));
        }),
        ("leaves", |c| c.leaf_hashes = leaf_index(&[1])),
        ("a checkpoint", |c| {
            c.checkpoints = [c.lsn].into_iter().collect()
        }),
        ("257 KiB", |c| c.trust = vec![0; 257 * 1024].into()),
        ("a byte over 256 KiB", |c| {
            c.trust = vec![0; MAX_TRUST_LEN + 1].into()
        }),
    ];
    for (name, change) in rejected {
        assert!(structure(&trust, change).is_err(), "{name}");
    }
    let mut largest = trust;
    largest.trust = vec![0; MAX_TRUST_LEN].into();
    assert_eq!(largest.check_v2_structure(), Ok(()));
    // Long enough, but it is no payload. That is another error.
    assert_matches!(
        rehash(largest).verify_v2_standalone(),
        Err(LogicalErr::InvalidTrustPayload { .. })
    );
}

/// The rules that need the commit before.
#[test]
fn chain_rules() {
    let mut log = signed_log();
    let genesis = log.commits[0].clone();
    genesis.verify_v2_chain(None).unwrap();
    log.append(seal_test(log.data(3, &[1, 2, 3])));
    let data = log.commits[1].clone();
    let trust = seal_test(log.ops([Op::AddKey(p256_key())]));
    data.verify_v2_chain(Some(&genesis)).unwrap();
    trust.verify_v2_chain(Some(&data)).unwrap();

    let broken = |commit: &Commit, previous: Option<&Commit>| {
        assert_matches!(
            commit.verify_v2_chain(previous),
            Err(LogicalErr::BrokenChain { lsn, .. }) if lsn == commit.lsn
        );
    };
    broken(&data, None);
    broken(&data, Some(&trust));
    broken(&trust, Some(&genesis));
    broken(&genesis, Some(&genesis));
    let other_log = Commit { log: LogId::random(), ..genesis.clone() };
    broken(&data, Some(&other_log));
    broken(&Commit { parent: None, ..data.clone() }, Some(&genesis));
    let parent = Some(CommitHash::testonly_random());
    broken(
        &Commit { parent: parent.clone(), ..data.clone() },
        Some(&genesis),
    );
    broken(&Commit { parent, ..genesis.clone() }, None);
    // A commit without a hash leaves nothing to name.
    let unhashed = Commit { commit_hash: None, ..genesis.clone() };
    broken(&data, Some(&unhashed));
    Commit { parent: None, ..data.clone() }
        .verify_v2_chain(Some(&unhashed))
        .unwrap();
    // Only a data commit changes the page count.
    let page_count = PageCount::new(4);
    broken(&Commit { page_count, ..trust }, Some(&data));
    broken(&Commit { page_count, ..genesis.clone() }, None);
    Commit { page_count, ..data }
        .verify_v2_chain(Some(&genesis))
        .unwrap();
}

#[test]
fn checkpoint_claim_rules() {
    let log = signed_log();
    let lsns = |lsns: &[u64]| -> ThinVec<LSN> { lsns.iter().map(|&n| LSN::new(n)).collect() };
    let with = |commit: &Commit, checkpoints: &[u64]| {
        structure(commit, |commit| commit.checkpoints = lsns(checkpoints)).is_ok()
    };
    let full = seal_test(log.data(3, &[1, 2, 3]));
    let partial = seal_test(log.data(3, &[1, 3]));
    let empty = seal_test(log.next());
    let mut shrunk = log.next();
    shrunk.page_count = PageCount::new(3);
    let shrunk = seal_test(shrunk);
    assert_eq!(full.lsn, LSN::new(2));
    for (commit, may_be_checkpoint) in [
        (full, true),
        (empty, true),
        (partial, false),
        (shrunk, false),
    ] {
        assert!(with(&commit, &[]));
        assert_eq!(with(&commit, &[2]), may_be_checkpoint);
        assert!(!with(&commit, &[1]));
        assert!(!with(&commit, &[1, 2]));
        assert!(!with(&commit, &[3]));
        assert!(!with(&commit, &[2, 2]));
    }
}

/// Moving a leaf to another page changes the hash even if the leaf hashes,
/// the counts and the ends of the frames stay the same.
#[test]
fn page_map_is_bound() {
    let log = signed_log();
    let commit = seal_test(log.data(9, &[1, 4, 9]));
    let leaves: Vec<_> = commit
        .leaf_hashes
        .iter()
        .map(|(page, hash)| match page.to_u32() {
            4 => (PageIdx::try_new(5).unwrap(), hash),
            _ => (page, hash),
        })
        .collect();
    let mut moved = commit.clone();
    moved.leaf_hashes = LeafHashIndex::new(&leaves);
    moved.segment_idx.as_mut().unwrap().pageset =
        leaves
            .iter()
            .map(|(page, _)| *page)
            .fold(PageSet::EMPTY, |mut set, page| {
                set.insert(page);
                set
            });
    moved.verify_v2_structure().unwrap();
    assert_matches!(
        moved.verify_v2_standalone(),
        Err(LogicalErr::CommitHashMismatch { .. })
    );

    let (before, after) = (commit.v2_preimage().unwrap(), moved.v2_preimage().unwrap());
    let changed: Vec<usize> = (0..V2_PREIMAGE_LEN)
        .filter(|&at| before[at] != after[at])
        .collect();
    assert!(
        changed.iter().any(|at| (32..64).contains(at)),
        "Merkle root"
    );
    assert!(changed.iter().any(|at| (64..96).contains(at)), "page map");
    assert!(changed.iter().all(|at| (32..96).contains(at)));
}

/// Every field of a commit but the signature itself is covered by its hash.
#[test]
fn every_field_is_bound() {
    let mut log = signed_log();
    log.append(seal_test(log.data(3, &[1, 2, 3])));
    let commit = seal_test(log.data(3, &[1, 2, 3]));
    let changes: [fn(&mut Commit); 11] = [
        |c| c.log = LogId::random(),
        |c| c.lsn = c.lsn.next(),
        |c| c.page_count = PageCount::new(4),
        |c| c.segment_idx.as_mut().unwrap().sid = SegmentId::random(),
        |c| c.segment_idx.as_mut().unwrap().frames = frames(&[(299, 3)]),
        |c| c.segment_idx.as_mut().unwrap().frames = frames(&[(100, 1), (200, 3)]),
        |c| c.checkpoints = [c.lsn].into_iter().collect(),
        |c| c.leaf_hashes = leaf_index(&[1, 2, 3]),
        |c| c.parent = None,
        |c| c.trust_state = vec![1; 32].into(),
        |c| c.leaf_hashes_required = false,
    ];
    let mut hashes = vec![commit.commit_hash.clone()];
    for change in changes {
        let mut changed = commit.clone();
        change(&mut changed);
        let hash = rehash(changed).commit_hash;
        assert!(!hashes.contains(&hash));
        hashes.push(hash);
    }
    let trust = seal_test(log.ops([Op::AddKey(p256_key())]));
    let other = TrustPayload::from_ops([Op::AddKey(key_without_secret(9))]).encode_to_bytes();
    let changed = Commit { trust: other, ..trust.clone() };
    assert_ne!(rehash(changed).commit_hash, trust.commit_hash);
}

#[test]
fn signer_is_bound() {
    let log = signed_log();
    let commit = log.data(3, &[1, 3]);
    let id = key_without_secret(1).key_id().unwrap();
    let sealed = seal(commit.clone(), ALG, id);
    let other_key = seal(commit.clone(), ALG, KeyId::from([9; 32]));
    let other_alg = seal(commit, SigAlg::PairMlDsa65P256, id);
    assert_ne!(sealed.commit_hash, other_key.commit_hash);
    assert_ne!(sealed.commit_hash, other_alg.commit_hash);

    // Not the signature: a key can sign the same commit again.
    let mut signed_again = sealed.clone();
    signed_again.signature.as_mut().unwrap().sig = vec![1; ALG.signature_len()].into();
    assert_eq!(rehash(signed_again).commit_hash, sealed.commit_hash);
}

#[cfg(feature = "signer-software")]
#[test]
fn signatures_verify() {
    use crate::trust::{
        fixtures::{key_record, sign, software_key},
        key::ROLE_WRITER,
    };
    let log = signed_log();
    for alg in SigAlg::IMPLEMENTED {
        let key = software_key(alg, 1);
        let record = key_record(&key, ROLE_WRITER);
        let commit = sign(log.data(3, &[1, 3]), &key);
        commit.verify_v2_standalone().unwrap();
        commit.verify_v2_signature(&record).unwrap();

        // Two signatures of one key differ, but the hash does not.
        let again = sign(commit.clone(), &key);
        again.verify_v2_signature(&record).unwrap();
        assert_ne!(again.signature, commit.signature);
        assert_eq!(again.commit_hash, commit.commit_hash);

        let bad = |commit: &Commit, record: &KeyRecord| {
            assert_matches!(
                commit.verify_v2_signature(record),
                Err(LogicalErr::BadSignature { .. })
            );
        };
        bad(&commit, &key_record(&software_key(alg, 2), ROLE_WRITER));
        for other in SigAlg::IMPLEMENTED
            .into_iter()
            .filter(|other| *other != alg)
        {
            bad(&commit, &key_record(&software_key(other, 1), ROLE_WRITER));
        }
        let changed = Commit {
            commit_hash: Some(CommitHash::testonly_random()),
            ..commit.clone()
        };
        bad(&changed, &record);
        bad(&Commit { signature: None, ..commit }, &record);
    }
}

#[test]
fn v2_commit_wire_roundtrip_equal() {
    let mut log = signed_log();
    log.append(seal_test(log.data(3, &[1, 2, 3])));
    log.append(seal_test(log.next()));
    log.append(seal_test(log.ops([Op::AddKey(p256_key())])));
    for commit in &log.commits {
        let bytes = commit.encode_to_bytes();
        assert_eq!(decode(bytes.clone()).as_ref(), Ok(commit));
        assert_eq!(Commit::decode(bytes).as_ref(), Ok(commit));
    }
}

/// The fields of a decoded commit are slices of the received object, which
/// may be much larger. A validated commit has copies.
#[test]
fn validated_signed_fields_do_not_retain_the_received_object() {
    let log = signed_log();
    let commit = seal_test(log.ops([Op::AddKey(p256_key())]));
    let received = commit.encode_to_bytes();
    let object = received.as_ptr_range();
    let fields = |commit: &Commit| {
        let signature = commit.signature.clone().unwrap();
        [
            commit.trust.clone(),
            commit.trust_state.clone(),
            signature.key_id,
            signature.sig,
        ]
    };
    let decoded = Commit::decode(received.clone()).unwrap();
    assert!(
        fields(&decoded)
            .iter()
            .all(|bytes| object.contains(&bytes.as_ptr()))
    );
    let validated = decode(received).unwrap();
    assert!(
        !fields(&validated)
            .iter()
            .any(|bytes| object.contains(&bytes.as_ptr()))
    );
    assert_eq!(validated, commit);
}

use assert_matches::assert_matches;

use super::*;
use crate::trust::testdata;

const PAIRS: [(SigAlg, &str); 3] = [
    (SigAlg::PairMlDsa65P256, testdata::PAIR_16),
    (SigAlg::PairMlDsa65Ed25519, testdata::PAIR_17),
    (SigAlg::PairMlDsa65P384, testdata::PAIR_20),
];

fn public_key_record(alg: SigAlg, file: &str) -> PublicKeyRecord {
    PublicKeyRecord {
        alg: alg.into(),
        public_key: testdata::bytes(file, "public_key").into(),
        label: "test".into(),
    }
}

/// The key ids in the files were recomputed by an independent implementation.
#[test]
fn fingerprint_vectors() {
    for (alg, file) in PAIRS {
        let id = public_key_record(alg, file).key_id().unwrap();
        assert_eq!(id.to_string(), testdata::value(file, "key_id"));
        assert_eq!(id.fingerprint(), testdata::value(file, "fingerprint"));
    }
    assert_eq!(fingerprint(&[0; 32]), "aaaa-aaaa-aaaa-aaaa");
    assert_eq!(fingerprint(&[0xFF; 32]), "7777-7777-7777-7777");
    // The first test vector of RFC 4648 with ten bytes or more would need
    // padding, so this is `printf foobarbaz! | base32`.
    let mut digest = [0xAA; 32];
    digest[..10].copy_from_slice(b"foobarbaz!");
    assert_eq!(fingerprint(&digest), "mzxw-6ytb-ojrg-c6rb");
}

#[test]
fn key_text_roundtrip() {
    for (alg, file) in PAIRS {
        let record = public_key_record(alg, file);
        let text = record.to_string();
        assert_eq!(text, testdata::value(file, "text"));
        assert_eq!(text.parse(), Ok(record.clone()));

        let unlabelled = PublicKeyRecord { label: String::new(), ..record.clone() };
        assert_eq!(unlabelled.to_string().parse(), Ok(unlabelled));
        let longest = PublicKeyRecord {
            label: "x".repeat(MAX_LABEL_LEN),
            ..record
        };
        assert_eq!(longest.to_string().parse(), Ok(longest));
    }
}

#[test]
fn key_text_rejected() {
    let (alg, file) = PAIRS[0];
    let record = public_key_record(alg, file);
    let text = record.to_string();
    let parse = |text: &str| text.parse::<PublicKeyRecord>();
    let base58 = |bytes: &[u8]| format!("gk1:{}", bs58::encode(bytes).into_string());

    assert_eq!(parse(""), Err(KeyErr::MissingPrefix("gk1:")));
    assert_eq!(parse(&text[4..]), Err(KeyErr::MissingPrefix("gk1:")));
    assert_eq!(
        parse(&text.replace("gk1:", "gs1:")),
        Err(KeyErr::MissingPrefix("gk1:"))
    );
    assert_eq!(parse(&format!("{text}\n")), Err(KeyErr::InvalidBase58));
    assert_eq!(parse(&format!("{text}0")), Err(KeyErr::InvalidBase58));
    assert_eq!(
        parse(&format!("gk1:{}", "2".repeat(MAX_BASE58_LEN + 1))),
        Err(KeyErr::InvalidEncoding)
    );

    // Not canonical: a trailing field, and roles, which this form never has.
    let encoded = record.encode_to_vec();
    assert_eq!(parse(&base58(&encoded)), Ok(record.clone()));
    let extra_field = [&encoded[..], &[0x04, 0x01]].concat();
    assert_eq!(parse(&base58(&extra_field)), Err(KeyErr::InvalidEncoding));
    let with_roles = record.clone().with_roles(ROLE_ROOT).encode_to_vec();
    assert_eq!(parse(&base58(&with_roles)), Err(KeyErr::InvalidEncoding));
    assert_eq!(
        parse(&base58(&encoded[..encoded.len() - 1])),
        Err(KeyErr::InvalidEncoding)
    );

    let reject = |record: PublicKeyRecord| parse(&record.to_string()).unwrap_err();
    for alg in [0, 1, 4, 18, 19, 21, 48, 0x1_0010, 0x1_0014] {
        assert_eq!(
            reject(PublicKeyRecord { alg, ..record.clone() }),
            KeyErr::Alg(AlgErr::Unsupported(alg))
        );
    }
    for alg in [17, 20] {
        assert_matches!(
            reject(PublicKeyRecord { alg, ..record.clone() }),
            KeyErr::Alg(AlgErr::PublicKeyLength { .. })
        );
    }
    assert_eq!(
        reject(PublicKeyRecord { label: "x".repeat(65), ..record }),
        KeyErr::LabelTooLong(65)
    );
}

#[test]
fn key_record_validation() {
    for (alg, file) in PAIRS {
        let valid = public_key_record(alg, file).with_roles(ROLE_ROOT | ROLE_WRITER);
        let value = u32::from(alg);
        assert_eq!(valid.validate(&[value]), Ok(alg));
        assert_eq!(valid.validate(&[16, 17, 20]), Ok(alg));
        let others: Vec<u32> = [16, 17, 20].into_iter().filter(|v| *v != value).collect();
        assert_eq!(valid.validate(&others), Err(KeyErr::AlgNotAllowed(alg)));
        let encoded = valid.encode_to_vec();
        assert_eq!(KeyRecord::decode_canonical(&encoded[..]), Ok(valid));
    }

    let (alg, file) = PAIRS[0];
    let valid = public_key_record(alg, file).with_roles(ROLE_ROOT | ROLE_WRITER);
    assert_eq!(valid.validate(&[17]), Err(KeyErr::AlgNotAllowed(alg)));
    // A reserved value is refused even if a policy lists it.
    let reserved = KeyRecord { alg: 1, ..valid.clone() };
    assert_eq!(
        reserved.validate(&[1]),
        Err(KeyErr::Alg(AlgErr::Unsupported(1)))
    );
    for roles in [0, 4, 7, 1 << 31] {
        let record = KeyRecord { roles, ..valid.clone() };
        assert_eq!(record.validate(&[16]), Err(KeyErr::InvalidRoles(roles)));
    }
    let mut key = valid.public_key.to_vec();
    key[2016] ^= 1;
    let off_curve = KeyRecord { public_key: key.into(), ..valid };
    assert_matches!(
        off_curve.validate(&[16]),
        Err(KeyErr::Alg(AlgErr::InvalidPublicKey(_)))
    );
}

#[test]
fn component_key_reuse_rejected() {
    // The vectors have the same ML-DSA-65 key.
    let first = public_key_record(PAIRS[0].0, PAIRS[0].1).with_roles(ROLE_ROOT);
    let second = public_key_record(PAIRS[1].0, PAIRS[1].1).with_roles(ROLE_WRITER);
    let reused = |record: &KeyRecord| Err(KeyErr::ComponentReuse(record.key_id().unwrap()));
    assert_eq!(second.check_components_unused([]), Ok(()));
    assert_eq!(second.check_components_unused([&first]), reused(&first));
    assert_eq!(first.check_components_unused([&second]), reused(&second));
    assert_eq!(first.check_components_unused([&first]), reused(&first));

    // The same P-256 key with another ML-DSA-65 key.
    let mut key = first.public_key.to_vec();
    key[0] ^= 1;
    let same_classical = KeyRecord { public_key: key.into(), ..first.clone() };
    assert_eq!(
        same_classical.check_components_unused([&first]),
        reused(&first)
    );
    assert_eq!(same_classical.check_components_unused([&second]), Ok(()));
    assert_eq!(
        same_classical.check_components_unused([&second, &first]),
        reused(&first)
    );

    // The same for a P-384 key.
    let third = public_key_record(PAIRS[2].0, PAIRS[2].1).with_roles(ROLE_WRITER);
    assert_eq!(third.check_components_unused([&first]), reused(&first));
    let mut key = third.public_key.to_vec();
    key[0] ^= 1;
    let same_classical = KeyRecord { public_key: key.into(), ..third.clone() };
    assert_eq!(
        same_classical.check_components_unused([&first, &second]),
        Ok(())
    );
    assert_eq!(
        same_classical.check_components_unused([&third]),
        reused(&third)
    );
}

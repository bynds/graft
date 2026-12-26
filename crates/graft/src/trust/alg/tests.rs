use assert_matches::assert_matches;
use sha2::{Digest, Sha256};

use super::*;
use crate::trust::{
    commit_message,
    testdata::{self, unhex},
};

/// The key of RFC 6979, appendix A.2.5.
const P256_KEY: &str = "04\
    60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6\
    7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299";

/// Its signature of "sample", which has a high `s`.
const P256_SAMPLE: &str = "\
    efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716\
    f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8";

/// Its signature of "test".
const P256_TEST: &str = "\
    f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367\
    019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083";

const P256_ORDER: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";

/// Tests 1 to 3 of RFC 8032, section 7.1: key, message, signature.
const ED25519_RFC_8032: [[&str; 3]; 3] = [
    [
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ],
    [
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
         085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ],
    [
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
         18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ],
];

const PAIRS: [(SigAlg, &str); 3] = [
    (SigAlg::PairMlDsa65P256, testdata::PAIR_16),
    (SigAlg::PairMlDsa65Ed25519, testdata::PAIR_17),
    (SigAlg::PairMlDsa65P384, testdata::PAIR_20),
];

fn with_bit_flipped(bytes: &[u8], index: usize) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    bytes[index] ^= 1;
    bytes
}

/// Replaces `r` (index 0) or `s` (index 1) in an ECDSA signature.
fn with_scalar(signature: &[u8], index: usize, scalar: &[u8]) -> Vec<u8> {
    let mut signature = signature.to_vec();
    let len = signature.len() / 2;
    signature[index * len..][..len].copy_from_slice(scalar);
    signature
}

#[test]
fn registry() {
    assert_eq!(SigAlg::DEFAULT.to_u16(), 20);
    for (alg, value, public_key_len, signature_len) in [
        (SigAlg::PairMlDsa65P256, 16, 2017, 3373),
        (SigAlg::PairMlDsa65Ed25519, 17, 1984, 3373),
        (SigAlg::PairMlDsa65P384, 20, 2049, 3405),
    ] {
        assert!(SigAlg::IMPLEMENTED.contains(&alg));
        assert_eq!(alg.to_u16(), value);
        assert_eq!(alg.public_key_len(), public_key_len);
        assert_eq!(alg.signature_len(), signature_len);
    }
    assert!(SigAlg::IMPLEMENTED.is_sorted());
    for alg in SigAlg::IMPLEMENTED {
        assert_eq!(SigAlg::try_from(u32::from(alg)), Ok(alg));
        assert_eq!(alg.name().parse(), Ok(alg));
    }
    for value in (0..=0xFFFF).chain([0x1_0010, 0x1_0011, 0x1_0014, u32::MAX]) {
        if ![16, 17, 20].contains(&value) {
            assert_eq!(SigAlg::try_from(value), Err(AlgErr::Unsupported(value)));
        }
    }
}

#[test]
fn alg_known_answer_vectors() {
    let file = testdata::ML_DSA_65;
    let key = testdata::bytes(file, "public_key");
    let message = testdata::bytes(file, "message");
    let verifies = |name| backend::ml_dsa_65_verify(&key, &message, &testdata::bytes(file, name));
    assert!(verifies("valid"));
    assert!(!verifies("other_context"));
    assert!(!verifies("modified"));

    let key = unhex(P256_KEY);
    assert_eq!(verify_p256(&key, b"test", &unhex(P256_TEST)), Ok(()));
    let normalized = p256_signature_low_s(&unhex(P256_SAMPLE).try_into().unwrap()).unwrap();
    assert_eq!(verify_p256(&key, b"sample", &normalized), Ok(()));
    assert_eq!(
        verify_p256(&key, b"other", &unhex(P256_TEST)),
        Err(AlgErr::InvalidSignature(Component::P256))
    );

    for vector in ED25519_RFC_8032 {
        let [key, message, signature] = vector.map(unhex);
        assert_eq!(verify_ed25519(&key, &message, &signature), Ok(()));
        assert_eq!(
            verify_ed25519(&key, b"other", &signature),
            Err(AlgErr::InvalidSignature(Component::Ed25519))
        );
    }
}

#[test]
fn pair_requires_both_components() {
    for (alg, file) in PAIRS {
        let key = testdata::bytes(file, "public_key");
        let message = testdata::bytes(file, "message");
        let signature = testdata::bytes(file, "signature");
        let classical = match alg {
            SigAlg::PairMlDsa65P256 => Component::P256,
            SigAlg::PairMlDsa65Ed25519 => Component::Ed25519,
            SigAlg::PairMlDsa65P384 => Component::P384,
        };

        assert_eq!(validate_public_key(alg, &key), Ok(()));
        assert_eq!(verify(alg, &key, &message, &signature), Ok(()));

        // Byte 3300 lies in the hints of the ML-DSA-65 signature. The last
        // byte of an Ed25519 signature has the top bits of S, so take R.
        for (index, component) in [
            (0, Component::MlDsa65),
            (3300, Component::MlDsa65),
            (ML_DSA_65_SIGNATURE_LEN, classical),
            (ML_DSA_65_SIGNATURE_LEN + 40, classical),
        ] {
            assert_eq!(
                verify(alg, &key, &message, &with_bit_flipped(&signature, index)),
                Err(AlgErr::InvalidSignature(component)),
                "{alg}, byte {index}"
            );
        }
        // Half of the key belongs to someone else.
        assert_eq!(
            verify(alg, &with_bit_flipped(&key, 0), &message, &signature),
            Err(AlgErr::InvalidSignature(Component::MlDsa65))
        );
        assert!(verify(alg, &key, &with_bit_flipped(&message, 51), &signature).is_err());

        for len in [0, ML_DSA_65_SIGNATURE_LEN, signature.len() - 1] {
            assert_matches!(
                verify(alg, &key, &message, &signature[..len]),
                Err(AlgErr::SignatureLength { actual, .. }) if actual == len
            );
        }
        let long = [&signature[..], &[0]].concat();
        assert_matches!(
            verify(alg, &key, &message, &long),
            Err(AlgErr::SignatureLength { .. })
        );
    }
}

#[test]
fn ecdsa_low_s_enforced() {
    let key = unhex(P256_KEY);
    let invalid = Err(AlgErr::InvalidSignature(Component::P256));

    let high = unhex(P256_SAMPLE);
    assert_eq!(verify_p256(&key, b"sample", &high), invalid);
    assert!(
        backend::p256_sha256_verify(&key, b"sample", &high),
        "the backend accepts a high s, so only Graft's own check rejects it"
    );

    let low = unhex(P256_TEST);
    let order = unhex(P256_ORDER);
    let above_order = {
        let mut bytes = order.clone();
        bytes[31] += 1;
        bytes
    };
    for index in [0, 1] {
        for scalar in [&[0; 32][..], &order, &above_order, &[0xFF; 32]] {
            let signature = with_scalar(&low, index, scalar);
            assert_eq!(verify_p256(&key, b"test", &signature), invalid);
            let signature = signature.try_into().unwrap();
            assert!(p256_signature_low_s(&signature).is_err());
        }
    }

    // The limits of s: n / 2 is low, n / 2 + 1 is high, and they are each
    // other's negatives.
    let half = unhex("7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8");
    let above_half = with_bit_flipped(&half, 31);
    let at_half = with_scalar(&low, 1, &half);
    let above = with_scalar(&low, 1, &above_half);
    assert!(p256::is_canonical_signature(&at_half));
    assert!(!p256::is_canonical_signature(&above));
    let normalized = p256_signature_low_s(&above.try_into().unwrap()).unwrap();
    assert_eq!(&normalized[..], at_half);
}

fn der_integer(digits: &[u8]) -> Vec<u8> {
    [&[0x02, digits.len() as u8], digits].concat()
}

fn der_signature(r: &[u8], s: &[u8]) -> Vec<u8> {
    let body = [der_integer(r), der_integer(s)].concat();
    [&[0x30, body.len() as u8][..], &body].concat()
}

#[test]
fn ecdsa_der_conversion() {
    let high = unhex(P256_SAMPLE);
    let (r, s) = high.split_at(32);
    let der = der_signature(&[&[0], r].concat(), &[&[0], s].concat());
    let converted = p256_signature_from_der(&der).unwrap();
    assert!(p256::is_canonical_signature(&converted));
    assert_eq!(verify_p256(&unhex(P256_KEY), b"sample", &converted), Ok(()));

    // Short numbers are padded.
    let short = p256_signature_from_der(&der_signature(&[1], &[0, 0x80])).unwrap();
    let mut expected = [0; 64];
    expected[31] = 1;
    expected[63] = 0x80;
    assert_eq!(short, expected);

    let trailing_inside = {
        let mut der = der_signature(&[1], &[1]);
        der[1] += 1;
        der.push(0);
        der
    };
    for (name, der) in [
        ("empty", vec![]),
        ("trailing byte", [&der[..], &[0]].concat()),
        ("trailing byte in the sequence", trailing_inside),
        ("truncated", der[..der.len() - 1].to_vec()),
        ("empty integer", der_signature(&[], &[1])),
        ("negative", der_signature(&[0x80], &[1])),
        ("needless zero", der_signature(&[0, 1], &[1])),
        ("zero", der_signature(&[1], &[0])),
        ("33 digits", der_signature(&[1; 33], &[1])),
        (
            "not reduced",
            der_signature(&[1], &[&[0], &[0xFF; 32][..]].concat()),
        ),
        ("long form", vec![0x30, 0x81, 0x06, 2, 1, 1, 2, 1, 1]),
        ("one integer", vec![0x30, 0x03, 2, 1, 1]),
        ("other tag", vec![0x31, 0x06, 2, 1, 1, 2, 1, 1]),
    ] {
        assert_eq!(
            p256_signature_from_der(&der),
            Err(AlgErr::InvalidSignature(Component::P256)),
            "{name}"
        );
    }
}

/// A signer hands the message to an interface that hashes it. If it hashes the
/// message itself first, it signs the hash of the hash.
#[test]
fn ecdsa_single_hash_vector() {
    // Both made by an independent implementation of RFC 6979, with the key
    // above.
    const SINGLE: &str = "\
        5b598e5e0119db1409272277e7f28f1ea46ffaedff37e92252f0ff2c3d345c73\
        573f24ee8fa89aad5ccbe793e0093f8f64d3bcfd700080802b4c5faa8a86f034";
    const DOUBLE: &str = "\
        6ee18a726477b579581b12df5f4e8d93c847eb74a9fab79d75d199088958a9b5\
        02bb7bab684d25cf5804623a111d149fe8de2219364210218dfe5474104331c0";

    let mut commit_hash: [u8; 32] = std::array::from_fn(|index| index as u8);
    commit_hash[0] = b'D';
    let message = commit_message(&commit_hash);
    assert_eq!(message.len(), 52);
    assert_eq!(&message[..], testdata::bytes(testdata::PAIR_16, "message"));

    let key = unhex(P256_KEY);
    assert_eq!(verify_p256(&key, &message, &unhex(SINGLE)), Ok(()));
    assert_eq!(
        verify_p256(&key, &message, &unhex(DOUBLE)),
        Err(AlgErr::InvalidSignature(Component::P256))
    );
    // It is rejected for the second hash and not for anything else.
    let hashed = Sha256::digest(message);
    assert_eq!(verify_p256(&key, &hashed, &unhex(DOUBLE)), Ok(()));
}

#[test]
fn ed25519_edge_vectors() {
    let file = testdata::ED25519_SPECCHECK;
    let expected = testdata::values(file, "expected");
    let keys = testdata::values(file, "public_key");
    let messages = testdata::values(file, "message");
    let signatures = testdata::values(file, "signature");
    assert_eq!(expected.len(), 12);

    for (index, expected) in expected.into_iter().enumerate() {
        let expected = match expected {
            "valid" => Ok(()),
            "key" => Err(AlgErr::InvalidPublicKey(Component::Ed25519)),
            "signature" => Err(AlgErr::InvalidSignature(Component::Ed25519)),
            other => panic!("unknown result {other}"),
        };
        let result = verify_ed25519(
            &unhex(keys[index]),
            &unhex(messages[index]),
            &unhex(signatures[index]),
        );
        assert_eq!(result, expected, "vector {index}");
    }
}

/// Validates a pair key made of a valid ML-DSA-65 key and `classical`.
fn validate_classical(alg: SigAlg, classical: &[u8]) -> Result<(), AlgErr> {
    let ml_dsa = testdata::bytes(testdata::ML_DSA_65, "public_key");
    validate_public_key(alg, &[&ml_dsa[..], classical].concat())
}

#[test]
fn public_key_validation() {
    let alg = SigAlg::PairMlDsa65P256;
    let key = unhex(P256_KEY);
    let invalid = Err(AlgErr::InvalidPublicKey(Component::P256));
    assert_eq!(validate_classical(alg, &key), Ok(()));
    let with_first_byte = |byte| {
        let mut key = key.clone();
        key[0] = byte;
        key
    };
    for (name, key) in [
        ("not on the curve", with_bit_flipped(&key, 64)),
        ("x not reduced", {
            let mut key = key.clone();
            key[1..33].fill(0xFF);
            key
        }),
        ("identity", vec![0; 65]),
        ("zero coordinates", [&[4][..], &[0; 64]].concat()),
        ("hybrid form", with_first_byte(0x07)),
        ("tag of the compressed form", with_first_byte(0x03)),
    ] {
        assert_eq!(validate_classical(alg, &key), invalid, "{name}");
        assert!(verify_p256(&key, b"test", &unhex(P256_TEST)).is_err());
    }
    let compressed = [&[0x03], &key[1..33]].concat();
    for key in [&compressed[..], &key[..64], &[]] {
        assert_matches!(
            validate_classical(alg, key),
            Err(AlgErr::PublicKeyLength { .. })
        );
    }
    assert!(verify_p256(&compressed, b"test", &unhex(P256_TEST)).is_err());

    let alg = SigAlg::PairMlDsa65Ed25519;
    let key = unhex(ED25519_RFC_8032[0][0]);
    let invalid = Err(AlgErr::InvalidPublicKey(Component::Ed25519));
    assert_eq!(validate_classical(alg, &key), Ok(()));
    let small = |value: u8, last: u8| {
        let mut key = [0; 32];
        key[0] = value;
        key[31] = last;
        key
    };
    let near_prime = |value: u8, last: u8| {
        let mut key = [0xFF; 32];
        key[0] = value;
        key[31] = last;
        key
    };
    assert_eq!(validate_classical(alg, &small(3, 0)), Ok(()));
    assert_eq!(validate_classical(alg, &small(3, 0x80)), Ok(()));
    let order_eight = unhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05");
    let other_order_eight =
        unhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a");
    for (name, key) in [
        ("not on the curve", small(2, 0)),
        ("identity", small(1, 0)),
        ("x is 0 but its sign is set", small(1, 0x80)),
        ("order 4", small(0, 0)),
        ("order 4, other sign", small(0, 0x80)),
        ("order 2", near_prime(0xEC, 0x7F)),
        (
            "order 2, x is 0 but its sign is set",
            near_prime(0xEC, 0xFF),
        ),
        ("order 8", order_eight.clone().try_into().unwrap()),
        ("y is p", near_prime(0xED, 0x7F)),
        ("y is p + 1", near_prime(0xEE, 0x7F)),
        (
            "y is p + 3, on the curve if reduced",
            near_prime(0xF0, 0x7F),
        ),
        ("y is 2^255 - 1", near_prime(0xFF, 0xFF)),
    ] {
        assert_eq!(validate_classical(alg, &key), invalid, "{name}");
    }
    for mut key in [order_eight, other_order_eight] {
        assert_eq!(validate_classical(alg, &key), invalid);
        key[31] ^= 0x80;
        assert_eq!(validate_classical(alg, &key), invalid);
    }

    // An ML-DSA-65 key can only have the wrong length.
    let ml_dsa = testdata::bytes(testdata::ML_DSA_65, "public_key");
    assert!(backend::ml_dsa_65_public_key_parses(&ml_dsa));
    assert!(!backend::ml_dsa_65_public_key_parses(&ml_dsa[1..]));
    assert!(!backend::ml_dsa_65_public_key_parses(&[]));
    for alg in SigAlg::IMPLEMENTED {
        assert_matches!(
            validate_public_key(alg, &ml_dsa),
            Err(AlgErr::PublicKeyLength { .. })
        );
    }
}

mod p384;

#[cfg(feature = "signer-software")]
mod software {
    use super::*;

    #[test]
    fn keys_from_secrets() {
        let file = testdata::ML_DSA_65;
        let seed: [u8; 32] = testdata::bytes(file, "seed").try_into().unwrap();
        // The secret keys of RFC 6979, appendix A.2.5, RFC 8032, test 1, and
        // RFC 6979, appendix A.2.6.
        for (alg, secret, public_key) in [
            (
                SigAlg::PairMlDsa65P256,
                "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
                P256_KEY,
            ),
            (
                SigAlg::PairMlDsa65Ed25519,
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                ED25519_RFC_8032[0][0],
            ),
            (
                SigAlg::PairMlDsa65P384,
                "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d8\
                 96d5724e4c70a825f872c9ea60d2edf5",
                p384::KEY,
            ),
        ] {
            let secret = unhex(secret);
            assert_eq!(secret.len(), alg.classical_secret_len());
            let key = SoftwareKey::from_secret_bytes(alg, &seed, &secret).unwrap();
            if let Ok(secret) = secret.try_into() {
                let same = SoftwareKey::from_secrets(alg, seed, secret).unwrap();
                assert_eq!(same.public_key(), key.public_key());
            }
            let (ml_dsa, classical) = alg.split_public_key(key.public_key()).unwrap();
            assert_eq!(ml_dsa, testdata::bytes(file, "public_key"));
            assert_eq!(classical, unhex(public_key));
            assert!(!format!("{key:?}").contains("42"), "no secrets in Debug");
        }

        let order = unhex(P256_ORDER).try_into().unwrap();
        for scalar in [[0; 32], order, [0xFF; 32]] {
            assert_matches!(
                SoftwareKey::from_secrets(SigAlg::PairMlDsa65P256, seed, scalar),
                Err(AlgErr::InvalidSecretKey(Component::P256))
            );
        }
        let alg = SigAlg::PairMlDsa65P384;
        let order = unhex(p384::ORDER);
        for scalar in [&[0; 48][..], &order, &[0xFF; 48]] {
            assert_matches!(
                SoftwareKey::from_secret_bytes(alg, &seed, scalar),
                Err(AlgErr::InvalidSecretKey(Component::P384))
            );
        }
        // The highest scalar, whose point is the negative of the base point.
        let highest = with_bit_flipped(&order, 47);
        SoftwareKey::from_secret_bytes(alg, &seed, &highest).unwrap();
    }

    /// Every component has its own length, and no other is accepted.
    #[test]
    fn secret_lengths() {
        for (alg, len, component) in [
            (SigAlg::PairMlDsa65P256, 32, Component::P256),
            (SigAlg::PairMlDsa65Ed25519, 32, Component::Ed25519),
            (SigAlg::PairMlDsa65P384, 48, Component::P384),
        ] {
            assert_eq!(alg.classical_secret_len(), len);
            let from = |seed: usize, classical: usize| {
                SoftwareKey::from_secret_bytes(alg, &vec![1; seed], &vec![1; classical])
                    .map(|key| key.alg())
            };
            assert_eq!(from(32, len), Ok(alg));
            for wrong in [0, 31, 32, 33, 47, 48, 49, 96] {
                if wrong != len {
                    assert_eq!(from(32, wrong), Err(AlgErr::InvalidSecretKey(component)));
                }
                if wrong != 32 {
                    let invalid = Err(AlgErr::InvalidSecretKey(Component::MlDsa65));
                    assert_eq!(from(wrong, len), invalid);
                }
            }
        }
        assert_matches!(
            SoftwareKey::from_secrets(SigAlg::PairMlDsa65P384, [1; 32], [1; 32]),
            Err(AlgErr::InvalidSecretKey(Component::P384))
        );
    }

    #[test]
    fn sign_and_verify() {
        for alg in SigAlg::IMPLEMENTED {
            let key = SoftwareKey::generate(alg).unwrap();
            let other = SoftwareKey::generate(alg).unwrap();
            assert_ne!(key.public_key(), other.public_key());
            // Half of all ECDSA signatures have a high s before conversion.
            for index in 0..32 {
                let message = commit_message(&[index; 32]);
                let signature = key.sign(&message).unwrap();
                assert_eq!(signature.len(), alg.signature_len());
                assert_eq!(verify(alg, key.public_key(), &message, &signature), Ok(()));
                assert!(verify(alg, other.public_key(), &message, &signature).is_err());
            }
        }
    }

    /// Not a test: prints how long signing and verifying take. Run it with
    /// `--release --run-ignored only --no-capture`.
    #[test]
    #[ignore = "a measurement"]
    fn sign_verify_benchmark() {
        const ROUNDS: u32 = 2000;
        for alg in SigAlg::IMPLEMENTED {
            let key = SoftwareKey::generate(alg).unwrap();
            let message = commit_message(&[7; 32]);
            let start = std::time::Instant::now();
            for _ in 0..ROUNDS {
                key.sign(&message).unwrap();
            }
            let sign = start.elapsed() / ROUNDS;
            let signature = key.sign(&message).unwrap();
            let start = std::time::Instant::now();
            for _ in 0..ROUNDS {
                verify(alg, key.public_key(), &message, &signature).unwrap();
            }
            let verify = start.elapsed() / ROUNDS;
            println!("{alg}: sign {sign:?}, verify {verify:?}");
        }
    }
}

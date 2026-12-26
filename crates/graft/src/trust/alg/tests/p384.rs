//! ECDSA P-384 with SHA-384.

use sha2::Sha384;

use super::*;
use crate::trust::alg::p384::is_canonical_signature;

/// The key of RFC 6979, appendix A.2.6.
pub const KEY: &str = "04\
    ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64\
    def8f0ea9055866064a254515480bc13\
    8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1\
    288b231c3ae0d4fe7344fd2533264720";

/// Its signature of "sample" with SHA-384, which has a high `s`.
const SAMPLE: &str = "\
    94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c\
    81a648152e44acf96e36dd1e80fabe46\
    99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94f\
    a329c145786e679e7b82c71a38628ac8";

/// Its signature of "test" with SHA-384, which has a high `s` too.
const TEST: &str = "\
    8203b63d3c853e8d77227fb377bcf7b7b772e97892a80f36ab775d509d7a5feb\
    0542a7f0812998da8f1dd3ca3cf023db\
    ddd0760448d42d8a43af45af836fce4de8be06b485e9b61b827c2f13173923e0\
    6a739f040649a667bf3b828246baa5a5";

pub const ORDER: &str = "ffffffffffffffffffffffffffffffffffffffffffffffff\
    c7634d81f4372ddf581a0db248b0a77aecec196accc52973";

const HALF_ORDER: &str = "7fffffffffffffffffffffffffffffffffffffffffffffff\
    e3b1a6c0fa1b96efac0d06d9245853bd76760cb5666294b9";

const INVALID_KEY: Result<(), AlgErr> = Err(AlgErr::InvalidPublicKey(Component::P384));
const INVALID_SIGNATURE: Result<(), AlgErr> = Err(AlgErr::InvalidSignature(Component::P384));

fn low_s(signature: &[u8]) -> Vec<u8> {
    p384_signature_low_s(signature.try_into().unwrap())
        .unwrap()
        .to_vec()
}

#[test]
fn rfc_6979_vectors() {
    let key = unhex(KEY);
    for (message, signature) in [("sample", SAMPLE), ("test", TEST)] {
        let signature = unhex(signature);
        assert!(backend::p384_sha384_verify(
            &key,
            message.as_bytes(),
            &signature
        ));
        let low = low_s(&signature);
        assert_ne!(low, signature);
        assert_eq!(verify_p384(&key, message.as_bytes(), &low), Ok(()));
        assert_eq!(verify_p384(&key, b"other", &low), INVALID_SIGNATURE);
        assert_eq!(low_s(&low), low, "a low s stays");
    }
}

/// `n`, `n / 2` and how they are related, so that neither can be mistyped.
#[test]
fn order_constants() {
    let half = unhex(HALF_ORDER);
    let mut carry = 1;
    let mut doubled = half.clone();
    for byte in doubled.iter_mut().rev() {
        let sum = 2 * u16::from(*byte) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    assert_eq!(doubled, unhex(ORDER), "2 * half + 1 == n");

    // The constants in the code: the limits of r and s.
    let limits = |r: &[u8], s: &[u8]| is_canonical_signature(&[r, s].concat());
    let last = with_bit_flipped(&unhex(ORDER), 47);
    assert!(limits(&last, &half));
    assert!(!limits(&unhex(ORDER), &half));
    // Adds one: the last bit of n / 2 is set, so it takes a carry.
    let above_half = {
        let mut bytes = half.clone();
        bytes[47] += 1;
        bytes
    };
    assert!(!limits(&last, &above_half));

    // They are each other's negatives.
    let normalized = low_s(&[&last[..], &above_half].concat());
    assert_eq!(normalized, [last, half].concat());
}

#[test]
fn low_s_enforced() {
    let key = unhex(KEY);
    let high = unhex(SAMPLE);
    assert_eq!(verify_p384(&key, b"sample", &high), INVALID_SIGNATURE);
    assert!(
        backend::p384_sha384_verify(&key, b"sample", &high),
        "the backend accepts a high s, so only Graft's own check rejects it"
    );

    let low = low_s(&unhex(TEST));
    let order = unhex(ORDER);
    let above_order = {
        let mut bytes = order.clone();
        bytes[47] += 1;
        bytes
    };
    for index in [0, 1] {
        for scalar in [&[0; 48][..], &order, &above_order, &[0xFF; 48]] {
            let signature = with_scalar(&low, index, scalar);
            assert_eq!(verify_p384(&key, b"test", &signature), INVALID_SIGNATURE);
            let signature = signature.try_into().unwrap();
            assert!(p384_signature_low_s(&signature).is_err());
        }
    }
    for len in [0, 48, 64, 95] {
        assert_eq!(verify_p384(&key, b"test", &low[..len]), INVALID_SIGNATURE);
    }
    let long = [&low[..], &[0]].concat();
    assert_eq!(verify_p384(&key, b"test", &long), INVALID_SIGNATURE);
}

#[test]
fn der_conversion() {
    let high = unhex(SAMPLE);
    let (r, s) = high.split_at(48);
    let der = der_signature(&[&[0], r].concat(), &[&[0], s].concat());
    let converted = p384_signature_from_der(&der).unwrap();
    assert!(is_canonical_signature(&converted));
    assert_eq!(verify_p384(&unhex(KEY), b"sample", &converted), Ok(()));

    // Short numbers are padded.
    let short = p384_signature_from_der(&der_signature(&[1], &[0, 0x80])).unwrap();
    let mut expected = [0; 96];
    expected[47] = 1;
    expected[95] = 0x80;
    assert_eq!(short, expected);

    for (name, der) in [
        ("empty", vec![]),
        ("trailing byte", [&der[..], &[0]].concat()),
        ("truncated", der[..der.len() - 1].to_vec()),
        ("empty integer", der_signature(&[], &[1])),
        ("negative", der_signature(&[0x80], &[1])),
        ("needless zero", der_signature(&[0, 1], &[1])),
        ("zero", der_signature(&[1], &[0])),
        ("49 digits", der_signature(&[1; 49], &[1])),
        (
            "not reduced",
            der_signature(&[1], &[&[0], &[0xFF; 48][..]].concat()),
        ),
        ("long form", vec![0x30, 0x81, 0x06, 2, 1, 1, 2, 1, 1]),
    ] {
        assert_eq!(
            p384_signature_from_der(&der),
            Err(AlgErr::InvalidSignature(Component::P384)),
            "{name}"
        );
    }
}

/// A signer hands the message to an interface that hashes it. If it hashes the
/// message itself first, it signs the hash of the hash.
#[test]
fn single_hash_vector() {
    // Both made by an independent implementation of RFC 6979, with the key
    // above, and brought to the lower s.
    const SINGLE: &str = "\
        762fab9997e9e39fdc8e322e330911b9097162be73524dd540a504e99243fc65\
        94fa5282134e35354142f5da1f1d82bb\
        185c5858f1ece6d0f7aca8d944e1aa1ce06c4bd6372e82360c205076b89fdcaf\
        b08a5ec56dbd5e724e3bff2b238a1b83";
    const DOUBLE: &str = "\
        c90a86071066763ec84a6fbf4e69c12541305cf84611d38512b164679b9c35a0\
        dcc34996162ed4fb65759d4dc87d9493\
        7aad9ab00d27ffb58aafbce93ffafb3696f134f39b32045303a003241346e21a\
        d20b2000916085501743a059bef58cf9";

    let message = testdata::bytes(testdata::PAIR_20, "message");
    assert_eq!(message.len(), 52);
    assert_eq!(message, testdata::bytes(testdata::PAIR_16, "message"));

    let key = unhex(KEY);
    assert_eq!(verify_p384(&key, &message, &unhex(SINGLE)), Ok(()));
    assert_eq!(
        verify_p384(&key, &message, &unhex(DOUBLE)),
        INVALID_SIGNATURE
    );
    // It is rejected for the second hash and not for anything else.
    let hashed = Sha384::digest(&message);
    assert_eq!(verify_p384(&key, &hashed, &unhex(DOUBLE)), Ok(()));
}

#[test]
fn public_keys() {
    let alg = SigAlg::PairMlDsa65P384;
    let key = unhex(KEY);
    let signature = low_s(&unhex(TEST));
    assert_eq!(validate_classical(alg, &key), Ok(()));
    let with_first_byte = |byte| {
        let mut key = key.clone();
        key[0] = byte;
        key
    };
    for (name, key) in [
        ("not on the curve", with_bit_flipped(&key, 96)),
        ("x not reduced", {
            let mut key = key.clone();
            key[1..49].fill(0xFF);
            key
        }),
        ("identity", vec![0; 97]),
        ("zero coordinates", [&[4][..], &[0; 96]].concat()),
        ("hybrid form", with_first_byte(0x06)),
        ("tag of the compressed form", with_first_byte(0x02)),
    ] {
        assert_eq!(validate_classical(alg, &key), INVALID_KEY, "{name}");
        assert!(verify_p384(&key, b"test", &signature).is_err());
    }
    let compressed = [&[0x02], &key[1..49]].concat();
    assert!(
        backend::p384_public_key_parses(&compressed),
        "the backend accepts a compressed key, so only Graft's own check rejects it"
    );
    // One byte is the encoding of the identity.
    assert!(!backend::p384_public_key_parses(&[0]));
    for key in [&compressed[..], &key[..96], &[0], &[]] {
        assert_matches!(
            validate_classical(alg, key),
            Err(AlgErr::PublicKeyLength { .. })
        );
        assert_eq!(verify_p384(key, b"test", &signature), INVALID_KEY);
    }
}

/// Runs vectors whose signatures are `r || s`. Returns how many there were.
fn check_raw(file: &str) -> usize {
    let vectors = vectors(file);
    for (index, (expected, key, message, signature)) in vectors.iter().enumerate() {
        let result = verify_p384(key, message, signature);
        match *expected {
            "valid" => assert_eq!(result, Ok(()), "vector {index}"),
            "invalid" => assert_eq!(result, INVALID_SIGNATURE, "vector {index}"),
            "high_s" => {
                assert_eq!(result, INVALID_SIGNATURE, "vector {index}");
                // Nothing else is wrong with it.
                assert!(backend::p384_sha384_verify(key, message, signature));
                let low = low_s(signature);
                assert_eq!(verify_p384(key, message, &low), Ok(()), "vector {index}");
            }
            other => panic!("unknown result {other}"),
        }
    }
    vectors.len()
}

/// Runs vectors whose signatures are in DER. Returns how many there were.
fn check_der(file: &str) -> usize {
    let vectors = vectors(file);
    for (index, (expected, key, message, signature)) in vectors.iter().enumerate() {
        let result = p384_signature_from_der(signature)
            .and_then(|signature| verify_p384(key, message, &signature));
        match *expected {
            "valid" => assert_eq!(result, Ok(()), "vector {index}"),
            "invalid" => assert_eq!(result, INVALID_SIGNATURE, "vector {index}"),
            other => panic!("unknown result {other}"),
        }
    }
    vectors.len()
}

/// The expected result, the key, the message and the signature.
type Vector<'a> = (&'a str, Vec<u8>, Vec<u8>, Vec<u8>);

fn vectors(file: &str) -> Vec<Vector<'_>> {
    let bytes = |name| testdata::values(file, name).into_iter().map(unhex);
    let expected = testdata::values(file, "expected");
    let count = expected.len();
    let vectors: Vec<_> = expected
        .into_iter()
        .zip(bytes("public_key"))
        .zip(bytes("message"))
        .zip(bytes("signature"))
        .map(|(((expected, key), message), signature)| (expected, key, message, signature))
        .collect();
    assert_eq!(vectors.len(), count);
    vectors
}

#[test]
fn wycheproof_vectors() {
    assert_eq!(check_raw(testdata::ECDSA_P384_RAW), 43);
    assert_eq!(check_der(testdata::ECDSA_P384_DER), 60);
}

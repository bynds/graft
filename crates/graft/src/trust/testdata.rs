//! Reads the test vectors in `testdata/`: lines of the form `name = value`.

pub const ML_DSA_65: &str = include_str!("testdata/ml-dsa-65.txt");
pub const ED25519_SPECCHECK: &str = include_str!("testdata/ed25519-speccheck.txt");
pub const PAIR_16: &str = include_str!("testdata/pair-16.txt");
pub const PAIR_17: &str = include_str!("testdata/pair-17.txt");
pub const PAIR_20: &str = include_str!("testdata/pair-20.txt");
pub const ECDSA_P384_RAW: &str = include_str!("testdata/ecdsa-p384-raw.txt");
pub const ECDSA_P384_DER: &str = include_str!("testdata/ecdsa-p384-der.txt");

pub fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2) && text.is_ascii());
    (0..text.len())
        .step_by(2)
        .map(|start| u8::from_str_radix(&text[start..start + 2], 16).unwrap())
        .collect()
}

/// Returns every value called `name`, in order.
pub fn values<'a>(file: &'a str, name: &str) -> Vec<&'a str> {
    file.lines()
        .filter_map(|line| line.split_once(" = "))
        .filter(|(key, _)| *key == name)
        .map(|(_, value)| value)
        .collect()
}

/// Returns the only value called `name`.
pub fn value<'a>(file: &'a str, name: &str) -> &'a str {
    let values = values(file, name);
    assert_eq!(values.len(), 1, "one value for {name}");
    values[0]
}

pub fn bytes(file: &str, name: &str) -> Vec<u8> {
    unhex(value(file, name))
}

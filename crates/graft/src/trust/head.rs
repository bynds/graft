//! Names a commit that a signed log is known to have.

use std::{
    fmt::{self, Display},
    str::FromStr,
};

use super::locator::LocatorErr;
use crate::core::{commit_hash::CommitHash, lsn::LSN};

/// A signed commit of a log, by its LSN and its hash.
///
/// The hash of a signed commit depends on every commit before it. So whoever
/// knows one of these knows what the log is up to there, and can tell a store
/// that shows less, or something else.
///
/// The text form is `st1-`, the LSN in decimal, a hyphen, and the 32 bytes of the hash
/// in lowercase hex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadMark {
    pub lsn: LSN,
    /// The hash of a signed commit, see [`CommitHash::is_v2`].
    pub hash: CommitHash,
}

impl FromStr for HeadMark {
    type Err = LocatorErr;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let parse = || {
            let (lsn, hash) = text.strip_prefix("st1-")?.split_once('-')?;
            // Parsing an integer accepts a sign and leading zeros.
            if lsn.starts_with('0') || !lsn.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            let hash = CommitHash::try_from(super::parse_hex32(hash)?).ok()?;
            let lsn = lsn.parse().ok()?;
            hash.is_v2().then_some(Self { lsn, hash })
        };
        parse().ok_or(LocatorErr::InvalidHead)
    }
}

impl Display for HeadMark {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "st1-{}-", self.lsn)?;
        let hash: [u8; 32] = self.hash.clone().into();
        hash.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

/// Why the last fetch of a log did not reach its pinned head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadFinding {
    /// The remote has nothing where a commit up to the pinned one belongs.
    Withheld,
    /// The remote has another valid commit at the LSN of the pinned one.
    Conflict,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{core::LogId, lsn, trust::locator::LogLocator};

    #[test]
    fn head_marks_have_one_text_form() {
        let log = LogId::random();
        let anchor = "0f".repeat(32);
        let mut bytes = [0xA5; 32];
        bytes[0] = b'D';
        let hash = CommitHash::try_from(bytes).unwrap();
        let hex = format!("44{}", "a5".repeat(31));
        for (lsn, text) in [
            (lsn!(1), "1"),
            (lsn!(1024), "1024"),
            (LSN::LAST, "18446744073709551615"),
        ] {
            let mark = HeadMark { lsn, hash: hash.clone() };
            let text = format!("st1-{text}-{hex}");
            assert_eq!(mark.to_string(), text);
            assert_eq!(text.parse(), Ok(mark.clone()));

            let text = format!("{log}#{anchor}@{text}");
            let locator: LogLocator = text.parse().unwrap();
            assert_eq!(locator.log, log);
            assert_eq!(locator.anchor, Some([0x0F; 32]));
            assert_eq!(locator.head, Some(mark));
            assert_eq!(locator.to_string(), text);
        }

        assert!(format!("7-{hex}").parse::<HeadMark>().is_err());
        let upper = format!("44{}", "A5".repeat(31));
        for mark in [
            "",
            "-",
            "7",
            "7-",
            &hex,
            &format!("-{hex}"),
            &format!("0-{hex}"),
            &format!("07-{hex}"),
            &format!("+7-{hex}"),
            &format!("-7-{hex}"),
            &format!(" 7-{hex}"),
            &format!("7 -{hex}"),
            &format!("7-{hex} "),
            &format!("7--{hex}"),
            &format!("٧-{hex}"),
            &format!("18446744073709551616-{hex}"),
            &format!("7-{upper}"),
            &format!("7-{}", &hex[2..]),
            &format!("7-{hex}a5"),
            &format!("7-{}é", &hex[2..]),
            &format!("7-{hex}@7-{hex}"),
            // The hash of an unsigned commit, and one of no commit.
            &format!("7-43{}", &hex[2..]),
            &format!("7-00{}", &hex[2..]),
        ] {
            let mark = format!("st1-{mark}");
            assert_eq!(
                mark.parse::<HeadMark>(),
                Err(LocatorErr::InvalidHead),
                "{mark}"
            );
            assert_eq!(
                format!("{log}#{anchor}@{mark}").parse::<LogLocator>(),
                Err(LocatorErr::InvalidHead),
                "{mark}"
            );
        }
        // It means nothing without an anchor.
        for text in [format!("{log}@7-{hex}"), format!("{log}@7-{hex}#{anchor}")] {
            assert_eq!(
                text.parse::<LogLocator>(),
                Err(LocatorErr::HeadWithoutAnchor)
            );
        }
        assert_eq!(
            format!("{log}#@7-{hex}").parse::<LogLocator>(),
            Err(LocatorErr::InvalidAnchor)
        );
    }

    /// Changes the text of valid locators at random. Whatever comes out is
    /// refused, or is the only text of what it says.
    #[cfg(feature = "fuzzing")]
    #[test]
    fn changed_locators_are_refused_or_mean_something_else() {
        use crate::remote::fuzzing::{exercise_locator, locator_seeds};
        use rand::{RngExt, SeedableRng, rngs::StdRng};
        let mut rng = StdRng::seed_from_u64(3);
        for (name, seed) in locator_seeds() {
            let accepted = if name == "mark" {
                seed.parse::<HeadMark>().is_ok()
            } else {
                seed.parse::<LogLocator>().is_ok()
            };
            assert!(accepted, "{name}");
            for _ in 0..20_000 {
                let mut bytes = seed.clone().into_bytes();
                for _ in 0..rng.random_range(1..4) {
                    let at = rng.random_range(0..bytes.len());
                    match rng.random_range(0..4) {
                        0 => bytes[at] = rng.random(),
                        1 => bytes.insert(at, b"0+-@#a"[rng.random_range(0..6)]),
                        2 if bytes.len() > 1 => {
                            bytes.remove(at);
                        }
                        _ => bytes.truncate(at + 1),
                    }
                }
                exercise_locator(&bytes);
            }
        }
    }
}

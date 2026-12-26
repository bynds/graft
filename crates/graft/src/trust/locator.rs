//! Names a log together with the anchor it must have.

use std::{
    fmt::{self, Display},
    str::FromStr,
};

use thiserror::Error;

use crate::core::{LogId, gid::GidParseErr};

/// A log, and its anchor if the log is known to be signed.
///
/// The text form is the id of the log, followed by `#` and the anchor in
/// lowercase hex if there is one. A locator can only be trusted as much as the
/// channel it came through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLocator {
    pub log: LogId,
    pub anchor: Option<[u8; 32]>,
}

#[derive(Debug, PartialEq, Error)]
pub enum LocatorErr {
    #[error("invalid log: {0}")]
    InvalidLog(#[from] GidParseErr),

    #[error("an anchor is written as 64 lowercase hexadecimal digits")]
    InvalidAnchor,
}

/// Parses the text form of an anchor.
pub fn parse_anchor(text: &str) -> Result<[u8; 32], LocatorErr> {
    let digit = |byte: &u8| match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(LocatorErr::InvalidAnchor),
    };
    let mut anchor = [0; 32];
    if text.len() != 2 * anchor.len() {
        return Err(LocatorErr::InvalidAnchor);
    }
    for (byte, digits) in anchor.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        for value in digits {
            *byte = *byte << 4 | digit(value)?;
        }
    }
    Ok(anchor)
}

/// Returns the text form of an anchor.
pub fn format_anchor(anchor: &[u8; 32]) -> String {
    anchor.iter().map(|byte| format!("{byte:02x}")).collect()
}

impl From<LogId> for LogLocator {
    fn from(log: LogId) -> Self {
        Self { log, anchor: None }
    }
}

impl FromStr for LogLocator {
    type Err = LocatorErr;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (log, anchor) = match text.split_once('#') {
            Some((log, anchor)) => (log, Some(parse_anchor(anchor)?)),
            None => (text, None),
        };
        Ok(Self { log: log.parse()?, anchor })
    }
}

impl Display for LogLocator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.log)?;
        match &self.anchor {
            Some(anchor) => write!(f, "#{}", format_anchor(anchor)),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locators_have_one_text_form() {
        let log = LogId::random();
        let bare = LogLocator::from(log.clone());
        assert_eq!(bare.to_string(), log.serialize());
        assert_eq!(bare.to_string().parse(), Ok(bare));

        let mut anchor = [0xA5; 32];
        anchor[0] = 0x0F;
        let pinned = LogLocator { log: log.clone(), anchor: Some(anchor) };
        let text = pinned.to_string();
        assert_eq!(text, format!("{log}#0f{}", "a5".repeat(31)));
        assert_eq!(text.parse(), Ok(pinned));

        let hex = "a5".repeat(32);
        for anchor in [
            "",
            &hex[1..],
            &hex[2..],
            &format!("{hex}a5"),
            &hex.to_uppercase(),
            &format!("{}g", &hex[1..]),
            &format!("{}é", &hex[2..]),
            &format!("{hex}#{hex}"),
            &format!(" {hex}"),
        ] {
            assert_eq!(
                format!("{log}#{anchor}").parse::<LogLocator>(),
                Err(LocatorErr::InvalidAnchor),
                "{anchor}"
            );
        }
        for log in ["", "x", &format!(" {log}")] {
            assert!(matches!(
                format!("{log}#{hex}").parse::<LogLocator>(),
                Err(LocatorErr::InvalidLog(_))
            ));
        }
    }
}

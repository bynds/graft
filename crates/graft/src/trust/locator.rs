//! Names a log together with the anchor it must have, and a commit it has.

use std::{
    fmt::{self, Display},
    str::FromStr,
};

use thiserror::Error;

use super::{head::HeadMark, payload::Succession};
use crate::core::{LogId, gid::GidParseErr};

/// A log, and its anchor if the log is known to be signed.
///
/// With an anchor it can also name a commit that the log has, usually the
/// newest one that its sender knows. Whoever gets such a locator does not use
/// an older state of the log than that.
///
/// The text form is the id of the log, followed by `#` and the anchor in
/// lowercase hex if there is one, and then by `@` and the [`HeadMark`] if there
/// is one. A locator can only be trusted as much as the channel it came through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLocator {
    pub log: LogId,
    pub anchor: Option<[u8; 32]>,
    /// Only together with an anchor.
    pub head: Option<HeadMark>,
}

#[derive(Debug, PartialEq, Error)]
pub enum LocatorErr {
    #[error("invalid log: {0}")]
    InvalidLog(#[from] GidParseErr),

    #[error("an anchor is written as 64 lowercase hexadecimal digits")]
    InvalidAnchor,

    #[error(
        "a head is written as the LSN of a signed commit, a hyphen, and the hash of the commit \
         as 64 lowercase hexadecimal digits"
    )]
    InvalidHead,

    #[error("a head can only be given together with the anchor of the log")]
    HeadWithoutAnchor,
}

/// Parses the text form of an anchor.
pub fn parse_anchor(text: &str) -> Result<[u8; 32], LocatorErr> {
    super::parse_hex32(text).ok_or(LocatorErr::InvalidAnchor)
}

/// Returns the text form of an anchor.
pub fn format_anchor(anchor: &[u8; 32]) -> String {
    anchor.iter().map(|byte| format!("{byte:02x}")).collect()
}

impl From<LogId> for LogLocator {
    fn from(log: LogId) -> Self {
        Self { log, anchor: None, head: None }
    }
}

impl From<Succession> for LogLocator {
    fn from(other: Succession) -> Self {
        Self {
            log: other.log,
            anchor: Some(other.anchor),
            head: None,
        }
    }
}

impl FromStr for LogLocator {
    type Err = LocatorErr;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (log, rest) = match text.split_once('#') {
            Some((log, rest)) => (log, Some(rest)),
            None => (text, None),
        };
        if log.contains('@') {
            return Err(LocatorErr::HeadWithoutAnchor);
        }
        let (anchor, head) = match rest.map(|rest| rest.split_once('@').ok_or(rest)) {
            Some(Ok((anchor, head))) => (Some(parse_anchor(anchor)?), Some(head.parse()?)),
            Some(Err(anchor)) => (Some(parse_anchor(anchor)?), None),
            None => (None, None),
        };
        Ok(Self { log: log.parse()?, anchor, head })
    }
}

impl Display for LogLocator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.log)?;
        if let Some(anchor) = &self.anchor {
            write!(f, "#{}", format_anchor(anchor))?;
        }
        match &self.head {
            Some(head) => write!(f, "@{head}"),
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
        let pinned = LogLocator {
            log: log.clone(),
            anchor: Some(anchor),
            head: None,
        };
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

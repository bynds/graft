//! Credentials for S3, supplied by the embedder and never stored.

use std::{
    fmt::{Debug, Formatter},
    sync::Arc,
    time::{Duration, SystemTime},
};

use parking_lot::Mutex;

/// New credentials are asked for this long before the current ones expire, so
/// a request signed with them still arrives in time.
pub const EXPIRY_MARGIN: Duration = Duration::from_secs(60);

/// A string that `Debug` does not show and that is overwritten when dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(secret: impl Into<String>) -> Self {
        Self(secret.into())
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl Debug for Secret {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        bytes.fill(0);
        // keep the compiler from removing the write
        std::hint::black_box(&bytes);
    }
}

/// An access key, with a session token and an expiry if it is temporary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credentials {
    pub access_key_id: String,
    pub secret_access_key: Secret,
    pub session_token: Option<Secret>,
    /// `None` if they do not expire.
    pub expires_at: Option<SystemTime>,
}

impl Credentials {
    /// Credentials without an expiry.
    pub fn new(access_key_id: &str, secret_access_key: &str, session_token: Option<&str>) -> Self {
        Self {
            access_key_id: access_key_id.to_owned(),
            secret_access_key: Secret::new(secret_access_key),
            session_token: session_token.map(Secret::new),
            expires_at: None,
        }
    }

    pub fn expiring_at(mut self, expires_at: SystemTime) -> Self {
        self.expires_at = Some(expires_at);
        self
    }

    /// Whether a request signed at `now` can still be expected to be accepted
    /// after `margin`.
    fn valid_for(&self, now: SystemTime, margin: Duration) -> bool {
        self.expires_at
            .is_none_or(|expires_at| now + margin < expires_at)
    }

    /// Whether these can be sent as headers and signed unambiguously.
    fn check(&self) -> Result<(), &'static str> {
        let token = self.session_token.as_ref().map_or("-", Secret::expose);
        let visible = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_graphic());
        if !visible(&self.access_key_id) || self.access_key_id.contains([',', '/']) {
            Err("the access key ID is not valid")
        } else if self.secret_access_key.expose().is_empty() {
            Err("the secret access key is empty")
        } else if !visible(token) {
            Err("the session token is not valid")
        } else {
            Ok(())
        }
    }
}

/// Why credentials are asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialsNeeded {
    /// There are none yet, or they expire soon.
    Fresh,
    /// The store refused the last ones as expired. Returning them again fails
    /// the request.
    Rejected,
}

/// Supplies credentials. Called when the first request is made, before the
/// current credentials expire, and when the store says that they have.
pub trait CredentialProvider: Send + Sync {
    /// Returns credentials, or why there are none. The reason becomes part of
    /// an error message, so it must not contain a secret.
    fn credentials(&self, needed: CredentialsNeeded) -> Result<Credentials, String>;
}

impl<F> CredentialProvider for F
where
    F: Fn(CredentialsNeeded) -> Result<Credentials, String> + Send + Sync,
{
    fn credentials(&self, needed: CredentialsNeeded) -> Result<Credentials, String> {
        self(needed)
    }
}

/// Asks the provider only when it has to.
pub(super) struct CredentialCache {
    provider: Arc<dyn CredentialProvider>,
    current: Mutex<Option<Credentials>>,
}

impl Debug for CredentialCache {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialCache").finish_non_exhaustive()
    }
}

impl CredentialCache {
    pub(super) fn new(provider: Arc<dyn CredentialProvider>) -> Self {
        Self { provider, current: Mutex::new(None) }
    }

    /// Returns credentials that are valid at `now`.
    pub(super) fn get(&self, now: SystemTime) -> Result<Credentials, String> {
        let mut current = self.current.lock();
        if let Some(credentials) = &*current
            && credentials.valid_for(now, EXPIRY_MARGIN)
        {
            return Ok(credentials.clone());
        }
        let credentials = self.provider.credentials(CredentialsNeeded::Fresh)?;
        Self::accept(&mut current, credentials)
    }

    /// Replaces credentials that the store refused as expired.
    pub(super) fn replace(&self, rejected: &Credentials) -> Result<Credentials, String> {
        let mut current = self.current.lock();
        // another request may have replaced them already
        if let Some(credentials) = &*current
            && credentials != rejected
        {
            return Ok(credentials.clone());
        }
        *current = None;
        let credentials = self.provider.credentials(CredentialsNeeded::Rejected)?;
        if &credentials == rejected {
            return Err("the provider returned the credentials that were refused".into());
        }
        Self::accept(&mut current, credentials)
    }

    fn accept(
        current: &mut Option<Credentials>,
        credentials: Credentials,
    ) -> Result<Credentials, String> {
        *current = None;
        credentials.check()?;
        // The clock only decides when to ask again, never whether what the
        // provider just returned can be used: the clock of a device can be
        // wrong by hours, and the store says so only in answer to a request.
        // Credentials that did expire are refused by the store, and then
        // replaced. Ones that are not valid for the margin are asked for
        // again for the next request.
        *current = Some(credentials.clone());
        Ok(credentials)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    const NOW: SystemTime = UNIX_EPOCH;

    fn after(seconds: u64) -> SystemTime {
        NOW + Duration::from_secs(seconds)
    }

    type Calls = Arc<Mutex<Vec<CredentialsNeeded>>>;

    /// A cache over a provider that returns `answers` in turn.
    fn cache(answers: Vec<Result<Credentials, String>>) -> (CredentialCache, Calls) {
        let calls = Calls::default();
        let log = calls.clone();
        let answers = Mutex::new(answers.into_iter());
        let provider = move |needed| {
            log.lock().push(needed);
            answers.lock().next().expect("asked too often")
        };
        (CredentialCache::new(Arc::new(provider)), calls)
    }

    fn key(name: &str) -> Credentials {
        Credentials::new(name, "very-secret", Some("token-secret"))
    }

    #[test]
    fn debug_shows_no_secret() {
        let shown = format!("{:?} {:?}", key("AKID"), cache(vec![]).0);
        assert!(shown.contains("AKID") && shown.contains("<redacted>"));
        assert!(!shown.contains("very-secret") && !shown.contains("token-secret"));
    }

    #[test]
    fn provider_is_asked_before_expiry_and_not_sooner() {
        let (first, second) = (key("A").expiring_at(after(1000)), key("B"));
        let (cache, calls) = cache(vec![Ok(first.clone()), Ok(second.clone())]);
        assert_eq!(cache.get(NOW).unwrap(), first);
        assert_eq!(cache.get(after(939)).unwrap(), first);
        assert_eq!(calls.lock().len(), 1);
        assert_eq!(cache.get(after(940)).unwrap(), second);
        // these do not expire
        assert_eq!(cache.get(after(1 << 40)).unwrap(), second);
        assert_eq!(*calls.lock(), [CredentialsNeeded::Fresh; 2]);
    }

    #[test]
    fn rejected_credentials_are_replaced_once() {
        let (old, new) = (key("OLD"), key("NEW"));
        let (cache, calls) = cache(vec![Ok(old.clone()), Ok(new.clone()), Ok(new.clone())]);
        cache.get(NOW).unwrap();
        assert_eq!(cache.replace(&old).unwrap(), new);
        // a request that was signed with the old ones meanwhile
        assert_eq!(cache.replace(&old).unwrap(), new);
        assert_eq!(
            *calls.lock(),
            [CredentialsNeeded::Fresh, CredentialsNeeded::Rejected]
        );
        // the provider has nothing better
        let err = cache.replace(&new).unwrap_err();
        assert!(err.contains("refused"), "{err}");
    }

    #[test]
    fn unusable_credentials_are_refused_and_not_kept() {
        let bad = [
            (Err("offline".to_owned()), "offline"),
            (Ok(key("")), "access key ID"),
            (Ok(key("a/b")), "access key ID"),
            (Ok(key("a\nb")), "access key ID"),
            (Ok(Credentials::new("A", "", None)), "secret access key"),
            (
                Ok(Credentials::new("A", "s", Some("a\r\nx: y"))),
                "session token",
            ),
            (Ok(Credentials::new("A", "s", Some(""))), "session token"),
        ];
        let (answers, expected): (Vec<_>, Vec<_>) = bad.into_iter().unzip();
        let (cache, calls) = cache(answers);
        for expected in &expected {
            let err = cache.get(NOW).unwrap_err();
            assert!(err.contains(expected), "{err}");
            assert!(!err.contains("secret-"), "{err}");
        }
        assert_eq!(calls.lock().len(), expected.len());
    }

    /// The clock may be wrong, so it is the store that refuses them.
    #[test]
    fn credentials_that_the_clock_calls_expired_are_used_and_asked_for_again() {
        let old = key("A").expiring_at(NOW);
        let (cache, calls) = cache(vec![Ok(old.clone()), Ok(old.clone()), Ok(key("B"))]);
        assert_eq!(cache.get(after(7200)).unwrap(), old);
        assert_eq!(cache.get(after(7200)).unwrap(), old);
        assert_eq!(calls.lock().len(), 2);
        assert_eq!(cache.replace(&old).unwrap(), key("B"));
    }

    #[test]
    fn credentials_that_expire_within_the_margin_are_used_once() {
        let brief = key("A").expiring_at(after(30));
        let (cache, calls) = cache(vec![Ok(brief.clone()), Ok(brief.clone())]);
        assert_eq!(cache.get(NOW).unwrap(), brief);
        assert_eq!(cache.get(NOW).unwrap(), brief);
        assert_eq!(calls.lock().len(), 2);
    }
}

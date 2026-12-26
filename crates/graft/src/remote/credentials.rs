//! Where the client gets the token that proves its identity to a service.

use std::{fmt::Debug, path::PathBuf};

use futures::future::BoxFuture;

use crate::{remote::s3::credentials::Secret, rt::blocking::run_blocking};

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CredentialErr {
    #[error("identity token unavailable: {0}")]
    Identity(String),
}

/// Supplies identity tokens, normally `OIDC` ID tokens.
pub trait IdentityTokenSource: Debug + Send + Sync + 'static {
    /// Returns a bearer token for `audience`.
    fn token<'a>(&'a self, audience: &'a str) -> BoxFuture<'a, Result<String, CredentialErr>>;
}

/// Reads the token from a file, again for every request, so that another
/// process can renew it. White space around the token is ignored.
///
/// The audience is not checked: the token in the file has to be for the right
/// one. Natively, a token has to be requested from inside a Tokio runtime.
#[derive(Debug, Clone)]
pub struct FileTokenSource {
    path: PathBuf,
}

impl FileTokenSource {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl IdentityTokenSource for FileTokenSource {
    fn token<'a>(&'a self, _audience: &'a str) -> BoxFuture<'a, Result<String, CredentialErr>> {
        Box::pin(async move {
            let path = self.path.clone();
            let content = run_blocking(move || std::fs::read_to_string(path)).await;
            let origin = format!("file {}", self.path.display());
            let content = content
                .map_err(|err| CredentialErr::Identity(format!("reading {origin}: {err}")))?;
            parse_token(&content, &origin)
        })
    }
}

/// Holds the token that an environment variable had when this was created. A
/// token that expires needs a restart.
///
/// The audience is not checked: the token has to be for the right one.
#[derive(Debug, Clone)]
pub struct EnvTokenSource {
    token: Secret,
}

impl EnvTokenSource {
    /// Reads the variable `name`. Fails if it holds no token.
    pub fn new(name: &str) -> Result<Self, CredentialErr> {
        let origin = format!("environment variable {name}");
        // The error of `var` would show a value that is not Unicode.
        let content = std::env::var(name).map_err(|err| {
            let reason = match err {
                std::env::VarError::NotPresent => "is not set",
                std::env::VarError::NotUnicode(_) => "is not valid Unicode",
            };
            CredentialErr::Identity(format!("{origin} {reason}"))
        })?;
        let token = Secret::new(parse_token(&content, &origin)?);
        Ok(Self { token })
    }
}

impl IdentityTokenSource for EnvTokenSource {
    fn token<'a>(&'a self, _audience: &'a str) -> BoxFuture<'a, Result<String, CredentialErr>> {
        Box::pin(async move { Ok(self.token.expose().to_owned()) })
    }
}

/// The token in `content`, which must be fit for an HTTP header. Errors name
/// the origin and never show the content.
fn parse_token(content: &str, origin: &str) -> Result<String, CredentialErr> {
    let token = content.trim();
    if token.is_empty() {
        return Err(CredentialErr::Identity(format!("{origin} is empty")));
    }
    if !token.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(CredentialErr::Identity(format!(
            "{origin} does not hold a single token"
        )));
    }
    Ok(token.to_owned())
}

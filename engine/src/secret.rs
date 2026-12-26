use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize, de};
use thiserror::Error;
use zeroize::Zeroizing;

/// Environment variables readable through [`EnvSecretStore`] must start with
/// this. Without it, anyone able to submit configuration could name an
/// unrelated variable and have its value sent to a proxy they control.
pub const ENV_SECRET_PREFIX: &str = "UNFS_SECRET_";

/// A secret value. Wiped from memory on drop and never printed.
#[derive(Clone)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// Returns the value. Callers must not log or persist it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([redacted])")
    }
}

/// A pointer to a secret, written `scheme:name`, for example
/// `env:UNFS_SECRET_PROXY`. Configuration only ever holds references, so it can
/// be displayed and stored without exposing credentials.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SecretRef {
    scheme: String,
    name: String,
}

impl SecretRef {
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.scheme, self.name)
    }
}

impl fmt::Debug for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretRef({self})")
    }
}

impl FromStr for SecretRef {
    type Err = SecretError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        // The input may be a password pasted in by mistake: never echo it.
        let (scheme, name) = value.split_once(':').ok_or(SecretError::InvalidReference)?;
        let scheme_ok =
            !scheme.is_empty() && scheme.bytes().all(|b| b.is_ascii_lowercase() || b == b'-');
        let name_ok = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-./".contains(&b));
        if !scheme_ok || !name_ok {
            return Err(SecretError::InvalidReference);
        }
        Ok(Self {
            scheme: scheme.to_owned(),
            name: name.to_owned(),
        })
    }
}

impl Serialize for SecretRef {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for SecretRef {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(de::Error::custom)
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SecretError {
    #[error(
        "secret references must look like `env:{ENV_SECRET_PREFIX}NAME`; inline secrets are not accepted"
    )]
    InvalidReference,
    #[error("no secret store handles `{0}:` references")]
    UnsupportedScheme(String),
    #[error("secret environment variables must be named `{ENV_SECRET_PREFIX}*`")]
    ForbiddenVariable,
    #[error("secret `{0}` is not available")]
    NotFound(SecretRef),
}

/// Resolves [`SecretRef`]s. Applications embedding UNFS can implement this to
/// read from an OS keychain or their own vault.
pub trait SecretStore: Send + Sync {
    fn get(&self, reference: &SecretRef) -> Result<Secret, SecretError>;
}

/// Reads `env:UNFS_SECRET_*` references from the process environment.
#[derive(Debug, Default, Clone, Copy)]
pub struct EnvSecretStore;

impl SecretStore for EnvSecretStore {
    fn get(&self, reference: &SecretRef) -> Result<Secret, SecretError> {
        if reference.scheme != "env" {
            return Err(SecretError::UnsupportedScheme(reference.scheme.clone()));
        }
        if !reference.name.starts_with(ENV_SECRET_PREFIX) {
            return Err(SecretError::ForbiddenVariable);
        }
        match std::env::var(&reference.name) {
            Ok(value) if !value.is_empty() => Ok(Secret::new(value)),
            _ => Err(SecretError::NotFound(reference.clone())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_prints_the_value() {
        assert!(!format!("{:?}", Secret::new("hunter2")).contains("hunter2"));
    }

    #[test]
    fn a_pasted_password_is_rejected_without_being_echoed() {
        for input in ["hunter2", "p@ss:w0rd!", ":x", "env:"] {
            let error = input.parse::<SecretRef>().unwrap_err().to_string();
            assert!(!error.contains("hunter2") && !error.contains("w0rd"));
        }
    }

    #[test]
    fn environment_access_is_limited_to_the_prefix() {
        let get = |r: &str| EnvSecretStore.get(&r.parse().unwrap()).map(|_| ());
        assert_eq!(get("env:PATH"), Err(SecretError::ForbiddenVariable));
        assert!(matches!(
            get("env:UNFS_SECRET_DOES_NOT_EXIST"),
            Err(SecretError::NotFound(_))
        ));
        assert!(matches!(
            get("keychain:x"),
            Err(SecretError::UnsupportedScheme(_))
        ));
    }
}

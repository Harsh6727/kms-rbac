mod tls_auth;
pub(crate) use tls_auth::{TlsAuth, extract_peer_certificate};

mod api_token;
pub(crate) use api_token::ApiTokenAuth;

mod ensure_auth;
pub(crate) use ensure_auth::EnsureAuth;

mod jwt;
pub(crate) use jwt::{JwksManager, JwtAuth, JwtConfig, JwtTokenHeaders, UserClaim};

/// Represents an authenticated user
///
/// This struct is stored in the request extensions after successful
/// authentication and can be used by request handlers.
#[derive(Debug, Clone)]
pub(crate) struct AuthenticatedUser {
    /// The authenticated username
    pub username: String,
    #[allow(dead_code)]
    pub roles: std::collections::BTreeSet<crate::rbac::keycloak_roles::KmsRole>,
    #[allow(dead_code)]
    pub custom_roles: std::collections::BTreeSet<String>,
    #[allow(dead_code)]
    pub raw_roles: Vec<String>,
    #[allow(dead_code)]
    pub rbac_enabled: bool,
}

impl AuthenticatedUser {
    pub(crate) fn from_username(username: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            roles: std::collections::BTreeSet::new(),
            custom_roles: std::collections::BTreeSet::new(),
            raw_roles: Vec::new(),
            rbac_enabled: false,
        }
    }
}

impl std::ops::Deref for AuthenticatedUser {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.username
    }
}

impl std::fmt::Display for AuthenticatedUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.username.fmt(f)
    }
}

impl AsRef<str> for AuthenticatedUser {
    fn as_ref(&self) -> &str {
        &self.username
    }
}

impl PartialEq<AuthenticatedUser> for String {
    fn eq(&self, other: &AuthenticatedUser) -> bool {
        self == &other.username
    }
}

impl PartialEq<AuthenticatedUser> for str {
    fn eq(&self, other: &AuthenticatedUser) -> bool {
        self == other.username
    }
}

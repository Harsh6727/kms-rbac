#![allow(dead_code)]

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// Recognized KMS roles from Keycloak `realm_access.roles`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub(crate) enum KmsRole {
    SystemAdmin,
    Admin,
    User,
    Viewer,
    Service,
}

impl KmsRole {
    /// Parse a Keycloak role string into a `KmsRole`.
    /// Returns None for unrecognized roles.
    pub(crate) fn from_str(s: &str) -> Option<Self> {
        match s {
            "kms-system-admin" => Some(Self::SystemAdmin),
            "kms-admin" => Some(Self::Admin),
            "kms-user" => Some(Self::User),
            "kms-viewer" => Some(Self::Viewer),
            "kms-service" => Some(Self::Service),
            _ => None,
        }
    }

    /// Human-readable role name for logging.
    #[allow(dead_code)]
    #[allow(clippy::missing_const_for_fn, clippy::trivially_copy_pass_by_ref)]
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            Self::SystemAdmin => "kms-system-admin",
            Self::Admin => "kms-admin",
            Self::User => "kms-user",
            Self::Viewer => "kms-viewer",
            Self::Service => "kms-service",
        }
    }
}

/// Parse `realm_access.roles` from a JWT token into a
/// `BTreeSet` of recognized `KmsRole` values.
///
/// Returns Err if:
/// - roles is None or empty and RBAC is enabled
/// - No recognized KMS role is present and RBAC is enabled
/// - kms-service appears alongside any other KMS role
///
/// Returns Ok(empty set) when RBAC is disabled,
/// preserving backward compatibility.
pub(crate) fn extract_kms_roles(
    raw_roles: &Option<Vec<String>>,
    rbac_enabled: bool,
    subject: &str,
) -> Result<BTreeSet<KmsRole>, RbacError> {
    if !rbac_enabled {
        return Ok(BTreeSet::new());
    }

    let roles_vec = match raw_roles {
        Some(r) if !r.is_empty() => r,
        _ => {
            log_auth_denied(subject, "missing_or_empty_roles");
            return Err(RbacError::AuthDenied {
                reason: "missing_or_empty_roles".to_owned(),
            });
        }
    };

    let recognized: BTreeSet<KmsRole> = roles_vec
        .iter()
        .filter_map(|r| KmsRole::from_str(r))
        .collect();
    let custom_roles = crate::rbac::custom_roles::custom_role_names(roles_vec);

    if recognized.is_empty() && custom_roles.is_empty() {
        log_auth_denied(subject, "no_recognized_kms_role");
        return Err(RbacError::AuthDenied {
            reason: "no_recognized_kms_role".to_owned(),
        });
    }

    // SECURITY: kms-service must never appear alongside
    // any human or admin role. Reject ambiguous combinations.
    if recognized.contains(&KmsRole::Service) && (recognized.len() > 1 || !custom_roles.is_empty()) {
        log_auth_denied(subject, "ambiguous_role_combination");
        return Err(RbacError::AmbiguousRoleCombination);
    }

    Ok(recognized)
}

/// Error type for RBAC role extraction failures.
#[derive(Debug)]
pub(crate) enum RbacError {
    AuthDenied { reason: String },
    AmbiguousRoleCombination,
}

impl RbacError {
    pub(crate) fn error_body(&self) -> serde_json::Value {
        match self {
            Self::AuthDenied { reason } => serde_json::json!({ "error": reason }),
            Self::AmbiguousRoleCombination => {
                serde_json::json!({ "error": "ambiguous_role_combination" })
            }
        }
    }
}

/// Emit a structured audit log for auth denial.
/// Uses tracing so output is captured by the existing
/// KMS logging infrastructure.
fn log_auth_denied(actor: &str, reason: &str) {
    tracing::warn!(
        event = "auth_denied",
        actor = actor,
        result = "denied",
        reason = reason,
        timestamp = %chrono_or_time_now(),
    );
}

/// Returns current UTC timestamp as ISO 8601 string.
fn chrono_or_time_now() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roles(strs: &[&str]) -> Option<Vec<String>> {
        Some(strs.iter().map(|s| (*s).to_owned()).collect())
    }

    #[test]
    fn test_system_admin_parsed() {
        let result = extract_kms_roles(&roles(&["kms-system-admin"]), true, "sub");
        assert!(result.is_ok());
        let r = result.unwrap();
        assert!(r.contains(&KmsRole::SystemAdmin));
    }

    #[test]
    fn test_unknown_role_denied() {
        let result = extract_kms_roles(&roles(&["some-other-role"]), true, "sub");
        assert!(result.is_err());
    }

    #[test]
    fn test_empty_roles_denied() {
        let result = extract_kms_roles(&Some(vec![]), true, "sub");
        assert!(result.is_err());
    }

    #[test]
    fn test_missing_roles_denied() {
        let result = extract_kms_roles(&None, true, "sub");
        assert!(result.is_err());
    }

    #[test]
    fn test_service_plus_admin_denied() {
        let result = extract_kms_roles(&roles(&["kms-service", "kms-admin"]), true, "sub");
        assert!(result.is_err());
        assert!(matches!(result, Err(RbacError::AmbiguousRoleCombination)));
    }

    #[test]
    fn test_service_plus_system_admin_denied() {
        let result = extract_kms_roles(
            &roles(&["kms-service", "kms-system-admin"]),
            true,
            "sub",
        );
        assert!(result.is_err());
        assert!(matches!(result, Err(RbacError::AmbiguousRoleCombination)));
    }

    #[test]
    fn test_service_alone_allowed() {
        let result = extract_kms_roles(&roles(&["kms-service"]), true, "sub");
        assert!(result.is_ok());
        assert!(result.unwrap().contains(&KmsRole::Service));
    }

    #[test]
    fn test_rbac_disabled_returns_empty() {
        let result = extract_kms_roles(&roles(&["kms-admin"]), false, "sub");
        assert!(result.is_ok());
        assert!(result.unwrap().is_empty());
    }

    #[test]
    fn test_viewer_role_parsed() {
        let result = extract_kms_roles(&roles(&["kms-viewer"]), true, "sub");
        assert!(result.is_ok());
        assert!(result.unwrap().contains(&KmsRole::Viewer));
    }

}

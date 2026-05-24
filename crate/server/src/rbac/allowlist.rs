#![allow(dead_code)]

use std::collections::{BTreeSet, HashSet};

use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::KmipOperation;

use crate::rbac::keycloak_roles::KmsRole;

/// Returns the set of KMIP operations allowed for a given role.
/// These are the exact operations defined in the approved plan.
/// This function is the single source of truth for role-operation
/// mapping. No other file should hardcode role-operation lists.
pub(crate) fn allowed_operations_for_role(role: KmsRole) -> HashSet<KmipOperation> {
    match role {
        KmsRole::SystemAdmin => [
            KmipOperation::Create,
            KmipOperation::Certify,
            KmipOperation::Decrypt,
            KmipOperation::DeriveKey,
            KmipOperation::Destroy,
            KmipOperation::Encrypt,
            KmipOperation::Export,
            KmipOperation::Get,
            KmipOperation::GetAttributes,
            KmipOperation::Hash,
            KmipOperation::Import,
            KmipOperation::Locate,
            KmipOperation::MAC,
            KmipOperation::Revoke,
            KmipOperation::Rekey,
            KmipOperation::Sign,
            KmipOperation::SignatureVerify,
            KmipOperation::Validate,
        ]
        .into_iter()
        .collect(),
        KmsRole::Admin => [
            KmipOperation::Create,
            KmipOperation::Get,
            KmipOperation::Encrypt,
            KmipOperation::Decrypt,
            KmipOperation::Sign,
            KmipOperation::Destroy,
            KmipOperation::Import,
            KmipOperation::Export,
        ]
        .into_iter()
        .collect(),
        KmsRole::User => [
            KmipOperation::Create,
            KmipOperation::Get,
            KmipOperation::Encrypt,
            KmipOperation::Decrypt,
            KmipOperation::Sign,
            KmipOperation::Locate,
            KmipOperation::DeriveKey,
        ]
        .into_iter()
        .collect(),
        KmsRole::Viewer => [
            KmipOperation::Get,
            KmipOperation::Locate,
            KmipOperation::GetAttributes,
        ]
        .into_iter()
        .collect(),
        KmsRole::Service => [
            KmipOperation::Encrypt,
            KmipOperation::Decrypt,
            KmipOperation::Sign,
            KmipOperation::GetAttributes,
        ]
        .into_iter()
        .collect(),
    }
}

/// Returns true if ANY role in the set allows the operation.
/// For system-admin this always returns true.
/// For service this only returns true for service-allowed ops.
/// This is the function called by permission enforcement
/// in Phase 3. It must not check ownership or grants:
/// it only checks whether the role policy permits the op.
#[allow(clippy::trivially_copy_pass_by_ref)]
pub(crate) fn role_allows_operation(
    roles: &BTreeSet<KmsRole>,
    operation: &KmipOperation,
) -> bool {
    roles
        .iter()
        .any(|role| allowed_operations_for_role(*role).contains(operation))
}

#[allow(clippy::trivially_copy_pass_by_ref)]
pub(crate) fn user_allows_operation(
    auth_user: &crate::middlewares::AuthenticatedUser,
    operation: &KmipOperation,
) -> bool {
    role_allows_operation(&auth_user.roles, operation)
        || crate::rbac::custom_roles::custom_roles_allow_operation(&auth_user.custom_roles, operation)
}

/// Returns the union of allowed operations across all roles
/// held by a user. Used by `/rbac/me` to report capabilities.
pub(crate) fn allowed_operations_for_roles(roles: &BTreeSet<KmsRole>) -> HashSet<KmipOperation> {
    roles
        .iter()
        .flat_map(|r| allowed_operations_for_role(*r))
        .collect()
}

pub(crate) fn allowed_operations_for_user(
    auth_user: &crate::middlewares::AuthenticatedUser,
) -> HashSet<KmipOperation> {
    let mut operations = allowed_operations_for_roles(&auth_user.roles);
    operations.extend(crate::rbac::custom_roles::allowed_operations_for_custom_roles(
        &auth_user.custom_roles,
    ));
    operations
}

/// Returns true if the role set grants visibility over
/// all users' keys (system-admin only).
pub(crate) fn can_see_all_keys(roles: &BTreeSet<KmsRole>) -> bool {
    roles.contains(&KmsRole::SystemAdmin)
}

/// Returns true if the role set allows the user to
/// manage (create/disable/update) other users.
/// System-admin only.
pub(crate) fn can_manage_users(roles: &BTreeSet<KmsRole>) -> bool {
    roles.contains(&KmsRole::SystemAdmin)
}

/// Returns true if the role set allows role assignment.
/// System-admin only.
pub(crate) fn can_assign_roles(roles: &BTreeSet<KmsRole>) -> bool {
    roles.contains(&KmsRole::SystemAdmin)
}

/// Returns true if the role set allows managing grants
/// on own keys. System-admin and Admin.
pub(crate) fn can_manage_own_grants(roles: &BTreeSet<KmsRole>) -> bool {
    roles.contains(&KmsRole::SystemAdmin) || roles.contains(&KmsRole::Admin)
}

/// Returns true if the only role is Service.
/// Service accounts have no ownership-based access.
pub(crate) fn is_service_only(roles: &BTreeSet<KmsRole>) -> bool {
    roles.len() == 1 && roles.contains(&KmsRole::Service)
}

/// Returns true if system-admin role is present.
pub(crate) fn is_system_admin(roles: &BTreeSet<KmsRole>) -> bool {
    roles.contains(&KmsRole::SystemAdmin)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn single_role(r: KmsRole) -> BTreeSet<KmsRole> {
        let mut s = BTreeSet::new();
        s.insert(r);
        s
    }

    // SystemAdmin allowlist

    #[test]
    fn system_admin_allows_all_18_ops() {
        let ops = allowed_operations_for_role(KmsRole::SystemAdmin);
        assert_eq!(ops.len(), 18, "SystemAdmin must have exactly 18 operations");
    }

    #[test]
    fn system_admin_role_allows_every_op() {
        let roles = single_role(KmsRole::SystemAdmin);
        let all = allowed_operations_for_role(KmsRole::SystemAdmin);
        for op in &all {
            assert!(role_allows_operation(&roles, op), "SystemAdmin must allow {op:?}");
        }
    }

    // Admin allowlist

    #[test]
    fn admin_allows_exactly_8_ops() {
        let ops = allowed_operations_for_role(KmsRole::Admin);
        assert_eq!(ops.len(), 8);
    }

    #[test]
    fn admin_allows_destroy() {
        let roles = single_role(KmsRole::Admin);
        assert!(role_allows_operation(&roles, &KmipOperation::Destroy));
    }

    #[test]
    fn admin_does_not_allow_locate() {
        let roles = single_role(KmsRole::Admin);
        assert!(!role_allows_operation(&roles, &KmipOperation::Locate));
    }

    #[test]
    fn admin_does_not_allow_derive_key() {
        let roles = single_role(KmsRole::Admin);
        assert!(!role_allows_operation(&roles, &KmipOperation::DeriveKey));
    }

    // User allowlist

    #[test]
    fn user_allows_exactly_7_ops() {
        let ops = allowed_operations_for_role(KmsRole::User);
        assert_eq!(ops.len(), 7);
    }

    #[test]
    fn user_does_not_allow_destroy() {
        let roles = single_role(KmsRole::User);
        assert!(!role_allows_operation(&roles, &KmipOperation::Destroy));
    }

    #[test]
    fn user_does_not_allow_export() {
        let roles = single_role(KmsRole::User);
        assert!(!role_allows_operation(&roles, &KmipOperation::Export));
    }

    // Viewer allowlist

    #[test]
    fn viewer_allows_exactly_3_ops() {
        let ops = allowed_operations_for_role(KmsRole::Viewer);
        assert_eq!(ops.len(), 3);
    }

    #[test]
    fn viewer_allows_get() {
        let roles = single_role(KmsRole::Viewer);
        assert!(role_allows_operation(&roles, &KmipOperation::Get));
    }

    #[test]
    fn viewer_does_not_allow_encrypt() {
        let roles = single_role(KmsRole::Viewer);
        assert!(!role_allows_operation(&roles, &KmipOperation::Encrypt));
    }

    #[test]
    fn viewer_does_not_allow_decrypt() {
        let roles = single_role(KmsRole::Viewer);
        assert!(!role_allows_operation(&roles, &KmipOperation::Decrypt));
    }

    #[test]
    fn viewer_does_not_allow_destroy() {
        let roles = single_role(KmsRole::Viewer);
        assert!(!role_allows_operation(&roles, &KmipOperation::Destroy));
    }

    #[test]
    fn viewer_does_not_allow_sign() {
        let roles = single_role(KmsRole::Viewer);
        assert!(!role_allows_operation(&roles, &KmipOperation::Sign));
    }

    // Service allowlist

    #[test]
    fn service_allows_exactly_4_ops() {
        let ops = allowed_operations_for_role(KmsRole::Service);
        assert_eq!(ops.len(), 4);
    }

    #[test]
    fn service_does_not_allow_get() {
        let roles = single_role(KmsRole::Service);
        assert!(!role_allows_operation(&roles, &KmipOperation::Get));
    }

    #[test]
    fn service_does_not_allow_create() {
        let roles = single_role(KmsRole::Service);
        assert!(!role_allows_operation(&roles, &KmipOperation::Create));
    }

    #[test]
    fn service_does_not_allow_destroy() {
        let roles = single_role(KmsRole::Service);
        assert!(!role_allows_operation(&roles, &KmipOperation::Destroy));
    }

    // Get-superpower regression. Get must not imply any other operation at the role level.

    #[test]
    fn viewer_get_does_not_imply_decrypt() {
        let roles = single_role(KmsRole::Viewer);
        assert!(
            role_allows_operation(&roles, &KmipOperation::Get),
            "Viewer must have Get"
        );
        assert!(
            !role_allows_operation(&roles, &KmipOperation::Decrypt),
            "Viewer Get must NOT imply Decrypt"
        );
    }

    #[test]
    fn viewer_get_does_not_imply_sign() {
        let roles = single_role(KmsRole::Viewer);
        assert!(
            !role_allows_operation(&roles, &KmipOperation::Sign),
            "Viewer Get must NOT imply Sign"
        );
    }

    #[test]
    fn viewer_get_does_not_imply_export() {
        let roles = single_role(KmsRole::Viewer);
        assert!(
            !role_allows_operation(&roles, &KmipOperation::Export),
            "Viewer Get must NOT imply Export"
        );
    }

    // Capability helpers

    #[test]
    fn system_admin_can_see_all_keys() {
        let roles = single_role(KmsRole::SystemAdmin);
        assert!(can_see_all_keys(&roles));
    }

    #[test]
    fn admin_cannot_see_all_keys() {
        let roles = single_role(KmsRole::Admin);
        assert!(!can_see_all_keys(&roles));
    }

    #[test]
    fn admin_can_manage_own_grants() {
        let roles = single_role(KmsRole::Admin);
        assert!(can_manage_own_grants(&roles));
    }

    #[test]
    fn user_cannot_manage_own_grants() {
        let roles = single_role(KmsRole::User);
        assert!(!can_manage_own_grants(&roles));
    }

    #[test]
    fn service_is_service_only() {
        let roles = single_role(KmsRole::Service);
        assert!(is_service_only(&roles));
    }

    #[test]
    fn allowed_ops_union_for_mixed_roles() {
        let mut roles = BTreeSet::new();
        roles.insert(KmsRole::Admin);
        roles.insert(KmsRole::Viewer);
        let ops = allowed_operations_for_roles(&roles);
        assert!(ops.contains(&KmipOperation::Destroy));
        assert!(ops.contains(&KmipOperation::Locate));
    }
}

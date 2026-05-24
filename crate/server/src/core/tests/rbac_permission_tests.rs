use std::collections::{BTreeSet, HashSet};

use std::sync::Arc;

use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::{CryptographicUsageMask, State},
    kmip_2_1::{
        KmipOperation,
        kmip_attributes::Attributes,
        kmip_data_structures::{KeyBlock, KeyValue},
        kmip_objects::{Object, SymmetricKey},
        kmip_operations::Destroy,
        kmip_types::{CryptographicAlgorithm, KeyFormatType, UniqueIdentifier},
    },
};
use zeroize::Zeroizing;

use crate::{
    config::{ClapConfig, ServerParams},
    core::{KMS, operations::is_user_authorized_for_operation},
    middlewares::AuthenticatedUser,
    rbac::keycloak_roles::KmsRole,
    tests::test_utils,
};

fn make_auth_user(username: &str, roles: &[KmsRole]) -> AuthenticatedUser {
    AuthenticatedUser {
        username: username.to_owned(),
        roles: roles.iter().copied().collect::<BTreeSet<_>>(),
        custom_roles: BTreeSet::new(),
        raw_roles: roles.iter().map(|role| role.as_str().to_owned()).collect(),
        rbac_enabled: !roles.is_empty(),
    }
}

async fn test_kms() -> Arc<KMS> {
    let mut clap_config: ClapConfig = test_utils::https_clap_config();
    clap_config.keycloak_rbac_enable = true;
    let server_params = Arc::new(ServerParams::try_from(clap_config).expect("server params"));
    Arc::new(KMS::instantiate(server_params).await.expect("kms"))
}

fn test_symmetric_key() -> Object {
    Object::SymmetricKey(SymmetricKey {
        key_block: KeyBlock {
            key_format_type: KeyFormatType::Raw,
            key_value: Some(KeyValue::ByteString(Zeroizing::new(vec![1, 2, 3, 4]))),
            key_compression_type: None,
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(256),
            key_wrapping_data: None,
        },
    })
}

fn test_attributes() -> Attributes {
    Attributes {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        cryptographic_usage_mask: Some(CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt),
        cryptographic_length: Some(256),
        ..Default::default()
    }
}

async fn create_test_key(kms: &KMS, uid: &str, owner: &str) {
    kms.database
        .create(
            Some(uid.to_owned()),
            owner,
            &test_symmetric_key(),
            &test_attributes(),
            &HashSet::new(),
        )
        .await
        .expect("create test key");
}

#[tokio::test]
async fn get_grant_does_not_imply_decrypt() {
    let auth_user = make_auth_user("viewer@test", &[KmsRole::Viewer]);

    assert!(
        crate::rbac::allowlist::role_allows_operation(&auth_user.roles, &KmipOperation::Get),
        "Viewer must be allowed Get by role"
    );
    assert!(
        !crate::rbac::allowlist::role_allows_operation(&auth_user.roles, &KmipOperation::Decrypt),
        "Viewer Get must NOT imply Decrypt"
    );
}

#[tokio::test]
async fn get_grant_does_not_imply_sign() {
    let auth_user = make_auth_user("viewer@test", &[KmsRole::Viewer]);

    assert!(
        !crate::rbac::allowlist::role_allows_operation(&auth_user.roles, &KmipOperation::Sign),
        "Viewer Get must NOT imply Sign"
    );
}

#[tokio::test]
async fn get_grant_does_not_imply_export() {
    let auth_user = make_auth_user("viewer@test", &[KmsRole::Viewer]);

    assert!(
        !crate::rbac::allowlist::role_allows_operation(&auth_user.roles, &KmipOperation::Export),
        "Viewer Get must NOT imply Export"
    );
}

#[tokio::test]
async fn service_denied_for_get() {
    let auth_user = make_auth_user("svc@test", &[KmsRole::Service]);

    assert!(
        !crate::rbac::allowlist::role_allows_operation(&auth_user.roles, &KmipOperation::Get),
        "Service must NOT be allowed Get"
    );
}

#[tokio::test]
async fn user_denied_for_destroy() {
    let auth_user = make_auth_user("dev@test", &[KmsRole::User]);

    assert!(
        !crate::rbac::allowlist::role_allows_operation(&auth_user.roles, &KmipOperation::Destroy),
        "User must NOT be allowed Destroy"
    );
}

#[tokio::test]
async fn admin_allowed_destroy() {
    let auth_user = make_auth_user("head@test", &[KmsRole::Admin]);

    assert!(
        crate::rbac::allowlist::role_allows_operation(&auth_user.roles, &KmipOperation::Destroy),
        "Admin must be allowed Destroy"
    );
}

#[tokio::test]
async fn viewer_get_on_owned_key_is_allowed() {
    let kms = test_kms().await;
    create_test_key(&kms, "viewer-owned-key", "viewer@test").await;
    let auth_user = make_auth_user("viewer@test", &[KmsRole::Viewer]);

    let allowed = is_user_authorized_for_operation(
        &kms.database,
        "viewer-owned-key",
        &auth_user,
        KmipOperation::Get,
    )
    .await
    .expect("authorization check");

    assert!(allowed, "Viewer should be allowed to Get an owned key");
}

#[tokio::test]
async fn service_encrypt_on_granted_key_is_allowed() {
    let kms = test_kms().await;
    create_test_key(&kms, "service-granted-key", "owner@test").await;
    kms.database
        .grant_operations(
            "service-granted-key",
            "svc@test",
            HashSet::from([KmipOperation::Encrypt]),
        )
        .await
        .expect("grant encrypt");
    let auth_user = make_auth_user("svc@test", &[KmsRole::Service]);

    let allowed = is_user_authorized_for_operation(
        &kms.database,
        "service-granted-key",
        &auth_user,
        KmipOperation::Encrypt,
    )
    .await
    .expect("authorization check");

    assert!(allowed, "Service should be allowed to Encrypt an explicitly granted key");
}

#[tokio::test]
async fn service_encrypt_on_owned_key_without_grant_is_denied() {
    let kms = test_kms().await;
    create_test_key(&kms, "service-owned-key", "svc@test").await;
    let auth_user = make_auth_user("svc@test", &[KmsRole::Service]);

    let allowed = is_user_authorized_for_operation(
        &kms.database,
        "service-owned-key",
        &auth_user,
        KmipOperation::Encrypt,
    )
    .await
    .expect("authorization check");

    assert!(
        !allowed,
        "Service ownership must not grant Encrypt without an explicit object grant"
    );
}

#[tokio::test]
async fn rbac_disabled_owner_access_still_works() {
    let kms = test_kms().await;
    create_test_key(&kms, "compat-owned-key", "legacy@test").await;
    let auth_user = make_auth_user("legacy@test", &[]);

    let allowed = is_user_authorized_for_operation(
        &kms.database,
        "compat-owned-key",
        &auth_user,
        KmipOperation::Destroy,
    )
    .await
    .expect("authorization check");

    assert!(allowed, "Empty RBAC roles should preserve legacy owner access");
}

#[tokio::test]
async fn system_admin_can_destroy_key_owned_by_another_user() {
    let kms = test_kms().await;
    create_test_key(&kms, "system-admin-destroy-key", "dev@test").await;
    let auth_user = make_auth_user("root@test", &[KmsRole::SystemAdmin]);

    let response = kms
        .destroy(
            Destroy {
                unique_identifier: Some(UniqueIdentifier::TextString(
                    "system-admin-destroy-key".to_owned(),
                )),
                remove: false,
                cascade: false,
                expected_object_type: None,
            },
            &auth_user,
        )
        .await
        .expect("system-admin destroy");

    assert_eq!(
        response.unique_identifier,
        UniqueIdentifier::TextString("system-admin-destroy-key".to_owned())
    );
    let destroyed = kms
        .database
        .retrieve_object("system-admin-destroy-key")
        .await
        .expect("retrieve destroyed key")
        .expect("destroyed key metadata retained");
    assert_eq!(destroyed.state(), State::Destroyed);
}

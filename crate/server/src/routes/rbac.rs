use std::{collections::HashSet, sync::Arc};

use actix_web::{HttpMessage, HttpRequest, HttpResponse, web};
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::State, kmip_2_1::KmipOperation,
};
use serde::{Deserialize, Serialize};

use crate::{
    core::KMS,
    keycloak::admin_client::{
        CreateUserRequest, KeycloakAdminClient, KeycloakAdminError, UpdateUserRequest,
    },
    middlewares::AuthenticatedUser,
    rbac::{
        allowlist::{
            allowed_operations_for_user, can_assign_roles, can_manage_own_grants,
            can_manage_users, can_see_all_keys, is_service_only, is_system_admin,
        },
        custom_roles::{
            CreateCustomRoleRequest, is_custom_role_name, load_custom_roles,
            remove_custom_role, save_custom_role, sync_custom_roles_with_keycloak,
            validate_custom_role_request,
        },
        keycloak_roles::KmsRole,
    },
};

#[derive(Serialize)]
pub(crate) struct RbacMeResponse {
    pub username: String,
    pub roles: Vec<String>,
    pub raw_roles: Vec<String>,
    pub allowed_operations: Vec<String>,
    pub capabilities: RbacCapabilities,
}

#[derive(Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct RbacCapabilities {
    pub can_see_all_keys: bool,
    pub can_manage_users: bool,
    pub can_assign_roles: bool,
    pub can_manage_own_grants: bool,
    pub service_account: bool,
}

#[derive(Serialize)]
pub(crate) struct RbacKeyEntry {
    pub object_id: String,
    pub owner_id: String,
    pub state: String,
    pub scope: String,
}

#[derive(Serialize)]
pub(crate) struct RbacKeysResponse {
    pub total: usize,
    pub first: usize,
    pub max: usize,
    pub objects: Vec<RbacKeyEntry>,
}

#[derive(Deserialize)]
pub(crate) struct RbacKeysPagination {
    pub first: Option<usize>,
    pub max: Option<usize>,
    pub state: Option<String>,
    pub scope: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct GrantEntry {
    pub user_id: String,
    pub operations: Vec<String>,
}

#[derive(Deserialize)]
pub(crate) struct GrantRequest {
    pub user_id: String,
    pub operations: Vec<String>,
}

#[derive(Deserialize)]
pub(crate) struct RoleAssignRequest {
    pub roles: Vec<String>,
}

pub(crate) async fn rbac_me(req: HttpRequest, kms: web::Data<Arc<KMS>>) -> HttpResponse {
    let Some(auth_user) = authenticated_user_from_request(&req, &kms) else {
        return HttpResponse::Unauthorized().json(serde_json::json!({
            "error": "not_authenticated"
        }));
    };

    if let Some(response) = deny_if_rbac_roles_missing(&auth_user, &kms) {
        return response;
    }

    let allowed_ops = allowed_operations_for_user(&auth_user);
    let mut op_strings: Vec<String> = allowed_ops.iter().map(ToString::to_string).collect();
    op_strings.sort();

    let mut role_strings: Vec<String> = auth_user
        .roles
        .iter()
        .map(|role| role.as_str().to_owned())
        .collect();
    role_strings.extend(auth_user.custom_roles.iter().cloned());
    role_strings.sort();

    HttpResponse::Ok().json(RbacMeResponse {
        username: auth_user.username.clone(),
        roles: role_strings,
        raw_roles: auth_user.raw_roles.clone(),
        allowed_operations: op_strings,
        capabilities: RbacCapabilities {
            can_see_all_keys: can_see_all_keys(&auth_user.roles),
            can_manage_users: can_manage_users(&auth_user.roles),
            can_assign_roles: can_assign_roles(&auth_user.roles),
            can_manage_own_grants: can_manage_own_grants(&auth_user.roles),
            service_account: is_service_only(&auth_user.roles),
        },
    })
}

pub(crate) async fn rbac_keys(
    req: HttpRequest,
    kms: web::Data<Arc<KMS>>,
    query: web::Query<RbacKeysPagination>,
) -> HttpResponse {
    let Some(auth_user) = authenticated_user_from_request(&req, &kms) else {
        return HttpResponse::Unauthorized().json(serde_json::json!({
            "error": "not_authenticated"
        }));
    };
    if let Some(response) = deny_if_rbac_roles_missing(&auth_user, &kms) {
        return response;
    }

    let first = query.first.unwrap_or(0);
    let max = query.max.unwrap_or(100).min(1000);
    let state = match query.state.as_deref().map(parse_state).transpose() {
        Ok(state) => state,
        Err(error) => {
            return HttpResponse::BadRequest().json(serde_json::json!({ "error": error }));
        }
    };
    let scope = query.scope.as_deref().unwrap_or_else(|| {
        if is_service_only(&auth_user.roles) {
            "granted"
        } else if is_system_admin(&auth_user.roles) {
            "all"
        } else {
            "accessible"
        }
    });

    match scope {
        "all" | "accessible" if is_system_admin(&auth_user.roles) => list_all_keys(&kms, state, first, max).await,
        "accessible" if !is_system_admin(&auth_user.roles) && !is_service_only(&auth_user.roles) => {
            list_accessible_keys(&kms, &auth_user, state, first, max).await
        }
        "owned" if !is_service_only(&auth_user.roles) => {
            list_owned_keys(&kms, &auth_user, state, first, max).await
        }
        "granted" if !is_system_admin(&auth_user.roles) => {
            list_granted_keys(&kms, &auth_user, state, first, max).await
        }
        "all" => HttpResponse::Forbidden().json(serde_json::json!({ "error": "insufficient_role" })),
        "owned" => HttpResponse::Forbidden().json(serde_json::json!({ "error": "service_requires_grant" })),
        "accessible" | "granted" => HttpResponse::Forbidden().json(serde_json::json!({ "error": "unsupported_scope" })),
        _ => HttpResponse::BadRequest().json(serde_json::json!({ "error": "invalid_scope" })),
    }
}

pub(crate) async fn rbac_key_grants_list(
    req: HttpRequest,
    kms: web::Data<Arc<KMS>>,
    path: web::Path<String>,
) -> HttpResponse {
    let Some(auth_user) = authenticated_user_from_request(&req, &kms) else {
        return HttpResponse::Unauthorized().json(serde_json::json!({
            "error": "not_authenticated"
        }));
    };
    if let Some(response) = deny_if_rbac_roles_missing(&auth_user, &kms) {
        return response;
    }

    let object_id = path.into_inner();
    if let Some(response) = authorize_grant_management(&kms, &auth_user, &object_id).await {
        return response;
    }

    match kms.database.list_object_operations_granted(&object_id).await {
        Ok(grants) => {
            let mut entries: Vec<GrantEntry> = grants
                .into_iter()
                .map(|(user, ops)| {
                    let mut operations: Vec<String> = ops.iter().map(ToString::to_string).collect();
                    operations.sort();
                    GrantEntry {
                        user_id: user,
                        operations,
                    }
                })
                .collect();
            entries.sort_by(|a, b| a.user_id.cmp(&b.user_id));
            HttpResponse::Ok().json(entries)
        }
        Err(error) => internal_error(&error),
    }
}

pub(crate) async fn rbac_key_grants_create(
    req: HttpRequest,
    kms: web::Data<Arc<KMS>>,
    keycloak: Option<web::Data<KeycloakAdminClient>>,
    path: web::Path<String>,
    body: web::Json<GrantRequest>,
) -> HttpResponse {
    let Some(auth_user) = authenticated_user_from_request(&req, &kms) else {
        return HttpResponse::Unauthorized().json(serde_json::json!({
            "error": "not_authenticated"
        }));
    };
    if let Some(response) = deny_if_rbac_roles_missing(&auth_user, &kms) {
        return response;
    }

    let object_id = path.into_inner();
    if let Some(response) = authorize_grant_management(&kms, &auth_user, &object_id).await {
        return response;
    }

    let Some(keycloak) = keycloak else {
        return user_management_unavailable();
    };
    match keycloak_user_exists(&keycloak, &body.user_id).await {
        Ok(true) => {}
        Ok(false) => {
            return HttpResponse::NotFound().json(serde_json::json!({
                "error": "target_user_not_found"
            }));
        }
        Err(error) => return error.to_http_response(),
    }

    let operations: HashSet<KmipOperation> = body
        .operations
        .iter()
        .filter_map(|operation| parse_kmip_operation(operation))
        .collect();
    if operations.is_empty() {
        return HttpResponse::BadRequest().json(serde_json::json!({
            "error": "no_valid_operations"
        }));
    }

    match kms
        .database
        .grant_operations(&object_id, &body.user_id, operations)
        .await
    {
        Ok(()) => {
            tracing::info!(
                event = "grant_created",
                actor = %auth_user.username,
                target_user = %body.user_id,
                object_id = %object_id,
                result = "success",
            );
            HttpResponse::Ok().json(serde_json::json!({ "success": "grant created" }))
        }
        Err(error) => internal_error(&error),
    }
}

pub(crate) async fn rbac_key_grants_delete(
    req: HttpRequest,
    kms: web::Data<Arc<KMS>>,
    path: web::Path<(String, String)>,
) -> HttpResponse {
    let Some(auth_user) = authenticated_user_from_request(&req, &kms) else {
        return HttpResponse::Unauthorized().json(serde_json::json!({
            "error": "not_authenticated"
        }));
    };
    if let Some(response) = deny_if_rbac_roles_missing(&auth_user, &kms) {
        return response;
    }

    let (object_id, target_user) = path.into_inner();
    if let Some(response) = authorize_grant_management(&kms, &auth_user, &object_id).await {
        return response;
    }

    let operations = match kms
        .database
        .list_user_operations_on_object(&object_id, &target_user, false)
        .await
    {
        Ok(operations) => operations,
        Err(error) => return internal_error(&error),
    };
    if operations.is_empty() {
        return HttpResponse::NotFound().json(serde_json::json!({
            "error": "no_grants_found"
        }));
    }

    match kms
        .database
        .remove_operations(&object_id, &target_user, operations)
        .await
    {
        Ok(()) => {
            tracing::info!(
                event = "grant_revoked",
                actor = %auth_user.username,
                target_user = %target_user,
                object_id = %object_id,
                result = "success",
            );
            HttpResponse::Ok().json(serde_json::json!({ "success": "grant revoked" }))
        }
        Err(error) => internal_error(&error),
    }
}

pub(crate) async fn rbac_users_list(
    req: HttpRequest,
    keycloak: Option<web::Data<KeycloakAdminClient>>,
) -> HttpResponse {
    let Some(auth_user) = authenticated_user_from_extensions(&req) else {
        return HttpResponse::Unauthorized().json(serde_json::json!({
            "error": "not_authenticated"
        }));
    };
    if let Some(response) = require_system_admin(&auth_user) {
        return response;
    }
    let Some(keycloak) = keycloak else {
        return user_management_unavailable();
    };

    match keycloak.list_users(None, 0, 100).await {
        Ok(users) => HttpResponse::Ok().json(users),
        Err(error) => error.to_http_response(),
    }
}

pub(crate) async fn rbac_users_create(
    req: HttpRequest,
    keycloak: Option<web::Data<KeycloakAdminClient>>,
    body: web::Json<CreateUserRequest>,
) -> HttpResponse {
    let Some(auth_user) = authenticated_user_from_extensions(&req) else {
        return HttpResponse::Unauthorized().json(serde_json::json!({
            "error": "not_authenticated"
        }));
    };
    if let Some(response) = require_system_admin(&auth_user) {
        return response;
    }
    let Some(keycloak) = keycloak else {
        return user_management_unavailable();
    };

    match keycloak.create_user(&body).await {
        Ok(()) => {
            if !body.roles.is_empty() {
                let target_user = match find_keycloak_user(&keycloak, &body.username).await {
                    Ok(Some(user)) => user,
                    Ok(None) => {
                        return HttpResponse::NotFound().json(serde_json::json!({
                            "error": "created_user_not_found"
                        }));
                    }
                    Err(error) => return error.to_http_response(),
                };
                let Some(target_user_id) = target_user.id else {
                    return HttpResponse::ServiceUnavailable().json(serde_json::json!({
                        "error": "user_management_unavailable",
                        "detail": "Created Keycloak user did not include an id"
                    }));
                };
                let mut keycloak_roles = Vec::new();
                for role_name in &body.roles {
                    match keycloak.get_role_by_name(role_name).await {
                        Ok(role) => keycloak_roles.push(role),
                        Err(KeycloakAdminError::NotFound) => {
                            return HttpResponse::BadRequest().json(serde_json::json!({
                                "error": format!("role not found: {role_name}")
                            }));
                        }
                        Err(error) => return error.to_http_response(),
                    }
                }
                if let Err(error) = keycloak.assign_roles(&target_user_id, keycloak_roles).await {
                    return error.to_http_response();
                }
            }
            tracing::info!(
                event = "user_created",
                actor = %auth_user.username,
                target_user = %body.username,
                result = "success",
            );
            HttpResponse::Ok().json(serde_json::json!({ "success": "user created" }))
        }
        Err(error) => error.to_http_response(),
    }
}

pub(crate) async fn rbac_users_update(
    req: HttpRequest,
    keycloak: Option<web::Data<KeycloakAdminClient>>,
    path: web::Path<String>,
    body: web::Json<UpdateUserRequest>,
) -> HttpResponse {
    let Some(auth_user) = authenticated_user_from_extensions(&req) else {
        return HttpResponse::Unauthorized().json(serde_json::json!({
            "error": "not_authenticated"
        }));
    };
    if let Some(response) = require_system_admin(&auth_user) {
        return response;
    }
    let Some(keycloak) = keycloak else {
        return user_management_unavailable();
    };

    let user_id = path.into_inner();
    match keycloak.update_user(&user_id, &body).await {
        Ok(()) => {
            if body.enabled == Some(false) {
                tracing::info!(
                    event = "user_disabled",
                    actor = %auth_user.username,
                    target_user = %user_id,
                    result = "success",
                );
            }
            HttpResponse::Ok().json(serde_json::json!({ "success": "user updated" }))
        }
        Err(error) => error.to_http_response(),
    }
}

pub(crate) async fn rbac_roles_list(
    req: HttpRequest,
    keycloak: Option<web::Data<KeycloakAdminClient>>,
) -> HttpResponse {
    let Some(auth_user) = authenticated_user_from_extensions(&req) else {
        return HttpResponse::Unauthorized().json(serde_json::json!({
            "error": "not_authenticated"
        }));
    };
    if auth_user.roles.is_empty() && auth_user.custom_roles.is_empty() {
        return HttpResponse::Unauthorized().json(serde_json::json!({
            "error": "not_authenticated"
        }));
    }

    let mut keycloak_role_names = None;
    if let Some(keycloak) = keycloak {
        match keycloak.list_realm_roles().await {
            Ok(roles) => {
                keycloak_role_names = Some(roles.into_iter().map(|role| role.name).collect::<HashSet<_>>());
            }
            Err(error) => return error.to_http_response(),
        }
    }
    let built_in_role_names = [
        "kms-system-admin",
        "kms-admin",
        "kms-user",
        "kms-viewer",
        "kms-service",
    ];
    let built_in_roles = built_in_role_names
        .into_iter()
        .filter(|name| {
            keycloak_role_names
                .as_ref()
                .is_none_or(|role_names| role_names.contains(*name))
        })
        .map(|name| serde_json::json!({
            "name": name,
            "assignable": name != "kms-system-admin",
            "custom": false
        }));
    let custom_roles = match keycloak_role_names.as_ref() {
        Some(role_names) => match sync_custom_roles_with_keycloak(role_names) {
            Ok(roles) => roles,
            Err(error) => return internal_error(&error),
        },
        None => load_custom_roles(),
    };
    let roles = built_in_roles
        .chain(custom_roles.into_iter().map(|role| {
            serde_json::json!({"name": role.name, "assignable": true, "custom": true})
        }))
        .collect::<Vec<_>>();
    HttpResponse::Ok().json(roles)
}

pub(crate) async fn rbac_custom_roles_list(
    req: HttpRequest,
    keycloak: Option<web::Data<KeycloakAdminClient>>,
) -> HttpResponse {
    let Some(auth_user) = authenticated_user_from_extensions(&req) else {
        return HttpResponse::Unauthorized().json(serde_json::json!({
            "error": "not_authenticated"
        }));
    };
    if let Some(response) = require_system_admin(&auth_user) {
        return response;
    }
    if let Some(keycloak) = keycloak {
        let keycloak_role_names = match keycloak.list_realm_roles().await {
            Ok(roles) => roles.into_iter().map(|role| role.name).collect::<HashSet<_>>(),
            Err(error) => return error.to_http_response(),
        };
        match sync_custom_roles_with_keycloak(&keycloak_role_names) {
            Ok(roles) => return HttpResponse::Ok().json(roles),
            Err(error) => return internal_error(&error),
        }
    }
    HttpResponse::Ok().json(load_custom_roles())
}

pub(crate) async fn rbac_custom_roles_create(
    req: HttpRequest,
    keycloak: Option<web::Data<KeycloakAdminClient>>,
    body: web::Json<CreateCustomRoleRequest>,
) -> HttpResponse {
    let Some(auth_user) = authenticated_user_from_extensions(&req) else {
        return HttpResponse::Unauthorized().json(serde_json::json!({
            "error": "not_authenticated"
        }));
    };
    if let Some(response) = require_system_admin(&auth_user) {
        return response;
    }
    let Some(keycloak) = keycloak else {
        return user_management_unavailable();
    };
    let policy = match validate_custom_role_request(body.into_inner()) {
        Ok(policy) => policy,
        Err(error) => return HttpResponse::BadRequest().json(serde_json::json!({ "error": error })),
    };

    match keycloak.create_realm_role(&policy).await {
        Ok(()) => {}
        Err(KeycloakAdminError::BadRequest(_)) => {
            return HttpResponse::Conflict().json(serde_json::json!({
                "error": "role_already_exists"
            }));
        }
        Err(error) => return error.to_http_response(),
    }
    if let Err(error) = save_custom_role(policy.clone()) {
        return internal_error(&error);
    }
    tracing::info!(
        event = "custom_role_created",
        actor = %auth_user.username,
        role = %policy.name,
        result = "success",
    );
    HttpResponse::Ok().json(policy)
}

pub(crate) async fn rbac_custom_role_operations(req: HttpRequest) -> HttpResponse {
    let Some(auth_user) = authenticated_user_from_extensions(&req) else {
        return HttpResponse::Unauthorized().json(serde_json::json!({
            "error": "not_authenticated"
        }));
    };
    if let Some(response) = require_system_admin(&auth_user) {
        return response;
    }
    HttpResponse::Ok().json(all_operation_names())
}

pub(crate) async fn rbac_role_delete(
    req: HttpRequest,
    keycloak: Option<web::Data<KeycloakAdminClient>>,
    path: web::Path<String>,
) -> HttpResponse {
    let Some(auth_user) = authenticated_user_from_extensions(&req) else {
        return HttpResponse::Unauthorized().json(serde_json::json!({
            "error": "not_authenticated"
        }));
    };
    if let Some(response) = require_system_admin(&auth_user) {
        return response;
    }
    let Some(keycloak) = keycloak else {
        return user_management_unavailable();
    };
    let role_name = path.into_inner();
    match keycloak.delete_realm_role(&role_name).await {
        Ok(()) => {}
        Err(KeycloakAdminError::NotFound) => {
            if !is_custom_role_name(&role_name) {
                return HttpResponse::NotFound().json(serde_json::json!({ "error": "not_found" }));
            }
        }
        Err(error) => return error.to_http_response(),
    }
    if is_custom_role_name(&role_name)
        && let Err(error) = remove_custom_role(&role_name)
    {
        return internal_error(&error);
    }
    tracing::info!(
        event = "role_deleted",
        actor = %auth_user.username,
        role = %role_name,
        result = "success",
    );
    HttpResponse::Ok().json(serde_json::json!({ "success": "role deleted" }))
}

fn all_operation_names() -> Vec<&'static str> {
    vec![
        "Create",
        "Certify",
        "Decrypt",
        "DeriveKey",
        "Destroy",
        "Encrypt",
        "Export",
        "Get",
        "GetAttributes",
        "Hash",
        "Import",
        "Locate",
        "MAC",
        "Revoke",
        "Rekey",
        "Sign",
        "SignatureVerify",
        "Validate",
    ]
}

pub(crate) async fn rbac_users_roles_assign(
    req: HttpRequest,
    keycloak: Option<web::Data<KeycloakAdminClient>>,
    path: web::Path<String>,
    body: web::Json<RoleAssignRequest>,
) -> HttpResponse {
    let Some(auth_user) = authenticated_user_from_extensions(&req) else {
        return HttpResponse::Unauthorized().json(serde_json::json!({
            "error": "not_authenticated"
        }));
    };
    let target_user_id = path.into_inner();
    if let Some(response) = require_system_admin_for_role_change(&auth_user, &target_user_id) {
        return response;
    }
    let Some(keycloak) = keycloak else {
        return user_management_unavailable();
    };

    if let Some(response) = deny_self_role_change(&keycloak, &auth_user, &target_user_id, true).await {
        return response;
    }

    if body.roles.iter().any(|role| role == "kms-system-admin") {
        match keycloak.get_user(&target_user_id).await {
            Ok(user) if KeycloakAdminClient::is_service_account(&user) => {
                tracing::warn!(
                    event = "privilege_escalation_denied",
                    actor = %auth_user.username,
                    target_user = %target_user_id,
                    result = "denied",
                    reason = "system_admin_to_service_account",
                );
                return HttpResponse::Forbidden().json(serde_json::json!({
                    "error": "cannot_assign_system_admin_to_service_account"
                }));
            }
            Ok(_) => {}
            Err(error) => return error.to_http_response(),
        }
    }

    let current_roles = match keycloak.get_user_roles(&target_user_id).await {
        Ok(roles) => roles,
        Err(error) => return error.to_http_response(),
    };
    let duplicate_roles: Vec<String> = body
        .roles
        .iter()
        .filter(|role_name| current_roles.iter().any(|role| role.name == **role_name))
        .cloned()
        .collect();
    if !duplicate_roles.is_empty() {
        return HttpResponse::Conflict().json(serde_json::json!({
            "error": "roles_already_assigned",
            "roles": duplicate_roles
        }));
    }

    let mut keycloak_roles = Vec::new();
    for role_name in &body.roles {
        match keycloak.get_role_by_name(role_name).await {
            Ok(role) => keycloak_roles.push(role),
            Err(KeycloakAdminError::NotFound) => {
                return HttpResponse::BadRequest().json(serde_json::json!({
                    "error": format!("role not found: {role_name}")
                }));
            }
            Err(error) => return error.to_http_response(),
        }
    }

    match keycloak.assign_roles(&target_user_id, keycloak_roles).await {
        Ok(()) => {
            tracing::info!(
                event = "role_assigned",
                actor = %auth_user.username,
                target_user = %target_user_id,
                role = %body.roles.join(","),
                result = "success",
            );
            HttpResponse::Ok().json(serde_json::json!({ "success": "roles assigned" }))
        }
        Err(error) => error.to_http_response(),
    }
}

pub(crate) async fn rbac_users_roles_remove(
    req: HttpRequest,
    keycloak: Option<web::Data<KeycloakAdminClient>>,
    path: web::Path<(String, String)>,
) -> HttpResponse {
    let Some(auth_user) = authenticated_user_from_extensions(&req) else {
        return HttpResponse::Unauthorized().json(serde_json::json!({
            "error": "not_authenticated"
        }));
    };
    let (target_user_id, role_name) = path.into_inner();
    if let Some(response) = require_system_admin_for_role_change(&auth_user, &target_user_id) {
        return response;
    }
    let Some(keycloak) = keycloak else {
        return user_management_unavailable();
    };

    if let Some(response) = deny_self_role_change(&keycloak, &auth_user, &target_user_id, false).await {
        return response;
    }

    let keycloak_role = match keycloak.get_role_by_name(&role_name).await {
        Ok(role) => role,
        Err(error) => return error.to_http_response(),
    };
    let current_roles = match keycloak.get_user_roles(&target_user_id).await {
        Ok(roles) => roles,
        Err(error) => return error.to_http_response(),
    };
    if !current_roles.iter().any(|role| role.name == role_name) {
        return HttpResponse::NotFound().json(serde_json::json!({
            "error": "role_not_assigned",
            "role": role_name
        }));
    }

    match keycloak
        .remove_roles(&target_user_id, vec![keycloak_role])
        .await
    {
        Ok(()) => {
            tracing::info!(
                event = "role_removed",
                actor = %auth_user.username,
                target_user = %target_user_id,
                role = %role_name,
                result = "success",
            );
            HttpResponse::Ok().json(serde_json::json!({ "success": "role removed" }))
        }
        Err(error) => error.to_http_response(),
    }
}

pub(crate) async fn rbac_users_roles_list(
    req: HttpRequest,
    keycloak: Option<web::Data<KeycloakAdminClient>>,
    path: web::Path<String>,
) -> HttpResponse {
    let Some(auth_user) = authenticated_user_from_extensions(&req) else {
        return HttpResponse::Unauthorized().json(serde_json::json!({
            "error": "not_authenticated"
        }));
    };
    if let Some(response) = require_system_admin(&auth_user) {
        return response;
    }
    let Some(keycloak) = keycloak else {
        return user_management_unavailable();
    };
    match keycloak.get_user_roles(&path.into_inner()).await {
        Ok(roles) => {
            let mut names: Vec<String> = roles
                .into_iter()
                .filter_map(|role| KmsRole::from_str(&role.name).map(|_| role.name))
                .collect();
            names.sort();
            HttpResponse::Ok().json(serde_json::json!({ "roles": names }))
        }
        Err(error) => error.to_http_response(),
    }
}

fn authenticated_user_from_request(
    req: &HttpRequest,
    kms: &web::Data<Arc<KMS>>,
) -> Option<AuthenticatedUser> {
    if kms.params.force_default_username {
        return Some(kms.get_authenticated_user(req));
    }
    req.extensions().get::<AuthenticatedUser>().cloned()
}

fn authenticated_user_from_extensions(req: &HttpRequest) -> Option<AuthenticatedUser> {
    req.extensions().get::<AuthenticatedUser>().cloned()
}

fn require_system_admin(auth_user: &AuthenticatedUser) -> Option<HttpResponse> {
    if is_system_admin(&auth_user.roles) {
        return None;
    }
    Some(HttpResponse::Forbidden().json(serde_json::json!({
        "error": "insufficient_role"
    })))
}

fn require_system_admin_for_role_change(
    auth_user: &AuthenticatedUser,
    target_user: &str,
) -> Option<HttpResponse> {
    if is_system_admin(&auth_user.roles) {
        return None;
    }
    tracing::warn!(
        event = "privilege_escalation_denied",
        actor = %auth_user.username,
        target_user = %target_user,
        result = "denied",
        reason = "insufficient_role",
    );
    Some(HttpResponse::Forbidden().json(serde_json::json!({
        "error": "insufficient_role"
    })))
}

async fn deny_self_role_change(
    keycloak: &KeycloakAdminClient,
    auth_user: &AuthenticatedUser,
    target_user_id: &str,
    assignment: bool,
) -> Option<HttpResponse> {
    let actor_users = match keycloak.list_users(Some(&auth_user.username), 0, 1).await {
        Ok(users) => users,
        Err(error) => return Some(error.to_http_response()),
    };
    if actor_users
        .first()
        .and_then(|user| user.id.as_deref())
        .is_some_and(|actor_id| actor_id == target_user_id)
    {
        let reason = if assignment {
            "self_role_assignment"
        } else {
            "self_role_removal"
        };
        tracing::warn!(
            event = "privilege_escalation_denied",
            actor = %auth_user.username,
            target_user = %target_user_id,
            result = "denied",
            reason = reason,
        );
        return Some(HttpResponse::Forbidden().json(serde_json::json!({
            "error": format!("{reason}_denied")
        })));
    }
    None
}

async fn find_keycloak_user(
    keycloak: &KeycloakAdminClient,
    user_id_or_email: &str,
) -> Result<Option<crate::keycloak::admin_client::KeycloakUser>, KeycloakAdminError> {
    if let Ok(user) = keycloak.get_user(user_id_or_email).await {
        return Ok(Some(user));
    }
    let users = keycloak.list_users(Some(user_id_or_email), 0, 10).await?;
    Ok(users.into_iter().find(|user| {
        user.id.as_deref() == Some(user_id_or_email)
            || user.username.as_deref() == Some(user_id_or_email)
            || user.email.as_deref() == Some(user_id_or_email)
    }))
}

async fn keycloak_user_exists(
    keycloak: &KeycloakAdminClient,
    user_id_or_email: &str,
) -> Result<bool, KeycloakAdminError> {
    find_keycloak_user(keycloak, user_id_or_email)
        .await
        .map(|user| user.is_some())
}

fn user_management_unavailable() -> HttpResponse {
    HttpResponse::ServiceUnavailable().json(serde_json::json!({
        "error": "user_management_unavailable"
    }))
}

fn deny_if_rbac_roles_missing(auth_user: &AuthenticatedUser, kms: &KMS) -> Option<HttpResponse> {
    if kms.params.keycloak_rbac_enable && auth_user.roles.is_empty() && auth_user.custom_roles.is_empty() {
        tracing::warn!(
            event = "auth_denied",
            actor = %auth_user.username,
            result = "denied",
            reason = "missing_or_empty_roles",
        );
        return Some(HttpResponse::Unauthorized().json(serde_json::json!({
            "error": "missing_or_empty_roles"
        })));
    }
    None
}

async fn list_all_keys(
    kms: &KMS,
    state: Option<State>,
    first: usize,
    max: usize,
) -> HttpResponse {
    let total = match kms.database.count_all_objects(state, kms.vendor_id()).await {
        Ok(total) => total,
        Err(error) => return internal_error(&error),
    };
    match kms
        .database
        .list_all_objects(state, kms.vendor_id(), first, max)
        .await
    {
        Ok(objects) => HttpResponse::Ok().json(RbacKeysResponse {
            total,
            first,
            max,
            objects: objects
                .into_iter()
                .map(|(id, owner, state, _attributes)| RbacKeyEntry {
                    object_id: id,
                    owner_id: owner,
                    state: format!("{state:?}"),
                    scope: "all".to_owned(),
                })
                .collect(),
        }),
        Err(error) => internal_error(&error),
    }
}

async fn list_owned_keys(
    kms: &KMS,
    auth_user: &AuthenticatedUser,
    state: Option<State>,
    first: usize,
    max: usize,
) -> HttpResponse {
    match kms
        .database
        .find(None, state, &auth_user.username, true, kms.vendor_id())
        .await
    {
        Ok(owned) => {
            let total = owned.len();
            HttpResponse::Ok().json(RbacKeysResponse {
                total,
                first,
                max,
                objects: owned
                    .into_iter()
                    .skip(first)
                    .take(max)
                    .map(|(id, state, _attributes)| RbacKeyEntry {
                        object_id: id,
                        owner_id: auth_user.username.clone(),
                        state: format!("{state:?}"),
                        scope: "owned".to_owned(),
                    })
                    .collect(),
            })
        }
        Err(error) => internal_error(&error),
    }
}

async fn list_granted_keys(
    kms: &KMS,
    auth_user: &AuthenticatedUser,
    state_filter: Option<State>,
    first: usize,
    max: usize,
) -> HttpResponse {
    match kms
        .database
        .list_user_operations_granted(&auth_user.username)
        .await
    {
        Ok(granted) => {
            let mut entries: Vec<RbacKeyEntry> = granted
                .into_iter()
                .filter(|(_, (_, state, _))| state_filter.is_none_or(|wanted| *state == wanted))
                .map(|(id, (owner, state, _operations))| RbacKeyEntry {
                    object_id: id,
                    owner_id: owner,
                    state: format!("{state:?}"),
                    scope: "granted".to_owned(),
                })
                .collect();
            entries.sort_by(|a, b| a.object_id.cmp(&b.object_id));
            let total = entries.len();
            HttpResponse::Ok().json(RbacKeysResponse {
                total,
                first,
                max,
                objects: entries.into_iter().skip(first).take(max).collect(),
            })
        }
        Err(error) => internal_error(&error),
    }
}

async fn list_accessible_keys(
    kms: &KMS,
    auth_user: &AuthenticatedUser,
    state_filter: Option<State>,
    first: usize,
    max: usize,
) -> HttpResponse {
    let mut entries = match kms
        .database
        .find(None, state_filter, &auth_user.username, true, kms.vendor_id())
        .await
    {
        Ok(owned) => owned
            .into_iter()
            .map(|(id, state, _attributes)| RbacKeyEntry {
                object_id: id,
                owner_id: auth_user.username.clone(),
                state: format!("{state:?}"),
                scope: "owned".to_owned(),
            })
            .collect::<Vec<_>>(),
        Err(error) => return internal_error(&error),
    };

    match kms
        .database
        .list_user_operations_granted(&auth_user.username)
        .await
    {
        Ok(granted) => {
            for (id, (owner, state, _operations)) in granted {
                if state_filter.is_some_and(|wanted| state != wanted) {
                    continue;
                }
                if entries.iter().any(|entry| entry.object_id == id) {
                    continue;
                }
                entries.push(RbacKeyEntry {
                    object_id: id,
                    owner_id: owner,
                    state: format!("{state:?}"),
                    scope: "granted".to_owned(),
                });
            }
            entries.sort_by(|a, b| a.object_id.cmp(&b.object_id));
            let total = entries.len();
            HttpResponse::Ok().json(RbacKeysResponse {
                total,
                first,
                max,
                objects: entries.into_iter().skip(first).take(max).collect(),
            })
        }
        Err(error) => internal_error(&error),
    }
}

async fn authorize_grant_management(
    kms: &KMS,
    auth_user: &AuthenticatedUser,
    object_id: &str,
) -> Option<HttpResponse> {
    if !is_system_admin(&auth_user.roles) && !auth_user.roles.contains(&KmsRole::Admin) {
        tracing::warn!(
            event = "auth_denied",
            actor = %auth_user.username,
            object_id = %object_id,
            result = "denied",
            reason = "insufficient_role_for_grant_management",
        );
        return Some(HttpResponse::Forbidden().json(serde_json::json!({
            "error": "insufficient_role"
        })));
    }

    if !is_system_admin(&auth_user.roles) {
        match kms
            .database
            .is_object_owned_by(object_id, &auth_user.username)
            .await
        {
            Ok(true) => {}
            Ok(false) => {
                tracing::warn!(
                    event = "auth_denied",
                    actor = %auth_user.username,
                    object_id = %object_id,
                    result = "denied",
                    reason = "not_owner",
                );
                return Some(HttpResponse::Forbidden().json(serde_json::json!({
                    "error": "not_owner"
                })));
            }
            Err(error) => return Some(internal_error(&error)),
        }
    }
    None
}

fn parse_kmip_operation(s: &str) -> Option<KmipOperation> {
    match s {
        "Create" => Some(KmipOperation::Create),
        "Certify" => Some(KmipOperation::Certify),
        "Decrypt" => Some(KmipOperation::Decrypt),
        "DeriveKey" => Some(KmipOperation::DeriveKey),
        "Destroy" => Some(KmipOperation::Destroy),
        "Encrypt" => Some(KmipOperation::Encrypt),
        "Export" => Some(KmipOperation::Export),
        "Get" => Some(KmipOperation::Get),
        "GetAttributes" => Some(KmipOperation::GetAttributes),
        "Hash" => Some(KmipOperation::Hash),
        "Import" => Some(KmipOperation::Import),
        "Locate" => Some(KmipOperation::Locate),
        "MAC" => Some(KmipOperation::MAC),
        "Revoke" => Some(KmipOperation::Revoke),
        "Rekey" => Some(KmipOperation::Rekey),
        "Sign" => Some(KmipOperation::Sign),
        "SignatureVerify" => Some(KmipOperation::SignatureVerify),
        "Validate" => Some(KmipOperation::Validate),
        _ => None,
    }
}

fn parse_state(s: &str) -> Result<State, &'static str> {
    match s {
        "PreActive" | "pre_active" => Ok(State::PreActive),
        "Active" | "active" => Ok(State::Active),
        "Deactivated" | "deactivated" => Ok(State::Deactivated),
        "Compromised" | "compromised" => Ok(State::Compromised),
        "Destroyed" | "destroyed" => Ok(State::Destroyed),
        "Destroyed_Compromised" | "destroyed_compromised" => Ok(State::Destroyed_Compromised),
        _ => Err("invalid_state"),
    }
}

fn internal_error(error: &impl ToString) -> HttpResponse {
    HttpResponse::InternalServerError().json(serde_json::json!({
        "error": error.to_string()
    }))
}

#[cfg(test)]
mod tests {
    use std::{collections::{BTreeSet, HashSet}, sync::Arc};

    use actix_web::{App, HttpMessage, http::StatusCode, test, web};
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::CryptographicUsageMask,
        kmip_2_1::{
            KmipOperation,
            kmip_attributes::Attributes,
            kmip_data_structures::{KeyBlock, KeyValue},
            kmip_objects::{Object, SymmetricKey},
            kmip_types::{CryptographicAlgorithm, KeyFormatType},
        },
    };
    use serde_json::Value;
    use zeroize::Zeroizing;

    use super::*;
    use crate::{
        config::{ClapConfig, ServerParams},
        rbac::keycloak_roles::KmsRole,
        tests::test_utils,
    };

    async fn test_kms() -> Arc<KMS> {
        let mut clap_config: ClapConfig = test_utils::https_clap_config();
        clap_config.keycloak_rbac_enable = true;
        let server_params =
            Arc::new(ServerParams::try_from(clap_config).expect("server params"));
        Arc::new(KMS::instantiate(server_params).await.expect("kms"))
    }

    fn auth_user(username: &str, roles: &[KmsRole]) -> AuthenticatedUser {
        AuthenticatedUser {
            username: username.to_owned(),
            roles: roles.iter().copied().collect::<BTreeSet<_>>(),
            custom_roles: BTreeSet::new(),
            raw_roles: roles.iter().map(|role| role.as_str().to_owned()).collect(),
            rbac_enabled: true,
        }
    }

    fn insert_auth(req: &actix_http::Request, user: AuthenticatedUser) {
        req.extensions_mut().insert(user);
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
    async fn rbac_me_with_valid_rbac_user_returns_roles_and_capabilities() {
        let kms = test_kms().await;
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(kms))
                .route("/rbac/me", web::get().to(rbac_me)),
        )
        .await;

        let req = test::TestRequest::get().uri("/rbac/me").to_request();
        insert_auth(
            &req,
            auth_user("admin@kms.local", &[KmsRole::SystemAdmin]),
        );
        let response = test::call_service(&app, req).await;
        assert_eq!(response.status(), StatusCode::OK);

        let body: Value = test::read_body_json(response).await;
        assert_eq!(body["username"], "admin@kms.local");
        assert_eq!(body["roles"][0], "kms-system-admin");
        assert_eq!(body["capabilities"]["can_see_all_keys"], true);
        assert_eq!(body["capabilities"]["can_assign_roles"], true);
        assert!(body["allowed_operations"].as_array().is_some_and(|ops| !ops.is_empty()));
    }

    #[tokio::test]
    async fn rbac_me_without_authentication_returns_401() {
        let kms = test_kms().await;
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(kms))
                .route("/rbac/me", web::get().to(rbac_me)),
        )
        .await;

        let req = test::TestRequest::get().uri("/rbac/me").to_request();
        let response = test::call_service(&app, req).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn rbac_keys_system_admin_returns_paginated_shape() {
        let kms = test_kms().await;
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(kms))
                .route("/rbac/keys", web::get().to(rbac_keys)),
        )
        .await;

        let req = test::TestRequest::get().uri("/rbac/keys").to_request();
        insert_auth(
            &req,
            auth_user("admin@kms.local", &[KmsRole::SystemAdmin]),
        );
        let response = test::call_service(&app, req).await;
        assert_eq!(response.status(), StatusCode::OK);

        let body: Value = test::read_body_json(response).await;
        assert_eq!(body["first"], 0);
        assert_eq!(body["max"], 100);
        assert!(body["total"].is_number());
        assert!(body["objects"].is_array());
    }

    #[tokio::test]
    async fn rbac_keys_max_is_clamped_to_1000() {
        let kms = test_kms().await;
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(kms))
                .route("/rbac/keys", web::get().to(rbac_keys)),
        )
        .await;

        let req = test::TestRequest::get()
            .uri("/rbac/keys?max=5000")
            .to_request();
        insert_auth(
            &req,
            auth_user("admin@kms.local", &[KmsRole::SystemAdmin]),
        );
        let response = test::call_service(&app, req).await;
        assert_eq!(response.status(), StatusCode::OK);

        let body: Value = test::read_body_json(response).await;
        assert_eq!(body["max"], 1000);
    }

    #[tokio::test]
    async fn rbac_keys_admin_lists_own_keys_only() {
        let kms = test_kms().await;
        create_test_key(&kms, "admin-owned-key", "dept@kms.local").await;
        create_test_key(&kms, "other-owned-key", "other@kms.local").await;
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(kms))
                .route("/rbac/keys", web::get().to(rbac_keys)),
        )
        .await;

        let req = test::TestRequest::get().uri("/rbac/keys").to_request();
        insert_auth(&req, auth_user("dept@kms.local", &[KmsRole::Admin]));
        let response = test::call_service(&app, req).await;
        assert_eq!(response.status(), StatusCode::OK);

        let body: Value = test::read_body_json(response).await;
        assert_eq!(body["total"], 1);
        assert_eq!(body["objects"][0]["object_id"], "admin-owned-key");
        assert_eq!(body["objects"][0]["scope"], "owned");
    }

    #[tokio::test]
    async fn rbac_keys_user_lists_own_keys_only() {
        let kms = test_kms().await;
        create_test_key(&kms, "user-owned-key", "dev@kms.local").await;
        create_test_key(&kms, "other-user-key", "other@kms.local").await;
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(kms))
                .route("/rbac/keys", web::get().to(rbac_keys)),
        )
        .await;

        let req = test::TestRequest::get().uri("/rbac/keys").to_request();
        insert_auth(&req, auth_user("dev@kms.local", &[KmsRole::User]));
        let response = test::call_service(&app, req).await;
        assert_eq!(response.status(), StatusCode::OK);

        let body: Value = test::read_body_json(response).await;
        assert_eq!(body["total"], 1);
        assert_eq!(body["objects"][0]["object_id"], "user-owned-key");
        assert_eq!(body["objects"][0]["scope"], "owned");
    }

    #[tokio::test]
    async fn rbac_keys_viewer_lists_own_keys_only() {
        let kms = test_kms().await;
        create_test_key(&kms, "viewer-owned-key", "auditor@kms.local").await;
        create_test_key(&kms, "other-viewer-key", "other@kms.local").await;
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(kms))
                .route("/rbac/keys", web::get().to(rbac_keys)),
        )
        .await;

        let req = test::TestRequest::get().uri("/rbac/keys").to_request();
        insert_auth(&req, auth_user("auditor@kms.local", &[KmsRole::Viewer]));
        let response = test::call_service(&app, req).await;
        assert_eq!(response.status(), StatusCode::OK);

        let body: Value = test::read_body_json(response).await;
        assert_eq!(body["total"], 1);
        assert_eq!(body["objects"][0]["object_id"], "viewer-owned-key");
        assert_eq!(body["objects"][0]["scope"], "owned");
    }

    #[tokio::test]
    async fn rbac_keys_service_lists_granted_keys_only() {
        let kms = test_kms().await;
        create_test_key(&kms, "service-granted-key", "owner@kms.local").await;
        create_test_key(&kms, "service-ungranted-key", "owner@kms.local").await;
        kms.database
            .grant_operations(
                "service-granted-key",
                "svc@kms.local",
                HashSet::from([KmipOperation::Encrypt]),
            )
            .await
            .expect("grant service encrypt");
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(kms))
                .route("/rbac/keys", web::get().to(rbac_keys)),
        )
        .await;

        let req = test::TestRequest::get().uri("/rbac/keys").to_request();
        insert_auth(&req, auth_user("svc@kms.local", &[KmsRole::Service]));
        let response = test::call_service(&app, req).await;
        assert_eq!(response.status(), StatusCode::OK);

        let body: Value = test::read_body_json(response).await;
        assert_eq!(body["total"], 1);
        assert_eq!(body["objects"][0]["object_id"], "service-granted-key");
        assert_eq!(body["objects"][0]["scope"], "granted");
    }

    #[tokio::test]
    async fn rbac_grant_create_non_admin_returns_403() {
        let kms = test_kms().await;
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(kms))
                .route("/rbac/keys/{id}/grants", web::post().to(rbac_key_grants_create)),
        )
        .await;

        let req = test::TestRequest::post()
            .uri("/rbac/keys/key-id/grants")
            .set_json(serde_json::json!({
                "user_id": "svc@kms.local",
                "operations": ["Encrypt"]
            }))
            .to_request();
        insert_auth(&req, auth_user("dev@kms.local", &[KmsRole::User]));
        let response = test::call_service(&app, req).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn rbac_grant_delete_admin_non_owner_returns_403() {
        let kms = test_kms().await;
        let app = test::init_service(App::new().app_data(web::Data::new(kms)).route(
            "/rbac/keys/{id}/grants/{user_id}",
            web::delete().to(rbac_key_grants_delete),
        ))
        .await;

        let req = test::TestRequest::delete()
            .uri("/rbac/keys/not-owned/grants/svc@kms.local")
            .to_request();
        insert_auth(&req, auth_user("admin@kms.local", &[KmsRole::Admin]));
        let response = test::call_service(&app, req).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn rbac_users_list_non_system_admin_returns_403() {
        let app = test::init_service(
            App::new().route("/rbac/users", web::get().to(rbac_users_list)),
        )
        .await;

        let req = test::TestRequest::get().uri("/rbac/users").to_request();
        insert_auth(&req, auth_user("dept@kms.local", &[KmsRole::Admin]));
        let response = test::call_service(&app, req).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn rbac_users_list_missing_keycloak_config_returns_503() {
        let app = test::init_service(
            App::new().route("/rbac/users", web::get().to(rbac_users_list)),
        )
        .await;

        let req = test::TestRequest::get().uri("/rbac/users").to_request();
        insert_auth(
            &req,
            auth_user("owner@kms.local", &[KmsRole::SystemAdmin]),
        );
        let response = test::call_service(&app, req).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

        let body: Value = test::read_body_json(response).await;
        assert_eq!(body["error"], "user_management_unavailable");
    }

    #[tokio::test]
    async fn rbac_roles_list_authenticated_user_returns_fixed_roles() {
        let app = test::init_service(
            App::new().route("/rbac/roles", web::get().to(rbac_roles_list)),
        )
        .await;

        let req = test::TestRequest::get().uri("/rbac/roles").to_request();
        insert_auth(&req, auth_user("dev@kms.local", &[KmsRole::User]));
        let response = test::call_service(&app, req).await;
        assert_eq!(response.status(), StatusCode::OK);

        let body: Value = test::read_body_json(response).await;
        assert_eq!(body.as_array().map(Vec::len), Some(5));
    }

    #[tokio::test]
    async fn rbac_role_assignment_non_system_admin_returns_403() {
        let app = test::init_service(App::new().route(
            "/rbac/users/{id}/roles",
            web::post().to(rbac_users_roles_assign),
        ))
        .await;

        let req = test::TestRequest::post()
            .uri("/rbac/users/target-id/roles")
            .set_json(serde_json::json!({
                "roles": ["kms-admin"]
            }))
            .to_request();
        insert_auth(&req, auth_user("dept@kms.local", &[KmsRole::Admin]));
        let response = test::call_service(&app, req).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn rbac_role_assignment_user_returns_403() {
        let app = test::init_service(App::new().route(
            "/rbac/users/{id}/roles",
            web::post().to(rbac_users_roles_assign),
        ))
        .await;

        let req = test::TestRequest::post()
            .uri("/rbac/users/target-id/roles")
            .set_json(serde_json::json!({
                "roles": ["kms-admin"]
            }))
            .to_request();
        insert_auth(&req, auth_user("dev@kms.local", &[KmsRole::User]));
        let response = test::call_service(&app, req).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn rbac_role_removal_user_returns_403() {
        let app = test::init_service(App::new().route(
            "/rbac/users/{id}/roles/{role}",
            web::delete().to(rbac_users_roles_remove),
        ))
        .await;

        let req = test::TestRequest::delete()
            .uri("/rbac/users/target-id/roles/kms-admin")
            .to_request();
        insert_auth(&req, auth_user("dev@kms.local", &[KmsRole::User]));
        let response = test::call_service(&app, req).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
}

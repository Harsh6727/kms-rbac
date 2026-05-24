use std::{
    collections::{BTreeSet, HashMap, HashSet},
    path::PathBuf,
};

use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::KmipOperation;
use serde::{Deserialize, Serialize};

const CUSTOM_ROLE_PREFIX: &str = "kms-custom-";
const CUSTOM_ROLES_FILE: &str = "custom_roles.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CustomRolePolicy {
    pub name: String,
    pub description: Option<String>,
    pub operations: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct CreateCustomRoleRequest {
    pub name: String,
    pub description: Option<String>,
    pub operations: Vec<String>,
}

pub(crate) fn is_custom_role_name(role: &str) -> bool {
    role.starts_with(CUSTOM_ROLE_PREFIX)
}

pub(crate) fn normalize_custom_role_name(name: &str) -> String {
    let trimmed = name.trim().to_lowercase();
    if trimmed.starts_with(CUSTOM_ROLE_PREFIX) {
        trimmed
    } else {
        format!("{CUSTOM_ROLE_PREFIX}{trimmed}")
    }
}

pub(crate) fn custom_role_names(raw_roles: &[String]) -> BTreeSet<String> {
    raw_roles
        .iter()
        .filter(|role| is_custom_role_name(role))
        .cloned()
        .collect()
}

pub(crate) fn load_custom_roles() -> Vec<CustomRolePolicy> {
    let path = custom_roles_path();
    let Ok(bytes) = std::fs::read(path) else {
        return Vec::new();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

pub(crate) fn save_custom_role(policy: CustomRolePolicy) -> std::io::Result<()> {
    let mut roles = load_custom_roles();
    roles.retain(|role| role.name != policy.name);
    roles.push(policy);
    roles.sort_by(|a, b| a.name.cmp(&b.name));
    let bytes = serde_json::to_vec_pretty(&roles)?;
    std::fs::write(custom_roles_path(), bytes)
}

pub(crate) fn remove_custom_role(name: &str) -> std::io::Result<()> {
    let mut roles = load_custom_roles();
    roles.retain(|role| role.name != name);
    let bytes = serde_json::to_vec_pretty(&roles)?;
    std::fs::write(custom_roles_path(), bytes)
}

pub(crate) fn sync_custom_roles_with_keycloak(
    keycloak_role_names: &HashSet<String>,
) -> std::io::Result<Vec<CustomRolePolicy>> {
    let roles: Vec<CustomRolePolicy> = load_custom_roles()
        .into_iter()
        .filter(|role| keycloak_role_names.contains(&role.name))
        .collect();
    let bytes = serde_json::to_vec_pretty(&roles)?;
    std::fs::write(custom_roles_path(), bytes)?;
    Ok(roles)
}

pub(crate) fn allowed_operations_for_custom_roles(
    custom_roles: &BTreeSet<String>,
) -> HashSet<KmipOperation> {
    let policies: HashMap<String, CustomRolePolicy> = load_custom_roles()
        .into_iter()
        .map(|policy| (policy.name.clone(), policy))
        .collect();

    custom_roles
        .iter()
        .filter_map(|role| policies.get(role))
        .flat_map(|policy| policy.operations.iter())
        .filter_map(|operation| parse_kmip_operation(operation))
        .collect()
}

#[allow(clippy::trivially_copy_pass_by_ref)]
pub(crate) fn custom_roles_allow_operation(
    custom_roles: &BTreeSet<String>,
    operation: &KmipOperation,
) -> bool {
    allowed_operations_for_custom_roles(custom_roles).contains(operation)
}

pub(crate) fn validate_custom_role_request(
    request: CreateCustomRoleRequest,
) -> Result<CustomRolePolicy, &'static str> {
    let name = normalize_custom_role_name(&request.name);
    if name.len() <= CUSTOM_ROLE_PREFIX.len()
        || !name
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
    {
        return Err("invalid_role_name");
    }
    let mut operations: Vec<String> = request
        .operations
        .into_iter()
        .filter(|operation| parse_kmip_operation(operation).is_some())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    operations.sort();
    if operations.is_empty() {
        return Err("no_valid_operations");
    }
    Ok(CustomRolePolicy {
        name,
        description: request.description.filter(|description| !description.trim().is_empty()),
        operations,
    })
}

fn custom_roles_path() -> PathBuf {
    std::env::var_os("KMS_CUSTOM_ROLES_FILE")
        .map_or_else(|| PathBuf::from(CUSTOM_ROLES_FILE), PathBuf::from)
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

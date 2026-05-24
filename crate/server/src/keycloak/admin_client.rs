use std::time::{Duration, Instant};

use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::rbac::custom_roles::CustomRolePolicy;

#[derive(Debug)]
struct CachedAdminToken {
    access_token: String,
    expires_at: Instant,
}

pub(crate) struct KeycloakAdminClient {
    http: Client,
    base_url: String,
    realm: String,
    client_id: String,
    client_secret: String,
    cached_token: RwLock<Option<CachedAdminToken>>,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: u64,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub(crate) struct KeycloakUser {
    pub id: Option<String>,
    pub username: Option<String>,
    pub email: Option<String>,
    pub enabled: Option<bool>,
    #[serde(rename = "serviceAccountClientId")]
    pub service_account_client_id: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub(crate) struct KeycloakRole {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Serialize)]
struct CreateRealmRoleBody {
    name: String,
    description: Option<String>,
    attributes: serde_json::Value,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CreateUserRequest {
    pub username: String,
    pub email: String,
    pub enabled: bool,
    pub password: Option<String>,
    #[serde(default)]
    pub temporary_password: bool,
    #[serde(default)]
    pub roles: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct UpdateUserRequest {
    pub email: Option<String>,
    pub enabled: Option<bool>,
}

#[derive(Debug)]
pub(crate) enum KeycloakAdminError {
    Unreachable,
    NotFound,
    Forbidden,
    BadRequest(String),
    Other(String),
}

impl KeycloakAdminError {
    pub(crate) fn to_http_response(&self) -> actix_web::HttpResponse {
        match self {
            Self::Unreachable => actix_web::HttpResponse::ServiceUnavailable().json(
                serde_json::json!({
                    "error": "user_management_unavailable",
                    "detail": "Keycloak Admin REST is unreachable"
                }),
            ),
            Self::NotFound => actix_web::HttpResponse::NotFound().json(serde_json::json!({
                "error": "not_found"
            })),
            Self::Forbidden => actix_web::HttpResponse::ServiceUnavailable().json(
                serde_json::json!({
                    "error": "user_management_unavailable",
                    "detail": "Keycloak Admin client lacks permission"
                }),
            ),
            Self::BadRequest(message) => actix_web::HttpResponse::BadRequest().json(
                serde_json::json!({
                    "error": message
                }),
            ),
            Self::Other(message) => actix_web::HttpResponse::ServiceUnavailable().json(
                serde_json::json!({
                    "error": message
                }),
            ),
        }
    }
}

impl KeycloakAdminClient {
    pub(crate) fn new(
        base_url: &str,
        realm: &str,
        client_id: &str,
        client_secret: &str,
        timeout_seconds: u64,
    ) -> Result<Self, KeycloakAdminError> {
        let http = Client::builder()
            .timeout(Duration::from_secs(timeout_seconds))
            .connect_timeout(Duration::from_secs(5))
            .build()
            .map_err(|_error| KeycloakAdminError::Unreachable)?;
        Ok(Self {
            http,
            base_url: base_url.trim_end_matches('/').to_owned(),
            realm: realm.to_owned(),
            client_id: client_id.to_owned(),
            client_secret: client_secret.to_owned(),
            cached_token: RwLock::new(None),
        })
    }

    async fn get_token(&self) -> Result<String, KeycloakAdminError> {
        {
            let read = self.cached_token.read().await;
            if let Some(token) = read.as_ref()
                && token.expires_at > Instant::now()
            {
                return Ok(token.access_token.clone());
            }
        }

        let mut write = self.cached_token.write().await;
        if let Some(token) = write.as_ref()
            && token.expires_at > Instant::now()
        {
            return Ok(token.access_token.clone());
        }

        let token_url = format!(
            "{}/realms/{}/protocol/openid-connect/token",
            self.base_url, self.realm
        );
        let response = self
            .http
            .post(token_url)
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", self.client_id.as_str()),
                ("client_secret", self.client_secret.as_str()),
            ])
            .send()
            .await
            .map_err(|_error| {
                tracing::error!(
                    event = "keycloak_admin_unavailable",
                    reason = "token_request_failed",
                );
                KeycloakAdminError::Unreachable
            })?;

        match response.status() {
            StatusCode::UNAUTHORIZED => return Err(KeycloakAdminError::Unreachable),
            status if !status.is_success() => {
                return Err(KeycloakAdminError::Other(format!(
                    "token endpoint returned {status}"
                )));
            }
            _ => {}
        }

        let token_response: TokenResponse = response
            .json()
            .await
            .map_err(|error| KeycloakAdminError::Other(error.to_string()))?;
        let expires_at =
            Instant::now() + Duration::from_secs(token_response.expires_in.saturating_sub(30).max(1));

        *write = Some(CachedAdminToken {
            access_token: token_response.access_token.clone(),
            expires_at,
        });
        Ok(token_response.access_token)
    }

    async fn invalidate_token(&self) {
        *self.cached_token.write().await = None;
    }

    fn handle_status(status: StatusCode) -> Option<KeycloakAdminError> {
        match status.as_u16() {
            200..=299 => None,
            401 => Some(KeycloakAdminError::Unreachable),
            403 => Some(KeycloakAdminError::Forbidden),
            404 => Some(KeycloakAdminError::NotFound),
            400..=499 => Some(KeycloakAdminError::BadRequest("bad_request".to_owned())),
            _ => Some(KeycloakAdminError::Other(format!("keycloak returned {status}"))),
        }
    }

    async fn retry_unauthorized<T, Fut, F>(&self, operation: F) -> Result<T, KeycloakAdminError>
    where
        F: Fn(String) -> Fut,
        Fut: std::future::Future<Output = Result<T, KeycloakAdminError>>,
    {
        let token = self.get_token().await?;
        match operation(token).await {
            Err(KeycloakAdminError::Unreachable) => {
                self.invalidate_token().await;
                let token = self.get_token().await?;
                operation(token).await
            }
            other => other,
        }
    }

    pub(crate) async fn list_users(
        &self,
        search: Option<&str>,
        first: usize,
        max: usize,
    ) -> Result<Vec<KeycloakUser>, KeycloakAdminError> {
        self.retry_unauthorized(|token| async move {
            let url = format!("{}/admin/realms/{}/users", self.base_url, self.realm);
            let mut request = self.http.get(url).bearer_auth(token.as_str()).query(&[
                ("first", first.to_string()),
                ("max", max.to_string()),
                ("briefRepresentation", "false".to_owned()),
            ]);
            if let Some(search) = search {
                request = request.query(&[("search", search)]);
            }
            let response = request.send().await.map_err(|_error| {
                tracing::error!(
                    event = "keycloak_admin_unavailable",
                    reason = "list_users_failed",
                );
                KeycloakAdminError::Unreachable
            })?;
            if let Some(error) = Self::handle_status(response.status()) {
                return Err(error);
            }
            let regular_users: Vec<KeycloakUser> = response
                .json()
                .await
                .map_err(|error| KeycloakAdminError::Other(error.to_string()))?;

            let mut service_accounts = Vec::new();
            for client_uuid in self.list_client_uuids(token.as_str()).await {
                if let Some(user) = self
                    .get_client_service_account_user(token.as_str(), &client_uuid)
                    .await
                {
                    service_accounts.push(user);
                }
            }

            let mut seen_ids = std::collections::HashSet::new();
            let mut merged = Vec::new();

            for user in regular_users {
                if let Some(ref id) = user.id {
                    if seen_ids.insert(id.clone()) {
                        merged.push(user);
                    }
                } else {
                    merged.push(user);
                }
            }

            for user in service_accounts {
                if let Some(ref id) = user.id {
                    if seen_ids.insert(id.clone()) {
                        merged.push(user);
                    }
                }
            }

            Ok(merged)
        })
        .await
    }

    async fn get_client_service_account_user(
        &self,
        token: &str,
        client_uuid: &str,
    ) -> Option<KeycloakUser> {
        let url = format!(
            "{}/admin/realms/{}/clients/{}/service-account-user",
            self.base_url, self.realm, client_uuid
        );
        let response = match self.http.get(url).bearer_auth(token).send().await {
            Ok(response) => response,
            Err(error) => {
                tracing::warn!(
                    event = "keycloak_service_account_listing_failed",
                    client_uuid = %client_uuid,
                    reason = %error,
                );
                return None;
            }
        };
        if let Some(error) = Self::handle_status(response.status()) {
            tracing::warn!(
                event = "keycloak_service_account_listing_failed",
                client_uuid = %client_uuid,
                reason = ?error,
            );
            return None;
        }
        match response.json().await {
            Ok(user) => Some(user),
            Err(error) => {
                tracing::warn!(
                    event = "keycloak_service_account_listing_failed",
                    client_uuid = %client_uuid,
                    reason = %error,
                );
                None
            }
        }
    }

    async fn list_client_uuids(&self, token: &str) -> Vec<String> {
        #[derive(Deserialize)]
        struct KeycloakClientRef {
            id: String,
            #[serde(rename = "clientId")]
            _client_id: String,
        }

        let url = format!("{}/admin/realms/{}/clients", self.base_url, self.realm);
        let response = match self
            .http
            .get(url)
            .bearer_auth(token)
            .query(&[
                ("first", "0".to_owned()),
                ("max", "100".to_owned()),
                ("search", String::new()),
            ])
            .send()
            .await
        {
            Ok(response) => response,
            Err(error) => {
                tracing::warn!(
                    event = "keycloak_client_listing_failed",
                    reason = %error,
                );
                return Vec::new();
            }
        };
        if let Some(error) = Self::handle_status(response.status()) {
            tracing::warn!(
                event = "keycloak_client_listing_failed",
                reason = ?error,
            );
            return Vec::new();
        }
        match response.json::<Vec<KeycloakClientRef>>().await {
            Ok(clients) => clients.into_iter().map(|client| client.id).collect(),
            Err(error) => {
                tracing::warn!(
                    event = "keycloak_client_listing_failed",
                    reason = %error,
                );
                Vec::new()
            }
        }
    }

    pub(crate) async fn get_user(
        &self,
        user_id: &str,
    ) -> Result<KeycloakUser, KeycloakAdminError> {
        self.retry_unauthorized(|token| async move {
            let url = format!(
                "{}/admin/realms/{}/users/{}",
                self.base_url, self.realm, user_id
            );
            let response = self
                .http
                .get(url)
                .bearer_auth(token)
                .send()
                .await
                .map_err(|_error| {
                    tracing::error!(
                        event = "keycloak_admin_unavailable",
                        reason = "get_user_failed",
                    );
                    KeycloakAdminError::Unreachable
                })?;
            if let Some(error) = Self::handle_status(response.status()) {
                return Err(error);
            }
            response
                .json()
                .await
                .map_err(|error| KeycloakAdminError::Other(error.to_string()))
        })
        .await
    }

    pub(crate) async fn create_user(
        &self,
        request: &CreateUserRequest,
    ) -> Result<(), KeycloakAdminError> {
        self.retry_unauthorized(|token| async move {
            let url = format!("{}/admin/realms/{}/users", self.base_url, self.realm);
            let mut body = serde_json::json!({
                "username": request.username,
                "email": request.email,
                "enabled": request.enabled,
                "emailVerified": true,
            });
            if let Some(password) = request.password.as_ref().filter(|password| !password.is_empty()) {
                if let Some(object) = body.as_object_mut() {
                    object.insert(
                        "credentials".to_owned(),
                        serde_json::json!([{
                            "type": "password",
                            "value": password,
                            "temporary": request.temporary_password,
                        }]),
                    );
                }
            }
            let response = self
                .http
                .post(url)
                .bearer_auth(token)
                .json(&body)
                .send()
                .await
                .map_err(|_error| {
                    tracing::error!(
                        event = "keycloak_admin_unavailable",
                        reason = "create_user_failed",
                    );
                    KeycloakAdminError::Unreachable
                })?;
            if let Some(error) = Self::handle_status(response.status()) {
                return Err(error);
            }
            Ok(())
        })
        .await
    }

    pub(crate) async fn update_user(
        &self,
        user_id: &str,
        request: &UpdateUserRequest,
    ) -> Result<(), KeycloakAdminError> {
        self.retry_unauthorized(|token| async move {
            let url = format!(
                "{}/admin/realms/{}/users/{}",
                self.base_url, self.realm, user_id
            );
            let response = self
                .http
                .put(url)
                .bearer_auth(token)
                .json(request)
                .send()
                .await
                .map_err(|_error| {
                    tracing::error!(
                        event = "keycloak_admin_unavailable",
                        reason = "update_user_failed",
                    );
                    KeycloakAdminError::Unreachable
                })?;
            if let Some(error) = Self::handle_status(response.status()) {
                return Err(error);
            }
            Ok(())
        })
        .await
    }

    pub(crate) async fn get_role_by_name(
        &self,
        role_name: &str,
    ) -> Result<KeycloakRole, KeycloakAdminError> {
        self.retry_unauthorized(|token| async move {
            let url = format!(
                "{}/admin/realms/{}/roles/{}",
                self.base_url, self.realm, role_name
            );
            let response = self
                .http
                .get(url)
                .bearer_auth(token)
                .send()
                .await
                .map_err(|_error| {
                    tracing::error!(
                        event = "keycloak_admin_unavailable",
                        reason = "get_role_failed",
                    );
                    KeycloakAdminError::Unreachable
                })?;
            if let Some(error) = Self::handle_status(response.status()) {
                return Err(error);
            }
            response
                .json()
                .await
                .map_err(|error| KeycloakAdminError::Other(error.to_string()))
        })
        .await
    }

    pub(crate) async fn list_realm_roles(&self) -> Result<Vec<KeycloakRole>, KeycloakAdminError> {
        self.retry_unauthorized(|token| async move {
            let url = format!("{}/admin/realms/{}/roles", self.base_url, self.realm);
            let response = self
                .http
                .get(url)
                .bearer_auth(token)
                .send()
                .await
                .map_err(|_error| {
                    tracing::error!(
                        event = "keycloak_admin_unavailable",
                        reason = "list_roles_failed",
                    );
                    KeycloakAdminError::Unreachable
                })?;
            if let Some(error) = Self::handle_status(response.status()) {
                return Err(error);
            }
            response
                .json()
                .await
                .map_err(|error| KeycloakAdminError::Other(error.to_string()))
        })
        .await
    }

    pub(crate) async fn create_realm_role(
        &self,
        policy: &CustomRolePolicy,
    ) -> Result<(), KeycloakAdminError> {
        self.retry_unauthorized(|token| async move {
            let url = format!("{}/admin/realms/{}/roles", self.base_url, self.realm);
            let body = CreateRealmRoleBody {
                name: policy.name.clone(),
                description: policy.description.clone(),
                attributes: serde_json::json!({
                    "kms_operations": [policy.operations.join(",")]
                }),
            };
            let response = self
                .http
                .post(url)
                .bearer_auth(token)
                .json(&body)
                .send()
                .await
                .map_err(|_error| {
                    tracing::error!(
                        event = "keycloak_admin_unavailable",
                        reason = "create_role_failed",
                    );
                    KeycloakAdminError::Unreachable
                })?;
            if let Some(error) = Self::handle_status(response.status()) {
                return Err(error);
            }
            Ok(())
        })
        .await
    }

    pub(crate) async fn delete_realm_role(
        &self,
        role_name: &str,
    ) -> Result<(), KeycloakAdminError> {
        self.retry_unauthorized(|token| async move {
            let url = format!(
                "{}/admin/realms/{}/roles/{}",
                self.base_url, self.realm, role_name
            );
            let response = self
                .http
                .delete(url)
                .bearer_auth(token)
                .send()
                .await
                .map_err(|_error| {
                    tracing::error!(
                        event = "keycloak_admin_unavailable",
                        reason = "delete_role_failed",
                    );
                    KeycloakAdminError::Unreachable
                })?;
            if let Some(error) = Self::handle_status(response.status()) {
                return Err(error);
            }
            Ok(())
        })
        .await
    }

    pub(crate) async fn assign_roles(
        &self,
        user_id: &str,
        roles: Vec<KeycloakRole>,
    ) -> Result<(), KeycloakAdminError> {
        self.retry_unauthorized(|token| {
            let roles = roles.clone();
            async move {
            let url = format!(
                "{}/admin/realms/{}/users/{}/role-mappings/realm",
                self.base_url, self.realm, user_id
            );
            let response = self
                .http
                .post(url)
                .bearer_auth(token)
                .json(&roles)
                .send()
                .await
                .map_err(|_error| {
                    tracing::error!(
                        event = "keycloak_admin_unavailable",
                        reason = "assign_roles_failed",
                    );
                    KeycloakAdminError::Unreachable
                })?;
            if let Some(error) = Self::handle_status(response.status()) {
                return Err(error);
            }
            Ok(())
            }
        })
        .await
    }

    pub(crate) async fn remove_roles(
        &self,
        user_id: &str,
        roles: Vec<KeycloakRole>,
    ) -> Result<(), KeycloakAdminError> {
        self.retry_unauthorized(|token| {
            let roles = roles.clone();
            async move {
            let url = format!(
                "{}/admin/realms/{}/users/{}/role-mappings/realm",
                self.base_url, self.realm, user_id
            );
            let response = self
                .http
                .delete(url)
                .bearer_auth(token)
                .json(&roles)
                .send()
                .await
                .map_err(|_error| {
                    tracing::error!(
                        event = "keycloak_admin_unavailable",
                        reason = "remove_roles_failed",
                    );
                    KeycloakAdminError::Unreachable
                })?;
            if let Some(error) = Self::handle_status(response.status()) {
                return Err(error);
            }
            Ok(())
            }
        })
        .await
    }

    #[allow(dead_code)]
    pub(crate) async fn get_user_roles(
        &self,
        user_id: &str,
    ) -> Result<Vec<KeycloakRole>, KeycloakAdminError> {
        self.retry_unauthorized(|token| async move {
            let url = format!(
                "{}/admin/realms/{}/users/{}/role-mappings/realm",
                self.base_url, self.realm, user_id
            );
            let response = self
                .http
                .get(url)
                .bearer_auth(token)
                .send()
                .await
                .map_err(|_error| {
                    tracing::error!(
                        event = "keycloak_admin_unavailable",
                        reason = "get_user_roles_failed",
                    );
                    KeycloakAdminError::Unreachable
                })?;
            if let Some(error) = Self::handle_status(response.status()) {
                return Err(error);
            }
            response
                .json()
                .await
                .map_err(|error| KeycloakAdminError::Other(error.to_string()))
        })
        .await
    }

    pub(crate) fn is_service_account(user: &KeycloakUser) -> bool {
        user.service_account_client_id.is_some()
            || user
                .username
                .as_deref()
                .unwrap_or_default()
                .starts_with("service-account-")
    }
}

#[cfg(test)]
mod tests {
    use super::{KeycloakAdminClient, KeycloakUser};

    #[test]
    fn detects_service_account_by_service_account_client_id() {
        let user = KeycloakUser {
            id: Some("target-id".to_owned()),
            username: Some("scube-app".to_owned()),
            email: None,
            enabled: Some(true),
            service_account_client_id: Some("scube-app".to_owned()),
        };

        assert!(KeycloakAdminClient::is_service_account(&user));
    }

    #[test]
    fn detects_service_account_by_username_prefix() {
        let user = KeycloakUser {
            id: Some("target-id".to_owned()),
            username: Some("service-account-scube-app".to_owned()),
            email: None,
            enabled: Some(true),
            service_account_client_id: None,
        };

        assert!(KeycloakAdminClient::is_service_account(&user));
    }

    #[test]
    fn human_user_is_not_service_account() {
        let user = KeycloakUser {
            id: Some("target-id".to_owned()),
            username: Some("admin@kms.local".to_owned()),
            email: Some("admin@kms.local".to_owned()),
            enabled: Some(true),
            service_account_client_id: None,
        };

        assert!(!KeycloakAdminClient::is_service_account(&user));
    }
}

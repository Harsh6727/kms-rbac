# Cosmian KMS Keycloak RBAC Architecture And Change History

This document explains the Keycloak RBAC integration added to the local Cosmian
KMS source tree. It covers the architecture, request flows, permission model,
UI behavior, Docker packaging, and the major changes made from Phase 1 through
the current Docker image work.

The goal of the work was to make KMS enforce Keycloak roles and custom KMS
roles without weakening the existing per-key ownership and grant model.

## Executive Summary

The implementation adds a layered authorization model:

1. Authentication proves the caller identity using a JWT or UI OIDC session.
2. Keycloak roles decide which KMIP operation types the caller may attempt.
3. KMS ownership or KMS grants decide which specific key objects the caller may
   use.
4. Key state decides whether the object can be used for the requested operation.

In short:

```text
Keycloak role = what operations can this identity do?
KMS grant     = which key objects can this identity use?
Key state     = whether the key is usable right now?
```

This is why a service account may have `kms-user` or a custom role with
`Encrypt`, but it still cannot encrypt with another user's key until the key
owner or a system admin grants that service account access to that key.

## High Level Architecture

```mermaid
flowchart LR
    Browser[Browser UI] --> KMSUI[KMS UI served by KMS]
    BackendApp[Backend app or curl] --> KMIP[/KMS KMIP API /kmip/2_1/]
    KMSUI --> RBACAPI[/KMS RBAC API /rbac/*/]
    KMSUI --> KMIP

    KMIP --> Auth[Auth middleware]
    RBACAPI --> Auth
    Auth --> JWT[JWT validation and Keycloak role parsing]
    JWT --> Permission[RBAC operation check]
    Permission --> ObjectAccess[Ownership or grant check]
    ObjectAccess --> KeyState[State and operation rules]
    KeyState --> DB[(KMS database)]

    KMSUI --> OIDC[OIDC login flow]
    OIDC --> Keycloak[Keycloak realm]
    JWT --> KeycloakJWKS[Keycloak JWKS and discovery]
    RBACAPI --> KCAdmin[Keycloak Admin REST client]
    KCAdmin --> Keycloak

    CustomRoles[custom_roles.json] --> Permission
    Docker[Docker image] --> KMSUI
    Docker --> KMIP
```

## Main Components

### Keycloak

Keycloak stores:

- Human users such as `admin@kms.local`, `test@kms.local`, and
  `auditor@kms.local`.
- Client service accounts such as `service-account-cosmian-kms`.
- Realm roles such as `kms-system-admin`, `kms-admin`, `kms-user`,
  `kms-viewer`, `kms-service`, and `kms-custom-*`.

KMS reads roles from:

```text
realm_access.roles
```

### KMS Backend

KMS enforces:

- JWT validity.
- RBAC role allowlist.
- Custom role operation policies.
- Ownership and KMS grants.
- System-admin all-key bypass.
- `kms-service` grant-only access.

### KMS UI

The UI now has RBAC-aware pages:

- Dashboard
- Key Management
- User Management
- Role Assignment
- Custom Roles
- Key Grants
- Unauthorized
- Service Account

The sidebar filters pages based on the active user's capabilities.

### KMS Database

The KMS database stores:

- Managed cryptographic objects.
- Object owners.
- Object states.
- KMS grants.

It does not store Keycloak role assignments. Role assignments live in
Keycloak.

### Custom Role Policy File

Custom KMS operation policies are stored in a JSON file:

```text
custom_roles.json
```

The source code currently reads the path from:

```text
KMS_CUSTOM_ROLES_FILE
```

If this environment variable is not set, it defaults to:

```text
custom_roles.json
```

## Current Source Truths Checked In This Pass

These are the details that are easy to get wrong when reading older notes,
Compose examples, or intermediate phase work.

| Topic | Current correct behavior | Source evidence |
|---|---|---|
| Custom role file env var | Use `KMS_CUSTOM_ROLES_FILE` | `kms/crate/server/src/rbac/custom_roles.rs` |
| Wrong custom role env var | `KMS_CUSTOM_ROLES_PATH` is ignored by current code | No source reader exists for that name |
| Service account listing | Uses `/clients/{uuid}/service-account-user`, not `/users?search=service-account-` | `kms/crate/server/src/keycloak/admin_client.rs` |
| `/rbac/keys` max page size | `max` is clamped to `1000` | `kms/crate/server/src/routes/rbac.rs` |
| System admin key listing | `scope=all` and `scope=accessible` both return all keys | `rbac_keys()` in `routes/rbac.rs` |
| Custom role deletion | Deletes realm role in Keycloak and removes local policy only for `kms-custom-*` roles | `rbac_role_delete()` in `routes/rbac.rs` |
| UI guards | UI redirects for usability, backend still enforces real authorization | `kms/ui/src/hooks/useRbacGuard.ts` plus backend permission checks |
| Docker OpenSSL provider | Runtime image must include OpenSSL provider modules and set `OPENSSL_MODULES` | `kms/Dockerfile.local` |

Security note:

Do not commit real Keycloak client secrets into documentation, Dockerfiles, or
the image. Use placeholders in docs and provide real values through Docker
Compose, Docker secrets, Kubernetes secrets, or the runtime environment.

## Role Model

### Built In Roles

| Role | Intended user | Operation scope | Key visibility |
|---|---|---|---|
| kms-system-admin | System owner | All 18 KMIP operations | All users' keys |
| kms-admin | Department admin | Create, Get, Encrypt, Decrypt, Sign, Destroy, Import, Export | Own keys and explicit grants |
| kms-user | Developer | Create, Get, Encrypt, Decrypt, Sign, Locate, DeriveKey | Own keys and explicit grants |
| kms-viewer | Auditor | Get, Locate, GetAttributes | Own keys and explicit grants |
| kms-service | Application/API | Encrypt, Decrypt, Sign, GetAttributes | Explicit grants only |

### Custom Roles

Custom roles use the prefix:

```text
kms-custom-
```

Example:

```text
kms-custom-test
```

A custom role stores a list of allowed KMIP operation names such as:

```text
Create
Sign
SignatureVerify
Encrypt
Decrypt
```

Custom roles do not automatically grant access to every key. They only allow
operation types. The caller still needs ownership or a KMS grant for the
specific key, unless the caller is `kms-system-admin`.

## Authorization Algorithm

The effective authorization algorithm is:

```mermaid
flowchart TD
    A[Request arrives] --> B{Authenticated?}
    B -- No --> Z1[401]
    B -- Yes --> C{RBAC enabled?}
    C -- No --> D[Legacy behavior]
    C -- Yes --> E{Has recognized built-in or custom KMS role?}
    E -- No --> Z2[401]
    E -- Yes --> F{Role or custom policy allows operation?}
    F -- No --> Z3[403 permission denied]
    F -- Yes --> G{Is kms-system-admin?}
    G -- Yes --> H[Bypass owner/grant checks]
    G -- No --> I{Is kms-service only?}
    I -- Yes --> J{Explicit KMS grant exists?}
    J -- No --> Z4[403 permission denied]
    J -- Yes --> K{Key state allows operation?}
    I -- No --> L{Owner or explicit KMS grant?}
    L -- No --> Z5[403 or not found]
    L -- Yes --> K
    H --> K
    K -- No --> Z6[Operation failed]
    K -- Yes --> OK[Execute operation]
```

## Source Verified Reading Guide

This section is a compact "read the code like a map" guide. It is based on the
current source tree and is meant to help a new developer connect the
architecture to the exact implementation.

### 1. Authentication Result Stored On The Request

File:

```text
kms/crate/server/src/middlewares/mod.rs
```

The JWT middleware eventually places an `AuthenticatedUser` into the Actix
request extensions. Later routes and core operations read this object instead
of reparsing the token.

Representative structure:

```rust
pub(crate) struct AuthenticatedUser {
    // Stable identity used by ownership and grant checks.
    // For human users this is usually the email or username.
    // For client credentials this can be service-account-{client_id}.
    pub username: String,

    // Built-in KMS roles extracted from realm_access.roles.
    pub roles: BTreeSet<KmsRole>,

    // Custom role names extracted from realm_access.roles.
    // Only roles with prefix kms-custom- are stored here.
    pub custom_roles: BTreeSet<String>,

    // Original Keycloak roles kept for diagnostics and /rbac/me.
    pub raw_roles: Vec<String>,

    // Whether the current request is using Keycloak RBAC enforcement.
    pub rbac_enabled: bool,
}
```

Why this matters:

- Backend routes do not trust UI state.
- Every KMIP call carries its authorization state through this structure.
- `username` is the bridge between Keycloak identity and KMS ownership/grants.

### 2. Role Extraction From `realm_access.roles`

File:

```text
kms/crate/server/src/rbac/keycloak_roles.rs
```

The important rule is that RBAC-enabled requests must contain either a built-in
KMS role or at least one custom KMS role.

Source-shaped implementation:

```rust
pub(crate) fn extract_kms_roles(
    raw_roles: &Option<Vec<String>>,
    rbac_enabled: bool,
    subject: &str,
) -> Result<BTreeSet<KmsRole>, RbacError> {
    // Compatibility mode: when RBAC is disabled, do not require Keycloak roles.
    if !rbac_enabled {
        return Ok(BTreeSet::new());
    }

    // Missing or empty realm_access.roles is rejected.
    let roles_vec = match raw_roles {
        Some(roles) if !roles.is_empty() => roles,
        _ => {
            log_auth_denied(subject, "missing_or_empty_roles");
            return Err(RbacError::AuthDenied {
                reason: "missing_or_empty_roles".to_owned(),
            });
        }
    };

    // Built-in roles become enum values.
    let recognized = roles_vec
        .iter()
        .filter_map(|role| KmsRole::from_str(role))
        .collect::<BTreeSet<_>>();

    // Custom roles are recognized by name prefix.
    let custom_roles = custom_role_names(roles_vec);

    // A token with only Keycloak defaults such as offline_access is not enough.
    if recognized.is_empty() && custom_roles.is_empty() {
        log_auth_denied(subject, "no_recognized_kms_role");
        return Err(RbacError::AuthDenied {
            reason: "no_recognized_kms_role".to_owned(),
        });
    }

    // Service tokens must be unambiguous.
    // kms-service cannot be mixed with human/admin roles or custom roles.
    if recognized.contains(&KmsRole::Service)
        && (recognized.len() > 1 || !custom_roles.is_empty())
    {
        return Err(RbacError::AmbiguousRoleCombination);
    }

    Ok(recognized)
}
```

Why:

- `default-roles-kms-realm`, `offline_access`, and `uma_authorization` are
  normal Keycloak roles, but they are not KMS authorization roles.
- A token containing `kms-service` together with any other KMS role is rejected
  because it is unclear whether the token should behave like a human/admin
  token or a grant-only service token.

### 3. Operation Allowlist Is Checked Before Object Access

File:

```text
kms/crate/server/src/rbac/allowlist.rs
```

Built-in roles map to allowed KMIP operations. Custom roles add additional
operation allowlists from `custom_roles.json`.

Important mental model:

```text
allowed by role/custom role?
    no  -> deny immediately
    yes -> continue to owner/grant check
```

Representative logic:

```rust
pub(crate) fn user_allows_operation(
    auth_user: &AuthenticatedUser,
    operation: &KmipOperation,
) -> bool {
    role_allows_operation(&auth_user.roles, operation)
        || custom_roles_allow_operation(&auth_user.custom_roles, operation)
}
```

`kms-system-admin` does not need a separate condition inside
`user_allows_operation()` because `allowed_operations_for_role(SystemAdmin)`
already contains all 18 supported operations.

This ordering is important. A grant on a key does not let a caller perform an
operation that its role does not allow. For example:

```text
Grant says:       aes6 allows Decrypt for service-account-cosmian-kms
Token role says:  custom role only allows Sign
Result:           Decrypt denied
```

### 4. Key Permission Check Uses Role First, Then Key Ownership Or Grant

Files:

```text
kms/crate/server/src/core/retrieve_object_utils.rs
kms/crate/server/src/core/operations/state_utils.rs
```

The core enforcement pattern is:

```rust
if !user_allows_operation(auth_user, operation) {
    return false;
}

if is_system_admin(&auth_user.roles) {
    return true;
}

if auth_user.roles.contains(&KmsRole::Service) && auth_user.roles.len() == 1 {
    // The built-in kms-service role is grant-only.
    return has_explicit_grant(auth_user.username, object_id, operation);
}

// Human/admin roles can use their own keys or explicitly granted keys.
is_owner(auth_user.username, object_id)
    || has_explicit_grant(auth_user.username, object_id, operation)
```

Why:

- `kms-system-admin` has full object authority after the operation is allowed.
- `kms-service` never gets owner-style access just because it owns or created a
  key. It must have an explicit grant on the target key.
- Human roles such as `kms-user`, `kms-admin`, and custom human roles can use
  their own keys, plus keys granted to them.

### 5. `/rbac/keys` Scope Rules

Files:

```text
kms/crate/server/src/routes/rbac.rs
kms/crate/server/src/start_kms_server.rs
```

Route registration:

```rust
web::scope("/rbac")
    .route("/keys", web::get().to(rbac::rbac_keys))
```

The route supports paging and scope selection. `max` is clamped:

```rust
let max = query.max.unwrap_or(100).min(1000);
```

Current behavior:

```text
kms-system-admin + scope=all        -> list_all_keys()
kms-system-admin + scope=accessible -> list_all_keys()
kms-service                         -> list_granted_keys()
human scope=owned                   -> list_owned_keys()
human scope=accessible/default      -> owned keys + granted keys
```

Why:

- System admin intentionally sees every key.
- Callers with the built-in `kms-service` role see only granted keys.
- Human users get a useful UI view: their own keys and keys explicitly granted
  to them.

### 6. Service Accounts Are Listed Through Client Endpoints

File:

```text
kms/crate/server/src/keycloak/admin_client.rs
```

Keycloak does not reliably return service accounts from:

```text
GET /admin/realms/{realm}/users?search=service-account-
```

The current implementation lists clients, then asks Keycloak for each client's
service-account user:

```rust
async fn list_client_uuids(&self, token: &str) -> Vec<String> {
    GET /admin/realms/{realm}/clients
}

async fn get_client_service_account_user(
    &self,
    token: &str,
    client_uuid: &str,
) -> Option<KeycloakUser> {
    GET /admin/realms/{realm}/clients/{client_uuid}/service-account-user
}
```

`list_users()` then merges:

```text
regular users from /users
+ service-account users from /clients/{uuid}/service-account-user
- duplicates by Keycloak user id
```

Errors while fetching service accounts are intentionally non-fatal. User
management should still work for normal users even if one service-account lookup
fails.

### 7. Custom Roles File Path

File:

```text
kms/crate/server/src/rbac/custom_roles.rs
```

The current source reads:

```rust
fn custom_roles_path() -> PathBuf {
    std::env::var_os("KMS_CUSTOM_ROLES_FILE")
        .map_or_else(|| PathBuf::from("custom_roles.json"), PathBuf::from)
}
```

Correct environment variable:

```text
KMS_CUSTOM_ROLES_FILE
```

Do not use `KMS_CUSTOM_ROLES_PATH` unless the source is changed to support that
name. In Docker Compose, the correct form is:

```yaml
environment:
  KMS_CUSTOM_ROLES_FILE: /data/custom_roles.json
```

### 8. RBAC Routes Registered In The Server

File:

```text
kms/crate/server/src/start_kms_server.rs
```

The current RBAC route map is:

```text
GET    /rbac/me
GET    /rbac/keys
GET    /rbac/users
POST   /rbac/users
PATCH  /rbac/users/{id}
GET    /rbac/roles
DELETE /rbac/roles/{role}
GET    /rbac/custom-roles
POST   /rbac/custom-roles
GET    /rbac/custom-roles/operations
POST   /rbac/users/{id}/roles
GET    /rbac/users/{id}/roles
DELETE /rbac/users/{id}/roles/{role}
GET    /rbac/keys/{id}/grants
POST   /rbac/keys/{id}/grants
DELETE /rbac/keys/{id}/grants/{user_id}
```

Why this matters:

- UI pages are thin clients over these routes.
- Direct API calls are still protected by backend checks.
- Deleting a custom role removes it from Keycloak and from the KMS custom role
  policy file when applicable.

### 9. UI Guard Does Not Replace Backend Security

File:

```text
kms/ui/src/hooks/useRbacGuard.ts
```

The UI refreshes `/rbac/me` on protected page mount and redirects when the user
no longer has the required capability.

Conceptual behavior:

```ts
if (!idToken) {
  navigate("/login");
}

const latestRbac = await refreshRbac();

if (!latestRbac) {
  navigate("/login");
}

if (requiredCapability && !latestRbac.capabilities[requiredCapability]) {
  navigate("/dashboard");
}
```

Why:

- The UI stays friendly when roles change.
- Hidden buttons are only usability controls.
- The backend remains the source of truth for security.

### 10. Docker Runtime Requirements

Files:

```text
kms/Dockerfile.local
keycloak/docker-compose.yml
```

The optimized image copies the compiled KMS binary, the UI build, and the
OpenSSL runtime modules needed by the binary.

The key runtime setting is:

```dockerfile
ENV OPENSSL_MODULES=/opt/cosmian/openssl/lib/ossl-modules
```

Why:

Without `legacy.so` in the runtime image and without `OPENSSL_MODULES` pointing
to it, KMS starts and then fails while loading the OpenSSL legacy provider.

## Why Get No Longer Implies Other Operations

Older behavior treated `Get` as a broad fallback. That meant a user with `Get`
could sometimes perform stronger operations such as `Decrypt`, `Sign`, or
`Export`. This was unsafe.

The implementation now treats each operation independently:

```text
Get does not imply GetAttributes.
Get does not imply Encrypt.
Get does not imply Decrypt.
Get does not imply Sign.
Get does not imply Export.
```

For example, if a viewer needs to retrieve attributes, grant or allow:

```text
GetAttributes
```

not only:

```text
Get
```

## End To End Login Flow

```mermaid
sequenceDiagram
    participant Browser
    participant KMS as KMS UI/Auth Routes
    participant Keycloak
    participant Session as KMS Session Cookie

    Browser->>KMS: GET /ui/login
    Browser->>KMS: GET /ui/login_flow
    KMS->>Keycloak: Fetch OIDC discovery metadata
    KMS->>Session: Store PKCE verifier, nonce, CSRF token
    KMS-->>Browser: Redirect to Keycloak authorization endpoint
    Browser->>Keycloak: User login
    Keycloak-->>Browser: Redirect to /ui/callback with code
    Browser->>KMS: GET /ui/callback?code=...
    KMS->>Keycloak: Exchange code for tokens
    KMS->>Keycloak: Fetch JWKS
    KMS->>KMS: Verify ID token and nonce
    KMS->>Session: Store id_token and user_id
    KMS-->>Browser: Redirect into UI
    Browser->>KMS: GET /ui/token
    KMS-->>Browser: id_token and user_id
    Browser->>KMS: GET /rbac/me with Bearer token
```

Important Docker networking detail:

- The KMS container must reach Keycloak using the Compose service name or
  another container-reachable host.
- The browser must reach Keycloak using a browser-resolvable host.

Examples:

```text
KMS_JWT_AUTH_PROVIDER=http://keycloak:8080/realms/kms-realm
KEYCLOAK_BASE_URL=http://keycloak:8080
UI_OIDC_ISSUER_URL=http://host.docker.internal:8080/realms/kms-realm
```

For a production deployment, prefer HTTPS and a real DNS name.

## KMIP API Operation Flow

```mermaid
sequenceDiagram
    participant App as Backend App or curl
    participant Keycloak
    participant KMS as KMS /kmip/2_1
    participant RBAC as RBAC Permission Logic
    participant DB as KMS DB

    App->>Keycloak: POST token endpoint with client_credentials
    Keycloak-->>App: Access token with realm_access.roles
    App->>KMS: POST /kmip/2_1 with Bearer token
    KMS->>KMS: Validate JWT signature, issuer, audience, exp, nbf
    KMS->>RBAC: Parse built-in and custom roles
    RBAC->>RBAC: Check operation allowlist
    RBAC->>DB: Check owner or grant for object ID
    DB-->>RBAC: Owner/grant result
    RBAC->>DB: Load object and state
    DB-->>RBAC: Object
    RBAC-->>KMS: Authorized or denied
    KMS-->>App: KMIP response
```

Example:

```text
service-account-cosmian-kms has kms-user
service-account-cosmian-kms has grant Encrypt, Decrypt on aes6
Request: Encrypt with aes6
Result: allowed
```

If the same service account has the role but no grant:

```text
Result: denied
```

If the key is destroyed:

```text
Result: denied or operation failed because key state is not usable
```

## Key Grant Flow

```mermaid
sequenceDiagram
    participant Owner as Key Owner or kms-system-admin
    participant UI as KMS UI
    participant KMS as /rbac/keys/{id}/grants
    participant DB as KMS DB

    Owner->>UI: Open Key Management or Key Grants
    UI->>KMS: GET current grants
    KMS->>DB: Verify owner or system-admin
    DB-->>KMS: Ownership confirmed
    KMS-->>UI: Existing grant list
    Owner->>UI: Add target user and operations
    UI->>KMS: POST grant request
    KMS->>DB: Store allowed operations for target user/key
    DB-->>KMS: Success
    KMS-->>UI: Grant created
```

Grants are per key and per user or service-account username.

Example target user:

```text
service-account-cosmian-kms
```

Example operations:

```text
Encrypt
Decrypt
```

## User And Role Management Flow

```mermaid
sequenceDiagram
    participant Admin as kms-system-admin
    participant UI as KMS UI
    participant KMS as /rbac/users and /rbac/users/*/roles
    participant KCAdmin as KeycloakAdminClient
    participant Keycloak

    Admin->>UI: Open User Management
    UI->>KMS: GET /rbac/users
    KMS->>KCAdmin: list_users()
    KCAdmin->>Keycloak: GET /admin/realms/{realm}/users
    KCAdmin->>Keycloak: GET /admin/realms/{realm}/clients
    KCAdmin->>Keycloak: GET /clients/{uuid}/service-account-user
    Keycloak-->>KCAdmin: Human users and service accounts
    KCAdmin-->>KMS: Merged user list
    KMS-->>UI: Users

    Admin->>UI: Assign role
    UI->>KMS: POST /rbac/users/{id}/roles
    KMS->>KCAdmin: Check current roles
    KMS->>KCAdmin: Resolve role objects
    KCAdmin->>Keycloak: POST realm role mapping
    Keycloak-->>KCAdmin: Success
    KMS-->>UI: Success
```

Role management protection:

- Only `kms-system-admin` can manage users and roles.
- Self role assignment is blocked.
- Self role removal is blocked.
- Assigning `kms-system-admin` to service accounts is blocked.
- Duplicate role assignment returns an error instead of saying success.
- Removing a role the user does not have returns an error instead of saying
  success.

## Custom Role Flow

```mermaid
sequenceDiagram
    participant Admin as kms-system-admin
    participant UI as Custom Roles Page
    participant KMS as /rbac/custom-roles
    participant KCAdmin as KeycloakAdminClient
    participant Keycloak
    participant File as custom_roles.json

    Admin->>UI: Select operations and create custom role
    UI->>KMS: POST /rbac/custom-roles
    KMS->>KMS: Normalize name to kms-custom-*
    KMS->>KMS: Validate operation names
    KMS->>KCAdmin: Create realm role in Keycloak
    KCAdmin->>Keycloak: POST realm role
    KMS->>File: Save operation policy
    KMS-->>UI: Created role

    Admin->>UI: Delete role
    UI->>KMS: DELETE /rbac/roles/{role}
    KMS->>KCAdmin: Delete realm role in Keycloak
    KMS->>File: Remove custom role policy if custom
    KMS-->>UI: Deleted role
```

Custom role synchronization:

- If a custom role is deleted from Keycloak, KMS synchronizes the local custom
  role policy list and removes stale policies.
- If a custom role is deleted from KMS, the Keycloak realm role is deleted too.

## Docker Deployment Flow

```mermaid
flowchart TD
    A[Source tree] --> B[Dockerfile.local]
    B --> C[ui-builder stage]
    B --> D[kms-builder stage]
    C --> E[Build WASM and Vite UI]
    D --> F[Build cosmian_kms binary]
    D --> G[Copy OpenSSL provider modules]
    E --> H[Runtime image]
    F --> H
    G --> H
    H --> I[Docker Hub image]
    I --> J[docker-compose deployment]
    J --> K[KMS container]
    J --> L[Keycloak container]
    J --> M[Postgres container]
```

The Docker image contains:

- `cosmian_kms` release binary.
- Built UI files under `/app/ui/dist`.
- OpenSSL provider modules under `/opt/cosmian/openssl`.
- Runtime `OPENSSL_MODULES` pointing to the provider module directory.

The Docker image does not need `.env`. Runtime values are provided by
`docker-compose.yml`, an `env_file`, or your orchestrator.

## Phase By Phase Change History

### Phase 1 - Keycloak Role Extraction

Purpose:

Add a typed KMS role model based on Keycloak JWT roles.

Main changes:

- Added `KmsRole` parsing for:
  - `kms-system-admin`
  - `kms-admin`
  - `kms-user`
  - `kms-viewer`
  - `kms-service`
- Read roles from `realm_access.roles`.
- Preserved raw Keycloak roles for diagnostics and UI display.
- Rejected tokens with:
  - No KMS roles.
  - Empty role lists.
  - Unknown-only roles.
  - Ambiguous `kms-service` mixed with human/admin roles.

Why:

KMS needed a clear, secure translation from Keycloak realm roles into KMS
authorization roles. The `kms-service` conflict rule prevents a service account
from accidentally becoming both a grant-only application identity and a human
admin identity.

Key files:

```text
kms/crate/server/src/rbac/keycloak_roles.rs
kms/crate/server/src/middlewares/mod.rs
```

### Phase 2 - Role Operation Allowlist

Purpose:

Define exactly which KMIP operations each role can perform.

Main changes:

- Added a central allowlist for built-in roles.
- Added helper functions for UI capabilities:
  - `can_see_all_keys`
  - `can_manage_users`
  - `can_assign_roles`
  - `can_manage_own_grants`
  - `is_service_only`
- Added tests proving allowed and denied operations.

Why:

Operation authorization must be explicit. A user who can view or retrieve a key
must not automatically be able to decrypt, sign, destroy, or export.

Key file:

```text
kms/crate/server/src/rbac/allowlist.rs
```

### Phase 3 - Core Permission Enforcement

Purpose:

Move RBAC from reporting into actual KMIP operation enforcement.

Main changes:

- Removed the `Get` fallback from `user_has_permission()`.
- Removed the `Get` fallback from `is_user_authorized_for_operation()`.
- Removed inline `Decrypt or Get` fallback from decrypt operation logic.
- Added RBAC operation checks before ownership or grant checks.
- Added `kms-system-admin` ownership/grant bypass after role validation.
- Added `kms-service` grant-only behavior.
- Added all-object database listing helpers for system-admin key listing.

Why:

This was the highest-risk phase because it changed the core authorization
decision path. The key security correction was:

```text
Role must allow operation first.
Then owner or grant must allow object access.
Get never implies another operation.
```

Key files:

```text
kms/crate/server/src/core/retrieve_object_utils.rs
kms/crate/server/src/core/operations/state_utils.rs
kms/crate/server/src/core/operations/decrypt.rs
kms/crate/interfaces/src/stores/objects_store.rs
kms/crate/server_database/src/core/database_objects.rs
```

### Phase 4a - RBAC Key And Grant API Routes

Purpose:

Expose authenticated RBAC information, key lists, and key grants to the UI.

Routes added:

```text
GET    /rbac/me
GET    /rbac/keys
GET    /rbac/keys/{id}/grants
POST   /rbac/keys/{id}/grants
DELETE /rbac/keys/{id}/grants/{user_id}
```

Behavior:

- `/rbac/me` returns username, roles, raw roles, allowed operations, and
  capabilities.
- `/rbac/keys` supports role-aware listing:
  - system-admin sees all keys.
  - service account sees explicitly granted keys.
  - human roles see owned keys and optionally accessible keys.
- Grants can be listed, created, and deleted by system-admin or eligible admins
  with ownership.

Why:

The UI needs safe, role-aware APIs. The old generic KMS UI could not know which
keys or grant actions should be shown for a given role.

Key file:

```text
kms/crate/server/src/routes/rbac.rs
```

### Phase 4b - Keycloak Admin Client And User/Role APIs

Purpose:

Let `kms-system-admin` manage Keycloak users and role assignments through the
KMS UI without exposing Keycloak admin secrets to the browser.

Main changes:

- Added `KeycloakAdminClient`.
- Added token caching using `RwLock` and double-checked token refresh.
- Added Keycloak Admin REST calls for:
  - List users.
  - Create user.
  - Update user.
  - List realm roles.
  - Resolve role by name.
  - Assign roles.
  - Remove roles.
  - Get user roles.
  - Delete roles.
  - Create realm roles.
- Added system-admin-only user and role management routes.
- Added graceful 503 behavior when Keycloak admin config is missing.

Routes added:

```text
GET    /rbac/users
POST   /rbac/users
PATCH  /rbac/users/{id}
GET    /rbac/roles
POST   /rbac/users/{id}/roles
DELETE /rbac/users/{id}/roles/{role}
GET    /rbac/users/{id}/roles
DELETE /rbac/roles/{role}
```

Why:

The browser must never receive the Keycloak admin client secret. KMS acts as a
server-side proxy and enforces `kms-system-admin` before calling Keycloak Admin
REST.

Key files:

```text
kms/crate/server/src/keycloak/admin_client.rs
kms/crate/server/src/keycloak/mod.rs
kms/crate/server/src/routes/rbac.rs
kms/crate/server/src/config/params/server_params.rs
```

### Phase 5 - RBAC UI

Purpose:

Make the web UI aware of RBAC roles, capabilities, and current permissions.

Main changes:

- Added RBAC TypeScript types.
- Added `/rbac/*` API helpers.
- Extended auth context with:
  - `rbacMe`
  - `rbacLoading`
  - `rbacError`
  - `refreshRbac`
- Added `useRbacGuard`.
- Added RBAC pages:
  - Dashboard
  - Key Management
  - User Management
  - Role Assignment
  - Key Grants
  - Unauthorized
  - Service Account
- Added sidebar filtering:
  - User and role pages only for system-admin capability.
  - Key pages hidden for service-only identities where appropriate.
  - Grant pages based on grant capability.
- Added token expiry and stale role behavior.

Why:

The UI should guide users toward allowed actions, but the backend remains the
source of truth. Hiding UI actions improves usability, while backend checks
continue to protect the API if the UI is bypassed.

Key files:

```text
kms/ui/src/types/rbac.ts
kms/ui/src/contexts/AuthContext.tsx
kms/ui/src/contexts/AuthContextCore.ts
kms/ui/src/hooks/useRbacGuard.ts
kms/ui/src/App.tsx
kms/ui/src/menuItems.tsx
kms/ui/src/pages/Dashboard.tsx
kms/ui/src/pages/CustomRoles.tsx
kms/ui/src/pages/KeyGrants.tsx
kms/ui/src/pages/KeyManagement.tsx
kms/ui/src/pages/RoleAssignment.tsx
kms/ui/src/pages/ServiceAccount.tsx
kms/ui/src/pages/Unauthorized.tsx
kms/ui/src/pages/UserManagement.tsx
kms/ui/src/components/layout/Sidebar.tsx
kms/ui/src/utils/utils.ts
```

### Phase 6 - Documentation And Configuration

Purpose:

Document how to configure and operate the Keycloak RBAC integration.

Main changes:

- Added example RBAC environment configuration.
- Added RBAC setup guide.
- Documented:
  - Built-in roles.
  - Security rules.
  - Session lifetime guidance.
  - Backward compatibility.

Why:

RBAC and Keycloak deployments are sensitive to configuration details. The docs
capture the required env vars and operational model.

Key files:

```text
RBAC_SETUP.md
kms/README.md
```

Current checkout note:

The Phase 6 plan called for a project-root `.env.example`. This checkout does
not currently contain that file at the project root. Use `RBAC_SETUP.md` as the
authoritative environment-variable reference, or recreate `.env.example` before
publishing a setup bundle.

### Phase 7 - Tests

Purpose:

Verify authentication, role parsing, operation enforcement, escalation
prevention, compatibility, and manual UI cases.

Test coverage includes:

- AUTH cases:
  - Valid JWT.
  - Missing roles.
  - Forged or invalid JWT.
  - Expired or future tokens.
  - Ambiguous role combinations.
- ROLE cases:
  - Key listing by role.
  - Service grant-only listing.
  - Max pagination clamp.
- OP cases:
  - Viewer denies Encrypt, Decrypt, Destroy, Sign.
  - Service denies Get.
  - Service Encrypt with grant works.
  - Service Encrypt without grant fails.
  - Admin Destroy on own key works.
- GET-SUPER cases:
  - Get grant does not imply Decrypt.
  - Get grant does not imply Sign.
  - Get grant does not imply Export.
- ESCALATION cases:
  - Non-system-admin role assignment denied.
  - Self-assignment and self-removal protections.
- COMPAT cases:
  - RBAC disabled behavior.
  - Existing grant routes continue working.

Why:

Permission enforcement is high-risk. The test suite protects against future
regressions where `Get` could regain superpower behavior or service accounts
could bypass grants.

Key files:

```text
kms/crate/server/src/core/tests/rbac_permission_tests.rs
kms/crate/server/src/rbac/keycloak_roles.rs
kms/crate/server/src/rbac/allowlist.rs
kms/crate/server/src/routes/rbac.rs
kms/ui/MANUAL_TEST_CASES.md
```

### Phase 8 - Final Verification

Purpose:

Run the final gate across backend and UI.

Verification commands used during the project:

```text
cargo check --workspace
cargo clippy --workspace
cargo test -p cosmian_kms_server
cd kms/ui && npm run build
cd kms/ui && npm run lint
```

Observed server test count in the Phase 8 verification run:

```text
191 passed, 0 failed, 15 ignored
```

Why:

The implementation touched auth, authorization, UI state, API routes, and
database listing. The final gate made sure the KMS still builds and existing
tests continue passing.

## Deep Dive - Phase 1 To Phase 7 Implementation

This section explains Phases 1 through 7 in a code-oriented way. The intent is
that a new developer can open the source tree, follow the named files, and
understand exactly why each change exists.

## Phase 1 Deep Dive - Keycloak Role Extraction

### Problem Before Phase 1

Before Phase 1, KMS could authenticate users, but it did not have a KMS-specific
role model based on Keycloak realm roles. The authenticated identity was mostly
treated as a username.

That meant permission code could answer:

```text
Who is the caller?
```

but not:

```text
Which KMS role does this caller have?
Is this caller a system admin, normal admin, user, viewer, or service identity?
Is this token invalid because no KMS role is present?
```

### New AuthenticatedUser Fields

File:

```text
kms/crate/server/src/middlewares/mod.rs
```

The authenticated user now carries role context:

```rust
#[derive(Debug, Clone)]
pub(crate) struct AuthenticatedUser {
    pub username: String,
    pub roles: std::collections::BTreeSet<crate::rbac::keycloak_roles::KmsRole>,
    pub custom_roles: std::collections::BTreeSet<String>,
    pub raw_roles: Vec<String>,
    pub rbac_enabled: bool,
}
```

Field meaning:

| Field | Meaning |
|---|---|
| `username` | KMS username, usually from email claim |
| `roles` | Recognized built-in KMS roles parsed from Keycloak |
| `custom_roles` | Raw role names that start with `kms-custom-` |
| `raw_roles` | Original Keycloak role strings for UI/debugging |
| `rbac_enabled` | Whether strict Keycloak RBAC enforcement is active |

The compatibility constructor keeps no-auth and legacy behavior working:

```rust
pub(crate) fn from_username(username: impl Into<String>) -> Self {
    Self {
        username: username.into(),
        roles: std::collections::BTreeSet::new(),
        custom_roles: std::collections::BTreeSet::new(),
        raw_roles: Vec::new(),
        rbac_enabled: false,
    }
}
```

Why this matters:

When `rbac_enabled` is false, older deployments still behave like before. When
it is true, every permission decision has access to role information.

### Built-In Role Enum

File:

```text
kms/crate/server/src/rbac/keycloak_roles.rs
```

KMS added a typed role enum:

```rust
pub(crate) enum KmsRole {
    SystemAdmin,
    Admin,
    User,
    Viewer,
    Service,
}
```

Role string parsing:

```rust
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
```

The reverse mapping is used by UI/API responses:

```rust
pub(crate) fn as_str(&self) -> &'static str {
    match self {
        Self::SystemAdmin => "kms-system-admin",
        Self::Admin => "kms-admin",
        Self::User => "kms-user",
        Self::Viewer => "kms-viewer",
        Self::Service => "kms-service",
    }
}
```

### Extracting Roles From JWT

The central function is:

```rust
pub(crate) fn extract_kms_roles(
    raw_roles: &Option<Vec<String>>,
    rbac_enabled: bool,
    subject: &str,
) -> Result<BTreeSet<KmsRole>, RbacError>
```

The first compatibility rule:

```rust
if !rbac_enabled {
    return Ok(BTreeSet::new());
}
```

Why:

If RBAC is disabled, legacy/no-auth behavior must not start rejecting requests
just because Keycloak roles are absent.

The missing-role rule:

```rust
let roles_vec = match raw_roles {
    Some(r) if !r.is_empty() => r,
    _ => {
        log_auth_denied(subject, "missing_or_empty_roles");
        return Err(RbacError::AuthDenied {
            reason: "missing_or_empty_roles".to_owned(),
        });
    }
};
```

Why:

When RBAC is enabled, a token without KMS roles is not meaningful for
authorization. It is rejected early.

Recognized built-in roles are extracted like this:

```rust
let recognized: BTreeSet<KmsRole> = roles_vec
    .iter()
    .filter_map(|r| KmsRole::from_str(r))
    .collect();
```

Custom roles are extracted separately:

```rust
let custom_roles = crate::rbac::custom_roles::custom_role_names(roles_vec);
```

The no-recognized-role rule:

```rust
if recognized.is_empty() && custom_roles.is_empty() {
    log_auth_denied(subject, "no_recognized_kms_role");
    return Err(RbacError::AuthDenied {
        reason: "no_recognized_kms_role".to_owned(),
    });
}
```

Why:

Keycloak tokens often contain default roles such as:

```text
default-roles-kms-realm
offline_access
uma_authorization
```

Those are not KMS authorization roles. KMS must not treat them as access.

### Service Role Ambiguity Rule

The most important Phase 1 security rule:

```rust
if recognized.contains(&KmsRole::Service) && (recognized.len() > 1 || !custom_roles.is_empty()) {
    log_auth_denied(subject, "ambiguous_role_combination");
    return Err(RbacError::AmbiguousRoleCombination);
}
```

Meaning:

```text
kms-service alone is valid.
kms-service + kms-admin is invalid.
kms-service + kms-user is invalid.
kms-service + kms-system-admin is invalid.
kms-service + kms-custom-anything is invalid.
```

Why:

`kms-service` is a special application/API role with grant-only behavior. If it
were combined with a human/admin role, it would be unclear whether KMS should
apply service restrictions or human ownership rules.

### Phase 1 Tests

Phase 1 tests verify:

- `kms-system-admin` parses correctly.
- `kms-viewer` parses correctly.
- Unknown-only roles are denied.
- Missing roles are denied.
- Empty roles are denied.
- `kms-service` alone is allowed.
- `kms-service + kms-admin` is denied.
- `kms-service + kms-system-admin` is denied.
- RBAC disabled returns an empty role set for compatibility.

Representative test:

```rust
#[test]
fn test_service_plus_admin_denied() {
    let result = extract_kms_roles(&roles(&["kms-service", "kms-admin"]), true, "sub");
    assert!(result.is_err());
    assert!(matches!(result, Err(RbacError::AmbiguousRoleCombination)));
}
```

## Phase 2 Deep Dive - Operation Allowlist

### Problem Before Phase 2

After Phase 1, KMS knew which role a token had, but it still needed a single
source of truth for this question:

```text
Given this role, which KMIP operations are allowed?
```

Without a centralized allowlist, operation checks could become scattered and
inconsistent.

### Central Allowlist Function

File:

```text
kms/crate/server/src/rbac/allowlist.rs
```

The core function:

```rust
pub(crate) fn allowed_operations_for_role(role: KmsRole) -> HashSet<KmipOperation> {
    match role {
        KmsRole::SystemAdmin => [/* all operations */].into_iter().collect(),
        KmsRole::Admin => [/* admin operations */].into_iter().collect(),
        KmsRole::User => [/* user operations */].into_iter().collect(),
        KmsRole::Viewer => [/* viewer operations */].into_iter().collect(),
        KmsRole::Service => [/* service operations */].into_iter().collect(),
    }
}
```

### System Admin Operations

`kms-system-admin` has all 18 operations:

```rust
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
```

Why:

System admin is the global KMS owner/operator.

### Admin Operations

`kms-admin` can do department-style key management on its own keys:

```rust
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
```

Why:

Admin can create/manage/use keys, but does not automatically get global
visibility or all KMIP operations.

### User Operations

`kms-user` can use and create normal application keys:

```rust
KmsRole::User => [
    KmipOperation::Create,
    KmipOperation::Get,
    KmipOperation::Encrypt,
    KmipOperation::Decrypt,
    KmipOperation::Sign,
    KmipOperation::Locate,
    KmipOperation::DeriveKey,
]
```

Notably absent:

```text
Destroy
Export
Revoke
```

Why:

Developers can use keys, but destructive/export operations are intentionally
limited.

### Viewer Operations

`kms-viewer` is read-only:

```rust
KmsRole::Viewer => [
    KmipOperation::Get,
    KmipOperation::Locate,
    KmipOperation::GetAttributes,
]
```

Why:

Auditors can inspect metadata and locate keys but cannot perform cryptographic
use such as Encrypt, Decrypt, or Sign.

### Service Operations

`kms-service` can perform application cryptographic use:

```rust
KmsRole::Service => [
    KmipOperation::Encrypt,
    KmipOperation::Decrypt,
    KmipOperation::Sign,
    KmipOperation::GetAttributes,
]
```

Why:

Services usually need runtime cryptographic operations, not key creation,
destroy, export, or broad listing. They are also grant-only at object-access
time.

### Checking A Role Set

The operation check across multiple built-in roles:

```rust
pub(crate) fn role_allows_operation(
    roles: &BTreeSet<KmsRole>,
    operation: &KmipOperation,
) -> bool {
    roles
        .iter()
        .any(|role| allowed_operations_for_role(*role).contains(operation))
}
```

For custom roles, the combined function is:

```rust
pub(crate) fn user_allows_operation(
    auth_user: &crate::middlewares::AuthenticatedUser,
    operation: &KmipOperation,
) -> bool {
    role_allows_operation(&auth_user.roles, operation)
        || crate::rbac::custom_roles::custom_roles_allow_operation(&auth_user.custom_roles, operation)
}
```

Why:

All enforcement code calls one high-level function and does not need to know
whether the permission came from a built-in role or a custom role.

### UI Capability Helpers

Phase 2 also added capability helpers used by `/rbac/me` and the UI:

```rust
pub(crate) fn can_see_all_keys(roles: &BTreeSet<KmsRole>) -> bool {
    roles.contains(&KmsRole::SystemAdmin)
}

pub(crate) fn can_manage_users(roles: &BTreeSet<KmsRole>) -> bool {
    roles.contains(&KmsRole::SystemAdmin)
}

pub(crate) fn can_assign_roles(roles: &BTreeSet<KmsRole>) -> bool {
    roles.contains(&KmsRole::SystemAdmin)
}

pub(crate) fn can_manage_own_grants(roles: &BTreeSet<KmsRole>) -> bool {
    roles.contains(&KmsRole::SystemAdmin) || roles.contains(&KmsRole::Admin)
}

pub(crate) fn is_service_only(roles: &BTreeSet<KmsRole>) -> bool {
    roles.len() == 1 && roles.contains(&KmsRole::Service)
}
```

Why:

The UI needs a stable capability vocabulary. It should not duplicate backend
role rules in TypeScript.

### Phase 2 Tests

The allowlist tests prove:

- System admin has exactly 18 operations.
- Admin has exactly the intended 8 operations.
- User has exactly the intended 7 operations.
- Viewer has exactly the intended 3 operations.
- Service has exactly the intended 4 operations.
- Viewer `Get` does not imply Decrypt, Sign, or Export.
- Service cannot Get, Create, or Destroy.
- Admin can Destroy.
- User cannot Destroy.

Representative test intent:

```rust
assert!(!role_allows_operation(&viewer_roles, &KmipOperation::Decrypt));
assert!(role_allows_operation(&admin_roles, &KmipOperation::Destroy));
```

## Phase 3 Deep Dive - Core Permission Enforcement

### Problem Before Phase 3

Before Phase 3, the core permission model was still mostly based on ownership
and grants. It also had a dangerous fallback:

```text
If user has Get, treat it as enough for other operations.
```

This was the highest-risk phase because it changed the core authorization path
for KMIP operations.

### retrieve_object_for_operation

File:

```text
kms/crate/server/src/core/retrieve_object_utils.rs
```

Current signature:

```rust
pub(crate) async fn retrieve_object_for_operation(
    uid_or_tags: &str,
    operation_type: KmipOperation,
    kms: &KMS,
    auth_user: &AuthenticatedUser,
) -> KResult<ObjectWithMetadata>
```

Important changes:

- It receives `AuthenticatedUser`, not just `&str`.
- It passes the requested operation to `user_has_permission`.
- It no longer tries `Get` as a fallback.

Current permission call:

```rust
if user_has_permission(auth_user, Some(owm), &operation_type, kms).await? {
    return Ok(owm);
}
```

### user_has_permission Current Logic

Current signature:

```rust
pub(crate) async fn user_has_permission(
    auth_user: &AuthenticatedUser,
    owm: Option<&ObjectWithMetadata>,
    operation_type: &KmipOperation,
    kms: &KMS,
) -> KResult<bool>
```

The function has two modes.

#### RBAC Disabled Mode

```rust
if !auth_user.rbac_enabled {
    let id = match owm {
        Some(object) if auth_user.username == object.owner() => return Ok(true),
        Some(object) => object.id(),
        None => "*",
    };

    let permissions = kms
        .database
        .list_user_operations_on_object(id, &auth_user.username, false)
        .await?;
    return Ok(permissions.contains(operation_type));
}
```

Meaning:

- Preserve old owner access behavior.
- Use old grant lookup behavior.
- Do not require Keycloak RBAC roles.

Why:

Backward compatibility for no-auth and non-Keycloak deployments.

#### RBAC Enabled Mode - Step 1 Operation Role Check

```rust
if !crate::rbac::allowlist::user_allows_operation(auth_user, operation_type) {
    return Ok(false);
}
```

Meaning:

The role must allow the requested operation before ownership or grants matter.

Why:

A grant should not allow a role to perform an operation outside its role policy.

#### RBAC Enabled Mode - Step 2 System Admin Bypass

```rust
if crate::rbac::allowlist::is_system_admin(&auth_user.roles) {
    return Ok(true);
}
```

Meaning:

Once system admin passes the operation allowlist, it does not need ownership or
per-key grants.

Why:

System admin is the all-key operator.

#### RBAC Enabled Mode - Step 3 Service Grant-Only Check

```rust
if crate::rbac::allowlist::is_service_only(&auth_user.roles) {
    let id = match owm {
        Some(object) => object.id(),
        None => return Ok(false),
    };
    let permissions = kms
        .database
        .list_user_operations_on_object(id, &auth_user.username, true)
        .await?;
    return Ok(permissions.contains(operation_type));
}
```

Meaning:

Identities whose only built-in KMS role is `kms-service` do not get ownership
bypass. They need explicit grants.

Why:

Applications should access only explicitly granted keys.

#### RBAC Enabled Mode - Step 4 Human Owner Or Grant

```rust
let id = match owm {
    Some(object) if auth_user.username == object.owner() => return Ok(true),
    Some(object) => object.id(),
    None => "*",
};

let permissions = kms
    .database
    .list_user_operations_on_object(id, &auth_user.username, true)
    .await?;
Ok(permissions.contains(operation_type))
```

Meaning:

Human roles can use their own keys for role-allowed operations. They can also
use explicitly granted keys.

### is_user_authorized_for_operation

File:

```text
kms/crate/server/src/core/operations/state_utils.rs
```

Current signature:

```rust
pub(crate) async fn is_user_authorized_for_operation(
    database: &Database,
    uid: &str,
    auth_user: &crate::middlewares::AuthenticatedUser,
    operation: KmipOperation,
) -> KResult<bool>
```

This function follows the same order:

```rust
if !auth_user.rbac_enabled {
    // legacy owner/grant behavior
}

if !user_allows_operation(auth_user, &operation) {
    return Ok(false);
}

if is_system_admin(&auth_user.roles) {
    return Ok(true);
}

if is_service_only(&auth_user.roles) {
    // explicit grant only
}

if database.is_object_owned_by(uid, &auth_user.username).await? {
    return Ok(true);
}

// explicit grant for human roles
```

Why there are two permission functions:

- `user_has_permission` works while retrieving an object with metadata.
- `is_user_authorized_for_operation` works where the code has a UID and needs
  an operation check.

Both now share the same RBAC ordering.

### State-Aware Key Selection

`select_unique_key_for_operation` uses the authorization function:

```rust
if !is_user_authorized_for_operation(&kms.database, uid, user, operation).await? {
    found_but_no_permission = true;
    continue;
}
```

Why:

Operations such as Sign, Encrypt, Decrypt, Revoke, and Destroy may select keys
from identifiers or tags. Every candidate must pass state, authorization, and
eligibility checks.

### Get Fallback Removed

Before Phase 3, behavior was conceptually:

```rust
if has_permission(operation) || has_permission(KmipOperation::Get) {
    allow()
}
```

After Phase 3:

```rust
if has_permission(operation) {
    allow()
}
```

Why:

The role or grant must explicitly match the actual operation.

### Database All-Object Listing

Phase 3 added database infrastructure for system-admin all-key listing:

```rust
list_all_objects(state, vendor_id, first, max)
count_all_objects(state, vendor_id)
```

Why:

The system-admin key list is intentionally different from owner-scoped `find`.
This makes it hard to accidentally expose all keys through a normal user path.

### Phase 3 Test Intent

Important tests verify:

- Viewer cannot Encrypt, Decrypt, Destroy, or Sign.
- Viewer can Get own key.
- Service cannot Get.
- Service can Encrypt only on a granted key.
- Service cannot Encrypt own key without grant.
- User cannot Destroy.
- Admin can Destroy own key.
- System admin can Destroy another user's key.
- Get grant does not imply Decrypt, Sign, or Export.

Representative security case:

```text
Grant only Get.
Attempt Decrypt.
Expected: denied.
```

## Phase 4a Deep Dive - RBAC Key And Grant Routes

### Problem Before Phase 4a

The backend could enforce RBAC, but the UI had no RBAC-specific API surface for:

- Current RBAC profile.
- Role-aware key listing.
- Key grant management.

### Route Group

File:

```text
kms/crate/server/src/routes/rbac.rs
```

Routes added in this phase:

```text
GET    /rbac/me
GET    /rbac/keys
GET    /rbac/keys/{id}/grants
POST   /rbac/keys/{id}/grants
DELETE /rbac/keys/{id}/grants/{user_id}
```

### Authentication Extraction

Every handler extracts `AuthenticatedUser` from request extensions.

Representative pattern:

```rust
let auth_user = match req.extensions().get::<AuthenticatedUser>().cloned() {
    Some(user) => user,
    None => {
        return HttpResponse::Unauthorized().json(serde_json::json!({
            "error": "not_authenticated"
        }));
    }
};
```

Why:

The authenticated middleware owns token validation. Route handlers should not
re-parse tokens.

### Missing RBAC Role Denial

Handlers call:

```rust
deny_if_rbac_roles_missing(&auth_user, &kms)
```

Its purpose:

```rust
if kms.params.keycloak_rbac_enable
    && auth_user.roles.is_empty()
    && auth_user.custom_roles.is_empty()
{
    return 401;
}
```

Why:

Even if authentication succeeds, RBAC-enabled routes require a KMS role or
custom role.

### GET /rbac/me

This endpoint returns the UI's source of truth:

```rust
let allowed_ops = allowed_operations_for_user(&auth_user);
```

Then returns:

```json
{
  "username": "...",
  "roles": ["kms-admin", "kms-custom-x"],
  "raw_roles": ["default-roles-kms-realm", "kms-admin"],
  "allowed_operations": ["Create", "Encrypt"],
  "capabilities": {
    "can_see_all_keys": false,
    "can_manage_users": false,
    "can_assign_roles": false,
    "can_manage_own_grants": true,
    "service_account": false
  }
}
```

Why:

The UI can render navigation and pages without duplicating backend role logic.

### GET /rbac/keys

Important query parameters:

```text
first
max
state
scope
```

The implementation clamps `max`:

```rust
let max = query.max.unwrap_or(100).min(1000);
```

Why:

Prevents accidentally huge UI/API responses.

Role-specific behavior:

```text
system-admin + all/accessible -> list_all_keys()
service -> list_granted_keys()
human owned -> list_owned_keys()
human accessible -> owned + granted where supported
```

Why:

Key visibility must match role semantics.

### Grant Listing

Route:

```text
GET /rbac/keys/{id}/grants
```

Rules:

- System admin can view grants for any key.
- Admin can view grants only on owned keys.
- Other roles are denied.

Representative check:

```rust
if !is_system_admin(&auth_user.roles)
    && !auth_user.roles.contains(&KmsRole::Admin)
{
    return HttpResponse::Forbidden().json(...);
}
```

Then non-system-admin ownership is checked:

```rust
if !is_system_admin(&auth_user.roles) {
    kms.database.is_object_owned_by(&object_id, &auth_user.username).await?
}
```

### Grant Creation

Route:

```text
POST /rbac/keys/{id}/grants
```

Request:

```json
{
  "user_id": "service-account-cosmian-kms",
  "operations": ["Encrypt", "Decrypt"]
}
```

The route parses operation strings into `KmipOperation` and writes to the KMS
grant store:

```rust
kms.database
    .grant_operations(&object_id, &body.user_id, operations)
    .await
```

Why:

Grants must store specific KMIP operations, not broad role names.

### Grant Deletion

Route:

```text
DELETE /rbac/keys/{id}/grants/{user_id}
```

The route first lists current operations:

```rust
list_user_operations_on_object(&object_id, &target_user, false)
```

If no grant exists:

```text
404 no_grants_found
```

Then it removes those operations:

```rust
remove_operations(&object_id, &target_user, operations)
```

Why:

The endpoint deletes all current grant operations for that user/key pair.

### Phase 4a Tests

Tests cover:

- `/rbac/me` authenticated response shape.
- `/rbac/me` without auth returns 401.
- System-admin `/rbac/keys` response shape.
- `max=5000` clamps to 1000.
- Non-admin grant create returns 403.
- Admin non-owner grant delete returns 403.
- Role-specific key listing for admin, user, viewer, and service.

## Phase 4b Deep Dive - Keycloak Admin Client And User/Role APIs

### Problem Before Phase 4b

KMS could enforce roles but could not manage Keycloak users or role assignments.
The UI would have needed direct Keycloak Admin REST access, which would expose
admin credentials to the browser.

### KeycloakAdminClient

File:

```text
kms/crate/server/src/keycloak/admin_client.rs
```

Main struct:

```rust
pub(crate) struct KeycloakAdminClient {
    http: Client,
    base_url: String,
    realm: String,
    client_id: String,
    client_secret: String,
    cached_token: RwLock<Option<CachedAdminToken>>,
}
```

Why:

KMS keeps the admin client secret server-side and exposes only controlled RBAC
routes to the UI.

### Token Cache

Token cache type:

```rust
struct CachedAdminToken {
    access_token: String,
    expires_at: Instant,
}
```

The client first checks with a read lock:

```rust
let read = self.cached_token.read().await;
if let Some(token) = read.as_ref()
    && token.expires_at > Instant::now()
{
    return Ok(token.access_token.clone());
}
```

Then checks again with a write lock:

```rust
let mut write = self.cached_token.write().await;
if let Some(token) = write.as_ref()
    && token.expires_at > Instant::now()
{
    return Ok(token.access_token.clone());
}
```

Why:

This avoids requesting a Keycloak admin token on every UI action and avoids
multiple concurrent refreshes.

### Admin Token Request

Token endpoint:

```rust
let token_url = format!(
    "{}/realms/{}/protocol/openid-connect/token",
    self.base_url, self.realm
);
```

Grant type:

```rust
.form(&[
    ("grant_type", "client_credentials"),
    ("client_id", self.client_id.as_str()),
    ("client_secret", self.client_secret.as_str()),
])
```

Why:

KMS uses a confidential Keycloak admin client, not a human password.

### 401 Retry Pattern

The client wraps calls with:

```rust
retry_unauthorized(...)
```

Behavior:

1. Use cached token.
2. If request returns unauthorized, invalidate token.
3. Fetch a fresh token.
4. Retry once.

Why:

This handles expired/revoked admin tokens gracefully.

### Error Mapping

The client maps Keycloak errors to controlled KMS HTTP responses:

```rust
403 -> user_management_unavailable, admin client lacks permission
404 -> not_found
400 -> bad_request
network -> user_management_unavailable
```

Why:

The UI gets stable error shapes and KMS does not leak internal Keycloak details
unnecessarily.

### User Management Methods

Important methods:

```rust
list_users(search, first, max)
get_user(user_id)
create_user(request)
update_user(user_id, request)
```

User shape:

```rust
pub(crate) struct KeycloakUser {
    pub id: Option<String>,
    pub username: Option<String>,
    pub email: Option<String>,
    pub enabled: Option<bool>,
    #[serde(rename = "serviceAccountClientId")]
    pub service_account_client_id: Option<String>,
}
```

### Service Account User Listing

Normal user search did not return service accounts reliably. The fixed flow is:

```rust
let client_uuids = self.list_client_uuids(token.as_str()).await;
for client_uuid in client_uuids {
    if let Some(user) = self
        .get_client_service_account_user(token.as_str(), &client_uuid)
        .await
    {
        service_accounts.push(user);
    }
}
```

The service-account endpoint:

```text
GET /admin/realms/{realm}/clients/{client_uuid}/service-account-user
```

Failure handling:

```text
If service-account lookup fails, log a warning and continue.
Do not fail the whole user list.
```

Why:

Some clients may not have service accounts. The user list should still load.

### User And Role Routes

File:

```text
kms/crate/server/src/routes/rbac.rs
```

User routes:

```text
GET   /rbac/users
POST  /rbac/users
PATCH /rbac/users/{id}
```

Role routes:

```text
GET    /rbac/roles
POST   /rbac/users/{id}/roles
DELETE /rbac/users/{id}/roles/{role}
GET    /rbac/users/{id}/roles
```

### System Admin Only

Every user/role management route checks:

```rust
if !is_system_admin(&auth_user.roles) {
    return HttpResponse::Forbidden().json(serde_json::json!({
        "error": "insufficient_role"
    }));
}
```

Why:

Only system owners should manage users and roles.

### Self-Assignment And Self-Removal Prevention

The role assignment/removal code looks up the actor in Keycloak and compares
the actor's Keycloak ID with the target user ID.

Conceptually:

```rust
let actor_users = keycloak.list_users(Some(&auth_user.username), 0, 1).await?;
if actor_users.first().id == target_user_id {
    return deny("self_role_assignment_denied");
}
```

Why:

Even a system admin should not change their own role through the UI because it
can lead to accidental lockout or privilege manipulation.

### Service Account System Admin Protection

When assigning `kms-system-admin`, KMS checks whether the target user is a
service account:

```rust
KeycloakAdminClient::is_service_account(&user)
```

Detection:

```rust
user.service_account_client_id.is_some()
    || user.username.as_deref().unwrap_or("").starts_with("service-account-")
```

Why:

Service accounts should not become system administrators.

### Duplicate Assignment And Missing Removal

Manual testing found two UX/security correctness issues:

Before:

```text
Assigning an already assigned role still said success.
Removing a role the user did not have still said success.
```

After:

KMS reads current user roles first:

```rust
let current_roles = keycloak.get_user_roles(&target_user_id).await?;
```

Then it rejects duplicates:

```rust
if current_roles.iter().any(|role| role.name == requested_role) {
    return BadRequest("roles_already_assigned");
}
```

And rejects removal of missing roles:

```rust
if !current_roles.iter().any(|role| role.name == role_name) {
    return BadRequest("role_not_assigned");
}
```

Why:

The UI must report actual state changes, not pretend no-op actions succeeded.

## Phase 5 Deep Dive - RBAC UI

### Problem Before Phase 5

The UI could call KMIP operations, but it did not understand:

- Current KMS roles.
- Allowed operations.
- User capabilities.
- Which navigation items should be hidden.
- When token roles became stale.

### RBAC TypeScript Types

File:

```text
kms/ui/src/types/rbac.ts
```

Important types:

```typescript
export interface RbacCapabilities {
    can_see_all_keys: boolean;
    can_manage_users: boolean;
    can_assign_roles: boolean;
    can_manage_own_grants: boolean;
    service_account: boolean;
}

export interface RbacMe {
    username: string;
    roles: string[];
    raw_roles: string[];
    allowed_operations: string[];
    capabilities: RbacCapabilities;
}
```

Why:

The frontend needs types that match `/rbac/me`.

### Auth Context Extension

File:

```text
kms/ui/src/contexts/AuthContextCore.ts
```

The auth context now includes:

```typescript
rbacMe: RbacMe | null;
rbacLoading: boolean;
rbacError: string | null;
refreshRbac: () => Promise<RbacMe | null>;
```

Why:

RBAC state is application-level state, like the token. Pages should not each
invent their own `/rbac/me` state.

### Capability Hooks

```typescript
export function useRbacCapability(capability: keyof RbacCapabilities): boolean {
    const { rbacMe } = useAuth();
    if (!rbacMe) return false;
    return rbacMe.capabilities[capability];
}

export function useHasRole(role: string): boolean {
    const { rbacMe } = useAuth();
    if (!rbacMe) return false;
    return rbacMe.roles.includes(role);
}
```

Why:

Small hooks make components easier to read.

### RBAC Guard Hook

File:

```text
kms/ui/src/hooks/useRbacGuard.ts
```

Current guard behavior:

```typescript
if (!idToken) {
    navigate("/login");
    return;
}

void refreshRbac().then((latestRbac) => {
    if (!latestRbac) {
        navigate("/login");
        return;
    }

    if (requiredCapability && !latestRbac.capabilities[requiredCapability]) {
        navigate("/dashboard", {
            state: {
                message: "Your permissions have changed. Please contact your administrator.",
            },
        });
    }
});
```

Why:

If roles change while a user is logged in, protected pages should not keep
operating on stale assumptions.

### Dashboard Page

Purpose:

Show:

- Username.
- Roles.
- Allowed operations.
- Capabilities.

Why:

This is the quickest way for an operator to verify that Keycloak token roles
are being interpreted correctly by KMS.

### Key Management Page

Purpose:

Uses:

```text
GET /rbac/keys
GET /rbac/keys/{id}/grants
POST /rbac/keys/{id}/grants
DELETE /rbac/keys/{id}/grants/{user_id}
```

Shows:

- Key ID.
- Owner.
- State.
- Scope.
- Grant management actions where allowed.

Why:

Users need to see the keys relevant to their role and manage grants without
switching to raw KMIP JSON.

### User Management Page

Purpose:

Uses:

```text
GET /rbac/users
POST /rbac/users
PATCH /rbac/users/{id}
GET /rbac/users/{id}/roles
```

Shows:

- Username.
- Email.
- Enabled/disabled state.
- Current roles.

Why:

System admins need to onboard users and verify assignments from the KMS UI.

### Role Assignment Page

Purpose:

Uses:

```text
GET /rbac/users
GET /rbac/roles
POST /rbac/users/{id}/roles
DELETE /rbac/users/{id}/roles/{role}
```

Important behavior:

- Shows success feedback after role assignment.
- Shows errors for duplicate assignment.
- Shows errors for missing role removal.
- Has explicit action buttons for assignment/removal.

Why:

Role operations are administrative and must be clear.

### Custom Roles Page

Purpose:

Uses:

```text
GET /rbac/custom-roles
POST /rbac/custom-roles
GET /rbac/custom-roles/operations
GET /rbac/roles
DELETE /rbac/roles/{role}
```

The page allows selecting operation checkboxes:

```typescript
<Checkbox.Group options={operationOptions} />
```

Why:

Custom roles are easier and safer to create by selecting known operations
instead of typing raw policy JSON.

### Sidebar Filtering

File:

```text
kms/ui/src/components/layout/Sidebar.tsx
```

Representative logic:

```typescript
if (item.key === "/users" || item.key === "/roles" || item.key === "/custom-roles") {
    return capabilities?.can_manage_users ?? false;
}

if (item.key === "/keys") {
    return !(capabilities?.service_account ?? false);
}

if (item.key === "/grants") {
    return capabilities?.can_manage_own_grants ?? false;
}
```

Why:

The UI should not invite a user to perform actions they cannot perform.

Important:

This is only usability. Backend enforcement still protects the API if someone
calls hidden endpoints directly.

### Sidebar Resize Fix

Manual UI testing found that browser zoom clipped the sidebar labels. The
sidebar now has:

- Wider default width.
- Min/max width.
- Drag handle.
- Preserved collapse behavior.

Why:

The application must remain usable with browser zoom and long menu labels.

## Phase 6 Deep Dive - Documentation And Configuration

### Problem Before Phase 6

RBAC depends on multiple moving parts:

- Keycloak realm.
- Keycloak clients.
- Role mapper.
- JWT provider URL.
- UI OIDC URLs.
- Admin REST client credentials.
- Session lifetime decisions.

Without documentation, it is easy to misconfigure one value and get confusing
runtime errors.

### Environment Variables Documented

Login/UI:

```text
UI_OIDC_CLIENT_ID
UI_OIDC_CLIENT_SECRET
UI_OIDC_ISSUER_URL
UI_OIDC_LOGOUT_URL
```

Backend JWT validation:

```text
KMS_JWT_AUTH_PROVIDER
```

RBAC enforcement:

```text
KMS_KEYCLOAK_RBAC_ENABLE
```

Keycloak Admin REST:

```text
KEYCLOAK_BASE_URL
KEYCLOAK_REALM
KEYCLOAK_ADMIN_CLIENT_ID
KEYCLOAK_ADMIN_CLIENT_SECRET
KEYCLOAK_ADMIN_TIMEOUT_SECONDS
```

Additional environment variable added after the later custom-role work:

```text
KMS_CUSTOM_ROLES_FILE
```

### Why Split URLs Matter

In Docker, the KMS container and the browser see different networks.

Container-to-container:

```text
http://keycloak:8080
```

Browser-to-Keycloak:

```text
http://localhost:8080
```

or:

```text
http://host.docker.internal:8080
```

This is why OIDC discovery failures often happen after containerization.

### Backward Compatibility Documentation

The docs make clear:

```text
KMS_KEYCLOAK_RBAC_ENABLE=false
```

preserves old behavior.

Why:

Existing KMS users should not be forced into Keycloak RBAC unless they opt in.

## Phase 7 Deep Dive - Test Coverage

### Problem Before Phase 7

The implementation changed security-sensitive logic. Manual UI testing is not
enough for this kind of change. Tests must prove both allowed and denied paths.

### Test Groups

The planned test groups were:

```text
AUTH-01 through AUTH-07
ROLE-01 through ROLE-06
OP-01 through OP-09
GET-SUPER-01 through GET-SUPER-03
ESCALATION-01 through ESCALATION-05
COMPAT-01 through COMPAT-03
UI-01 through UI-06
```

### AUTH Tests

Purpose:

Verify JWT and RBAC role extraction behavior.

Examples:

```text
Valid JWT with kms-system-admin -> allowed
JWT with no KMS role -> 401
JWT with empty roles -> 401
JWT with kms-service + kms-admin -> 401 ambiguous_role_combination
```

Why:

Invalid or ambiguous tokens must fail before reaching operation logic.

Main files:

```text
kms/crate/server/src/rbac/keycloak_roles.rs
kms/crate/server/src/middlewares/jwt/*
```

### ROLE Tests

Purpose:

Verify key listing behavior by role.

Examples:

```text
System admin sees all keys.
Admin sees own keys only.
User sees own keys only.
Viewer sees own keys only.
Service sees granted keys only.
max=5000 clamps to 1000.
```

Why:

Key visibility is separate from operation permission and must match the role
model.

Main file:

```text
kms/crate/server/src/routes/rbac.rs
```

### OP Tests

Purpose:

Verify operation allow/deny behavior.

Examples:

```text
Viewer Encrypt -> denied
Viewer Decrypt -> denied
Viewer Destroy -> denied
Viewer Get own key -> allowed
Service Get -> denied
Service Encrypt granted key -> allowed
Service Encrypt own key without grant -> denied
User Destroy -> denied
Admin Destroy own key -> allowed
```

Why:

These tests prove role allowlists and ownership/grant checks are both active.

Main files:

```text
kms/crate/server/src/core/tests/rbac_permission_tests.rs
kms/crate/server/src/rbac/allowlist.rs
```

### GET-SUPER Tests

Purpose:

Prove the old `Get` fallback is gone.

Cases:

```text
Get grant only -> Decrypt denied
Get grant only -> Sign denied
Get grant only -> Export denied
```

Why:

This is the core security regression risk from the old behavior.

Main file:

```text
kms/crate/server/src/core/tests/rbac_permission_tests.rs
```

### ESCALATION Tests

Purpose:

Verify role-management escalation is blocked.

Examples:

```text
Admin calls role assign -> 403
User calls role assign -> 403
Actor assigns own role -> 403
Actor removes own role -> 403
System admin assigned to service account -> denied
```

Why:

Role management APIs are powerful and must be system-admin-only with extra
guardrails.

Main file:

```text
kms/crate/server/src/routes/rbac.rs
```

### COMPAT Tests

Purpose:

Verify existing deployments keep working when RBAC is disabled.

Examples:

```text
RBAC disabled -> existing no-auth works
RBAC disabled -> non-Keycloak JWT behavior preserved
Existing access/grant route still works
```

Why:

RBAC is opt-in. Existing users should not break by default.

### UI Manual Tests

UI tests were documented manually because they require browser behavior and
Keycloak state.

Cases:

```text
Viewer opens Key Management and cannot create/destroy.
Admin opens User Management and sees unauthorized.
Service opens UI and sees service account message.
Hidden API action called directly is denied by backend.
Roles change while logged in and UI updates or redirects.
Token expires and UI redirects to login.
```

Why:

UI visibility matters, but backend denial remains the real security boundary.

### Current Test Result

Server test result recorded during Phase 8 verification:

```text
191 passed; 0 failed; 15 ignored
```

Ignored tests are network/credential-dependent tests that are intentionally not
run in the local default suite.

## Changes After Phase 8

### Custom Roles

Additional custom role support was added after the original phase sequence.

Backend behavior:

- Custom roles use prefix `kms-custom-`.
- KMS stores custom role operation policies in `custom_roles.json`.
- KMS syncs local custom role policies with Keycloak realm role existence.
- Custom roles contribute allowed KMIP operations to `/rbac/me` and operation
  enforcement.
- `kms-system-admin` can create and delete custom roles.

UI behavior:

- Added a Custom Roles page.
- The page lists all built-in and custom roles.
- System admins can choose allowed KMIP operations from a checkbox grid.
- System admins can delete built-in or custom roles from Keycloak.
- For custom roles, KMS deletes the local operation policy too.

Why:

The built-in roles are useful defaults, but real deployments often need more
precise roles such as:

```text
kms-custom-sign-only
kms-custom-encrypt-decrypt
kms-custom-verify-only
```

### User Management Improvements

Additional fixes were added based on manual testing:

- User creation can include initial roles.
- Role Assignment now reports duplicate assignments instead of pretending
  success.
- Role removal now checks whether the user actually has the role.
- User Management displays current roles per user.
- Service accounts are now included in user listing.

The service-account listing required a specific Keycloak Admin REST path:

```text
GET /admin/realms/{realm}/clients/{client_uuid}/service-account-user
```

The generic user search endpoint did not reliably return service accounts.

### Key Management UI Improvements

Manual testing also led to UI improvements:

- Search and filters in key, user, role, and grant pages.
- Clear success/error feedback.
- Better separation between Key Management and Key Grants.
- Sidebar resizing and wider default width for browser zoom.

Why:

RBAC management is operational work. The UI needs to be readable under zoom and
must clearly report whether an action succeeded, failed, or was denied.

### System Admin Operation Coverage

Additional fixes made sure `kms-system-admin` has all operation powers on all
keys, including operations such as:

```text
Revoke
Destroy
```

Why:

System-admin can already see all users' keys. Its operation permissions must be
consistent with that global visibility.

### Docker Image Work

The Docker image was made portable:

- Multi-stage Dockerfile.
- Builds UI and KMS binary.
- Installs Node 22 for Vite compatibility.
- Copies OpenSSL provider modules into the runtime image.
- Sets `OPENSSL_MODULES` to a stable runtime path.
- Excludes `.env` and other local artifacts from the Docker build context.

Key files:

```text
kms/Dockerfile.local
kms/.dockerignore
keycloak/docker-compose.yml
```

Why:

The image should be usable from Docker Hub without requiring local source code,
local `.env`, or missing OpenSSL provider files.

## Current Docker Runtime Model

The KMS image is intended to be immutable and secret-free.

Runtime configuration belongs in:

- `docker-compose.yml`
- `env_file`
- Kubernetes secrets
- Docker secrets
- CI/CD deployment variables

Do not bake secrets into the image.

Recommended image contents:

```text
/usr/local/bin/cosmian_kms
/app/ui/dist
/opt/cosmian/openssl
```

Recommended runtime data:

```text
/data/cosmian-kms.sqlite
/data/custom_roles.json
```

## Docker Compose Networking Notes

If Keycloak and KMS are in the same Compose file:

```text
KMS container to Keycloak:
http://keycloak:8080
```

If the browser must open Keycloak:

```text
http://localhost:8080
```

or:

```text
http://host.docker.internal:8080
```

depending on how the OIDC issuer is configured.

If Keycloak discovery returns endpoints using `keycloak`, the Windows browser
must be able to resolve `keycloak`. Add this to the Windows hosts file if
needed:

```text
127.0.0.1 keycloak
```

File:

```text
C:\Windows\System32\drivers\etc\hosts
```

## Security Notes

### Secrets

Do not commit these values:

```text
UI_OIDC_CLIENT_SECRET
KEYCLOAK_ADMIN_CLIENT_SECRET
```

Use placeholders in committed Compose files, or use an untracked env file.

### Service Accounts

Service account tokens represent:

```text
service-account-{client_id}
```

They do not represent a human user. If `test@kms.local` owns `aes6`, a service
account cannot use `aes6` unless one of these source-backed conditions is true:

- The token has a non-service KMS role or custom role that allows the operation,
  and the service-account identity owns the key.
- The token has a role or custom role that allows the operation, and the key
  owner grants that exact operation to the service-account identity.
- The token has `kms-system-admin`, which would allow all-key access, but the
  role-assignment API blocks assigning `kms-system-admin` to normal Keycloak
  service-account users.

Important distinction:

```text
Keycloak service account identity != built-in kms-service role
```

The source treats the built-in `kms-service` role as grant-only. A Keycloak
service account that has only a custom role or `kms-user` is not considered
`is_service_only()` by the backend, although it still needs ownership or grants
for specific keys.

### Token Role Changes

Role changes in Keycloak affect new tokens. Existing tokens keep their embedded
roles until they expire.

If you change roles and want immediate effect:

```text
Fetch a fresh token.
Log out and log in again in the UI.
Restart or clear token cache in backend services.
```

### Destroyed Keys

If a key is destroyed, grants do not keep it usable.

For example:

```text
test@kms.local owns aes6.
service-account-cosmian-kms has Encrypt/Decrypt grant on aes6.
test@kms.local destroys aes6.
service-account-cosmian-kms can no longer use aes6.
```

## Source File Map

Backend RBAC:

```text
kms/crate/server/src/rbac/keycloak_roles.rs
kms/crate/server/src/rbac/allowlist.rs
kms/crate/server/src/rbac/custom_roles.rs
kms/crate/server/src/core/retrieve_object_utils.rs
kms/crate/server/src/core/operations/state_utils.rs
kms/crate/server/src/core/kms/permissions.rs
```

Backend routes:

```text
kms/crate/server/src/routes/rbac.rs
kms/crate/server/src/routes/ui_auth.rs
```

Keycloak client:

```text
kms/crate/server/src/keycloak/admin_client.rs
kms/crate/server/src/keycloak/mod.rs
```

Database infrastructure:

```text
kms/crate/interfaces/src/stores/objects_store.rs
kms/crate/server_database/src/core/database_objects.rs
```

UI:

```text
kms/ui/src/types/rbac.ts
kms/ui/src/contexts/AuthContext.tsx
kms/ui/src/contexts/AuthContextCore.ts
kms/ui/src/hooks/useRbacGuard.ts
kms/ui/src/pages/Dashboard.tsx
kms/ui/src/pages/KeyManagement.tsx
kms/ui/src/pages/UserManagement.tsx
kms/ui/src/pages/RoleAssignment.tsx
kms/ui/src/pages/CustomRoles.tsx
kms/ui/src/components/layout/Sidebar.tsx
kms/ui/src/utils/utils.ts
```

Docker and deployment:

```text
kms/Dockerfile.local
kms/.dockerignore
keycloak/docker-compose.yml
```

## Operational Checklist

For local Docker:

1. Start Keycloak and KMS:

   ```powershell
   docker compose up -d
   ```

2. Open Keycloak:

   ```text
   http://localhost:8080
   ```

3. Configure realm:

   ```text
   kms-realm
   ```

4. Configure clients:

   ```text
   cosmian-kms
   cosmian-kms-admin
   ```

5. Configure built-in roles:

   ```text
   kms-system-admin
   kms-admin
   kms-user
   kms-viewer
   kms-service
   ```

6. Configure mapper:

   ```text
   realm_access.roles
   ```

7. Open KMS UI:

   ```text
   http://localhost:9998
   ```

8. Log in as a user with a KMS role.

9. Verify `/rbac/me` shows roles and operations.

10. Create or import keys.

11. Grant keys to service accounts as needed.

## Common Troubleshooting

### No Keys In Key Management

Users are stored in Keycloak Postgres. Keys are stored in the KMS database.

If users are visible but keys are missing, KMS is probably using a new or
different database volume:

```text
/data/cosmian-kms.sqlite
```

### Failed OIDC Discovery

If the KMS container says:

```text
Failed to fetch OIDC discovery
```

then KMS cannot reach the configured issuer URL. Use a container-reachable URL:

```text
http://keycloak:8080/realms/kms-realm
```

or:

```text
http://host.docker.internal:8080/realms/kms-realm
```

depending on your Docker setup.

### Browser Cannot Resolve keycloak

If the browser says:

```text
DNS_PROBE_FINISHED_NXDOMAIN
```

then the browser cannot resolve `keycloak`. Add a hosts entry:

```text
127.0.0.1 keycloak
```

### Session Cookie Failed Cryptographic Checks

This means the browser has an old KMS session cookie from a previous container
or session secret.

Fix:

```text
Clear cookies for localhost:9998 and 127.0.0.1:9998.
```

### OpenSSL legacy.so Missing

If logs show:

```text
could not load ... legacy.so
```

the Docker runtime image is missing OpenSSL provider modules. The current
Dockerfile copies the provider modules and sets:

```text
OPENSSL_MODULES=/opt/cosmian/openssl/lib/ossl-modules
```

### Permission Denied For Service Account

If logs say:

```text
service-account-cosmian-kms does not have permission to encrypt using key aes6
```

then the service account likely has the operation role but lacks the per-key
grant.

Fix:

```text
Grant Encrypt and Decrypt on aes6 to service-account-cosmian-kms.
```

## Design Intent

The most important design choice is that RBAC and grants are separate.

This prevents broad role assignment from accidentally exposing every key in the
KMS. A role permits operation categories, while the KMS database controls object
access.

That means:

```text
kms-user can Encrypt.
But kms-user cannot encrypt with another user's key unless granted.
```

and:

```text
service-account-cosmian-kms can Sign.
But it cannot sign with rsa unless rsa is granted to that service account.
```

Only `kms-system-admin` intentionally crosses that boundary, and it is reserved
for system owners.

## Appendix - Before And After Code Change Guide

This section is written for a new developer reading the updated source code.
The snippets are intentionally small and representative. They show the important
behavioral change, not every surrounding import or helper.

### 1. Authenticated User Shape

Before:

KMS mostly treated the authenticated caller as a username. Authorization paths
were generally passed a `&str`.

```rust
user_has_permission(
    kms,
    user: &str,
    object_id,
    operation,
).await
```

After:

KMS passes the full authenticated user object, which carries username, built-in
roles, custom roles, raw Keycloak roles, and whether RBAC is enabled.

```rust
user_has_permission(
    kms,
    auth_user: &AuthenticatedUser,
    object_id,
    operation,
).await
```

Why:

Permission code needs both the identity and role context. Passing only a string
forced permission code to guess or fetch role information elsewhere.

Main files:

```text
kms/crate/server/src/middlewares/mod.rs
kms/crate/server/src/core/retrieve_object_utils.rs
kms/crate/server/src/core/operations/state_utils.rs
```

### 2. Keycloak Role Parsing

Before:

JWT roles were not mapped to KMS-specific typed roles.

```rust
// Conceptually:
let username = token.email;
// Roles were not central to KMS operation authorization.
```

After:

KMS parses `realm_access.roles` into known `KmsRole` variants and separates
custom roles.

```rust
pub enum KmsRole {
    SystemAdmin,
    Admin,
    User,
    Viewer,
    Service,
}
```

```rust
realm_access.roles -> built_in_roles + custom_roles + raw_roles
```

Why:

The rest of the permission system needs a stable internal representation. Raw
Keycloak strings are useful for diagnostics, but enforcement needs typed roles.

Main files:

```text
kms/crate/server/src/rbac/keycloak_roles.rs
kms/crate/server/src/rbac/custom_roles.rs
```

### 3. Ambiguous Service Role Rejection

Before:

A token could effectively contain multiple KMS roles without the service/human
boundary being explicit.

```text
realm_access.roles = ["kms-service", "kms-admin"]
```

After:

`kms-service` cannot be combined with human/admin KMS roles.

```rust
if has_service_role && has_other_kms_role {
    deny("ambiguous_role_combination")
}
```

Why:

`kms-service` is designed for application identities with grant-only key access.
Mixing it with admin or user roles makes the identity ambiguous and dangerous.

Main file:

```text
kms/crate/server/src/rbac/keycloak_roles.rs
```

### 4. Built-In Role Operation Allowlist

Before:

There was no central table that described exactly which KMIP operations each
Keycloak role could perform.

```rust
// Operation permission mostly came from KMS ownership/grants and legacy checks.
```

After:

Each built-in role has an explicit operation set.

```rust
role_allows_operation(&auth_user.roles, &KmipOperation::Encrypt)
```

Example policy:

```text
kms-viewer  -> Get, Locate, GetAttributes
kms-service -> Encrypt, Decrypt, Sign, GetAttributes
```

Why:

This makes operation authorization auditable and testable. A new operation must
be explicitly added to a role.

Main file:

```text
kms/crate/server/src/rbac/allowlist.rs
```

### 5. Custom Role Operation Allowlist

Before:

Only built-in KMS roles existed.

```text
kms-admin
kms-user
kms-viewer
```

After:

Any Keycloak realm role with prefix `kms-custom-` can have a KMS operation
policy in `custom_roles.json`.

```json
[
  {
    "name": "kms-custom-test",
    "description": "Sign and verify only",
    "operations": ["Create", "Sign", "SignatureVerify"]
  }
]
```

Enforcement checks both built-in and custom policies.

```rust
allowed_operations_for_user(&auth_user.roles, &auth_user.custom_roles)
```

Why:

Deployments often need precise roles that do not match the five built-in
profiles.

Main files:

```text
kms/crate/server/src/rbac/custom_roles.rs
kms/crate/server/src/rbac/allowlist.rs
kms/crate/server/src/routes/rbac.rs
```

### 6. Get Fallback Removal

Before:

Some permission paths treated `Get` as a fallback for stronger operations.

```rust
has_permission(user, key, operation)
    || has_permission(user, key, KmipOperation::Get)
```

This meant a `Get` grant could accidentally imply operations such as:

```text
Decrypt
Sign
Export
```

After:

Only the requested operation is checked.

```rust
has_permission(user, key, operation)
```

Why:

`Get` must not be a superpower. Reading or retrieving a key is not the same as
decrypting, signing, exporting, or destroying.

Main files:

```text
kms/crate/server/src/core/retrieve_object_utils.rs
kms/crate/server/src/core/operations/state_utils.rs
kms/crate/server/src/core/operations/decrypt.rs
```

### 7. RBAC Check Before Ownership And Grant Check

Before:

The permission flow could reach ownership/grant checks before proving that the
role was allowed to perform the requested operation type.

```rust
if owner_or_granted(user, key, operation).await? {
    allow()
}
```

After:

The role operation check runs first.

```rust
if !role_or_custom_role_allows(auth_user, operation) {
    return deny();
}

if owner_or_granted(auth_user, key, operation).await? {
    allow()
}
```

Why:

A grant should not override the role model. If a user role cannot `Destroy`,
then a stale or accidental grant must not make `Destroy` possible.

Main files:

```text
kms/crate/server/src/core/retrieve_object_utils.rs
kms/crate/server/src/core/operations/state_utils.rs
```

### 8. System Admin Bypass

Before:

Admins and system admins were still often constrained by ownership-oriented
paths.

```rust
if is_owner(user, key) || has_grant(user, key, operation) {
    allow()
}
```

After:

`kms-system-admin` first passes the RBAC operation check, then bypasses
ownership/grant checks.

```rust
if is_system_admin(&auth_user.roles) {
    return allow();
}
```

Why:

System admin is explicitly the global KMS operator. It can see all keys and
should be able to perform all allowed operations on all keys.

Main files:

```text
kms/crate/server/src/core/retrieve_object_utils.rs
kms/crate/server/src/core/operations/state_utils.rs
kms/crate/server/src/core/operations/revoke.rs
kms/crate/server/src/core/operations/destroy.rs
```

### 9. Built-In `kms-service` Grant-Only Behavior

Before:

The built-in `kms-service` role could be treated too similarly to human
identities in some ownership paths.

```rust
if is_owner(user, key) {
    allow()
}
```

After:

`kms-service` is intentionally grant-only.

```rust
if is_service_only(&auth_user.roles) {
    return has_explicit_grant(auth_user, key, operation).await;
}
```

Why:

Applications using the built-in `kms-service` role should use exactly the keys
they have been granted. A `kms-service` identity should not become powerful just
because it created or imported something unexpectedly.

Main files:

```text
kms/crate/server/src/core/retrieve_object_utils.rs
kms/crate/server/src/core/operations/state_utils.rs
kms/crate/server/src/rbac/allowlist.rs
```

### 10. All-Object Database Listing

Before:

The existing object listing path was owner-oriented.

```rust
find(state, object_type, owner, user_must_be_owner, vendor_id)
```

After:

System-admin listing uses explicit all-object methods.

```rust
list_all_objects(state, vendor_id, first, max)
count_all_objects(state, vendor_id)
```

Why:

An all-key listing must be intentional. Overloading an owner-based `find()`
call would make it easier to accidentally expose all keys in the wrong route.

Main files:

```text
kms/crate/interfaces/src/stores/objects_store.rs
kms/crate/server_database/src/core/database_objects.rs
kms/crate/server/src/routes/rbac.rs
```

### 11. RBAC Profile API

Before:

The UI did not have a compact endpoint to ask:

```text
Who am I?
What roles do I have?
What operations can I perform?
What UI capabilities should be shown?
```

After:

Added:

```text
GET /rbac/me
```

Response shape:

```json
{
  "username": "admin@kms.local",
  "roles": ["kms-system-admin"],
  "raw_roles": ["default-roles-kms-realm", "kms-system-admin"],
  "allowed_operations": ["Create", "Encrypt", "Decrypt"],
  "capabilities": {
    "can_see_all_keys": true,
    "can_manage_users": true,
    "can_assign_roles": true,
    "can_manage_own_grants": true,
    "service_account": false
  }
}
```

Why:

The UI needs one reliable source of RBAC truth after login.

Main file:

```text
kms/crate/server/src/routes/rbac.rs
```

### 12. Role-Aware Key Listing API

Before:

The UI mostly used generic KMS operations such as Locate. That was not enough
to show role-specific key management views.

After:

Added:

```text
GET /rbac/keys
```

Behavior:

```rust
match scope {
    "all" if system_admin => list_all_keys(),
    "accessible" if system_admin => list_all_keys(),
    "owned" => list_owned_keys(),
    "granted" => list_granted_keys(),
}
```

Why:

Different roles need different key visibility:

```text
system-admin -> all keys
admin/user/viewer -> own keys plus explicit grants where supported
service -> explicit grants only
```

Main file:

```text
kms/crate/server/src/routes/rbac.rs
```

### 13. Key Grant API

Before:

Grant management existed in older access routes, but the RBAC UI needed a
focused key-management API.

After:

Added:

```text
GET    /rbac/keys/{id}/grants
POST   /rbac/keys/{id}/grants
DELETE /rbac/keys/{id}/grants/{user_id}
```

Grant create shape:

```json
{
  "user_id": "service-account-cosmian-kms",
  "operations": ["Encrypt", "Decrypt"]
}
```

Why:

The UI can now manage per-key grants without exposing unrelated older access
route details.

Main file:

```text
kms/crate/server/src/routes/rbac.rs
```

### 14. Keycloak Admin REST Client

Before:

KMS had no server-side client for Keycloak Admin REST.

```text
UI could not safely manage Keycloak users or roles.
```

After:

Added `KeycloakAdminClient` with:

```rust
list_users()
create_user()
update_user()
list_realm_roles()
get_role_by_name()
assign_roles()
remove_roles()
get_user_roles()
delete_role()
create_realm_role()
```

Token caching:

```rust
RwLock<Option<CachedAdminToken>>
```

Why:

The Keycloak admin secret must stay server-side. KMS acts as a controlled proxy
and enforces `kms-system-admin` before making Keycloak Admin REST calls.

Main file:

```text
kms/crate/server/src/keycloak/admin_client.rs
```

### 15. Service Account Listing Fix

Before:

Service accounts were searched through the users endpoint:

```text
GET /admin/realms/{realm}/users?search=service-account-
```

This returned empty results in the tested Keycloak setup.

After:

KMS lists clients and fetches service-account users per client:

```text
GET /admin/realms/{realm}/clients
GET /admin/realms/{realm}/clients/{client_uuid}/service-account-user
```

Current helper shape:

```rust
list_client_uuids(token).await
get_client_service_account_user(token, client_uuid).await
```

Why:

Keycloak exposes service-account users through the client endpoint, not
reliably through normal user search.

Main file:

```text
kms/crate/server/src/keycloak/admin_client.rs
```

### 16. User Management Routes

Before:

There were no KMS API routes for Keycloak user management.

After:

Added:

```text
GET   /rbac/users
POST  /rbac/users
PATCH /rbac/users/{id}
```

The create-user flow can also assign initial roles.

Why:

System admins can onboard users from the KMS UI without opening Keycloak admin
console for every operation.

Main file:

```text
kms/crate/server/src/routes/rbac.rs
```

### 17. Role Assignment Routes

Before:

Role assignments were done only in Keycloak.

After:

Added:

```text
GET    /rbac/roles
POST   /rbac/users/{id}/roles
DELETE /rbac/users/{id}/roles/{role}
GET    /rbac/users/{id}/roles
DELETE /rbac/roles/{role}
```

Additional checks:

```rust
deny_non_system_admin()
deny_self_assignment()
deny_self_removal()
deny_duplicate_assignment()
deny_missing_role_removal()
deny_system_admin_to_service_account()
```

Why:

Role management is powerful. The KMS layer must prevent accidental or malicious
privilege escalation.

Main file:

```text
kms/crate/server/src/routes/rbac.rs
```

### 18. Custom Role API

Before:

No API existed for creating a Keycloak role and binding it to KMS operations.

After:

Added custom role endpoints:

```text
GET    /rbac/custom-roles
POST   /rbac/custom-roles
GET    /rbac/custom-roles/operations
DELETE /rbac/roles/{role}
```

Create body:

```json
{
  "name": "kms-custom-test",
  "description": "Can create, sign, and verify",
  "operations": ["Create", "Sign", "SignatureVerify"]
}
```

Why:

Custom roles must exist in both places:

```text
Keycloak -> role assignment and JWT token
KMS      -> operation policy
```

Main files:

```text
kms/crate/server/src/routes/rbac.rs
kms/crate/server/src/rbac/custom_roles.rs
```

### 19. UI Auth Context

Before:

The UI tracked basic authentication state:

```text
idToken
userId
login()
logout()
```

After:

The UI also tracks RBAC state:

```typescript
rbacMe: RbacMe | null;
rbacLoading: boolean;
rbacError: string | null;
refreshRbac: () => Promise<void>;
```

Why:

Pages and navigation need the current user's role capabilities without every
component calling `/rbac/me` independently.

Main files:

```text
kms/ui/src/contexts/AuthContext.tsx
kms/ui/src/contexts/AuthContextCore.ts
```

### 20. UI API Helpers

Before:

The UI had generic request helpers but no typed RBAC API client.

After:

Added helpers such as:

```typescript
fetchRbacMe()
fetchRbacKeys()
fetchKeyGrants()
createKeyGrant()
deleteKeyGrant()
fetchRbacUsers()
createRbacUser()
updateRbacUser()
fetchRbacRoles()
assignUserRole()
removeUserRole()
fetchCustomRoles()
createCustomRole()
deleteRbacRole()
```

Why:

RBAC pages need typed, reusable calls and consistent error handling.

Main file:

```text
kms/ui/src/utils/utils.ts
```

### 21. UI Guard Hook

Before:

Pages did not refresh RBAC state on mount or redirect if the user lost a
capability.

After:

Added:

```typescript
useRbacGuard(requiredCapability?)
```

Behavior:

```text
No token -> redirect to login
Capability missing -> redirect to dashboard
401 from /rbac/me -> logout
```

Why:

Roles can change while a user is logged in. The UI should not remain stale.

Main file:

```text
kms/ui/src/hooks/useRbacGuard.ts
```

### 22. UI Pages

Before:

KMS UI exposed cryptographic operation pages but not RBAC administration pages.

After:

Added pages:

```text
Dashboard
KeyManagement
UserManagement
RoleAssignment
CustomRoles
KeyGrants
Unauthorized
ServiceAccount
```

Why:

RBAC needs visible workflows:

```text
Who am I?
Which keys can I see?
Who can use this key?
Which roles does each user have?
Which operations does a custom role allow?
```

Main files:

```text
kms/ui/src/pages/*.tsx
```

### 23. Sidebar Filtering And Resizing

Before:

The sidebar displayed generic menu items and used Ant Design's default fixed
width. At high browser zoom, labels were clipped and the user could not resize
the sidebar.

After:

The sidebar:

- Filters items based on RBAC capabilities.
- Hides pages that the role cannot use.
- Has a wider default width.
- Has a drag handle for resizing.

Representative current behavior:

```typescript
if (item.key === "/users" || item.key === "/roles" || item.key === "/custom-roles") {
    return capabilities?.can_manage_users ?? false;
}
```

Why:

The UI should be role-aware and usable at browser zoom levels.

Main file:

```text
kms/ui/src/components/layout/Sidebar.tsx
```

### 24. Manual Feedback Improvements

Before:

Some UI operations could succeed on the backend but not show a clear success
message, or could show success even when no effective change happened.

After:

The UI and backend distinguish:

```text
Role assigned
Role already assigned
Role removed
Role not present
Grant created
Grant failed
```

Why:

Security administration needs clear feedback. Silent or misleading success
messages cause bad operator decisions.

Main files:

```text
kms/crate/server/src/routes/rbac.rs
kms/ui/src/pages/RoleAssignment.tsx
kms/ui/src/pages/UserManagement.tsx
kms/ui/src/pages/KeyManagement.tsx
```

### 25. Dockerfile Before And After

Before:

The image build was simpler but missed runtime details:

```dockerfile
COPY --from=builder /app/target/release/cosmian_kms /usr/local/bin/cosmian_kms
COPY ui/dist /app/ui/dist
```

Problems:

- UI could fail because Debian Node was too old for Vite.
- Runtime image could miss OpenSSL provider modules such as `legacy.so`.
- `.env` could be sent to Docker build context if not ignored.

After:

The Dockerfile is multi-stage:

```text
rust-base
ui-builder
kms-builder
runtime
```

It now:

- Installs Node 22 for Vite.
- Builds WASM and UI in Docker.
- Builds the KMS binary.
- Copies OpenSSL provider modules.
- Sets `OPENSSL_MODULES`.
- Runs as a non-root `kms` user.

Representative current runtime setup:

```dockerfile
COPY --from=kms-builder /tmp/cosmian_kms /usr/local/bin/cosmian_kms
COPY --from=kms-builder /tmp/app-target /app/target
COPY --from=ui-builder /app/ui/dist /app/ui/dist
ENV OPENSSL_MODULES=/opt/cosmian/openssl/lib/ossl-modules
```

Why:

The Docker Hub image must run anywhere without relying on local build artifacts.

Main files:

```text
kms/Dockerfile.local
kms/.dockerignore
```

### 26. Docker Compose Before And After

Before:

The Keycloak Compose file only started Keycloak and Postgres.

```yaml
services:
  keycloak:
  postgres:
```

After:

It can also start KMS:

```yaml
services:
  kms:
  keycloak:
  postgres:
```

KMS gets runtime configuration from Compose:

```yaml
environment:
  KMS_KEYCLOAK_RBAC_ENABLE: "true"
  KMS_JWT_AUTH_PROVIDER: http://keycloak:8080/realms/kms-realm
  KEYCLOAK_BASE_URL: http://keycloak:8080
```

Why:

The image should stay secret-free. Compose or the deployment environment should
provide runtime secrets and URLs.

Main file:

```text
keycloak/docker-compose.yml
```

### 27. Environment Variable Naming Note

Current code reads the custom role file path from:

```text
KMS_CUSTOM_ROLES_FILE
```

If a Compose file uses:

```text
KMS_CUSTOM_ROLES_PATH
```

then the code will ignore that variable unless the source is updated to read it.
For the current source, use:

```yaml
environment:
  KMS_CUSTOM_ROLES_FILE: /data/custom_roles.json
```

Why:

This is an easy deployment mismatch for a new operator to miss.

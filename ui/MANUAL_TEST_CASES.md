# Manual RBAC UI Test Cases

These cases require a running KMS server, Keycloak realm, browser session, and users with the specified Keycloak roles.

## UI-01: Viewer Key Management Is Read-Only

- Precondition: Log in as a user with `kms-viewer`.
- Steps:
  1. Open `/ui/dashboard`.
  2. Navigate to Key Management.
  3. Inspect available actions for listed keys.
- Expected result:
  - Key Management opens.
  - Create, Destroy, Export, Import, and grant-management mutation actions are not available.
  - The viewer can only inspect allowed key information.

## UI-02: Admin Cannot Open User Management

- Precondition: Log in as a user with `kms-admin`.
- Steps:
  1. Open `/ui/users` directly in the browser.
  2. Try navigating through the sidebar.
- Expected result:
  - User Management is not shown in the sidebar.
  - Direct navigation redirects to Dashboard or shows an unauthorized state.
  - Backend requests to `/rbac/users` return 403.

## UI-03: Service Account Opens UI

- Precondition: Log in as a user or token flow carrying only `kms-service`.
- Steps:
  1. Open `/ui/dashboard`.
- Expected result:
  - The UI redirects to `/ui/service-account`.
  - The service account message is shown.
  - Key, grant, user, and role management navigation items are hidden.

## UI-04: Hidden API Action Called Directly

- Precondition: Log in as a role that cannot perform the target action, such as `kms-viewer`.
- Steps:
  1. Open browser developer tools.
  2. Call a hidden mutation endpoint directly, for example `POST /rbac/keys/{id}/grants`.
- Expected result:
  - The backend returns 403.
  - The UI does not treat the failed request as success.

## UI-05: Roles Change While Logged In

- Precondition: Log in as a user whose role will be changed by a separate `kms-system-admin`.
- Steps:
  1. Open a protected page such as User Management.
  2. From another admin session, remove the user's system-admin role.
  3. Trigger any RBAC API call or route change in the first session.
- Expected result:
  - The UI calls `/rbac/me` again.
  - The local RBAC context updates.
  - If the current page is no longer authorized, the UI redirects to Dashboard with: "Your permissions have changed. Please contact your administrator."

## UI-06: Token Expires

- Precondition: Log in with a Keycloak access token that expires soon.
- Steps:
  1. Keep the UI open until the token expires.
  2. Navigate to another protected page or trigger an RBAC API call.
- Expected result:
  - `/rbac/me` returns 401.
  - The UI clears auth state and redirects to `/ui/login`.
  - The user must re-authenticate through the Keycloak OIDC login flow.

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

export interface RbacKeyEntry {
    object_id: string;
    owner_id: string;
    state: string;
    scope: string;
}

export interface RbacKeysResponse {
    total: number;
    first: number;
    max: number;
    objects: RbacKeyEntry[];
}

export interface GrantEntry {
    user_id: string;
    operations: string[];
}

export interface GrantRequest {
    user_id: string;
    operations: string[];
}

export interface CreateRbacUserRequest {
    username: string;
    email: string;
    enabled: boolean;
    password?: string;
    temporary_password: boolean;
    roles: string[];
}

export interface KeycloakUser {
    id?: string;
    username?: string;
    email?: string;
    enabled?: boolean;
}

export interface KeycloakRole {
    name: string;
    assignable: boolean;
    custom?: boolean;
}

export interface CustomRolePolicy {
    name: string;
    description?: string;
    operations: string[];
}

export interface CreateCustomRoleRequest {
    name: string;
    description?: string;
    operations: string[];
}

import { createContext, useContext } from "react";
import type { RbacCapabilities, RbacMe } from "../types/rbac";

export interface AuthContextType {
    serverUrl: string;
    setServerUrl: (url: string) => void;
    idToken: string | null;
    setIdToken: (token: string | null) => void;
    userId: string | null;
    setUserId: (userId: string | null) => void;
    login: () => Promise<void>;
    logout: () => void;
    rbacMe: RbacMe | null;
    rbacLoading: boolean;
    rbacError: string | null;
    refreshRbac: () => Promise<RbacMe | null>;
}

export const AuthContext = createContext<AuthContextType | undefined>(undefined);

export const useAuth = (): AuthContextType => {
    const context = useContext(AuthContext);
    if (!context) {
        throw new Error("useAuth must be used within an AuthProvider");
    }
    return context;
};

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

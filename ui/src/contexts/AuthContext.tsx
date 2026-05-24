import { ReactNode, useCallback, useEffect, useState } from "react";
import { AuthContext } from "./AuthContextCore";
import type { RbacMe } from "../types/rbac";
import { fetchRbacMe } from "../utils/utils";

export const AuthProvider: React.FC<{ children: ReactNode }> = ({ children }) => {
    const [idToken, setIdToken] = useState<string | null>(null);
    const [userId, setUserId] = useState<string | null>(null);
    const [serverUrl, setServerUrl] = useState<string>("");
    const [rbacMe, setRbacMe] = useState<RbacMe | null>(null);
    const [rbacLoading, setRbacLoading] = useState(false);
    const [rbacError, setRbacError] = useState<string | null>(null);

    const login = async () => {
        try {
            const kmsUrl = serverUrl + "/ui/login_flow";
            window.location.href = kmsUrl;
        } catch (error) {
            console.error("Login error:", error);
        }
    };

    const logout = useCallback(() => {
        setIdToken(null);
        setRbacMe(null);
        const kmsUrl = serverUrl + "/ui/logout";
        window.location.href = kmsUrl;
    }, [serverUrl]);

    const refreshRbac = useCallback(async () => {
        if (!idToken || !serverUrl) {
            setRbacMe(null);
            return null;
        }
        setRbacLoading(true);
        setRbacError(null);
        try {
            const me = await fetchRbacMe(serverUrl, idToken);
            setRbacMe(me);
            return me;
        } catch (err) {
            setRbacMe(null);
            setRbacError("Failed to load RBAC profile");
            if (err instanceof Error && err.message.includes("401")) {
                logout();
            }
            return null;
        } finally {
            setRbacLoading(false);
        }
    }, [idToken, logout, serverUrl]);

    useEffect(() => {
        if (idToken) {
            void refreshRbac();
        } else {
            setRbacMe(null);
        }
    }, [idToken, refreshRbac]);

    return (
        <AuthContext.Provider
            value={{
                serverUrl,
                setServerUrl,
                idToken,
                setIdToken,
                userId,
                setUserId,
                login,
                logout,
                rbacMe,
                rbacLoading,
                rbacError,
                refreshRbac,
            }}
        >
            {children}
        </AuthContext.Provider>
    );
};

import { useEffect } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "../contexts/AuthContextCore";
import type { RbacCapabilities } from "../types/rbac";

export function useRbacGuard(requiredCapability?: keyof RbacCapabilities) {
    const { refreshRbac, idToken } = useAuth();
    const navigate = useNavigate();

    useEffect(() => {
        let active = true;

        if (!idToken) {
            navigate("/login");
            return () => {
                active = false;
            };
        }

        void refreshRbac().then((latestRbac) => {
            if (!active) return;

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

        return () => {
            active = false;
        };
    }, [idToken, navigate, refreshRbac, requiredCapability]);
}

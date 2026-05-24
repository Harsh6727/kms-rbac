import { Alert, Card, Space, Spin, Tag, Typography } from "antd";
import { useEffect } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "../contexts/AuthContextCore";
import { useRbacGuard } from "../hooks/useRbacGuard";

const { Text } = Typography;

const ROLE_COLORS: Record<string, string> = {
    "kms-system-admin": "red",
    "kms-admin": "orange",
    "kms-user": "blue",
    "kms-viewer": "green",
    "kms-service": "purple",
};

type DashboardLocationState = {
    message?: string;
};

export default function Dashboard() {
    useRbacGuard();
    const { rbacMe, rbacLoading, rbacError } = useAuth();
    const navigate = useNavigate();
    const location = useLocation();
    const state = location.state as DashboardLocationState | null;

    useEffect(() => {
        if (rbacMe?.capabilities.service_account) {
            navigate("/service-account");
        }
    }, [navigate, rbacMe]);

    if (rbacLoading) return <Spin size="large" />;
    if (rbacError) return <Alert type="error" message={rbacError} />;
    if (!rbacMe) return <Alert type="warning" message="No RBAC profile loaded." />;

    return (
        <Space direction="vertical" size="large" style={{ width: "100%" }}>
            {state?.message && <Alert type="warning" message={state.message} showIcon />}
            <Card title="Your Profile">
                <Text strong>Username: </Text>
                <Text>{rbacMe.username}</Text>
                <br />
                <Text strong>Roles: </Text>
                <Space wrap>
                    {rbacMe.roles.map((role) => (
                        <Tag key={role} color={ROLE_COLORS[role] ?? "default"}>
                            {role}
                        </Tag>
                    ))}
                </Space>
            </Card>

            <Card title="Allowed Operations">
                <Space wrap>
                    {rbacMe.allowed_operations.map((operation) => (
                        <Tag key={operation}>{operation}</Tag>
                    ))}
                </Space>
            </Card>

            <Card title="Capabilities">
                <Space direction="vertical">
                    {Object.entries(rbacMe.capabilities).map(([key, value]) => (
                        <div key={key}>
                            <Tag color={value ? "green" : "default"}>{value ? "Yes" : "No"}</Tag>
                            <Text>{key.replace(/_/g, " ")}</Text>
                        </div>
                    ))}
                </Space>
            </Card>
        </Space>
    );
}

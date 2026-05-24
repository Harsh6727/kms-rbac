import { Alert, Button, Card, Checkbox, Divider, Form, Input, Popconfirm, Space, Table, Tag, Typography } from "antd";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useAuth } from "../contexts/AuthContextCore";
import { useRbacGuard } from "../hooks/useRbacGuard";
import type { CustomRolePolicy, KeycloakRole } from "../types/rbac";
import { createCustomRole, deleteRbacRole, fetchCustomRoleOperations, fetchCustomRoles, fetchRbacRoles } from "../utils/utils";

const { Text, Title } = Typography;

export default function CustomRoles() {
    useRbacGuard("can_assign_roles");
    const { serverUrl, idToken } = useAuth();
    const [roles, setRoles] = useState<CustomRolePolicy[]>([]);
    const [roleCatalog, setRoleCatalog] = useState<KeycloakRole[]>([]);
    const [operations, setOperations] = useState<string[]>([]);
    const [loading, setLoading] = useState(false);
    const [saving, setSaving] = useState(false);
    const [deletingRole, setDeletingRole] = useState<string | null>(null);
    const [feedback, setFeedback] = useState<{ type: "success" | "error"; message: string } | null>(null);
    const [form] = Form.useForm();

    const load = useCallback(async () => {
        if (!serverUrl || !idToken) return;
        setLoading(true);
        try {
            const [nextRoles, nextOperations, nextRoleCatalog] = await Promise.all([
                fetchCustomRoles(serverUrl, idToken),
                fetchCustomRoleOperations(serverUrl, idToken),
                fetchRbacRoles(serverUrl, idToken),
            ]);
            setRoles(nextRoles);
            setOperations(nextOperations);
            setRoleCatalog(nextRoleCatalog);
        } catch {
            setFeedback({ type: "error", message: "Failed to load custom roles." });
        } finally {
            setLoading(false);
        }
    }, [idToken, serverUrl]);

    useEffect(() => {
        void load();
    }, [load]);

    const operationOptions = useMemo(
        () => operations.map((operation) => ({ label: operation, value: operation })),
        [operations],
    );

    const customRoleByName = useMemo(() => new Map(roles.map((role) => [role.name, role])), [roles]);

    const handleCreate = async (values: { name: string; description?: string; operations: string[] }) => {
        if (!serverUrl || !idToken) return;
        setSaving(true);
        try {
            const created = await createCustomRole(serverUrl, idToken, values);
            setFeedback({ type: "success", message: `Created ${created.name}. Assign it from Role Assignment.` });
            form.resetFields();
            await load();
        } catch (error) {
            const message = error instanceof Error && error.message.includes("409")
                ? "A custom role with that name already exists."
                : "Failed to create custom role.";
            setFeedback({ type: "error", message });
        } finally {
            setSaving(false);
        }
    };

    const handleDelete = async (role: string) => {
        if (!serverUrl || !idToken) return;
        setDeletingRole(role);
        try {
            await deleteRbacRole(serverUrl, idToken, role);
            setFeedback({ type: "success", message: `Deleted ${role}. Users must log in again for token changes to take effect.` });
            await load();
        } catch {
            setFeedback({ type: "error", message: `Failed to delete ${role}.` });
        } finally {
            setDeletingRole(null);
        }
    };

    return (
        <Space direction="vertical" size="large" style={{ width: "100%" }}>
            <div>
                <Title level={3} style={{ marginBottom: 4 }}>Role Policies</Title>
                <Text type="secondary">
                    Create custom Keycloak roles and attach KMS operation policies. The kms-system-admin role always has all operations on all users' keys.
                </Text>
            </div>

            {feedback && (
                <Alert
                    type={feedback.type}
                    message={feedback.message}
                    showIcon
                    closable
                    onClose={() => setFeedback(null)}
                />
            )}

            <Card title="Create Custom Role" styles={{ body: { paddingBottom: 12 } }}>
                <Form form={form} layout="vertical" onFinish={handleCreate}>
                    <Form.Item
                        name="name"
                        label="Role name"
                        extra="Stored as a Keycloak realm role. Names are normalized to kms-custom-*."
                        rules={[{ required: true, message: "Enter a role name." }]}
                    >
                        <Input placeholder="kms-custom-encrypt-only" />
                    </Form.Item>
                    <Form.Item name="description" label="Description">
                        <Input.TextArea rows={2} placeholder="Describe when this role should be assigned." />
                    </Form.Item>
                    <Form.Item
                        name="operations"
                        label="Allowed operations"
                        rules={[{ required: true, message: "Select at least one operation." }]}
                    >
                        <Checkbox.Group
                            options={operationOptions}
                            style={{
                                display: "grid",
                                gridTemplateColumns: "repeat(auto-fit, minmax(160px, 1fr))",
                                gap: 8,
                            }}
                        />
                    </Form.Item>
                    <Button type="primary" htmlType="submit" loading={saving}>
                        Create Custom Role
                    </Button>
                </Form>
            </Card>

            <Card title="Role Catalog">
                <Table
                    loading={loading}
                    dataSource={roleCatalog}
                    rowKey="name"
                    pagination={{ pageSize: 10 }}
                    columns={[
                        {
                            title: "Role",
                            dataIndex: "name",
                            sorter: (a, b) => a.name.localeCompare(b.name),
                            render: (name: string, role: KeycloakRole) => (
                                <Space>
                                    <Text strong>{name}</Text>
                                    <Tag color={role.custom ? "blue" : "default"}>{role.custom ? "Custom" : "Predefined"}</Tag>
                                </Space>
                            ),
                        },
                        {
                            title: "Allowed Operations",
                            key: "operations",
                            render: (_: unknown, role: KeycloakRole) => {
                                const customRole = customRoleByName.get(role.name);
                                if (!customRole) {
                                    return role.name === "kms-system-admin" ? (
                                        <Tag color="red">All operations, all keys</Tag>
                                    ) : (
                                        <Text type="secondary">Built-in policy</Text>
                                    );
                                }
                                return (
                                    <Space wrap>
                                        {customRole.operations.map((operation) => <Tag key={operation}>{operation}</Tag>)}
                                    </Space>
                                );
                            },
                        },
                        {
                            title: "Action",
                            key: "action",
                            render: (_: unknown, role: KeycloakRole) => (
                                <Popconfirm
                                    title={`Delete ${role.name}?`}
                                    description="This removes the role from Keycloak. Custom role policies are removed from KMS as well."
                                    okText="Delete"
                                    okButtonProps={{ danger: true }}
                                    onConfirm={() => void handleDelete(role.name)}
                                >
                                    <Button danger size="small" loading={deletingRole === role.name}>
                                        Delete
                                    </Button>
                                </Popconfirm>
                            ),
                        },
                    ]}
                />
            </Card>

            <Divider />

            <Table
                loading={loading}
                dataSource={roles}
                rowKey="name"
                pagination={{ pageSize: 10 }}
                columns={[
                    {
                        title: "Role",
                        dataIndex: "name",
                        sorter: (a, b) => a.name.localeCompare(b.name),
                    },
                    {
                        title: "Description",
                        dataIndex: "description",
                        render: (value?: string) => value || <Text type="secondary">No description</Text>,
                    },
                    {
                        title: "Allowed Operations",
                        dataIndex: "operations",
                        render: (items: string[]) => (
                            <Space wrap>{items.map((operation) => <Tag key={operation}>{operation}</Tag>)}</Space>
                        ),
                    },
                ]}
            />
        </Space>
    );
}

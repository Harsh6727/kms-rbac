import { Alert, Button, Form, Input, Modal, Select, Space, Switch, Table, Tag } from "antd";
import { useCallback, useEffect, useState } from "react";
import { useAuth } from "../contexts/AuthContextCore";
import { useRbacGuard } from "../hooks/useRbacGuard";
import type { CreateRbacUserRequest, KeycloakRole, KeycloakUser } from "../types/rbac";
import { createRbacUser, fetchRbacRoles, fetchRbacUsers, fetchUserRoles, updateRbacUser } from "../utils/utils";

export default function UserManagement() {
    useRbacGuard("can_manage_users");
    const { serverUrl, idToken } = useAuth();
    const [users, setUsers] = useState<KeycloakUser[]>([]);
    const [roles, setRoles] = useState<KeycloakRole[]>([]);
    const [userRoles, setUserRoles] = useState<Record<string, string[]>>({});
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [feedback, setFeedback] = useState<{ type: "success" | "error"; message: string } | null>(null);
    const [search, setSearch] = useState("");
    const [createVisible, setCreateVisible] = useState(false);
    const [form] = Form.useForm();

    const loadUsers = useCallback(async () => {
        if (!serverUrl || !idToken) return;
        setLoading(true);
        setError(null);
        try {
            const [nextUsers, nextRoles] = await Promise.all([fetchRbacUsers(serverUrl, idToken), fetchRbacRoles(serverUrl, idToken)]);
            setUsers(nextUsers);
            setRoles(nextRoles);
            const roleEntries = await Promise.all(
                nextUsers
                    .filter((user) => user.id)
                    .map(async (user) => [user.id, await fetchUserRoles(serverUrl, idToken, user.id ?? "")] as const),
            );
            setUserRoles(Object.fromEntries(roleEntries.filter(([id]) => id)));
        } catch {
            setError("Failed to load users.");
        } finally {
            setLoading(false);
        }
    }, [idToken, serverUrl]);

    useEffect(() => {
        void loadUsers();
    }, [loadUsers]);

    const handleCreate = async (values: CreateRbacUserRequest) => {
        if (!serverUrl || !idToken) return;
        try {
            await createRbacUser(serverUrl, idToken, values);
            setFeedback({ type: "success", message: `User ${values.username} created.` });
            setCreateVisible(false);
            form.resetFields();
            await loadUsers();
        } catch {
            setFeedback({ type: "error", message: "Failed to create user." });
        }
    };

    const handleToggleEnabled = async (user: KeycloakUser) => {
        if (!serverUrl || !idToken || !user.id) return;
        try {
            await updateRbacUser(serverUrl, idToken, user.id, { enabled: !user.enabled });
            setFeedback({ type: "success", message: user.enabled ? "User disabled." : "User enabled." });
            await loadUsers();
        } catch {
            setFeedback({ type: "error", message: "Failed to update user." });
        }
    };

    const filteredUsers = users.filter((user) => {
        const needle = search.toLowerCase();
        return [user.username, user.email, user.id].some((value) => value?.toLowerCase().includes(needle));
    });

    return (
        <>
            {error && <Alert type="error" message={error} style={{ marginBottom: 16 }} />}
            {feedback && <Alert type={feedback.type} message={feedback.message} showIcon closable onClose={() => setFeedback(null)} style={{ marginBottom: 16 }} />}
            <Space style={{ marginBottom: 16 }}>
                <Button type="primary" onClick={() => setCreateVisible(true)}>
                    Create User
                </Button>
                <Input.Search allowClear placeholder="Search users" value={search} onChange={(event) => setSearch(event.target.value)} style={{ width: 280 }} />
            </Space>
            <Table
                loading={loading}
                dataSource={filteredUsers}
                rowKey={(record) => record.id ?? record.username ?? ""}
                pagination={{ pageSize: 20 }}
                columns={[
                    { title: "Username", dataIndex: "username", key: "username", sorter: (a, b) => (a.username ?? "").localeCompare(b.username ?? "") },
                    { title: "Email", dataIndex: "email", key: "email", sorter: (a, b) => (a.email ?? "").localeCompare(b.email ?? "") },
                    {
                        title: "Roles",
                        key: "roles",
                        render: (_: unknown, user: KeycloakUser) => {
                            const currentRoles = userRoles[user.id ?? ""] ?? [];
                            return currentRoles.length ? (
                                <Space wrap>{currentRoles.map((role) => <Tag key={role}>{role}</Tag>)}</Space>
                            ) : (
                                <Tag color="default">none</Tag>
                            );
                        },
                    },
                    {
                        title: "Status",
                        dataIndex: "enabled",
                        key: "enabled",
                        render: (enabled: boolean) => <Tag color={enabled ? "green" : "red"}>{enabled ? "Enabled" : "Disabled"}</Tag>,
                    },
                    {
                        title: "Actions",
                        key: "actions",
                        render: (_: unknown, user: KeycloakUser) => (
                            <Button size="small" danger={user.enabled} onClick={() => void handleToggleEnabled(user)}>
                                {user.enabled ? "Disable" : "Enable"}
                            </Button>
                        ),
                    },
                ]}
            />
            <Modal title="Create User" open={createVisible} onCancel={() => setCreateVisible(false)} onOk={() => form.submit()}>
                <Form form={form} layout="vertical" onFinish={handleCreate} initialValues={{ enabled: true, temporary_password: true, roles: ["kms-user"] }}>
                    <Form.Item name="username" label="Username" rules={[{ required: true }]}>
                        <Input />
                    </Form.Item>
                    <Form.Item name="email" label="Email" rules={[{ required: true, type: "email" }]}>
                        <Input />
                    </Form.Item>
                    <Form.Item name="password" label="Initial Password" rules={[{ required: true, min: 8 }]}>
                        <Input.Password />
                    </Form.Item>
                    <Form.Item name="temporary_password" label="Require password change on first login" valuePropName="checked">
                        <Switch />
                    </Form.Item>
                    <Form.Item name="roles" label="Initial KMS Roles" rules={[{ required: true }]}>
                        <Select
                            mode="multiple"
                            options={roles.filter((role) => role.assignable).map((role) => ({ value: role.name, label: role.name }))}
                        />
                    </Form.Item>
                    <Form.Item name="enabled" label="Enabled" valuePropName="checked">
                        <Switch />
                    </Form.Item>
                </Form>
            </Modal>
        </>
    );
}

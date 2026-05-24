import { Alert, Button, Form, Input, Modal, Select, Space, Spin, Table, Tag } from "antd";
import { useCallback, useEffect, useState } from "react";
import { useAuth } from "../contexts/AuthContextCore";
import { useRbacGuard } from "../hooks/useRbacGuard";
import { createKeyGrant, deleteKeyGrant, fetchKeyGrants, fetchRbacKeys, fetchRbacUsers } from "../utils/utils";
import type { GrantEntry, KeycloakUser, RbacKeyEntry } from "../types/rbac";

const ALL_OPERATIONS = ["Create", "Get", "Encrypt", "Decrypt", "Sign", "Destroy", "Import", "Export", "Locate", "DeriveKey", "GetAttributes"];

export default function KeyManagement() {
    useRbacGuard();
    const { serverUrl, idToken, rbacMe } = useAuth();
    const [keys, setKeys] = useState<RbacKeyEntry[]>([]);
    const [total, setTotal] = useState(0);
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [feedback, setFeedback] = useState<{ type: "success" | "error"; message: string } | null>(null);
    const [search, setSearch] = useState("");
    const [scope, setScope] = useState<string | undefined>(undefined);
    const [page, setPage] = useState(1);
    const pageSize = 20;
    const [grantVisible, setGrantVisible] = useState(false);
    const [grantKeyId, setGrantKeyId] = useState<string | null>(null);
    const [grants, setGrants] = useState<GrantEntry[]>([]);
    const [grantUsers, setGrantUsers] = useState<KeycloakUser[]>([]);
    const [grantLoading, setGrantLoading] = useState(false);
    const [form] = Form.useForm();

    const canManageGrants = rbacMe?.capabilities.can_manage_own_grants ?? false;

    const loadKeys = useCallback(
        async (nextPage: number) => {
            if (!serverUrl || !idToken) return;
            setLoading(true);
            setError(null);
            try {
                const response = await fetchRbacKeys(serverUrl, idToken, {
                    first: (nextPage - 1) * pageSize,
                    max: pageSize,
                    scope,
                });
                setKeys(response.objects);
                setTotal(response.total);
            } catch {
                setError("Failed to load keys.");
            } finally {
                setLoading(false);
            }
        },
        [idToken, scope, serverUrl],
    );

    useEffect(() => {
        void loadKeys(page);
    }, [loadKeys, page]);

    const openGrants = async (keyId: string) => {
        if (!serverUrl || !idToken) return;
        setGrantKeyId(keyId);
        setGrantVisible(true);
        setGrantLoading(true);
        try {
            const [nextGrants, nextUsers] = await Promise.all([fetchKeyGrants(serverUrl, idToken, keyId), fetchRbacUsers(serverUrl, idToken)]);
            setGrants(nextGrants);
            setGrantUsers(nextUsers);
        } catch {
            setFeedback({ type: "error", message: "Failed to load grants or users." });
        } finally {
            setGrantLoading(false);
        }
    };

    const reloadGrants = async (keyId: string) => {
        if (!serverUrl || !idToken) return;
        setGrants(await fetchKeyGrants(serverUrl, idToken, keyId));
    };

    const handleGrantCreate = async (values: { user_id: string; operations: string[] }) => {
        if (!grantKeyId || !serverUrl || !idToken) return;
        try {
            await createKeyGrant(serverUrl, idToken, grantKeyId, values);
            setFeedback({ type: "success", message: `Grant created for ${values.user_id}.` });
            form.resetFields();
            await reloadGrants(grantKeyId);
        } catch {
            setFeedback({ type: "error", message: "Failed to create grant. Check that the user exists and the operation is valid." });
        }
    };

    const handleGrantDelete = async (keyId: string, userId: string) => {
        if (!serverUrl || !idToken) return;
        try {
            await deleteKeyGrant(serverUrl, idToken, keyId, userId);
            setFeedback({ type: "success", message: `Grant revoked for ${userId}.` });
            await reloadGrants(keyId);
        } catch {
            setFeedback({ type: "error", message: "Failed to revoke grant." });
        }
    };

    const filteredKeys = keys.filter((key) => {
        const needle = search.toLowerCase();
        return [key.object_id, key.owner_id, key.state, key.scope].some((value) => value.toLowerCase().includes(needle));
    });

    const grantUserOptions = grantUsers
        .map((user) => {
            const value = user.email ?? user.username ?? user.id ?? "";
            return value ? { value, label: `${user.username ?? value}${user.email && user.email !== user.username ? ` (${user.email})` : ""}` } : null;
        })
        .filter((option): option is { value: string; label: string } => option !== null);

    return (
        <>
            {error && <Alert type="error" message={error} style={{ marginBottom: 16 }} />}
            {feedback && <Alert type={feedback.type} message={feedback.message} showIcon closable onClose={() => setFeedback(null)} style={{ marginBottom: 16 }} />}
            <Space style={{ marginBottom: 16 }} wrap>
                <Input.Search allowClear placeholder="Search keys" value={search} onChange={(event) => setSearch(event.target.value)} style={{ width: 300 }} />
                <Select
                    allowClear
                    placeholder="Scope"
                    value={scope}
                    onChange={(value) => {
                        setScope(value);
                        setPage(1);
                    }}
                    style={{ width: 160 }}
                    options={[
                        { value: "accessible", label: "Accessible" },
                        { value: "owned", label: "Owned" },
                        { value: "granted", label: "Granted" },
                        ...(rbacMe?.capabilities.can_see_all_keys ? [{ value: "all", label: "All" }] : []),
                    ]}
                />
            </Space>
            <Table
                loading={loading}
                dataSource={filteredKeys}
                rowKey="object_id"
                pagination={{ total, pageSize, current: page, onChange: setPage }}
                columns={[
                    { title: "Object ID", dataIndex: "object_id", key: "object_id", ellipsis: true, sorter: (a, b) => a.object_id.localeCompare(b.object_id) },
                    { title: "Owner", dataIndex: "owner_id", key: "owner_id", sorter: (a, b) => a.owner_id.localeCompare(b.owner_id) },
                    { title: "State", dataIndex: "state", key: "state", render: (state: string) => <Tag>{state}</Tag>, sorter: (a, b) => a.state.localeCompare(b.state) },
                    { title: "Scope", dataIndex: "scope", key: "scope", sorter: (a, b) => a.scope.localeCompare(b.scope) },
                    {
                        title: "Actions",
                        key: "actions",
                        render: (_: unknown, record: RbacKeyEntry) => (
                            <Space>
                                {canManageGrants && (
                                    <Button size="small" onClick={() => void openGrants(record.object_id)}>
                                        Manage Grants
                                    </Button>
                                )}
                            </Space>
                        ),
                    },
                ]}
            />
            <Modal title={`Grants for ${grantKeyId ?? ""}`} open={grantVisible} onCancel={() => setGrantVisible(false)} footer={null} width={700}>
                {grantLoading ? (
                    <Spin />
                ) : (
                    <>
                        <Table
                            dataSource={grants}
                            rowKey="user_id"
                            pagination={false}
                            columns={[
                                { title: "User", dataIndex: "user_id", key: "user_id" },
                                {
                                    title: "Operations",
                                    dataIndex: "operations",
                                    key: "operations",
                                    render: (operations: string[]) => operations.map((operation) => <Tag key={operation}>{operation}</Tag>),
                                },
                                {
                                    title: "Action",
                                    key: "action",
                                    render: (_: unknown, grant: GrantEntry) => (
                                        <Button danger size="small" onClick={() => void handleGrantDelete(grantKeyId ?? "", grant.user_id)}>
                                            Revoke
                                        </Button>
                                    ),
                                },
                            ]}
                        />
                        <Form form={form} layout="inline" onFinish={handleGrantCreate} style={{ marginTop: 16 }}>
                            <Form.Item name="user_id" rules={[{ required: true }]}>
                                <Select
                                    showSearch
                                    placeholder="Select user"
                                    style={{ minWidth: 240 }}
                                    optionFilterProp="label"
                                    options={grantUserOptions}
                                />
                            </Form.Item>
                            <Form.Item name="operations" rules={[{ required: true }]}>
                                <Select
                                    mode="multiple"
                                    placeholder="Operations"
                                    style={{ minWidth: 200 }}
                                    options={ALL_OPERATIONS.map((operation) => ({ value: operation, label: operation }))}
                                />
                            </Form.Item>
                            <Form.Item>
                                <Button type="primary" htmlType="submit">
                                    Grant
                                </Button>
                            </Form.Item>
                        </Form>
                    </>
                )}
            </Modal>
        </>
    );
}

import { Alert, Button, Input, Select, Space, Table, Tag } from "antd";
import { useCallback, useEffect, useState } from "react";
import { useAuth } from "../contexts/AuthContextCore";
import { useRbacGuard } from "../hooks/useRbacGuard";
import type { KeycloakRole, KeycloakUser } from "../types/rbac";
import { assignUserRole, fetchRbacRoles, fetchRbacUsers, fetchUserRoles, removeUserRole } from "../utils/utils";

export default function RoleAssignment() {
    useRbacGuard("can_assign_roles");
    const { serverUrl, idToken } = useAuth();
    const [users, setUsers] = useState<KeycloakUser[]>([]);
    const [roles, setRoles] = useState<KeycloakRole[]>([]);
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [feedback, setFeedback] = useState<{ type: "success" | "error"; message: string } | null>(null);
    const [search, setSearch] = useState("");
    const [selectedRoles, setSelectedRoles] = useState<Record<string, string[]>>({});
    const [selectedRemoveRoles, setSelectedRemoveRoles] = useState<Record<string, string | undefined>>({});
    const [userRoles, setUserRoles] = useState<Record<string, string[]>>({});

    const load = useCallback(async () => {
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
            setError("Failed to load users or roles.");
        } finally {
            setLoading(false);
        }
    }, [idToken, serverUrl]);

    useEffect(() => {
        void load();
    }, [load]);

    const handleAssign = async (userId: string) => {
        if (!serverUrl || !idToken || !userId) return;
        const toAssign = selectedRoles[userId] ?? [];
        if (!toAssign.length) return;
        const alreadyAssigned = toAssign.filter((role) => (userRoles[userId] ?? []).includes(role));
        if (alreadyAssigned.length > 0) {
            setFeedback({ type: "error", message: `Already assigned: ${alreadyAssigned.join(", ")}.` });
            setSelectedRoles((previous) => ({
                ...previous,
                [userId]: toAssign.filter((role) => !alreadyAssigned.includes(role)),
            }));
            return;
        }
        try {
            await assignUserRole(serverUrl, idToken, userId, toAssign);
            setFeedback({ type: "success", message: `Assigned ${toAssign.join(", ")}.` });
            setSelectedRoles((previous) => ({ ...previous, [userId]: [] }));
            setUserRoles((previous) => ({
                ...previous,
                [userId]: [...new Set([...(previous[userId] ?? []), ...toAssign])].sort(),
            }));
        } catch (error) {
            const message = error instanceof Error && error.message.includes("409")
                ? "Role is already assigned."
                : "Failed to assign roles.";
            setFeedback({ type: "error", message });
        }
    };

    const handleRemove = async (userId: string, role: string) => {
        if (!serverUrl || !idToken || !userId) return;
        try {
            await removeUserRole(serverUrl, idToken, userId, role);
            setFeedback({ type: "success", message: `Role ${role} removed.` });
            setSelectedRemoveRoles((previous) => ({ ...previous, [userId]: undefined }));
            setUserRoles((previous) => ({
                ...previous,
                [userId]: (previous[userId] ?? []).filter((currentRole) => currentRole !== role),
            }));
        } catch (error) {
            const message = error instanceof Error && error.message.includes("404")
                ? "Role is not assigned."
                : "Failed to remove role.";
            setFeedback({ type: "error", message });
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
            <Input.Search allowClear placeholder="Search users" value={search} onChange={(event) => setSearch(event.target.value)} style={{ width: 320, marginBottom: 16 }} />
            <Table
                loading={loading}
                dataSource={filteredUsers}
                rowKey={(record) => record.id ?? record.username ?? ""}
                pagination={{ pageSize: 20 }}
                columns={[
                    { title: "Username", dataIndex: "username", key: "username", sorter: (a, b) => (a.username ?? "").localeCompare(b.username ?? "") },
                    { title: "Email", dataIndex: "email", key: "email", sorter: (a, b) => (a.email ?? "").localeCompare(b.email ?? "") },
                    {
                        title: "Current Roles",
                        key: "current_roles",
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
                        title: "Assign Role",
                        key: "assign",
                        render: (_: unknown, user: KeycloakUser) => {
                            const userId = user.id ?? "";
                            const currentRoles = userRoles[userId] ?? [];
                            return (
                                <Space>
                                    <Select
                                        mode="multiple"
                                        style={{ minWidth: 220 }}
                                        placeholder="Select roles"
                                        value={selectedRoles[userId] ?? []}
                                        onChange={(value) => setSelectedRoles((previous) => ({ ...previous, [userId]: value }))}
                                        options={roles
                                            .filter((role) => role.assignable && !currentRoles.includes(role.name))
                                            .map((role) => ({ value: role.name, label: role.name }))}
                                    />
                                    <Button type="primary" size="small" onClick={() => void handleAssign(userId)}>
                                        Assign
                                    </Button>
                                </Space>
                            );
                        },
                    },
                    {
                        title: "Remove Role",
                        key: "remove",
                        render: (_: unknown, user: KeycloakUser) => {
                            const userId = user.id ?? "";
                            const removableRoles = userRoles[userId] ?? [];
                            return (
                                <Space>
                                    <Select
                                        style={{ minWidth: 180 }}
                                        placeholder="Select role"
                                        value={selectedRemoveRoles[userId]}
                                        onChange={(role: string) => setSelectedRemoveRoles((previous) => ({ ...previous, [userId]: role }))}
                                        options={removableRoles.map((role) => ({ value: role, label: role }))}
                                    />
                                    <Button
                                        danger
                                        size="small"
                                        disabled={!selectedRemoveRoles[userId]}
                                        onClick={() => void handleRemove(userId, selectedRemoveRoles[userId] ?? "")}
                                    >
                                        Remove
                                    </Button>
                                </Space>
                            );
                        },
                    },
                ]}
            />
        </>
    );
}

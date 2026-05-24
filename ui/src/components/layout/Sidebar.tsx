import { Layout, Menu, MenuProps, Tooltip } from "antd";
import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "../../contexts/AuthContextCore";
import { useBranding } from "../../contexts/useBranding";
import { MenuItem, getMenuItems } from "../../menuItems.tsx";
import { AuthMethod, fetchAuthMethod, getNoTTLVRequest } from "../../utils/utils.ts";

const { Sider } = Layout;
const DEFAULT_SIDEBAR_WIDTH = 280;
const MIN_SIDEBAR_WIDTH = 220;
const MAX_SIDEBAR_WIDTH = 440;
const COLLAPSED_SIDEBAR_WIDTH = 64;

interface LevelKeysProps {
    key?: string;
    children?: LevelKeysProps[];
}

const Sidebar: React.FC<{ isFips?: boolean }> = ({ isFips = false }) => {
    const [collapsed, setCollapsed] = useState(false);
    const [sidebarWidth, setSidebarWidth] = useState(DEFAULT_SIDEBAR_WIDTH);
    const resizeStartX = useRef(0);
    const resizeStartWidth = useRef(DEFAULT_SIDEBAR_WIDTH);
    const navigate = useNavigate();
    const [stateOpenKeys, setStateOpenKeys] = useState<string[]>([]);
    const branding = useBranding();
    const menuItems = useMemo(
        () => getMenuItems({ enableCovercrypt: branding.enableCovercrypt, pqcLabel: branding.pqcLabel, isFips }),
        [branding.enableCovercrypt, branding.pqcLabel, isFips],
    );
    const [processedMenuItems, setProcessedMenuItems] = useState<MenuItem[]>(menuItems);
    const { idToken, rbacMe, serverUrl } = useAuth();

    // Process menu items to disable "Create" and "Import" options based on access rights
    const processMenuItems = useCallback(
        (hasCreateAccess: boolean) => {
            const processItems = (items: MenuItem[]): MenuItem[] => {
                return items.map((item) => {
                    const newItem = { ...item };

                    // Check if item is a Create item
                    const isCreateItem =
                        item.key && (item.key.includes("/create") || item.key.includes("/create-") || item.label === "Create");

                    // // Check if item is an Import item
                    const isImportItem =
                        item.key && (item.key.includes("/import") || item.key.includes("/import-") || item.label === "Import");

                    // // Handle disabled state based on access rights
                    if (isCreateItem || isImportItem) {
                        newItem.disabled = !hasCreateAccess;
                    }

                    // Process children recursively if they exist
                    if (newItem.children) {
                        newItem.children = processItems(newItem.children);
                    }
                    return newItem;
                });
            };

            setProcessedMenuItems(processItems(menuItems));
        },
        [menuItems],
    );

    const fetchCreatePermission = useCallback(async () => {
        try {
            const response = await getNoTTLVRequest("/access/create", idToken, serverUrl);
            processMenuItems(response.has_create_permission);
        } catch {
            processMenuItems(false);
        }
    }, [idToken, serverUrl, processMenuItems]);

    useEffect(() => {
        (async () => {
            let method: AuthMethod | null = null;
            try {
                method = await fetchAuthMethod(serverUrl);
            } catch {
                /* ignore */
            }
            // In no-auth mode ("None") grant create/import access immediately
            // without calling the permissions API. Also grant if the auth method
            // could not be determined (e.g. server not yet reachable).
            if (method === "None" || method === null) {
                processMenuItems(true);
            } else {
                fetchCreatePermission();
            }
        })();
    }, [fetchCreatePermission, idToken, serverUrl, processMenuItems]);

    const getLevelKeys = (items1: LevelKeysProps[]) => {
        const key: Record<string, number> = {};
        const func = (items2: LevelKeysProps[], level = 1) => {
            items2.forEach((item) => {
                if (item.key) {
                    key[item.key] = level;
                }
                if (item.children) {
                    func(item.children, level + 1);
                }
            });
        };
        func(items1);
        return key;
    };

    const levelKeys = getLevelKeys(menuItems as LevelKeysProps[]);

    const onOpenChange: MenuProps["onOpenChange"] = (openKeys: string[]) => {
        const currentOpenKey = openKeys.find((key) => stateOpenKeys.indexOf(key) === -1);
        // open
        if (currentOpenKey !== undefined) {
            const repeatIndex = openKeys
                .filter((key: string) => key !== currentOpenKey)
                .findIndex((key: string) => levelKeys[key] === levelKeys[currentOpenKey]);

            setStateOpenKeys(
                openKeys
                    .filter((_, index: number) => index !== repeatIndex)
                    .filter((key: string) => levelKeys[key] <= levelKeys[currentOpenKey]),
            );
        } else {
            // close
            setStateOpenKeys(openKeys);
        }
    };

    const filteredMenuItems = useMemo(() => {
        const capabilities = rbacMe?.capabilities;
        const canShowItem = (item: MenuItem): boolean => {
            if (!rbacMe) return true;
            if (item.key === "/users" || item.key === "/roles" || item.key === "/custom-roles") {
                return capabilities?.can_manage_users ?? false;
            }
            if (item.key === "/keys") {
                return !(capabilities?.service_account ?? false);
            }
            if (item.key === "/grants") {
                return capabilities?.can_manage_own_grants ?? false;
            }
            if (item.key === "access-rights/grant" || item.key === "access-rights/revoke" || item.key === "access-rights/list") {
                return capabilities?.can_manage_own_grants ?? false;
            }
            return true;
        };
        const filterItems = (items: MenuItem[]): MenuItem[] =>
            items
                .filter(canShowItem)
                .map((item) => ({
                    ...item,
                    children: item.children ? filterItems(item.children) : undefined,
                }))
                .filter((item) => !item.children || item.children.length > 0);

        return filterItems(processedMenuItems);
    }, [processedMenuItems, rbacMe]);

    const modifiedMenuItems = filteredMenuItems.map((item) => ({
        ...item,
        label: collapsed ? <Tooltip title={item.label}>{item.icon ? item.icon : item.collapsedlabel}</Tooltip> : item.label,
    }));

    const startResize = useCallback(
        (event: React.MouseEvent<HTMLDivElement>) => {
            if (collapsed) return;
            event.preventDefault();
            resizeStartX.current = event.clientX;
            resizeStartWidth.current = sidebarWidth;

            const onMouseMove = (moveEvent: MouseEvent) => {
                const nextWidth = resizeStartWidth.current + moveEvent.clientX - resizeStartX.current;
                setSidebarWidth(Math.min(MAX_SIDEBAR_WIDTH, Math.max(MIN_SIDEBAR_WIDTH, nextWidth)));
            };
            const onMouseUp = () => {
                document.removeEventListener("mousemove", onMouseMove);
                document.removeEventListener("mouseup", onMouseUp);
                document.body.style.cursor = "";
                document.body.style.userSelect = "";
            };

            document.body.style.cursor = "col-resize";
            document.body.style.userSelect = "none";
            document.addEventListener("mousemove", onMouseMove);
            document.addEventListener("mouseup", onMouseUp);
        },
        [collapsed, sidebarWidth],
    );

    return (
        <Sider
            collapsible
            collapsed={collapsed}
            width={sidebarWidth}
            collapsedWidth={COLLAPSED_SIDEBAR_WIDTH}
            onCollapse={setCollapsed}
            className="h-full"
            theme={branding.menuTheme ?? "light"}
            style={{
                position: "sticky",
                top: 0,
                height: "calc(100vh - 64px)",
                overflow: "hidden",
                flex: `0 0 ${collapsed ? COLLAPSED_SIDEBAR_WIDTH : sidebarWidth}px`,
                maxWidth: collapsed ? COLLAPSED_SIDEBAR_WIDTH : MAX_SIDEBAR_WIDTH,
                minWidth: collapsed ? COLLAPSED_SIDEBAR_WIDTH : MIN_SIDEBAR_WIDTH,
                width: collapsed ? COLLAPSED_SIDEBAR_WIDTH : sidebarWidth,
            }}
        >
            <Menu
                mode="inline"
                defaultSelectedKeys={["1"]}
                defaultOpenKeys={["access-rights"]}
                openKeys={stateOpenKeys}
                onOpenChange={onOpenChange}
                items={modifiedMenuItems}
                onClick={({ key }: { key: string }) => navigate(key)}
                className="h-full border-r-0"
                style={{
                    fontWeight: "500",
                    height: "100%",
                    overflowX: "hidden",
                    overflowY: "auto",
                    paddingRight: collapsed ? 0 : 8,
                }}
            />
            {!collapsed && (
                <div
                    aria-label="Resize sidebar"
                    role="separator"
                    onMouseDown={startResize}
                    style={{
                        position: "absolute",
                        top: 0,
                        right: 0,
                        width: 8,
                        height: "100%",
                        cursor: "col-resize",
                        zIndex: 2,
                    }}
                />
            )}
        </Sider>
    );
};

export default Sidebar;

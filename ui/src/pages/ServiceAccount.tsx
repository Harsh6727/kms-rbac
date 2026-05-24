import { Result } from "antd";

export default function ServiceAccount() {
    return (
        <Result
            status="info"
            title="Service Account"
            subTitle={
                "This account is configured for service/API access. Management actions are unavailable. " +
                "Use an assigned human administrator account to manage keys, users, roles, and grants."
            }
        />
    );
}

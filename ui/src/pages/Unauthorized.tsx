import { Button, Result } from "antd";
import { useNavigate } from "react-router-dom";

export default function Unauthorized() {
    const navigate = useNavigate();

    return (
        <Result
            status="403"
            title="Access Denied"
            subTitle="You do not have permission to view this page."
            extra={
                <Button type="primary" onClick={() => navigate("/dashboard")}>
                    Go to Dashboard
                </Button>
            }
        />
    );
}

import { useEffect } from "react";
import { useNavigate } from "react-router-dom";

export default function KeyGrants() {
    const navigate = useNavigate();

    useEffect(() => {
        navigate("/keys");
    }, [navigate]);

    return null;
}

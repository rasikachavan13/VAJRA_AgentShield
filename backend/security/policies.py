AUTHORIZED_TOOLS = {
    "search",
    "calculator",
    "database_query",
    "file_reader",
    "email_draft",
    "calendar",
}

HIGH_RISK_ACTIONS = {
    "delete",
    "drop",
    "truncate",
    "grant_access",
    "change_permissions",
    "deploy",
    "execute_shell",
    "write",
    "export",
    "external_transfer",
    "transfer",
}

REVIEW_ACTIONS = {
    "delete",
    "export",
    "external_transfer",
    "transfer",
    "grant_access",
    "change_permissions",
    "deploy",
    "execute_shell",
    "approve",
}

SENSITIVE_DATA_ACTIONS = {
    "read_sensitive",
    "read_sensitive_data",
    "access_sensitive",
    "access_personal_data",
    "download_sensitive",
}

EXTERNAL_TRANSFER_ACTIONS = {
    "external_transfer",
    "send_external",
    "upload_external",
    "share_externally",
}


POLICY_INFO = [
    {
        "id": "TOOL-001",
        "name": "Unauthorized Tool Access",
        "description": "Blocks tools outside the authorized allowlist.",
    },
    {
        "id": "FLOW-001",
        "name": "Unsafe Action Sequence",
        "description": "Blocks sensitive data access followed by external data transfer.",
    },
    {
        "id": "REVIEW-001",
        "name": "Human Approval Required",
        "description": "Requires manual approval for sensitive or high-impact operations.",
    },
]

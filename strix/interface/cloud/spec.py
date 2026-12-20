"""Declarative command table for `strix cloud`.

Each command maps one CLI verb to one managed API operation. The runner
builds the argument parser and the HTTP request from this table, so the
CLI surface stays aligned with the OpenAPI specification.
"""

from __future__ import annotations

from argparse import SUPPRESS
from dataclasses import dataclass

from strix.interface.cloud import arguments


@dataclass(frozen=True)
class P:
    """One command parameter.

    ``kind`` is one of ``str``, ``int``, ``float``, ``bool``, ``list``, ``json``,
    or ``json-list``.
    """

    name: str
    kind: str = "str"
    required: bool = False
    help: str = ""
    # Command-line name when the field name collides with a common option.
    flag: str | None = None


@dataclass(frozen=True)
class Cmd:
    method: str
    path: str
    help: str
    query: tuple[P, ...] = ()
    body: tuple[P, ...] = ()
    binary: bool = False
    wait_path: str | None = None
    # When true, `--wait` polls GET on this same path until the status is final.
    wait_self: bool = False
    # Response field that holds a URL a person must open, for example a hosted
    # checkout page. The runner opens the browser for an interactive terminal
    # and always prints the URL.
    link: str | None = None
    # Caller retries for this mutation must carry one stable opaque key. The
    # platform binds it to the authenticated actor and exact request body.
    idempotent: bool = False


_SCAN_START_BODY = (
    P(
        "engagement_type",
        help=("Test category: code_review, live_test, internal_infra, or compliance_pentest."),
    ),
    P("domain_ids", "list", help="Domain asset IDs to test."),
    P("domain_paths", "json", help="JSON map of domain ID to start paths."),
    P("repository_ids", "list", help="Repository asset IDs to test."),
    P("repository_branches", "json", help="JSON map of repository ID to branch."),
    P("credentials", "json", help="JSON list of credential objects."),
    P(
        "headers",
        "json",
        help='JSON array of target header objects: [{"name":"...","value":"...","notes":"..."}].',
    ),
    P("concerns", help="Free-form security concerns to investigate."),
    P("focus", help="Free-form focus instructions for the agents."),
    P("context", help="Extra context about the target."),
    P("upload_ids", "list", help="Upload IDs to attach to the scan."),
    P("connector_id", help="Network connector ID for internal targets."),
    P("internal_targets", "list", help="Internal IP addresses or ranges."),
    P("org_knowledge_enabled", "bool", help="Use the organization knowledge base."),
    P("notify_on_completion", "bool", help="Send an email when the scan completes."),
    P("notification_emails", "list", help="Extra notification email addresses."),
    P("scan_tier", help=SUPPRESS),
    P("model_config_id", help="Self-hosted only: model configuration ID to run with."),
    P("max_budget_usd", "float", help="Self-hosted only: budget limit for the scan in USD."),
)

_TEST_USER_ADD_BODY = (
    P("label", required=True, help="Display label for the test user."),
    P("username", required=True, help="Sign-in username or email address."),
    P("password", help="Sign-in password."),
    P("notes", help="Free-form notes for the agents."),
    P("login_url", help="URL of the sign-in page."),
    P("mfa_method", help="MFA method: none, totp, email_otp, or magic_link."),
    P("totp_secret", help="TOTP secret for MFA sign-in."),
    P("mfa_email", help="Email address that receives MFA codes."),
    P("scope_domain_ids", "list", help="Domain IDs where this user applies."),
)

_TEST_USER_BODY = (
    P("label", help="Display label for the test user."),
    P("username", help="Sign-in username or email address."),
    P("password", help="Sign-in password."),
    P("notes", help="Free-form notes for the agents."),
    P("login_url", help="URL of the sign-in page."),
    P("mfa_method", help="MFA method: none, totp, email_otp, or magic_link."),
    P("totp_secret", help="TOTP secret for MFA sign-in."),
    P("mfa_email", help="Email address that receives MFA codes."),
    P("scope_domain_ids", "list", help="Domain IDs where this user applies."),
)

DEFAULT_VERBS = arguments.DEFAULT_VERBS
GROUP_HELP = arguments.GROUP_HELP
_ADMIN = arguments.administrative_commands(Cmd, P)

SPEC: dict[str, dict[str, Cmd]] = {
    "scans": {
        "list": _ADMIN["scans"]["list"],
        "start": Cmd(
            "POST",
            "/scans",
            "Start a scan.",
            body=_SCAN_START_BODY,
            wait_path="/scans/{id}",
            idempotent=True,
        ),
        "get": _ADMIN["scans"]["get"],
        "delete": Cmd("DELETE", "/scans/{scanId}", "Delete a scan."),
        "agents": _ADMIN["scans"]["agents"],
        "cancel": Cmd("POST", "/scans/{scanId}/cancel", "Cancel a running scan."),
        "message": Cmd(
            "POST",
            "/scans/{scanId}/message",
            "Send a message to the scan agents.",
            body=(
                P(
                    "message",
                    help="Message text for the agents. Required unless --cancel-current is used.",
                ),
                P("cancel_current", "bool", help="Cancel the current task before delivery."),
                P("agent_id", help="Target one agent instead of the root agent."),
            ),
        ),
        "report": _ADMIN["scans"]["report"],
        "rerun": Cmd(
            "POST",
            "/scans/{scanId}/rerun",
            "Run the scan again.",
            wait_path="/scans/{id}",
            idempotent=True,
        ),
        "retest-all": Cmd(
            "POST",
            "/scans/{scanId}/retest-all",
            "Retest all open findings of a scan.",
            body=(
                P("scope", help="Retest scope."),
                P("upload_ids", "list", help="Upload IDs with updated code."),
            ),
        ),
        "retests": _ADMIN["scans"]["retests"],
        "sarif": _ADMIN["scans"]["sarif"],
        "sarif-upload": _ADMIN["scans"]["sarif-upload"],
        "template": _ADMIN["scans"]["template"],
        "trace": _ADMIN["scans"]["trace"],
        "trace-event": _ADMIN["scans"]["trace-event"],
    },
    "vulns": {
        "list": _ADMIN["vulns"]["list"],
        "get": _ADMIN["vulns"]["get"],
        "history": _ADMIN["vulns"]["history"],
        "update": _ADMIN["vulns"]["update"],
        "retest": Cmd(
            "POST",
            "/vulnerabilities/{vulnerabilityId}/retest",
            "Retest one vulnerability.",
            body=(P("upload_ids", "list", help="Upload IDs with updated code."),),
            wait_path="/scans/{id}",
        ),
        "retest-bulk": Cmd(
            "POST",
            "/vulnerabilities/retest",
            "Retest selected findings across scans. Requires scans:write. "
            "Strix groups findings by source scan and starts a retest batch for each scan. "
            "Each batch includes only the selected findings. "
            "Strix skips findings without a source scan, container image findings, "
            "findings outside the token scope, and ignored or unused findings. "
            "Strix also skips findings with a retest already running or starting. "
            "Use vulns retest for container image findings. "
            "Read each batch with strix cloud scans retests SCAN_ID. "
            "This command does not support --wait.",
            body=(
                P(
                    "vulnerability_ids",
                    "list",
                    required=True,
                    help="Finding IDs to retest. Supply at least one non-empty ID.",
                ),
            ),
        ),
        "fix-pr": _ADMIN["vulns"]["fix-pr"],
        "push": _ADMIN["vulns"]["push"],
        "push-bulk": _ADMIN["vulns"]["push-bulk"],
    },
    "domains": {
        "list": _ADMIN["domains"]["list"],
        "add": _ADMIN["domains"]["add"],
        "update": _ADMIN["domains"]["update"],
        "remove": _ADMIN["domains"]["remove"],
        "verify": _ADMIN["domains"]["verify"],
        "auto-verify": _ADMIN["domains"]["auto-verify"],
        "test-users list": Cmd(
            "GET", "/domains/{domainId}/test-users", "List the test users of a domain."
        ),
        "test-users add": Cmd(
            "POST",
            "/domains/{domainId}/test-users",
            "Add a test user to a domain.",
            body=_TEST_USER_ADD_BODY,
        ),
        "test-users update": Cmd(
            "PATCH",
            "/domains/{domainId}/test-users/{userId}",
            "Update a test user.",
            body=_TEST_USER_BODY,
        ),
        "test-users remove": Cmd(
            "DELETE", "/domains/{domainId}/test-users/{userId}", "Remove a test user."
        ),
        "test-users provision-inbox": Cmd(
            "POST",
            "/domains/{domainId}/test-users/provision-inbox",
            (
                "Provision a Strix-managed inbox for email OTP or magic-link MFA. "
                "Returns an address; it does not create a test user."
            ),
            body=(P("label", help="Optional display label for the managed inbox."),),
        ),
        "test-users inbox": Cmd(
            "GET",
            "/domains/{domainId}/test-users/{userId}/inbox",
            "List the inbox messages of a test user.",
            query=(P("limit", "int"),),
        ),
        "test-users inbox-message": Cmd(
            "GET",
            "/domains/{domainId}/test-users/{userId}/inbox/{messageId}",
            "Get one inbox message of a test user.",
        ),
        "test-users verify": Cmd(
            "POST",
            "/domains/{domainId}/test-users/{userId}/verify",
            "Verify that the test user credentials work.",
            query=(P("force"),),
            wait_self=True,
        ),
        "test-users verify-status": Cmd(
            "GET",
            "/domains/{domainId}/test-users/{userId}/verify",
            "Get the verification status of a test user.",
        ),
    },
    "repos": {
        "list": _ADMIN["repos"]["list"],
        "add": _ADMIN["repos"]["add"],
        "update": _ADMIN["repos"]["update"],
        "remove": _ADMIN["repos"]["remove"],
        "supply-chain scan": Cmd(
            "POST",
            "/repositories/{repositoryId}/supply-chain/scan",
            "Start a supply-chain scan for a repository.",
        ),
        "supply-chain summary": _ADMIN["repos"]["supply-chain summary"],
        "supply-chain findings": _ADMIN["repos"]["supply-chain findings"],
        "supply-chain components": _ADMIN["repos"]["supply-chain components"],
        "supply-chain sbom": _ADMIN["repos"]["supply-chain sbom"],
        "supply-chain policy": _ADMIN["repos"]["supply-chain policy"],
    },
    "supply-chain": _ADMIN["supply-chain"],
    "schedules": {
        "list": Cmd("GET", "/schedules", "List scan schedules."),
        "create": Cmd(
            "POST",
            "/schedules",
            "Create a scan schedule. Use --data for the fields.",
            idempotent=True,
        ),
        "get": Cmd("GET", "/schedules/{scheduleId}", "Get one schedule."),
        "update": Cmd(
            "PATCH",
            "/schedules/{scheduleId}",
            "Update a schedule. Use --data for fields that have no option.",
            body=(
                P("action", help="Lifecycle action, for example pause or resume."),
                P("cron_expression", help="Cron expression for the schedule."),
                P("timezone", help="Time zone for the cron expression."),
                P("name", help="Display name of the schedule."),
                P(
                    "max_budget_usd",
                    "float",
                    help=(
                        "Self-hosted only: budget limit per run in USD. "
                        "Use --data to set null and clear it."
                    ),
                ),
                P("scan_tier", help=SUPPRESS),
            ),
        ),
        "delete": Cmd("DELETE", "/schedules/{scheduleId}", "Delete a schedule."),
        "template": Cmd(
            "GET", "/schedules/{scheduleId}/template", "Get the schedule configuration template."
        ),
        "trigger": Cmd(
            "POST",
            "/schedules/{scheduleId}/trigger",
            "Run a schedule now.",
            idempotent=True,
        ),
    },
    "pr-reviews": {
        "list": _ADMIN["pr-reviews"]["list"],
        "get": _ADMIN["pr-reviews"]["get"],
        "findings": _ADMIN["pr-reviews"]["findings"],
        "start": Cmd(
            "POST",
            "/pr-reviews/start",
            "Start a PR review.",
            body=(
                P("provider", required=True, help="Git provider: github, gitlab, or bitbucket."),
                P("installation_id", "int", required=True, help="Provider installation ID."),
                P("repository_full_name", required=True, help="Repository full name."),
                P("pr_number", "int", required=True, help="Pull request number."),
            ),
        ),
        "settings": _ADMIN["pr-reviews"]["settings"],
        "settings update": _ADMIN["pr-reviews"]["settings update"],
    },
    "billing": _ADMIN["billing"],
    "chat": {
        "list": _ADMIN["chat"]["list"],
        "start": Cmd(
            "POST",
            "/chat",
            "Start a chat session.",
            body=(
                P("message", required=True, help="First message of the session."),
                P(
                    "repos",
                    "json",
                    help='JSON array of repository refs: [{"repoId":"...","branch":"main"}].',
                ),
                P("domain_ids", "list", help="Domain asset IDs for context."),
            ),
        ),
        "get": _ADMIN["chat"]["get"],
        "send": Cmd(
            "POST",
            "/chat/{chatId}/message",
            "Send a message in a chat session.",
            body=(
                P(
                    "message",
                    help="Message text. Required unless --cancel-current or --stop-agent is used.",
                ),
                P("cancel_current", "bool", help="Cancel the in-flight agent turn first."),
                P("stop_agent", "bool", help="Park the target agent and its descendants."),
                P(
                    "repos",
                    "json",
                    help='JSON array of repository refs: [{"repoId":"...","branch":"main"}].',
                ),
                P("agent_id", help="Target one subagent instead of the root agent."),
            ),
        ),
        "findings": _ADMIN["chat"]["findings"],
        "finding": _ADMIN["chat"]["finding"],
        "finding file": Cmd(
            "POST",
            "/chat/{chatId}/findings/{findingId}/file",
            "File a chat finding into the organization issue list.",
        ),
        "files": _ADMIN["chat"]["files"],
        "files download": _ADMIN["chat"]["files download"],
        "files archive": _ADMIN["chat"]["files archive"],
        "credentials": Cmd(
            "GET",
            "/chat/{chatId}/credentials",
            "Get the credentials of a chat session.",
            query=(P("scan_ids"),),
        ),
        "credentials set": Cmd(
            "POST",
            "/chat/{chatId}/credentials",
            "Set the credentials of a chat session.",
            body=(
                P("test_user_ids", "list", help="Test user IDs to attach."),
                P("credentials", "json", help="JSON list of credential objects."),
                P("scan_ids", "list", help="Scan IDs that use the credentials."),
            ),
        ),
        "credentials clear": Cmd(
            "DELETE", "/chat/{chatId}/credentials", "Remove the credentials of a chat session."
        ),
        "domains set": Cmd(
            "PUT",
            "/chat/{chatId}/domains",
            "Set the domains of a chat session.",
            body=(P("domain_ids", "list", help="Domain asset IDs."),),
        ),
        "terminal": Cmd(
            "POST",
            "/chat/{chatId}/terminal",
            "Run a command in the chat session sandbox.",
            body=(
                P("command", required=True, help="Shell command to run."),
                P("cwd", help="Working directory for the command."),
            ),
        ),
        "share": Cmd("POST", "/chat/{chatId}/share", "Create a share link for a chat session."),
    },
    "knowledge": _ADMIN["knowledge"],
    "org": _ADMIN["org"],
    "integrations": _ADMIN["integrations"],
    "connectors": {
        "list": _ADMIN["connectors"]["list"],
        "create": Cmd(
            "POST",
            "/connectors",
            "Create a network connector.",
            body=(P("name", required=True, help="Connector name."),),
        ),
        "get": _ADMIN["connectors"]["get"],
        "status": _ADMIN["connectors"]["status"],
        "delete": Cmd("DELETE", "/connectors/{connectorId}", "Delete a network connector."),
    },
    "webhooks": _ADMIN["webhooks"],
    "analytics": _ADMIN["analytics"],
    "audit": _ADMIN["audit"],
    "costs": _ADMIN["costs"],
    "llm-settings": _ADMIN["llm-settings"],
    "settings": _ADMIN["settings"],
    "license": _ADMIN["license"],
    "tokens": _ADMIN["tokens"],
    "uploads": {
        "request": Cmd(
            "POST",
            "/uploads/request",
            "Request an upload URL. To scan local source, prefer `strix cloud scans start "
            "--source DIR`, which packs, uploads, and starts the scan in one step.",
            body=(
                P("file_name", required=True, help="File name."),
                P("file_size", "int", required=True, help="File size in bytes."),
                P("category", help="Upload category."),
            ),
        ),
        "complete": Cmd(
            "POST",
            "/uploads/complete",
            "Mark an upload as complete.",
            body=(P("upload_id", required=True, help="Upload ID."),),
        ),
        "delete": Cmd("DELETE", "/uploads/{uploadId}", "Delete an upload."),
    },
    "workspaces": _ADMIN["workspaces"],
}

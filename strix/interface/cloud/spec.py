"""Declarative command table for `strix cloud`.

Each command maps one CLI verb to one managed API operation. The runner
builds the argument parser and the HTTP request from this table, so the
CLI surface stays aligned with the OpenAPI specification.
"""

from __future__ import annotations

from argparse import SUPPRESS

from strix.interface.cloud import arguments


Cmd = arguments.Cmd
P = arguments.P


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

_ADDITIONAL: dict[str, dict[str, Cmd]] = {
    "scans": {
        "start": Cmd(
            "POST",
            "/scans",
            "Start a scan.",
            body=_SCAN_START_BODY,
            wait_path="/scans/{id}",
            idempotent=True,
        ),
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
    },
    "vulns": {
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
    },
    "domains": {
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
        "supply-chain scan": Cmd(
            "POST",
            "/repositories/{repositoryId}/supply-chain/scan",
            "Start a supply-chain scan for a repository.",
        ),
    },
    "schedules": {
        "create": Cmd(
            "POST",
            "/schedules",
            "Create a scan schedule. Use --data for the fields.",
            idempotent=True,
        ),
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
        "trigger": Cmd(
            "POST",
            "/schedules/{scheduleId}/trigger",
            "Run a schedule now.",
            idempotent=True,
        ),
    },
    "pr-reviews": {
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
    },
    "chat": {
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
    },
    "connectors": {
        "create": Cmd(
            "POST",
            "/connectors",
            "Create a network connector.",
            body=(P("name", required=True, help="Connector name."),),
        ),
        "delete": Cmd("DELETE", "/connectors/{connectorId}", "Delete a network connector."),
    },
}

SPEC = arguments.command_catalog(Cmd, P, _ADDITIONAL)

"""End-to-end: MCP client → HTTP → Router (policy gate) → HTTP → vendor.

The deployment-shaped proof that every leg works stitched together:

    SDK MCP client
        --HTTP--> ODIS Router (built via cli.build_router, OPA gate)
            --HTTP--> a vendor MCP server (uvicorn)

Both servers run on loopback ports; the client is the official SDK Streamable
HTTP client. Exercises discovery over HTTP, an allowed tools/call forwarded to
the vendor with its response returned, and a denied call blocked at the gate
before the vendor is ever contacted.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.server.lowlevel import Server
from mcp.types import TextContent, Tool

from odis_harness.cli import build_router
from odis_harness.cli.builders import RouterWiring
from odis_harness.fixtures.signature import FixtureSignatureVerifier
from odis_harness.mcp_forwarder.server import build_mcp_server
from odis_harness.mcp_forwarder.transports import (
    build_asgi_app,
    mcp_url,
    serving_http,
)
from odis_harness.mcp_forwarder.vendor_http import HttpMcpClient
from tests import factories
from tests.factories import audit_sink

if TYPE_CHECKING:
    from pathlib import Path

    from starlette.applications import Starlette

    from odis_harness.bundle import Bundle
    from odis_harness.cli.builders import VendorClientContext


pytestmark = [pytest.mark.enable_socket, pytest.mark.requires_opa]


_BUNDLE_TEMPLATE = """
bundle_id: {bundle_id}
bundle_version: 0.1.0
trust_root_id: e2e-trust-root
families:
  jira-prod:
    vendor_mcp:
      endpoint_id: jira-prod-mcp-v1
      url: {vendor_url}
    policy: |
      package odis_policy
      default decision := {{"decision": "deny", "obligations": {{}}}}
      decision := {{"decision": "allow", "obligations": {{"allowed_fields": ["labels"]}}}} if {{
          input.verb == "update_issue"
          startswith(input.request_body.issue_key, "APF-")
      }}
    tools:
      update_issue:
        action_limits:
          allowed_fields: [labels]
    default_mode: strict
"""


def _http_vendor_factory(ctx: VendorClientContext) -> HttpMcpClient:
    return HttpMcpClient(url=ctx.family.vendor_mcp.url)


def _vendor_app(received: list[tuple[str, dict[str, object]]]) -> Starlette:
    """A minimal vendor MCP server — stands in for a Jira MCP server.

    Echoes the issue_key back so the test can prove the agent's args flowed all
    the way through the Router to the vendor.
    """
    server: Server = Server("fake-jira-vendor")

    @server.list_tools()  # type: ignore[no-untyped-call, untyped-decorator]
    async def _list() -> list[Tool]:
        return [
            Tool(
                name="update_issue",
                description="Update a Jira issue",
                inputSchema={"type": "object", "required": ["issue_key"]},
            ),
        ]

    @server.call_tool(validate_input=False)  # type: ignore[untyped-decorator]
    async def _call(name: str, arguments: dict) -> list[TextContent]:  # type: ignore[type-arg]
        received.append((name, arguments))
        issue = arguments.get("issue_key")
        return [TextContent(type="text", text=f"vendor updated {issue}")]

    return build_asgi_app(server)


async def test_e2e_full_chain_allow_and_deny(tmp_path: Path, opa_binary: str) -> None:
    vendor_port = factories.free_port()
    router_port = factories.free_port()

    bundle_path = tmp_path / "bundle.yaml"
    bundle_path.write_text(
        _BUNDLE_TEMPLATE.format(
            bundle_id="e2e-bundle", vendor_url=mcp_url("127.0.0.1", vendor_port)
        ),
        encoding="utf-8",
    )

    received = []
    async with serving_http(_vendor_app(received), port=vendor_port):
        # Build the Router via the CLI wiring: HttpMcpClient toward the
        # vendor URL, discovery populated over HTTP.
        router = await build_router(
            bundle_path=bundle_path,
            opa_binary=opa_binary,
            audit=audit_sink(),
            signature_verifier=FixtureSignatureVerifier(),
            wiring=RouterWiring(
                context_factory=factories.context_factory(),
                # The HTTP client, not an in-memory double — this test exists to
                # prove discovery and forwarding cross a socket to a separately-served vendor.
                vendor_client_factory=_http_vendor_factory,
            ),
        )
        server = build_mcp_server(router, requires_authenticated_caller=False)
        async with serving_http(build_asgi_app(server), port=router_port):
            url = mcp_url("127.0.0.1", router_port)
            async with (
                streamable_http_client(url) as (read, write, _sid),
                ClientSession(read, write) as client,
            ):
                await client.initialize()

                # 1. Discovery flowed over HTTP: Router → vendor → catalog.
                tools = await client.list_tools()
                assert [t.name for t in tools.tools] == ["jira-prod.update_issue"]

                # 2. Allowed call: client → Router (gate) → vendor → back.
                allowed = await client.call_tool(
                    "jira-prod.update_issue",
                    {"issue_key": "APF-123", "fields": {"labels": ["odis-demo"]}},
                )
                assert allowed.isError is False
                # The vendor actually handled the forwarded args:
                assert allowed.content[0].text == "vendor updated APF-123"

                # 3. Denied call: policy gate blocks it before the vendor.
                denied = await client.call_tool(
                    "jira-prod.update_issue",
                    {"issue_key": "OTHER-1", "fields": {"labels": ["x"]}},
                )
                assert denied.isError is True
                # Exact reason — distinguishes a policy deny from a vendor error
                # (which would be "refused: vendor_unreachable").
                assert denied.content[0].text == "refused: deny"
                assert len(received) == 1


@pytest.mark.parametrize(
    ("bundle_id", "expect_refusal"),
    [
        pytest.param("original-grant", True, id="withdraw-current-delegation"),
        pytest.param("independent-grant", False, id="same-agent-other-delegation"),
        pytest.param("federated-grant", False, id="other-issuer-same-id"),
    ],
)
async def test_outbound_delegation_withdrawal(
    tmp_path: Path, opa_binary: str, bundle_id: str, *, expect_refusal: bool
) -> None:
    vendor_port = factories.free_port()
    router_port = factories.free_port()
    bundle_path = tmp_path / "bundle.yaml"
    expires = datetime.now(UTC) + timedelta(hours=1)
    bundle_path.write_text(
        _BUNDLE_TEMPLATE.format(bundle_id=bundle_id, vendor_url=mcp_url("127.0.0.1", vendor_port))
        + f'actor: mcp-client\nexpires_at: "{expires.isoformat()}"\n',
        encoding="utf-8",
    )
    grant_delegations = {
        ("e2e-trust-root", "original-grant"): ("issuer-a", "delegation-1"),
        ("e2e-trust-root", "independent-grant"): ("issuer-a", "delegation-2"),
        ("e2e-trust-root", "federated-grant"): ("issuer-b", "delegation-1"),
    }
    active = set(grant_delegations.values())

    def delegation_active(grant: Bundle) -> bool:
        return grant_delegations[grant.trust_root_id, grant.bundle_id] in active

    received = []
    audit = factories.CapturingAuditSink()
    arguments = {"issue_key": "APF-123", "fields": {"labels": ["odis-demo"]}}
    async with serving_http(_vendor_app(received), port=vendor_port):
        router = await build_router(
            bundle_path=bundle_path,
            opa_binary=opa_binary,
            audit=audit,
            signature_verifier=FixtureSignatureVerifier(),
            wiring=RouterWiring(
                context_factory=factories.context_factory(),
                vendor_client_factory=_http_vendor_factory,
                delegation_active=delegation_active,
            ),
        )
        server = build_mcp_server(router, requires_authenticated_caller=False)
        async with (
            serving_http(build_asgi_app(server), port=router_port),
            streamable_http_client(mcp_url("127.0.0.1", router_port)) as (read, write, _sid),
            ClientSession(read, write) as client,
        ):
            await client.initialize()
            first = await client.call_tool("jira-prod.update_issue", arguments)
            assert not first.isError
            assert received == [("update_issue", arguments)]

            active.remove(("issuer-a", "delegation-1"))
            second = await client.call_tool("jira-prod.update_issue", arguments)
            assert not router.bundle.expired()
            assert second.isError is expect_refusal
            if expect_refusal:
                assert second.content[0].text == "refused: delegation_inactive"
                assert audit.events[-1].reason_code == "delegation_inactive"
                assert received == [("update_issue", arguments)]
            else:
                assert received == [("update_issue", arguments)] * 2

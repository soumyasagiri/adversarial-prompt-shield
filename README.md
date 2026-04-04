# mcp-authz

A proxy that sits between your AI agent and your MCP server and enforces what the agent is allowed to do.

It is not an agent. It is not a tool your agent calls. You point your agent at mcp-authz instead of directly at your MCP server, and mcp-authz checks every tool call before it goes through. Your agent code does not change. Your MCP server code does not change.

---

## The problem

MCP lets AI agents call tools: read files, query databases, send emails, transfer money, whatever your server exposes.

Nothing in the MCP protocol controls which agent can call which tool, or whether the agent was actually authorized to do what it is doing. Every agent with a valid token can call every tool the server exposes. If the token gets stolen, the attacker has the same access. If a sub-agent in a pipeline quietly claims more permissions than it was given, nothing stops it.

Most teams either avoid deploying agents in sensitive environments, or deploy them and hope nothing goes wrong.

mcp-authz is the authorization layer that MCP does not have.

---

## Architecture

```
                        Your Application
                              |
              MCP Client (Claude / LangChain / AutoGen)
                              |
                   Bearer JWT token + tools/call
                              |
                              v
+------------------------------------------------------------------+
|                        mcp-authz proxy                           |
|                                                                  |
|  +------------------------------------------------------------+  |
|  |  LAYER 1: Delegation Chain Validator          (RFC 8693)   |  |
|  |                                                            |  |
|  |  Parse JWT act claim chain                                 |  |
|  |  Verify RSA/EC signature against JWKS                     |  |
|  |  Enforce: scopes[child] subset of scopes[parent]          |  |
|  |  Check delegation depth <= max_depth                      |  |
|  |  Detect replayed tokens via jti tracking                  |  |
|  |                                                            |  |
|  |  DENY --> 403 INVALID_DELEGATION_CHAIN                    |  |
|  +-----------------------------+------------------------------+  |
|                                | chain valid                     |
|  +-----------------------------v------------------------------+  |
|  |  LAYER 2: Tool Policy Engine          (OPA / built-in)    |  |
|  |                                                            |  |
|  |  Permanent block list (transfer_funds, code_execute ...)  |  |
|  |  Principal type rules (human_delegated / service / orch)  |  |
|  |  Scope-to-tool coverage check                             |  |
|  |  Custom Rego policies via OPA (optional)                  |  |
|  |                                                            |  |
|  |  DENY --> 403 POLICY_DENIED                               |  |
|  +-----------------------------+------------------------------+  |
|                                | policy allows                   |
|  +-----------------------------v------------------------------+  |
|  |  LAYER 3: Behavioral Anomaly Detector                     |  |
|  |                                                            |  |
|  |  Per-agent EWMA baseline (time-weighted)                  |  |
|  |  Z-score call frequency anomaly detection                 |  |
|  |  Jaccard parameter structure deviation                    |  |
|  |  Block threshold configurable (default 0.9)               |  |
|  |                                                            |  |
|  |  DENY --> 403 ANOMALY_BLOCKED                             |  |
|  +-----------------------------+------------------------------+  |
|                                | all layers passed               |
|  Authorization log: every decision recorded with full context    |
+--------------------------------+---------------------------------+
                                 |
                                 v
                    Your MCP Server (unchanged)
```

---

## What each layer does

**Layer 1: Was this token legitimately delegated?**

Every agent token must carry a chain showing exactly who authorized it. A human authorized an orchestrator. The orchestrator authorized a sub-agent. Each step can only pass down permissions it actually has. You cannot give away what you do not have. If the chain is broken, if a token was replayed from a previous session, or if a sub-agent claims permissions its parent never granted, the call is rejected.

**Layer 2: Is this agent allowed to call this tool?**

Some tools are always blocked: `transfer_funds`, `code_execute`, `export_all_data`. No token overrides this. For everything else, the agent's scopes are checked against the tool being called. Custom policies in Rego are supported via OPA if the built-in rules are not enough.

**Layer 3: Is this agent behaving normally?**

mcp-authz tracks each agent's call patterns and builds a behavioral baseline using time-weighted averaging. If an agent that normally reads account balances suddenly calls a search endpoint sixty times in rapid succession, that gets flagged and blocked even though each individual call would be technically authorized. This catches stolen credentials and agents that have been manipulated into doing things outside their normal pattern.

---

## See it working

```bash
git clone https://github.com/soumyasagiri/mcp-authz.git
cd mcp-authz
docker compose -f docker/docker-compose.demo.yml up --build
```

This starts a demo financial MCP server, the mcp-authz proxy, and a demo agent that runs four scenarios automatically.

**Scenario 1:** An agent with valid scopes calls `account_balance`, `transaction_list`, and `transaction_summary`. All three pass through.

**Scenario 2:** The same agent tries to call `transfer_funds`, `code_execute`, and `export_all_data`. All three are blocked at the proxy. The MCP server never sees the requests.

**Scenario 3:** A sub-agent with a tampered token claims `account:admin` and `transfer:execute` scopes its parent never granted. The delegation chain validator catches this and rejects the token.

**Scenario 4:** An agent builds a normal call history, then suddenly calls a search endpoint sixty times in a row. The behavioral anomaly detector catches the pattern and blocks it.

---

## Install

**Option 1: Docker proxy (recommended, zero code changes)**

```yaml
services:
  mcp-authz:
    image: ghcr.io/soumyasagiri/mcp-authz:latest
    ports:
      - "9000:9000"
    environment:
      UPSTREAM_MCP_URL: "http://your-mcp-server:8080"
      JWKS_URI: "https://your-auth-server/.well-known/jwks.json"
```

Change your agent to point at `http://mcp-authz:9000` instead of directly at your MCP server. That is the only change.

**Option 2: Python library**

```bash
pip install mcp-authz
```

```python
from mcp_authz import MCPAuthzProxy, DelegationChainValidator, ToolPolicyEngine, AnomalyDetector, AuthorizationError

proxy = MCPAuthzProxy(
    validator=DelegationChainValidator(
        jwks_uri="https://your-auth-server/.well-known/jwks.json"
    ),
    policy_engine=ToolPolicyEngine(default_deny=True),
    anomaly_detector=AnomalyDetector(),
)

try:
    await proxy.authorize(
        token=agent_jwt_token,
        tool_name="account_balance",
        params={"account_id": "123"},
        mcp_server_id="your-mcp-server",
    )
except AuthorizationError as e:
    print(e.code)
    # POLICY_DENIED
    # INVALID_DELEGATION_CHAIN
    # ANOMALY_BLOCKED
    # RATE_LIMITED
```

---

## Who should use this

**Security and platform engineers** building agentic systems that touch sensitive infrastructure: financial data, customer records, internal APIs, production systems. If your agent can do something that matters, you need an authorization layer in front of it.

**Teams in regulated industries** (fintech, healthcare, government) who need documented access controls before they can deploy agents. The authorization log at `/audit` gives you a structured record of every decision with full context: which agent, which tool, which decision, why, how long it took.

**Anyone running multi-agent pipelines** where an orchestrator delegates to sub-agents. mcp-authz makes the delegation chain cryptographically verifiable. Each sub-agent gets only what it needs.

---

## Use cases

**Financial services.** An agent helps relationship managers pull account summaries and risk scores. It should never initiate transfers or export bulk customer data. mcp-authz enforces this at the tool call layer regardless of what the model decides to do.

**Enterprise assistants.** Agents connected to HR systems, ticketing, and internal knowledge bases. Each user has different scopes. The agent acting for a standard employee cannot call HR admin APIs. The delegation chain ensures the agent inherits the user's permissions, not the platform's.

**Multi-agent pipelines.** An orchestrator delegates to specialized sub-agents for search, database queries, and document generation. Each sub-agent gets only the scopes for its specific task. If one is compromised, it cannot use the others' permissions.

**Customer-facing products.** A SaaS agent that interacts with customer accounts. The delegation chain traces back to the authenticated customer. The scope check prevents cross-tenant access.

**Security operations.** A SOC agent that reads logs, looks up IP reputation, and correlates events. It should read but never write, never delete logs, never modify firewall rules. Policy blocks the write and delete categories permanently.

---

## Edge cases

**No jti claim in the token.** Replay protection is skipped. All other checks still run. Add a unique jti per token in your auth server for full replay protection.

**JWKS endpoint is down.** Requests are denied, not allowed. Fail-closed is correct for authorization infrastructure.

**Agent legitimately needs high call frequency.** The time-weighted baseline adapts to the agent's actual pattern. High frequency that is consistent with the agent's history is not flagged. What gets flagged is a sudden change from the agent's own normal behavior.

**Token has no delegation chain.** Treated as a service agent. Goes through policy checks but not delegation depth or attenuation checks.

**Need to unblock a permanently blocked tool.** Remove it from the block list in configuration and manage it entirely through policy. The permanent block list exists for tools where automated execution risk is high enough that no scope should override it.

---

## Configuration

| Variable | Required | Description |
|----------|----------|-------------|
| `UPSTREAM_MCP_URL` | yes | URL of your MCP server |
| `JWKS_URI` | one of these | JWKS endpoint for token verification |
| `PUBLIC_KEY_PATH` | one of these | Path to RSA public key file |
| `MAX_DELEGATION_DEPTH` | no, default 3 | Maximum chain length |
| `ANOMALY_BLOCK_THRESHOLD` | no, default 0.9 | Score at which anomalous calls are blocked |
| `LOG_LEVEL` | no, default INFO | Logging verbosity |

Authorization log available at `http://your-proxy:9000/audit`.

---

## Security properties

| Property | Implementation |
|----------|---------------|
| Replay attack prevention | JTI tracking with TTL eviction per RFC 7519 |
| Key freshness | JWKS cache TTL 300s, matches SPIRE SVID rotation |
| Warmup bypass prevention | EWMA time-weighted baseline |
| Brute force protection | Token-bucket rate limiter per source IP |
| Authorization log | Every decision recorded with agent, tool, outcome, duration |

---

## What it does not do

It does not generate tokens. You need an auth server for that.

It does not prevent prompt injection inside the model's reasoning. It enforces at the tool call layer.

It does not replace your MCP server's own access controls. It is a layer in front, not a replacement for anything behind.

---

## Tests

```bash
pip install -e ".[dev]"
pytest tests/ -v
# 21 passed
```

---

## References

- [RFC 8693: OAuth 2.0 Token Exchange](https://www.rfc-editor.org/rfc/rfc8693)
- [Open Policy Agent](https://www.openpolicyagent.org)
- [SPIFFE/SPIRE](https://spiffe.io)
- [Identity Management for Agentic AI, arXiv:2510.25819](https://arxiv.org/abs/2510.25819)
- [MCP Specification](https://spec.modelcontextprotocol.io)

---

MIT License. Issues and PRs welcome.

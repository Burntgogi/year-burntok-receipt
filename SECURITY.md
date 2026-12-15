# Security & Privacy Policy

## Threat Model

`aiyear` processes local and optionally remote AI agent logs that may contain sensitive project names, machine hostnames, absolute paths, internal model deployment names (Azure/Bedrock ARN), and conversation transcripts.

### Hard Guarantees
1. **Zero Transcript Storage**: Shards (`aiyear.shard/1.0`) never store message text, prompts, tool outputs, or raw file paths.
2. **External Workspace**: Private shards, identity maps, and `private` outputs default to `AIYEAR_HOME` (`~/.aiyear/<year>/`, mode `0700`) outside the Git repository.
3. **Allowlist Public Projection**: `public` artifacts are rendered in an isolated subprocess from an allowlist-only JSON projection (`additionalProperties: false`). `private` outputs are never string-replaced or CSS-blurred to make `public` outputs.
4. **Triple Public Gate**: Every `public` build must pass Positive Token Verification, Non-Interference Verification, and Canary/Denylist/Metadata scanning before atomic promotion.
5. **No Unsolicited Remote Access**: Remote discovery enumerates existing config aliases only and never connects without explicit host approval. Remote collection uses read-only stdin streaming with zero remote disk writes and forbids `scp` transcript fallback.

## Reporting a Vulnerability

Do not open a public issue with real logs, hostnames, or private shards. Report privacy/leak vulnerabilities privately to the repository maintainers with a synthetic reproduction fixture.

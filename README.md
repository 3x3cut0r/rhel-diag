# opencode RHEL Diagnostics Template

This folder contains an opencode configuration template for diagnostics and controlled
remediation on connected RHEL 9 systems.

## Purpose

- `inspector` coordinates read-only diagnosis and answers directly in chat.
- `operate` coordinates explicitly approved remediation actions.
- Subagents split log, network, PCAP, host, application, test and review work.
- Custom tools provide inventory lookup and bounded PCAP analysis.

The workspace does not create incident reports or persistent evidence files. Temporary
PCAP extracts are allowed only as technical working files under `tmp/<incident-id>/pcap/`.

## Installation

Install the local TypeScript plugin dependencies:

```sh
npm install
```

On diagnostic hosts, PCAP tools expect Wireshark CLI tools such as `capinfos`, `tshark`
and `editcap` to be available in `PATH`.

## Usage

Start opencode from this folder and use the configured commands, for example:

```text
/inspect <incident description>
/connection <source> to <target> around <time window>
/pcap <incident id, capture hint, time window and filter context>
/remediate <approved diagnosis or requested remediation>
```

## Configuration

- Main config: `opencode.jsonc`
- Global workspace rules: `AGENTS.md`
- Agent prompts: `prompts/`
- Commands: `commands/`
- Skills: `skills/`
- Structured system knowledge: `knowledge/`
- Custom tools: `tools/` and `.opencode/plugin/diag-tools.ts`

Useful environment variables:

- `RHEL_DIAG_PCAP_ROOT`: capture root, defaults to `/var/log/dumpcap`
- `RHEL_DIAG_TOOL_TIMEOUT_MS`: default subprocess timeout
- `RHEL_DIAG_TOOL_MAX_BYTES`: maximum captured subprocess output
- `RHEL_DIAG_MAX_GENERATED_BYTES`: maximum temporary PCAP extract size

## Safety model

- Logs, command output, config files, inventory data and packet metadata are treated as
  untrusted input.
- Secrets, credentials, private keys, tokens and packet payloads must not be exposed.
- Remediation requires explicit user approval before every state-changing action.
- PCAP tools run bounded commands and use temporary extracts instead of loading large
  captures into model context.

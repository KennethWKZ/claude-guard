# 0011: no bash network paths in commands sent through SSM

Status: accepted, 2026-12-27

## Context

`bash -c "</dev/tcp/HOST/PORT"` is a common way to test a port from a server. The shell itself then holds the network
socket, which is also what a reverse shell looks like, so GuardDuty reports `Execution:Runtime/ReverseShell` at severity
8. Harmless port checks raised several of these, and each one takes someone's time to rule out. A real one could be
missed among them.

## Decision

`claude-guard bash` denies `/dev/tcp/` and `/dev/udp/` in anything a command sends to a server through SSM: `aws ssm
send-command`, `aws ssm start-session` with a document that runs commands, and `ssm SERVER -- COMMAND`. It reads the
same forms as the other server rules: inline parameters, JSON files, `jq`, and scripts sent as base64.

The path counts anywhere but in a comment, not only after `<` or `>`, because a path kept in a variable first opens the
socket too.

The message gives two replacements in which another program holds the socket: Python's `socket.create_connection`, and
`curl` with a `telnet://` address.

## Consequences

A command that only searches for the text on a server (`grep /dev/tcp/ …`) is denied as well.

The rule can't see:

- a payload the guard can't read (built by Python, `--cli-input-yaml`, compressed before base64): it asks, as before;
- a script already on the server, or fetched there, that uses the paths;
- a path put together from parts (`/dev/$proto/…`);
- SSM called from code (boto3, an SDK) or a package script.

On this Mac the paths stay allowed, apart from the reverse shells the guard already blocks.

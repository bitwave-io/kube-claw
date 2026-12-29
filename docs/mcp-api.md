# The MCP endpoint: kube-claw as a tool for another agent

`POST /mcp` on the admin listener lets an MCP client — Claude Code, or any agent
that speaks MCP over HTTP — hand work to a kube-claw agent and read the answer
back. It is the same thing a Slack mention does, without Slack: a message
becomes a run, messages that share a session share one agent, its history and
its warm pod.

## Connecting

1. In the console (**Users**), create an account for each person and mint an API
   token for it (`claw tokens create <user>`). **Name the account with the
   person's email address** if they should be credited as co-author — see below.
   The `member` role is enough.
2. Point the client at the console's URL with the token as a bearer credential:

   ```sh
   claude mcp add --transport http kube-claw https://<your-claw-host>/mcp \
     --header "Authorization: Bearer $CLAW_API_TOKEN"
   ```

There is no OAuth flow, so clients that only take OAuth connectors cannot use it
yet.

## Tools

| Tool | What it does |
|---|---|
| `list_agents` | The enabled agents and the first line of each one's prompt. |
| `send_message` | `text`, plus optional `session_id` and `agent`. No `session_id` starts a session; an existing one continues it with the agent it started with. Returns `run_id` and `session_id`. |
| `get_run` | Status and output of a run. Waits up to `wait_seconds` (default 25, at most 50) for it to finish; a run still going comes back with its recent progress lines, to be polled again. |
| `get_session` | Every message in a session, who sent it, and the answers. |

The wait is capped below a minute so it fits inside a load balancer's request
timeout; a long task is several `get_run` calls.

## Sessions are shared

A session id is a name, not a secret. Anyone who can call the endpoint can
continue or read any session that was started through it — two people (or their
agents) work in one session by using the same id, as they would in a thread.
Name a session (`"session_id": "pricing-fix"`) to make that easy, or let
`send_message` generate one.

The endpoint only reads runs it started. A Slack thread, a schedule's run or a
connector's session is not reachable through it, whatever its id.

## Who asked

Every run records the caller (`Source.by`), from the authenticated identity and
never from anything in the request. Two things follow from it:

- **Private secrets.** A run started here counts as its caller's own API call,
  so an agent holding one person's private secret runs for that person and
  refuses a turn someone else adds to the session.
- **Co-authorship.** When the caller is known by an email address, the message
  the agent receives starts with a line saying who sent it and asking for a
  `Co-authored-by: <name> <email>` trailer on anything it commits.
  `send_message` reports whether that was set.

The address is the account's name (or the email claim of a single sign-on
session). kube-claw does not verify that an account's name is that person's
mailbox: whoever creates accounts decides who is credited. The trailer is a
request in the prompt, so an agent may leave it off; check the commit.

## What a run started here cannot do

- **Ask for a secret.** `request_secret` sends its link to the Slack user who
  asked, and there is none. As with a Streams queue, the credential has to exist
  and be granted to the agent beforehand; otherwise the run reports that nobody
  was asked. A run waiting on an approval shows phase `Blocked`.
- **Stream.** There is no server-to-client stream; progress is read by polling.

#!/usr/bin/env bash
# PostToolUse hook (Claude Code) for the kube-claw coding image.
#
# Delivers Slack messages that arrive WHILE the agent is working. claw-runner
# drops each one into $CLAW_INBOX_DIR as <n>.msg; after every tool call this hook
# hands any waiting messages to the model as additional context, so a correction
# ("actually, skip that") lands before the next step instead of after the whole
# task. Whatever is still in the inbox when the turn ends, the runner replays as
# a follow-up turn — nothing is dropped either way.
#
# Claiming is a rename, so a message is delivered exactly once even if two hook
# invocations overlap.
set -uo pipefail

cat >/dev/null # the hook input is not needed
inbox="${CLAW_INBOX_DIR:-}"
[ -n "$inbox" ] && [ -d "$inbox" ] || exit 0

text=""
for f in "$inbox"/*.msg; do
  [ -e "$f" ] || continue
  claimed="$f.$$"
  mv "$f" "$claimed" 2>/dev/null || continue
  text="$text
$(cat "$claimed")
"
  rm -f "$claimed"
done
[ -n "$text" ] || exit 0

jq -n --arg t "[kube-claw] A new Slack message arrived while you were working — handle it before continuing; it may change or cancel the current task:
$text" '{hookSpecificOutput: {hookEventName: "PostToolUse", additionalContext: $t}}'

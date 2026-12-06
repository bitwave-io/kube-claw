package main

import (
	"bufio"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/spf13/cobra"
)

// newStreamsCmd manages Streams work-queue bindings (DESIGN.md §25): each
// binding claims items from one Streams stream and runs the bound agent on
// each, up to --concurrency at a time.
func newStreamsCmd() *cobra.Command {
	c := &cobra.Command{Use: "streams", Short: "Bind Streams work queues to agents (one sandboxed run per work item)"}
	var name, baseURL, streamID, workspace, clientID, agent, namespace, instructions string
	var concurrency, pollSeconds, attempts, timeout int
	create := &cobra.Command{
		Use:   "create",
		Short: "Bind a Streams stream to an agent; the credential (client secret or agent token) is read from stdin",
		RunE: func(_ *cobra.Command, _ []string) error {
			secret, err := readSecretStdin()
			if err != nil {
				return err
			}
			var out map[string]any
			if err := apiJSON(http.MethodPost, "/v1/streams/bindings", map[string]any{
				"name": name, "baseUrl": baseURL, "streamId": streamID, "workspaceId": workspace,
				"clientId": clientID, "secret": secret, "agentNamespace": namespace, "agentName": agent,
				"instructions": instructions, "maxConcurrency": concurrency, "pollSeconds": pollSeconds,
				"maxAttempts": attempts, "timeoutMinutes": timeout,
			}, &out); err != nil {
				return err
			}
			fmt.Printf("bound %v (%v) → agent %s/%s\n", out["id"], out["streamName"], namespace, agent)
			return nil
		},
	}
	f := create.Flags()
	f.StringVar(&name, "name", "", "binding name (default: the stream's name)")
	f.StringVar(&baseURL, "url", "", "self-hosted Streams origin (default: Streams cloud, https://app.streams.team)")
	f.StringVar(&streamID, "stream", "", "Streams stream id (default: the agent's only stream; required if it can see several)")
	f.StringVar(&workspace, "workspace", "", "optional workspace id constraint")
	f.StringVar(&clientID, "client-id", "", "agent OAuth client id (omit when stdin carries a fixed agent token)")
	f.StringVar(&agent, "agent", "", "kube-claw agent that works the items")
	f.StringVar(&namespace, "namespace", "claw-agents", "agent namespace")
	f.StringVar(&instructions, "instructions", "", "extra instructions appended to every task prompt")
	f.IntVar(&concurrency, "concurrency", 0, "max concurrent runs (default 2)")
	f.IntVar(&pollSeconds, "poll-seconds", 0, "idle poll interval (default 15)")
	f.IntVar(&attempts, "max-attempts", 0, "tries before an item is submitted with outcome \"failed\" (default 3)")
	f.IntVar(&timeout, "timeout-minutes", 0, "per-item agent time budget (default 25)")
	_ = create.MarkFlagRequired("agent")
	setEnabled := func(enabled bool) func(*cobra.Command, []string) error {
		return func(_ *cobra.Command, args []string) error {
			return apiJSON(http.MethodPatch, "/v1/streams/bindings/"+args[0], map[string]any{"enabled": enabled}, nil)
		}
	}
	c.AddCommand(create,
		&cobra.Command{Use: "list", Short: "List bindings with in-flight counts",
			RunE: func(_ *cobra.Command, _ []string) error { return apiPrint(http.MethodGet, "/v1/streams/bindings") }},
		&cobra.Command{Use: "tasks ID", Short: "Recent work items claimed by a binding", Args: cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, args []string) error {
				return apiPrint(http.MethodGet, "/v1/streams/bindings/"+args[0]+"/tasks")
			}},
		&cobra.Command{Use: "pause ID", Short: "Stop claiming new items (in-flight runs finish)", Args: cobra.ExactArgs(1), RunE: setEnabled(false)},
		&cobra.Command{Use: "resume ID", Short: "Resume claiming", Args: cobra.ExactArgs(1), RunE: setEnabled(true)},
		&cobra.Command{Use: "poll ID", Short: "Poll the queue now", Args: cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, args []string) error {
				return apiJSON(http.MethodPost, "/v1/streams/bindings/"+args[0]+"/poll", nil, nil)
			}},
		&cobra.Command{Use: "delete ID", Short: "Delete a binding (releases in-flight items back to the queue)", Args: cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, args []string) error {
				return apiJSON(http.MethodDelete, "/v1/streams/bindings/"+args[0], nil, nil)
			}},
	)
	return c
}

func readSecretStdin() (string, error) {
	if fi, err := os.Stdin.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		fmt.Fprint(os.Stderr, "Streams client secret (or agent token): ")
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", errors.New("no credential on stdin")
	}
	secret := strings.TrimSpace(line)
	if secret == "" {
		return "", errors.New("no credential on stdin")
	}
	return secret, nil
}

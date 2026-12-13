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
	var viaConnection bool
	create := &cobra.Command{
		Use:   "create",
		Short: "Bind a Streams stream to an agent (credential from stdin, or --via-connection to use the install's Streams connection)",
		RunE: func(_ *cobra.Command, _ []string) error {
			secret := ""
			if !viaConnection {
				var err error
				if secret, err = readSecretStdin(); err != nil {
					return err
				}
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
	f.BoolVar(&viaConnection, "via-connection", false, "no credential: work the queue as this agent through the install's Streams connection (see `claw streams connect`)")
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
		&cobra.Command{Use: "pause ID", Short: "Stop this binding claiming new items (in-flight runs finish). A stream paused in Streams shows as streamPaused", Args: cobra.ExactArgs(1), RunE: setEnabled(false)},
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
	c.AddCommand(streamsConnectionCmds()...)
	return c
}

// streamsConnectionCmds manage the install's Streams runtime connection
// (DESIGN.md §30): OIDC federation, agent sync, and adoption. Admin-only.
func streamsConnectionCmds() []*cobra.Command {
	var audience string
	connect := &cobra.Command{
		Use:   "connect",
		Short: "Connect this install to Streams as a runtime (paste the audience Streams shows)",
		Long: "Connect this install to a Streams organization. Streams trusts tokens signed by this install's OIDC issuer; nothing secret is exchanged.\n\n" +
			"Two ways:\n" +
			"  1. In the console, open Streams (Admin) and choose Connect to Streams. You approve the connection in your browser.\n" +
			"  2. In Streams, open Settings → Developer → Applications, add a runtime with this install's issuer URL\n" +
			"     (`claw streams status` prints it), then run: claw streams connect --audience <audience shown by Streams>",
		RunE: func(_ *cobra.Command, _ []string) error {
			if strings.TrimSpace(audience) == "" {
				return errors.New("pass --audience <uri> (the audience Streams shows for the runtime), or connect from the console: Admin → Streams → Connect to Streams")
			}
			var out map[string]any
			if err := apiJSON(http.MethodPost, "/v1/streams/connection", map[string]any{"audience": audience}, &out); err != nil {
				return err
			}
			fmt.Printf("connected to %v (%v) in organization %v; agents sync within a minute\n", out["runtimeName"], out["runtimeId"], out["organizationId"])
			return nil
		},
	}
	connect.Flags().StringVar(&audience, "audience", "", "the runtime's audience from Streams, like https://app.streams.team/api/agent-runtimes/app_…")

	var adoptAgent, adoptNS string
	adopt := &cobra.Command{
		Use: "adopt EXTERNAL_ID", Short: "Run an agent created in Streams as an existing kube-claw agent", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			return apiJSON(http.MethodPost, "/v1/streams/connection/adopt",
				map[string]any{"externalId": args[0], "agentNamespace": adoptNS, "agentName": adoptAgent}, nil)
		},
	}
	adopt.Flags().StringVar(&adoptAgent, "agent", "", "kube-claw agent that will run the Streams agent")
	adopt.Flags().StringVar(&adoptNS, "namespace", "claw-agents", "agent namespace")
	_ = adopt.MarkFlagRequired("agent")

	var defaultWS, podScopes string
	settings := &cobra.Command{
		Use: "settings", Short: "Set the connection's default workspace and the scopes of agent pod tokens",
		RunE: func(cmd *cobra.Command, _ []string) error {
			body := map[string]any{}
			if cmd.Flags().Changed("default-workspace") {
				body["defaultWorkspaceId"] = defaultWS
			}
			if cmd.Flags().Changed("pod-scopes") {
				body["podScopes"] = podScopes
			}
			if len(body) == 0 {
				return errors.New("pass --default-workspace and/or --pod-scopes")
			}
			return apiJSON(http.MethodPatch, "/v1/streams/connection", body, nil)
		},
	}
	settings.Flags().StringVar(&defaultWS, "default-workspace", "", "workspace id agent tokens act in")
	settings.Flags().StringVar(&podScopes, "pod-scopes", "", "space-delimited scopes of agent pod tokens (within the scopes approved in Streams)")

	return []*cobra.Command{connect, adopt, settings,
		{Use: "status", Short: "Show the Streams connection: issuer, audience, workspaces, approved scopes, last sync, and synced agents",
			RunE: func(_ *cobra.Command, _ []string) error { return apiPrint(http.MethodGet, "/v1/streams/connection") }},
		{Use: "sync", Short: "Sync agents with Streams now",
			RunE: func(_ *cobra.Command, _ []string) error {
				return apiPrint(http.MethodPost, "/v1/streams/connection/sync")
			}},
		{Use: "disconnect", Short: "Remove the Streams connection from this install (revoke the runtime in Streams too)",
			RunE: func(_ *cobra.Command, _ []string) error {
				if err := apiJSON(http.MethodDelete, "/v1/streams/connection", nil, nil); err != nil {
					return err
				}
				fmt.Println("disconnected. Revoke the runtime in Streams (Settings → Developer → Applications) to end its access there.")
				return nil
			}},
	}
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

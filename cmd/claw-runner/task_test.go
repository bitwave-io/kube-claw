package main

import (
	"encoding/json"
	"testing"

	"github.com/anthropics/anthropic-sdk-go"
)

func TestNormalizeOutput(t *testing.T) {
	cases := map[string]string{
		`{"a":1}`:           `{"a":1}`,
		`"{\"a\":1}"`:       `{"a":1}`, // stringified object → unwrapped
		`"[1,2]"`:           `[1,2]`,
		`"just a sentence"`: `"just a sentence"`, // a real string result stays a string
		`"{not json"`:       `"{not json"`,
		``:                  `null`,
		` 42 `:              `42`,
	}
	for in, want := range cases {
		if got := string(normalizeOutput(json.RawMessage(in))); got != want {
			t.Errorf("normalizeOutput(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestTaskToolsDropChatOnlyTools(t *testing.T) {
	var all []anthropic.ToolUnionParam
	for _, n := range []string{"bash", "request_secret", "publish_document", "list_documents", "register_secret",
		"set_release_announce_channel", "create_schedule", "list_schedules", "switch_model"} {
		tp := anthropic.ToolParam{Name: n}
		all = append(all, anthropic.ToolUnionParam{OfTool: &tp})
	}
	got := map[string]bool{}
	for _, tl := range taskTools(all) {
		got[tl.OfTool.Name] = true
	}
	for _, want := range []string{"bash", "request_secret", "publish_document", "list_documents", "submit_result"} {
		if !got[want] {
			t.Errorf("task mode is missing %s", want)
		}
	}
	for _, chatOnly := range []string{"register_secret", "set_release_announce_channel", "create_schedule", "list_schedules", "switch_model"} {
		if got[chatOnly] {
			t.Errorf("task mode must not offer chat-only tool %s", chatOnly)
		}
	}
}

func TestTaskTrigger(t *testing.T) {
	t.Setenv("CLAW_TRIGGER", "streams")
	if taskTrigger() != "streams" {
		t.Fatal("streams trigger not detected")
	}
	t.Setenv("CLAW_TRIGGER", "slack")
	if taskTrigger() != "" {
		t.Fatal("chat triggers must not enable task mode")
	}
	t.Setenv("CLAW_TURN_TIMEOUT", "30m")
	if turnTimeout().Minutes() != 30 {
		t.Fatal("CLAW_TURN_TIMEOUT not honored")
	}
}

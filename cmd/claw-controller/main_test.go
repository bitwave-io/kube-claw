package main

import (
	"strings"
	"testing"
	"unicode/utf8"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	clawv1alpha1 "github.com/traego/kube-claw/api/v1alpha1"
)

// The Slack router only offers enabled agents to the classifier, so a disabled
// agent (e.g. a seeded cloud agent nobody uses) is never routed to.
func TestRoutableAgents_SkipsDisabled(t *testing.T) {
	long := strings.Repeat("x", 400)
	aws := clawv1alpha1.Agent{ObjectMeta: metav1.ObjectMeta{Name: "aws-ops", Namespace: "claw-agents"}}
	aws.SetDisabled(true)
	got := routableAgents([]clawv1alpha1.Agent{
		{ObjectMeta: metav1.ObjectMeta{Name: "general", Namespace: "claw-agents"}},
		aws,
		{ObjectMeta: metav1.ObjectMeta{Name: "gcp-ops", Namespace: "claw-agents"},
			Spec: clawv1alpha1.AgentSpec{Model: &clawv1alpha1.ModelSpec{SystemPrompt: long}}},
	}, nil)
	if len(got) != 2 || got[0].Name != "general" || got[1].Name != "gcp-ops" {
		t.Fatalf("routable = %+v, want general + gcp-ops", got)
	}
	if got[0].Description != "general" || len(got[1].Description) != 300 {
		t.Fatalf("descriptions: %q / %d chars", got[0].Description, len(got[1].Description))
	}
	// Annotation values other than "true" don't disable.
	aws.Annotations[clawv1alpha1.AnnotationDisabled] = "false"
	if len(routableAgents([]clawv1alpha1.Agent{aws}, nil)) != 1 {
		t.Fatal(`only "true" should disable an agent`)
	}
}

// An agent that holds a private secret is never offered to the Slack
// classifier: anyone who can message it could ask it for the value.
func TestRoutableAgents_SkipsPrivateSecretHolders(t *testing.T) {
	got := routableAgents([]clawv1alpha1.Agent{
		{ObjectMeta: metav1.ObjectMeta{Name: "general", Namespace: "claw-agents"}},
		{ObjectMeta: metav1.ObjectMeta{Name: "billing", Namespace: "claw-agents"}},
	}, map[string]int{"billing": 1})
	if len(got) != 1 || got[0].Name != "general" {
		t.Fatalf("routable = %+v, want only general", got)
	}
}

func TestDeriveCloudImage(t *testing.T) {
	cases := []struct {
		runner, cloud, version, want string
	}{
		// Tag-based ref: registry + tag preserved, name swapped (unchanged behavior).
		{"us-central1-docker.pkg.dev/proj/claw/kube-claw-runner:0.2.1", "gcloud", "v9",
			"us-central1-docker.pkg.dev/proj/claw/kube-claw-gcloud:0.2.1"},
		{"docker.io/bitwavecode/kube-claw-runner:0.2.1", "aws", "v9",
			"docker.io/bitwavecode/kube-claw-aws:0.2.1"},
		{"kube-claw-runner:dev", "azure", "v9", "kube-claw-azure:dev"},
		// No recognizable runner component → can't derive.
		{"some/other-image:tag", "gcloud", "v9", ""},
		// Finding #8: a DIGEST-pinned runner ref must NOT carry its digest across
		// repos. Re-pin the sibling to the release image tag instead, which has
		// no "v" (CI publishes 0.6.0 for git tag v0.6.0).
		{"docker.io/bitwavecode/kube-claw-runner@sha256:bbb", "gcloud", "v0.6.0",
			"docker.io/bitwavecode/kube-claw-gcloud:0.6.0"},
		{"docker.io/bitwavecode/kube-claw-runner@sha256:bbb", "aws", "v0.6.0",
			"docker.io/bitwavecode/kube-claw-aws:0.6.0"},
		{"docker.io/bitwavecode/kube-claw-runner@sha256:bbb", "coding", "0.6.0",
			"docker.io/bitwavecode/kube-claw-coding:0.6.0"},
		// Digest-pinned but no version to fall back to → skip (caller logs it),
		// rather than emit an unpullable cross-repo digest.
		{"docker.io/bitwavecode/kube-claw-runner@sha256:bbb", "gcloud", "", ""},
	}
	for _, c := range cases {
		if got := deriveCloudImage(c.runner, c.cloud, c.version); got != c.want {
			t.Errorf("deriveCloudImage(%q,%q,%q) = %q, want %q", c.runner, c.cloud, c.version, got, c.want)
		}
	}
}

func TestParseImageOverrides(t *testing.T) {
	got := parseImageOverrides(" gcloud=reg/gc:1 , aws=reg/aws:1 ,, bad-no-eq ")
	if got["gcloud"] != "reg/gc:1" {
		t.Errorf("gcloud override = %q", got["gcloud"])
	}
	if got["aws"] != "reg/aws:1" {
		t.Errorf("aws override = %q", got["aws"])
	}
	if _, ok := got["bad-no-eq"]; ok {
		t.Error("entry without '=' should be ignored")
	}
	if len(parseImageOverrides("")) != 0 {
		t.Error("empty string should yield no overrides")
	}
}

// Every seeded agent must point at a base image that is seeded too — otherwise
// the agent exists but none of its runs can resolve an image.
func TestSeededAgentsReferenceSeededBaseImages(t *testing.T) {
	images := map[string]bool{}
	for _, def := range cloudBaseImageDefs {
		if images[def.name] {
			t.Errorf("base image %q is defined twice", def.name)
		}
		images[def.name] = true
	}
	names := map[string]bool{}
	for _, def := range cloudAgentDefs {
		if names[def.name] {
			t.Errorf("agent %q is defined twice", def.name)
		}
		names[def.name] = true
		if !images[def.baseImageRef] {
			t.Errorf("agent %q references base image %q, which is not seeded", def.name, def.baseImageRef)
		}
		if def.prompt == "" || def.display == "" {
			t.Errorf("agent %q needs a display name and a prompt", def.name)
		}
	}
}

// The coding preset: a "coding" base image published as kube-claw-coding, and a
// "coder" agent on it whose router description says what it is for.
func TestCodingPresetSeed(t *testing.T) {
	if got := deriveCloudImage("docker.io/bitwavecode/kube-claw-runner:0.8.0", "coding", "0.8.0"); got != "docker.io/bitwavecode/kube-claw-coding:0.8.0" {
		t.Errorf("coding image ref = %q", got)
	}
	var coder *cloudAgentDef
	for i := range cloudAgentDefs {
		if cloudAgentDefs[i].baseImageRef == "coding" {
			coder = &cloudAgentDefs[i]
		}
	}
	if coder == nil || coder.name != "coder" {
		t.Fatalf("no coder agent on the coding base image: %+v", cloudAgentDefs)
	}
	// The router offers each agent by the first 300 bytes of its prompt: that cut
	// must say "reviews and changes code", and must not split a UTF-8 character.
	got := routableAgents([]clawv1alpha1.Agent{{
		ObjectMeta: metav1.ObjectMeta{Name: coder.name, Namespace: "claw-agents"},
		Spec:       clawv1alpha1.AgentSpec{Model: &clawv1alpha1.ModelSpec{SystemPrompt: coder.prompt}},
	}}, nil)
	desc := got[0].Description
	if !utf8.ValidString(desc) {
		t.Errorf("router description is cut mid-character: %q", desc)
	}
	for _, want := range []string{"review code", "ship code changes", "merge/pull requests", "GitLab, GitHub"} {
		if !strings.Contains(desc, want) {
			t.Errorf("router description should mention %q: %q", want, desc)
		}
	}
	// A seeded agent with declared secrets could not start until they exist and
	// are approved, so the preset must work from on-demand requests alone.
	if strings.Contains(coder.prompt, "/var/run/claw/secrets") {
		t.Error("the persona must not hard-code secret paths — the harness notes own that")
	}
}

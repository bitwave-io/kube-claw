package main

import "testing"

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
		// repos. Re-pin the sibling to the release version tag instead.
		{"docker.io/bitwavecode/kube-claw-runner@sha256:bbb", "gcloud", "v0.6.0",
			"docker.io/bitwavecode/kube-claw-gcloud:v0.6.0"},
		{"docker.io/bitwavecode/kube-claw-runner@sha256:bbb", "aws", "v0.6.0",
			"docker.io/bitwavecode/kube-claw-aws:v0.6.0"},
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

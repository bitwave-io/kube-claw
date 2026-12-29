package v1alpha1

import (
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestTurnTimeout(t *testing.T) {
	agent := func(v string) *Agent {
		a := &Agent{}
		if v != "" {
			a.ObjectMeta = metav1.ObjectMeta{Annotations: map[string]string{AnnotationTurnTimeout: v}}
		}
		return a
	}
	for _, tc := range []struct {
		raw  string
		want time.Duration
		bad  bool
	}{
		{"", 0, false},
		{"20m", 20 * time.Minute, false},
		{"1m", time.Minute, false},
		{"2h", 2 * time.Hour, false},
		{"30s", 0, true},
		{"200h", 0, true},
		{"-5m", 0, true},
		{"twenty", 0, true},
		{"20", 0, true},
	} {
		got, err := agent(tc.raw).TurnTimeout()
		if got != tc.want || (err != nil) != tc.bad {
			t.Errorf("TurnTimeout(%q) = %v, %v; want %v, error=%v", tc.raw, got, err, tc.want, tc.bad)
		}
	}
}

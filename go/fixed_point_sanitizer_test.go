package safefs

import (
	"errors"
	"strings"
	"testing"
)

func TestSanitizeToFixedPointConvergesAndFailsClosed(t *testing.T) {
	stripScriptTag := func(s string) (string, error) {
		return strings.ReplaceAll(s, "<script>", ""), nil
	}
	got, err := SanitizeToFixedPoint("<scr<script>ipt>alert(1)", 5, stripScriptTag)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(got, "<script>") {
		t.Fatalf("nested tag survived fixed-point pass: %q", got)
	}

	// Non-convergent adversarial pass must fail closed.
	oscillate := func(s string) (string, error) {
		if s == "a" {
			return "b", nil
		}
		return "a", nil
	}
	if _, err := SanitizeToFixedPoint("a", 4, oscillate); !errors.Is(err, ErrNonConvergent) {
		t.Fatalf("expected ErrNonConvergent, got %v", err)
	}
}

func TestNormalizeSafeRedirectPath(t *testing.T) {
	allowed := map[string]string{
		"/dashboard":             "/dashboard",
		"/settings?tab=security": "/settings?tab=security",
		"/docs/":                 "/docs/",
	}
	for in, want := range allowed {
		got, err := NormalizeSafeRedirectPath(in)
		if err != nil || got != want {
			t.Fatalf("allowed %q: got (%q, %v), want %q", in, got, err, want)
		}
	}

	blocked := []string{
		"",
		"https://evil.example/login",
		"//evil.example/login",
		`/\evil.example`,
		"/.//evil.example",
		"/..//evil.example",
		"/a/%5cevil.example",
		"/ok\r\nSet-Cookie: a=1",
		"/<script>alert(1)</script>",
		"javascript:alert(1)",
	}
	for _, in := range blocked {
		if got, err := NormalizeSafeRedirectPath(in); err == nil {
			t.Fatalf("expected %q to be rejected, but got %q", in, got)
		}
	}
}

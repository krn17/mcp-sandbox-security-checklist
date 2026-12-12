package safefs

import (
	"errors"
	"net/url"
	"path"
	"strings"
)

var (
	ErrNonConvergent = errors.New("safefs: sanitizer did not converge within maxPasses")
	ErrUnsafeReturn  = errors.New("safefs: unsafe redirect path rejected")
)

// SanitizeToFixedPoint executes a deterministic sanitization pass repeatedly until
// output == previousOutput within maxPasses, failing closed if convergence fails.
// Pair with an HTML5/XML AST sanitizer rather than naive regexes in production.
func SanitizeToFixedPoint(raw string, maxPasses int, pass func(string) (string, error)) (string, error) {
	if maxPasses < 1 {
		maxPasses = 5
	}
	curr := raw
	for i := 0; i < maxPasses; i++ {
		next, err := pass(curr)
		if err != nil {
			return "", err
		}
		if next == curr {
			return next, nil
		}
		curr = next
	}
	return "", ErrNonConvergent
}

// NormalizeSafeRedirectPath strictly validates a relative same-origin return_to path,
// rejecting scheme/authority injections, backslashes, control characters, protocol-relative
// double slashes, and dot-segment tricks (/.//evil.example) that collapse into "//".
func NormalizeSafeRedirectPath(raw string) (string, error) {
	if raw == "" || !strings.HasPrefix(raw, "/") {
		return "", ErrUnsafeReturn
	}
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b < 0x20 || b == 0x7f || b == '\\' || b == '<' || b == '>' || b == '"' || b == '\'' || b == '`' {
			return "", ErrUnsafeReturn
		}
	}
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "%5c") || strings.Contains(lower, "%0a") || strings.Contains(lower, "%0d") {
		return "", ErrUnsafeReturn
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
		return "", ErrUnsafeReturn
	}
	if strings.Contains(u.Path, "//") {
		return "", ErrUnsafeReturn
	}
	cleaned := path.Clean(u.Path)
	if !strings.HasPrefix(cleaned, "/") || strings.HasPrefix(cleaned, "//") {
		return "", ErrUnsafeReturn
	}
	// Preserve trailing slash if caller passed a directory path (other than "/").
	if strings.HasSuffix(u.Path, "/") && cleaned != "/" {
		cleaned += "/"
	}
	if u.RawQuery != "" {
		return cleaned + "?" + u.RawQuery, nil
	}
	return cleaned, nil
}

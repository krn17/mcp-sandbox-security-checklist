//go:build linux

package safefs

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenContainedNoFollowAllowsRegularFile(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "assets")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(sub, "index.html")
	if err := os.WriteFile(target, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}

	f, err := OpenContainedNoFollow(root, "assets/index.html")
	if err != nil {
		t.Fatalf("expected clean read, got error: %v", err)
	}
	defer f.Close()
	got, _ := io.ReadAll(f)
	if string(got) != "ok" {
		t.Fatalf("unexpected content: %q", string(got))
	}
}

func TestOpenContainedNoFollowRejectsEscapesAndSymlinks(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("sensitive"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Direct file symlink pointing outside root
	if err := os.Symlink(secret, filepath.Join(root, "link.txt")); err != nil {
		t.Fatal(err)
	}
	// 2. Intermediate directory symlink pointing outside root
	if err := os.Symlink(outside, filepath.Join(root, "escape_dir")); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		path string
		want error
	}{
		{"parent_traversal", "../secret.txt", ErrPathEscape},
		{"nested_parent", "a/../../secret.txt", ErrPathEscape},
		{"absolute_path", secret, ErrPathEscape},
		{"backslash_path", `assets\index.html`, ErrPathEscape},
		{"final_symlink", "link.txt", ErrSymlink},
		{"intermediate_dir_symlink", "escape_dir/secret.txt", ErrSymlink},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, err := OpenContainedNoFollow(root, tc.path)
			if f != nil {
				f.Close()
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("path %q: expected %v, got %v", tc.path, tc.want, err)
			}
		})
	}
}

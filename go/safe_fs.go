//go:build linux

package safefs

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

var (
	ErrPathEscape = errors.New("safefs: path escapes root or contains invalid segment")
	ErrSymlink    = errors.New("safefs: symlink traversal denied")
)

// OpenContainedNoFollow opens relPath strictly beneath rootDir by traversing one
// path component at a time with openat(O_NOFOLLOW | O_DIRECTORY).
// It rejects absolute paths, parent traversal, and symlinks at every intermediate
// directory as well as the final target—eliminating Lstat->Open TOCTOU races.
func OpenContainedNoFollow(rootDir, relPath string) (*os.File, error) {
	if relPath == "" || filepath.IsAbs(relPath) || strings.ContainsRune(relPath, '\x00') {
		return nil, ErrPathEscape
	}
	if strings.ContainsRune(relPath, '\\') {
		return nil, ErrPathEscape
	}
	clean := filepath.Clean(relPath)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return nil, ErrPathEscape
	}

	curFD, err := syscall.Open(rootDir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}

	parts := strings.Split(clean, string(os.PathSeparator))
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			_ = syscall.Close(curFD)
			return nil, ErrPathEscape
		}
		isLast := i == len(parts)-1
		flags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
		if !isLast {
			flags |= syscall.O_DIRECTORY
		}
		nextFD, openErr := syscall.Openat(curFD, part, flags, 0)
		_ = syscall.Close(curFD)
		if openErr != nil {
			if errors.Is(openErr, syscall.ELOOP) {
				return nil, ErrSymlink
			}
			// On Linux, openat(O_DIRECTORY | O_NOFOLLOW) on a symlink to a directory
			// returns ENOTDIR rather than ELOOP (both deny traversal atomically).
			if !isLast && errors.Is(openErr, syscall.ENOTDIR) {
				return nil, ErrSymlink
			}
			return nil, openErr
		}
		curFD = nextFD
	}

	return os.NewFile(uintptr(curFD), clean), nil
}

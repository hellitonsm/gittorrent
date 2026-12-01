//go:build windows

package main

import "os"

func openFileNoFollow(path string) (*os.File, error) {
	// Windows has no portable O_NOFOLLOW; callers also use Lstat and verify the
	// opened handle. Keep no-follow semantics on Unix and avoid unsafe targets.
	return os.OpenFile(path, os.O_RDONLY, 0)
}

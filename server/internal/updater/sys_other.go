//go:build !linux

package updater

import (
	"errors"
	"os"
)

// The updater runs in a Linux container; these exist so the server builds everywhere.

func freeSpace(string) (int64, error) { return 0, errors.New("free space is only measured on Linux") }

func chownLike(string, os.FileInfo) {}

func ownerUID(os.FileInfo) int { return -1 }

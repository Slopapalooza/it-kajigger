//go:build linux

package updater

import (
	"os"
	"syscall"
)

// freeSpace returns the bytes available to the updater on the file system holding path.
func freeSpace(path string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}

// ownerUID returns the owner of a file (-1 when unknown).
func ownerUID(fi os.FileInfo) int {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid)
	}
	return -1
}

// chownLike gives path the owner of ref, so files the updater (root) writes into the deployment folder stay
// editable by the administrator who owns that folder.
func chownLike(path string, ref os.FileInfo) {
	if st, ok := ref.Sys().(*syscall.Stat_t); ok {
		_ = os.Lchown(path, int(st.Uid), int(st.Gid))
	}
}

//go:build !linux

package update

import "errors"

// freeSpace is not known outside Linux (the server runs on Linux; other systems build it for development).
func freeSpace(string) (int64, error) { return 0, errors.New("free space unknown on this system") }

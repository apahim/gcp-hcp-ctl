//go:build !windows

package output

import "os"

func enableVT(_ *os.File) bool {
	return true
}

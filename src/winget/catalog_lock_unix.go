//go:build !windows

package winget

import (
	"os"

	"golang.org/x/sys/unix"
)

func lockCatalogFile(f *os.File) error {
	return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
}

package winget

import (
	"os"

	"golang.org/x/sys/windows"
)

// The data directory must have one writer across the service and import CLI.
func lockCatalogFile(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, new(windows.Overlapped))
}

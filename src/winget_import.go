package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"hubproxy/winget"
)

// Prebuild a complete snapshot before starting (or switching) the service.
func importWinget(args []string) error {
	flags := flag.NewFlagSet("winget-import", flag.ContinueOnError)
	dir := flags.String("dir", "", "offline catalog directory")
	commit := flags.String("commit", "", "full upstream commit SHA")
	archive := flags.String("archive", "", "official commit tar.gz")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *dir == "" || *commit == "" || *archive == "" || flags.NArg() != 0 {
		return fmt.Errorf("usage: hubproxy winget-import -dir DIR -commit SHA -archive FILE.tar.gz")
	}
	f, err := os.Open(*archive)
	if err != nil {
		return err
	}
	defer f.Close()
	catalog, err := winget.Open(*dir)
	if err != nil {
		return err
	}
	defer catalog.Close()
	return catalog.Import(context.Background(), *commit, f)
}

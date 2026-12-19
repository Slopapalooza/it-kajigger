package updater

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"kajigger/internal/backuparchive"
)

const archiveUsage = `kajigger archive info <file>
    Shows which backup an archive (a download or an off-host copy) holds. Needs no key.
kajigger archive unpack [--env <.env file>] <file> [<backups folder>]
    Decrypts an archive, checks every file, and puts the backup in the backups folder (default: the backups folder
    beside the .env file), where the updater lists it on Server backups. The master key is KAJIGGER_MASTER_KEY from
    the environment or from the .env file (default /deploy/.env, as in the updater container).

In a deployment folder: docker compose run --rm --entrypoint kajigger updater archive unpack /deploy/<file>
`

// ArchiveCommand is `kajigger archive` (docs/self-update.md, "Restore by hand").
func ArchiveCommand(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, archiveUsage)
		return 2
	}
	var err error
	switch args[0] {
	case "info":
		err = archiveInfo(args[1:])
	case "unpack":
		err = archiveUnpack(args[1:])
	default:
		fmt.Fprint(os.Stderr, archiveUsage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "kajigger archive:", err)
		return 1
	}
	return 0
}

func archiveInfo(args []string) error {
	if len(args) != 1 {
		return errors.New("give one archive file")
	}
	f, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer f.Close()
	h, _, err := backuparchive.ReadHeader(f)
	if err != nil {
		return err
	}
	fmt.Printf("Backup:     %s\nKind:       %s\nTaken:      %s\nVersion:    %s\nSchema:     %s\nArchived:   %s\n",
		h.Name, h.Kind, h.CreatedAt.UTC().Format("2006-01-02 15:04:05 UTC"), h.Version, h.Schema, h.ArchivedAt.UTC().Format("2006-01-02 15:04:05 UTC"))
	return nil
}

func archiveUnpack(args []string) error {
	fs := flag.NewFlagSet("unpack", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	envFile := fs.String("env", "/deploy/.env", "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 || fs.NArg() > 2 {
		return errors.New("give an archive file and, optionally, the backups folder")
	}
	key := strings.TrimSpace(os.Getenv(masterKeyName))
	if key == "" {
		v, err := readEnv(*envFile, masterKeyName)
		if err != nil {
			return fmt.Errorf("no %s in the environment, and %s cannot be read: %w", masterKeyName, *envFile, err)
		}
		key = v
	}
	master, err := hex.DecodeString(key)
	if err != nil || len(master) != 32 {
		return errors.New(masterKeyName + " must be 64 hex characters")
	}
	dest := filepath.Join(filepath.Dir(*envFile), "backups")
	if fs.NArg() == 2 {
		dest = fs.Arg(1)
	}
	if _, err := os.Stat(dest); os.IsNotExist(err) {
		if err := os.MkdirAll(dest, 0o700); err != nil {
			return err
		}
		// On a new host there is no backups folder yet: it belongs to whoever owns the deployment folder, like the
		// one the updater makes, or the administrator could not read the backup it holds.
		if parent, err := os.Stat(filepath.Dir(dest)); err == nil {
			chownLike(dest, parent)
		}
	}
	f, err := os.Open(fs.Arg(0))
	if err != nil {
		return err
	}
	defer f.Close()
	// Owned like the folder it goes into, so the administrator who owns the deployment folder can manage it.
	ref, _ := os.Stat(dest)
	own := func(path string) {
		if ref != nil {
			chownLike(path, ref)
		}
	}
	h, err := backuparchive.Unpack(f, master, dest, own)
	if errors.Is(err, backuparchive.ErrWrongKey) {
		return errors.New("this archive was made with a different master key: use the KAJIGGER_MASTER_KEY of the server it came from")
	}
	if err != nil {
		return err
	}
	// The image its backup.json names was written by whoever made the archive: a restore runs it on the deployment's
	// own image instead.
	if err := markImported(filepath.Join(dest, h.Name), false); err != nil {
		return fmt.Errorf("the backup %s was unpacked, but could not be marked as imported: %w", h.Name, err)
	}
	fmt.Printf("Unpacked and checked the backup %s (taken %s, version %s) into %s\n", h.Name,
		h.CreatedAt.UTC().Format("2006-01-02 15:04 UTC"), h.Version, filepath.Join(dest, h.Name))
	return nil
}

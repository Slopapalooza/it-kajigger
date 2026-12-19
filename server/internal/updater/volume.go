package updater

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// The update volume (/update) belongs to the server, which can put anything there: a symbolic link in place of a
// folder too. The updater runs as root with the Docker socket, so everything it does below the volume's top goes
// through an os.Root of the volume, and the folders it uses there must be real folders. A link the server planted can
// then not lead it to the deployment folder (.env, the backups) or anywhere else on the host (docs/self-update.md,
// section 4). Files directly in the volume are read with release.ReadJSON, which does the same, and replaced by a
// rename, which replaces a link instead of following it.

// volumeDir opens a folder of the update volume (downloads, uploads) as a root of its own. Anything but a real folder
// in its place is refused; with create, it is removed and a real folder made, owned by the server's user so the server
// can delete what it is given.
func (u *Updater) volumeDir(name string, create bool) (*os.Root, error) {
	vol, err := os.OpenRoot(u.updateDir)
	if err != nil {
		return nil, err
	}
	defer vol.Close()
	fi, err := vol.Lstat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if !create {
			return nil, err
		}
		if err := vol.Mkdir(name, 0o700); err != nil {
			return nil, err
		}
	case err != nil:
		return nil, err
	case !fi.IsDir(): // Lstat: a link to a folder is not a folder
		if !create {
			return nil, fmt.Errorf("%s in the update folder is not a folder", name)
		}
		if err := vol.Remove(name); err != nil {
			return nil, err
		}
		if err := vol.Mkdir(name, 0o700); err != nil {
			return nil, err
		}
	}
	if create {
		giveToServer(vol, name)
	}
	// Opened through the volume's root: should the folder be swapped for a link since, the link must stay inside the
	// volume, and once open the folder is the one used whatever happens to its name.
	return vol.OpenRoot(name)
}

// giveToServer makes a file or folder in the update volume the server's (it runs as the image's nonroot user). Lchown:
// a link is changed itself, never what it points to.
func giveToServer(r *os.Root, name string) {
	if os.Geteuid() == 0 {
		_ = r.Lchown(name, serverUID, serverUID)
	}
}

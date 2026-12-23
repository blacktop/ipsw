package search

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"github.com/apex/log"
)

// mountWalker visits the Mach-Os of a mounted disk image in the order of
// WalkFilesInRoot. Unlike that walk, which skips what it cannot read, it ends
// at the first folder or file that is lost.
type mountWalker struct {
	root    string
	visited map[string]bool
	visit   MachoVisitor
}

// walkMounted visits the Mach-Os under root, with paths relative to it.
func walkMounted(root string, visit MachoVisitor) error {
	w := mountWalker{root: filepath.Clean(root), visited: make(map[string]bool), visit: visit}
	return w.folder(w.root)
}

func (w *mountWalker) folder(dir string) error {
	if w.visited[dir] {
		return nil
	}
	w.visited[dir] = true
	entries, err := os.ReadDir(dir) // by name
	if err != nil {
		return w.unreadable(dir, err)
	}
	for _, entry := range entries {
		if err := w.entry(filepath.Join(dir, entry.Name()), entry); err != nil {
			return err
		}
	}
	return nil
}

func (w *mountWalker) entry(path string, entry fs.DirEntry) error {
	info, err := entry.Info()
	if err != nil {
		return w.unreadable(path, err)
	}
	switch {
	case info.IsDir():
		return w.folder(path)
	case info.Mode()&fs.ModeSymlink != 0:
		return w.link(path)
	case info.Mode().IsRegular() && info.Size() > 0:
		return w.file(path, info.Size())
	default:
		return nil
	}
}

// link follows a link to a folder.
func (w *mountWalker) link(path string) error {
	target, err := resolveSymlinkInRoot(w.root, path)
	if err != nil && leadsNowhere(err) {
		return nil
	}
	if err != nil {
		return w.unreadable(path, err)
	}
	info, err := os.Lstat(target)
	if err != nil {
		return w.unreadable(path, err)
	}
	if !info.IsDir() || !w.inImage(target) {
		return nil
	}
	return w.folder(target)
}

// inImage tells a folder of the image from one of this computer, where the
// system goes when an absolute link is on the way. That is no loss: the walk
// also gets to the folder of the image that was meant.
func (w *mountWalker) inImage(folder string) bool {
	root, err := filepath.EvalSymlinks(w.root)
	if err != nil {
		return false
	}
	folder, err = filepath.EvalSymlinks(folder)
	return err == nil && pathInRoot(root, folder)
}

// leadsNowhere tells a link that has no target in the image from one that could
// not be followed. A target behind a folder that denies access is no loss here:
// the walk also gets to that folder itself.
func leadsNowhere(err error) bool {
	if _, ok := errors.AsType[*fs.PathError](err); !ok {
		return true // out of the image or in a circle
	}
	for _, reason := range []error{
		fs.ErrNotExist, fs.ErrPermission, syscall.ENOTDIR, syscall.ELOOP, syscall.ENAMETOOLONG,
	} {
		if errors.Is(err, reason) {
			return true
		}
	}
	return false
}

func (w *mountWalker) file(path string, size int64) error {
	f, err := os.Open(path)
	if err != nil {
		return w.unreadable(path, err)
	}
	defer func() { _ = f.Close() }()
	name := w.name(path)
	reads := &checkedReader{file: f, mu: new(sync.Mutex)}
	return deliver(name, parseFile(name, reads, size), w.visit)
}

// unreadable returns the error that ends the walk. Only what the image itself
// closes to its owner is skipped: a macOS 27.3 volume has visudo and a folder
// like that, so it could not be scanned otherwise.
func (w *mountWalker) unreadable(path string, err error) error {
	if path != w.root && errors.Is(err, fs.ErrPermission) && w.deniedByMode(path) {
		log.Warnf("skipping %s: its mode does not allow reading", w.name(path))
		return nil
	}
	return fmt.Errorf("failed to read %s: %w", w.name(path), err)
}

// deniedByMode reports whether the mode of a file or folder, or of the folder
// it is in, keeps its owner from reading it. A root that does so is not one to
// skip, as nothing of the image would be left.
func (w *mountWalker) deniedByMode(path string) bool {
	info, err := os.Lstat(path)
	if err == nil {
		return info.Mode()&0o400 == 0
	}
	parent := filepath.Dir(path)
	folder, err := os.Lstat(parent)
	return err == nil && parent != w.root && folder.Mode()&0o100 == 0
}

func (w *mountWalker) name(path string) string {
	return "/" + strings.TrimPrefix(filepath.ToSlash(strings.TrimPrefix(path, w.root)), "/")
}

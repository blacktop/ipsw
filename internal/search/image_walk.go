package search

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/blacktop/ipsw/internal/explore"
)

const (
	// maxImageLinks is MAXSYMLINKS of Darwin: a path that takes more links than
	// that does not resolve on a mounted image either.
	maxImageLinks = 32
	// listRun is how many folders found one after the other go to one handle,
	// which then loads what they share only once.
	listRun = 16
)

// imageFile is an entry of an image that is neither a folder nor a link. Its
// path starts with a slash at the root of the image.
type imageFile struct {
	id   uint64
	path string
}

// imageFolder is a folder at its real path, which has no links in it. The path
// of the root is empty.
type imageFolder struct {
	id     uint64
	path   string
	parent *imageFolder
}

func (f *imageFolder) child(entry imageEntry) *imageFolder {
	return &imageFolder{id: entry.ID, path: f.path + "/" + entry.Name, parent: f}
}

// imageEntry is a row of a folder; target is where a link leads.
type imageEntry struct {
	explore.ImageEntry
	target string
}

// imageTree has the entries of every folder of an image by name, under the id
// of the folder.
type imageTree struct {
	root    uint64
	folders map[uint64][]imageEntry
}

// imageLister is what the goroutines that list an image share.
type imageLister struct {
	mu      sync.Mutex
	changed sync.Cond
	tree    imageTree
	pending []*imageFolder
	busy    int
	err     error
}

// listImage lists all folders with every handle at once. It fails when one of
// them cannot be read.
func listImage(handles []imageHandle) (imageTree, error) {
	root := handles[0].root
	l := imageLister{tree: imageTree{root, make(map[uint64][]imageEntry)}}
	l.changed.L = &l.mu
	l.add([]*imageFolder{{id: root}})
	var group sync.WaitGroup
	for _, handle := range handles {
		group.Go(func() {
			for run := l.take(); run != nil; run = l.take() {
				l.finish(l.list(handle, run))
			}
		})
	}
	group.Wait()
	return l.tree, l.err
}

// add queues the folders that were not found before. A damaged image can have
// a folder in several places, even in itself.
func (l *imageLister) add(found []*imageFolder) {
	for _, folder := range found {
		if _, ok := l.tree.folders[folder.id]; !ok {
			l.tree.folders[folder.id] = nil
			l.pending = append(l.pending, folder)
		}
	}
}

// take waits for folders to list. It returns nil once there will be no more.
func (l *imageLister) take() []*imageFolder {
	l.mu.Lock()
	defer l.mu.Unlock()
	for len(l.pending) == 0 && l.busy > 0 && l.err == nil {
		l.changed.Wait()
	}
	if len(l.pending) == 0 || l.err != nil {
		return nil
	}
	at := max(0, len(l.pending)-listRun)
	run := slices.Clone(l.pending[at:])
	l.pending = l.pending[:at]
	l.busy++
	return run
}

func (l *imageLister) finish(found []*imageFolder, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.add(found)
	l.err = errors.Join(l.err, err)
	l.busy--
	l.changed.Broadcast()
}

// list puts the entries of the folders into the tree and returns the folders
// among them.
func (l *imageLister) list(image explore.Image, run []*imageFolder) ([]*imageFolder, error) {
	var found []*imageFolder
	for _, folder := range run {
		entries, err := listFolder(image, folder)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if entry.Kind == explore.Folder {
				found = append(found, folder.child(entry))
			}
		}
		l.mu.Lock()
		l.tree.folders[folder.id] = entries
		l.mu.Unlock()
	}
	return found, nil
}

func listFolder(image explore.Image, folder *imageFolder) ([]imageEntry, error) {
	rows, err := image.ReadDir(folder.id)
	if err != nil {
		return nil, fmt.Errorf("failed to list %s/: %w", folder.path, err)
	}
	entries := make([]imageEntry, 0, len(rows))
	for _, row := range rows {
		if !validName(row.Name) {
			return nil, fmt.Errorf("invalid entry %q in %s/", row.Name, folder.path)
		}
		entry := imageEntry{ImageEntry: row}
		if row.Kind == explore.Link {
			if entry.target, err = image.Readlink(row.ID); err != nil {
				return nil, fmt.Errorf("failed to read link %s/%s: %w", folder.path, row.Name, err)
			}
		}
		entries = append(entries, entry)
	}
	slices.SortFunc(entries, func(a, b imageEntry) int { return strings.Compare(a.Name, b.Name) })
	return entries, nil
}

func validName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, "/\x00")
}

// imageWalker visits the files of an image in the order WalkFilesInRoot has on
// a mount: by name, where a link to a folder stands for that folder unless it
// was visited before. Links to files are skipped.
type imageWalker struct {
	imageTree
	visited map[uint64]bool
	handle  func(imageFile) error
}

// walk calls handle for each file until it returns an error.
func (t imageTree) walk(handle func(imageFile) error) error {
	w := imageWalker{imageTree: t, visited: make(map[uint64]bool), handle: handle}
	return w.walk(&imageFolder{id: t.root})
}

func (w *imageWalker) walk(folder *imageFolder) error {
	if w.visited[folder.id] {
		return nil
	}
	w.visited[folder.id] = true
	for _, entry := range w.folders[folder.id] {
		if err := w.visit(folder, entry); err != nil {
			return err
		}
	}
	return nil
}

func (w *imageWalker) visit(folder *imageFolder, entry imageEntry) error {
	switch entry.Kind {
	case explore.Folder:
		return w.walk(folder.child(entry))
	case explore.Link:
		if target := w.resolve(folder, entry); target != nil {
			return w.walk(target)
		}
		return nil
	default:
		return w.handle(imageFile{id: entry.ID, path: folder.path + "/" + entry.Name})
	}
}

// resolve returns the folder a link in folder leads to. It returns nil when the
// link leads to a file, to nothing, out of the image or in a circle.
func (t imageTree) resolve(folder *imageFolder, entry imageEntry) *imageFolder {
	names := []string{entry.Name} // still to follow from at
	links := 0
	for at := folder; at != nil; {
		if len(names) == 0 {
			return at
		}
		next, link := t.enter(at, names[0])
		names = names[1:]
		switch {
		case next != nil:
			at = next
		case link == "" || links == maxImageLinks:
			return nil
		default:
			links++
			names = append(strings.Split(link, "/"), names...)
			if path.IsAbs(link) {
				at = &imageFolder{id: t.root}
			}
		}
	}
	return nil
}

// enter follows one name of a path, to a folder or on with the target of a link.
// Both are empty when the path ends there.
func (t imageTree) enter(at *imageFolder, name string) (folder *imageFolder, link string) {
	switch name {
	case "", ".":
		return at, ""
	case "..":
		return at.parent, "" // nil above the root
	}
	entries := t.folders[at.id]
	n, found := slices.BinarySearchFunc(entries, name, func(e imageEntry, name string) int {
		return strings.Compare(e.Name, name)
	})
	switch {
	case !found:
		return nil, ""
	case entries[n].Kind == explore.Folder:
		return at.child(entries[n]), ""
	default:
		return nil, entries[n].target
	}
}

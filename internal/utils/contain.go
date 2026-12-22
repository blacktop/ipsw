package utils

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// CheckParent refuses rel, a path below folder by name, when links place its
// parent directory outside folder, which must exist. An archive member extracted
// earlier may have published such a link.
func CheckParent(folder, rel string) error {
	dest := filepath.Join(folder, rel)
	root, err := statFolder(folder)
	if err != nil {
		return fmt.Errorf("refusing to use %s: %w", dest, err)
	}
	dir, err := lastLink(root, filepath.Clean(folder), rel)
	if err != nil {
		return fmt.Errorf("failed to locate parent of %s: %w", dest, err)
	}
	inside, err := isWithin(root, dir)
	if err != nil {
		return fmt.Errorf("failed to compare parent of %s with %s: %w", dest, folder, err)
	}
	if inside {
		return nil
	}
	if target, err := filepath.EvalSymlinks(dir); err == nil {
		dir = target // Only the message needs it, and it may be too long to resolve.
	}
	return fmt.Errorf("refusing to use %s below %s, outside the output folder %s",
		dest, dir, folder)
}

// CheckPathParent is CheckParent for a path that was joined to folder.
func CheckPathParent(folder, path string) error {
	folder = cmp.Or(folder, ".") // Joining to "" gives a path in the current folder.
	if filepath.IsAbs(path) && !filepath.IsAbs(folder) {
		abs, err := filepath.Abs(folder) // Joining to "" also keeps an absolute name.
		if err != nil {
			return fmt.Errorf("failed to locate %s: %w", folder, err)
		}
		folder = abs
	}
	rel, err := filepath.Rel(folder, path)
	if err != nil {
		return fmt.Errorf("failed to locate %s under %s: %w", path, folder, err)
	}
	return CheckParent(folder, rel)
}

// CheckLinkTarget refuses link unless the file it leads to is inside folder.
func CheckLinkTarget(folder, link string) error {
	target, err := filepath.EvalSymlinks(link)
	if err != nil {
		return fmt.Errorf("failed to resolve link %s: %w", link, err)
	}
	info, err := os.Stat(target)
	if err != nil {
		return err
	}
	root, err := os.Stat(cmp.Or(folder, "."))
	if err != nil {
		return err
	}
	dir := target
	if !info.IsDir() {
		dir = filepath.Dir(target)
	}
	inside, err := isWithin(root, dir)
	if err != nil {
		return fmt.Errorf("failed to compare %s with %s: %w", target, folder, err)
	}
	if !inside {
		return fmt.Errorf("refusing to use %s, a link to %s outside the output folder %s",
			link, target, folder)
	}
	return nil
}

// statFolder refuses folder when its cleaned name, which publication uses, is
// another directory. A link followed by ".." does that.
func statFolder(folder string) (os.FileInfo, error) {
	given, err := os.Stat(folder)
	if err != nil {
		return nil, err
	}
	cleaned, err := os.Stat(filepath.Clean(folder))
	if err != nil {
		return nil, err
	}
	if !os.SameFile(given, cleaned) {
		return nil, fmt.Errorf("%s is not the output folder %s", filepath.Clean(folder), folder)
	}
	return given, nil
}

// lastLink returns the deepest link among the parents of rel below folder, or
// folder itself when no link follows it. Only plain directories other than folder
// follow, so the parent of rel is inside folder exactly when the result is.
func lastLink(root os.FileInfo, folder, rel string) (string, error) {
	dir, link := folder, folder
	names := strings.Split(rel, string(filepath.Separator))
	for _, name := range names[:len(names)-1] {
		dir = filepath.Join(dir, name)
		info, err := os.Lstat(dir)
		if errors.Is(err, os.ErrNotExist) {
			break // Directories still to be created hold no links.
		}
		if err != nil {
			return "", err
		}
		switch {
		case os.SameFile(root, info):
			link = folder // An earlier link led above folder, and names led back.
		case info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0: // Irregular: a junction.
			link = dir
		}
	}
	if runtime.GOOS == "windows" && link != folder {
		// Windows removes "link\.." by name, so isWithin needs a path without links.
		return filepath.EvalSymlinks(link)
	}
	return link, nil
}

// isWithin reports whether dir is root or below it. The operating system finds
// each parent, because a resolved path can be too long to open. It compares
// directories, not names, which may differ in letter case.
func isWithin(root os.FileInfo, dir string) (bool, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return false, err
	}
	for !os.SameFile(root, info) {
		dir += string(filepath.Separator) + ".." // filepath.Join would remove a name.
		parent, err := os.Stat(dir)
		if err != nil {
			return false, err
		}
		if os.SameFile(parent, info) {
			return false, nil
		}
		info = parent
	}
	return true, nil
}

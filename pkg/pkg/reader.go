package pkg

import "io"

// Source holds a bare installer package or a disk image containing one.
type Source struct {
	Reader io.ReaderAt
	Size   int64
	// PackagePath selects a package inside an image. Leave it empty for
	// a bare package or an image with a single package at its root.
	PackagePath string
}

// Reader visits package paths in archive order, relative to the payload root.
type Reader interface {
	// List stops and returns the first error from visit.
	List(src Source, visit func(path string) error) error
	// Extract writes selected entries below dir, preserving their paths.
	// Choose a directory you control. Keep it and its parents in place during extraction.
	Extract(src Source, dir string, take func(path string) bool) error
}

var packageReader Reader

// RegisterReader sets the installer package reader during initialization.
func RegisterReader(r Reader) { packageReader = r }

// RegisteredReader returns the package reader, or nil if this build has none.
func RegisteredReader() Reader { return packageReader }

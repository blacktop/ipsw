//go:build !cgo

package comp

import "bytes"

func compressLZFSE(*bytes.Buffer, []byte, Algorithm) error { return ErrUnsupported }

func decompressLZFSE([]byte) ([]byte, error) { return nil, ErrUnsupported }

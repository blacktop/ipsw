//go:build !cgo

package comp

func compressLZFSE([]byte, Algorithm) ([]byte, error) { return nil, ErrUnsupported }

func decompressLZFSE([]byte) ([]byte, error) { return nil, ErrUnsupported }

//go:build !darwin || !cgo

package comp

func systemCompress([]byte, Algorithm) ([]byte, error) { return nil, ErrUnsupported }

func systemDecompress([]byte, Algorithm) ([]byte, error) { return nil, ErrUnsupported }

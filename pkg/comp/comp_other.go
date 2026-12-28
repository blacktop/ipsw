//go:build !darwin || !cgo

package comp

func compress(data []byte, algorithm Algorithm) ([]byte, error) {
	return fallbackCompress(data, algorithm)
}

func decompress(data []byte, algorithm Algorithm) ([]byte, error) {
	return fallbackDecompress(data, algorithm)
}

package dsc

import (
	"errors"
	"os"
	"testing"
)

func TestGetInfoCodeSignatures(t *testing.T) {
	f := newTestCache(t)
	info, err := GetInfo(f)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := info.CodeSignature[f.UUID.String()]; !ok || len(info.CodeSignature) != 1 {
		t.Fatalf("code signatures = %v; want one for %s", info.CodeSignature, f.UUID)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := GetInfo(f); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("GetInfo on a closed cache = %v; want %v", err, os.ErrClosed)
	}
}

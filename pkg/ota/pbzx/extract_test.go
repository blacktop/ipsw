package pbzx

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"testing"
)

func storedStream(data string) []byte {
	stream := []byte("pbzx")
	for range 3 {
		stream = binary.BigEndian.AppendUint64(stream, uint64(len(data)))
	}
	return append(stream, data...)
}

func TestExtract(t *testing.T) {
	prev := decoder
	t.Cleanup(func() { RegisterDecoder(prev) })
	failure := errors.New("bad data")
	for _, tc := range []struct {
		name       string
		registered bool
		result     error
		want       string
		wantErr    error
	}{
		{"default", false, nil, "stored", nil},
		{"decoded", true, nil, "decoded", nil},
		{"unsupported", true, fmt.Errorf("format: %w", ErrUnsupported), "stored", nil},
		{"failed", true, failure, "", failure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			RegisterDecoder(nil)
			calls := 0
			if tc.registered {
				RegisterDecoder(func(_ context.Context, _ io.Reader, dst io.Writer, n int) error {
					calls++
					if n != 2 {
						t.Fatalf("workers = %d", n)
					}
					if tc.result != nil {
						return tc.result
					}
					_, err := io.WriteString(dst, "decoded")
					return err
				})
			}
			var out bytes.Buffer
			err := Extract(t.Context(), bytes.NewReader(storedStream("stored")), &out, 2)
			if !errors.Is(err, tc.wantErr) || out.String() != tc.want {
				t.Fatalf("output = %q, err = %v", out.String(), err)
			}
			if tc.registered && calls != 1 {
				t.Fatalf("decoder called %d times", calls)
			}
		})
	}
}

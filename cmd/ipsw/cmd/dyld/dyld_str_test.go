package dyld

import (
	"slices"
	"strings"
	"testing"
)

func TestReadSearchStrings(t *testing.T) {
	long := strings.Repeat("x", 1<<17)
	for _, tt := range []struct {
		name, input string
		want        []string
	}{
		{"trailing newline", "foo\n", []string{"foo"}},
		{"no trailing newline", "foo\nbar", []string{"foo", "bar"}},
		{"CRLF", "foo\r\nbar\r\n", []string{"foo", "bar"}},
		{"blank lines", "\nfoo\n\n \t\r\nbar\n\n", []string{"foo", "bar"}},
		{"spaces kept", "  foo bar \n", []string{"  foo bar "}},
		{"long line", long + "\n", []string{long}},
		{"empty", "", nil},
		{"only whitespace", " \n\r\n\t\n", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := readSearchStrings(strings.NewReader(tt.input))
			if !slices.Equal(got, tt.want) {
				t.Errorf("strings = %q, want %q", got, tt.want)
			}
			if (err != nil) != (tt.want == nil) {
				t.Errorf("error = %v", err)
			}
		})
	}
}

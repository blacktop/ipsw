package ota

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/blacktop/ipsw/internal/spawn"
	"github.com/blacktop/ipsw/pkg/ota/pbzx"
	"github.com/blacktop/ipsw/pkg/ota/yaa"
	"github.com/dustin/go-humanize"
	"golang.org/x/sys/execabs"
)

// PayloadEntry is one entry of a payloadv2 member or signed Apple archive.
type PayloadEntry struct {
	Type    byte // 'F' file, 'D' folder, 'L' link, 'B', 'C', 'P', 'S' or 'M'; 0 when unknown
	Mode    uint32
	UID     uint32
	GID     uint32
	Size    uint64
	ModTime time.Time
	Path    string
	Link    string
}

// ErrInvalidPayload indicates malformed data or a failed integrity check.
var ErrInvalidPayload = errors.New("invalid archive data")

// PayloadReader lists and extracts payloadv2 members and signed Apple archives.
// For signed archives, discard visits on error. Extraction publishes entries
// only after the entire archive passes verification.
type PayloadReader interface {
	// List calls visit for each entry of the member read from r, which holds
	// size bytes. An error from visit ends the listing and is returned.
	List(r io.Reader, size int64, visit func(PayloadEntry) error) error
	// Extract writes below dir each entry of the member read from r that take
	// accepts.
	Extract(r io.Reader, size int64, dir string, take func(PayloadEntry) bool) error
}

var payloadReader PayloadReader

// RegisterPayloadReader sets the archive reader during initialization.
func RegisterPayloadReader(r PayloadReader) { payloadReader = r }

// RegisteredPayloadReader returns the configured archive reader, or nil.
func RegisteredPayloadReader() PayloadReader { return payloadReader }

// extractMember writes the entries of a payloadv2 member whose paths match
// pattern below dir. Folder entries are left out, as aaExtractPattern does:
// callers walk the files and create their parents themselves.
func extractMember(in io.Reader, size int64, pattern, dir string) error {
	if payloadReader == nil {
		return aaExtractPattern(in, pattern, dir)
	}
	match, err := regexp.Compile(pattern)
	if err != nil {
		return fmt.Errorf("failed to compile payload pattern %q: %w", pattern, err)
	}
	return payloadReader.Extract(in, size, dir, func(e PayloadEntry) bool {
		return e.Type != 'D' && match.MatchString(e.Path)
	})
}

// listMember prints the entries of a payloadv2 member whose paths match
// pattern: a table, or with asJSON one JSON array when anything matched.
func listMember(in io.Reader, size int64, pattern string, asJSON bool) error {
	if payloadReader == nil {
		out, err := aaList(in, pattern, asJSON)
		if err != nil {
			return err
		}
		if len(out) > 0 && out != "[]" {
			fmt.Println(out)
		}
		return nil
	}
	match, err := regexp.Compile(pattern)
	if err != nil {
		return fmt.Errorf("failed to compile payload pattern %q: %w", pattern, err)
	}
	if asJSON {
		return listMemberJSON(in, size, match)
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 1, ' ', 0)
	err = payloadReader.List(in, size, func(e PayloadEntry) error {
		if !match.MatchString(e.Path) {
			return nil
		}
		name := e.Path
		if e.Type == 'L' {
			name += " -> " + e.Link
		}
		_, err := fmt.Fprintf(w, "%s\t%d:%d\t%s\t%s\n",
			payloadMode(e), e.UID, e.GID, humanize.Bytes(e.Size), name)
		return err
	})
	if ferr := w.Flush(); err == nil {
		err = ferr
	}
	return err
}

type payloadEntryJSON struct {
	Type    string    `json:"type"`
	Mode    uint32    `json:"mode"`
	UID     uint32    `json:"uid"`
	GID     uint32    `json:"gid"`
	Size    uint64    `json:"size"`
	ModTime time.Time `json:"mtime"`
	Path    string    `json:"path"`
	Link    string    `json:"link,omitempty"`
}

// listMemberJSON streams the matching entries as one JSON array, so a large
// member is never held whole. A member with no match prints nothing.
func listMemberJSON(in io.Reader, size int64, match *regexp.Regexp) error {
	out := bufio.NewWriter(os.Stdout)
	count := 0
	err := payloadReader.List(in, size, func(e PayloadEntry) error {
		if !match.MatchString(e.Path) {
			return nil
		}
		sep := ","
		if count == 0 {
			sep = "["
		}
		count++
		data, err := json.Marshal(payloadEntryJSON{
			Type: payloadType(e), Mode: e.Mode, UID: e.UID, GID: e.GID,
			Size: e.Size, ModTime: e.ModTime.UTC(), Path: e.Path, Link: e.Link,
		})
		if err != nil {
			return err
		}
		if _, err := out.WriteString(sep); err != nil {
			return err
		}
		_, err = out.Write(data)
		return err
	})
	if count > 0 {
		if _, werr := out.WriteString("]\n"); err == nil {
			err = werr
		}
	}
	if ferr := out.Flush(); err == nil {
		err = ferr
	}
	return err
}

// payloadType is the entry's type letter, or "" when the archive names none.
func payloadType(e PayloadEntry) string {
	if e.Type == 0 {
		return ""
	}
	return string(rune(e.Type))
}

// payloadMode renders an entry's type and permission bits as ls does.
func payloadMode(e PayloadEntry) string {
	mode := fs.FileMode(e.Mode & 0o777)
	switch e.Type {
	case 'D':
		mode |= fs.ModeDir
	case 'L':
		mode |= fs.ModeSymlink
	case 'B':
		mode |= fs.ModeDevice
	case 'C':
		mode |= fs.ModeDevice | fs.ModeCharDevice
	case 'P':
		mode |= fs.ModeNamedPipe
	case 'S':
		mode |= fs.ModeSocket
	}
	return mode.String()
}

// ErrPayloadUnsupported means this build cannot read a payloadv2 member: it
// has no in-process reader, Go cannot decode the member, and there is no aa
// tool to hand it to.
var ErrPayloadUnsupported = errors.New("this build cannot read this payload's compression")

// ListPayload calls visit for each entry of one payloadv2 member read from r,
// which holds size bytes. Builds without an in-process reader decode PBZX and
// uncompressed members in Go, through a temp file, and hand any other member
// to the aa tool where there is one.
func ListPayload(r io.Reader, size int64, visit func(PayloadEntry) error) error {
	if payloadReader != nil {
		return payloadReader.List(r, size, visit)
	}
	in := bufio.NewReader(r)
	head, err := in.Peek(4)
	if err != nil {
		return fmt.Errorf("failed to read payload header: %w", err)
	}
	switch string(head) {
	case "pbzx", "YAA1", "AA01":
		return listPayloadGo(in, string(head), visit)
	}
	aaPath, err := execabs.LookPath("aa")
	if err != nil {
		return fmt.Errorf("%w (%q)", ErrPayloadUnsupported, head)
	}
	return listPayloadAA(aaPath, in, visit)
}

// ExtractPayload writes below dir the entry at path, and everything below it,
// from the member read from r. Builds without an in-process reader use the aa
// tool, which leaves out folder entries.
func ExtractPayload(r io.Reader, size int64, dir, path string) error {
	if payloadReader != nil {
		below := path + "/"
		return payloadReader.Extract(r, size, dir, func(e PayloadEntry) bool {
			return e.Path == path || strings.HasPrefix(e.Path, below)
		})
	}
	if _, err := execabs.LookPath("aa"); err != nil {
		return ErrPayloadUnsupported
	}
	return aaExtractPattern(r, "^"+regexp.QuoteMeta(path)+"(/|$)", dir)
}

// aaListEntry is one entry of `aa list -list-format json`.
type aaListEntry struct {
	Type    string      `json:"TYP"`
	Path    string      `json:"PAT"`
	Link    string      `json:"LNK"`
	UID     uint32      `json:"UID"`
	GID     uint32      `json:"GID"`
	Mode    uint32      `json:"MOD"`
	ModTime json.Number `json:"MTM"`
	Size    uint64      `json:"DAT"`
}

func listPayloadAA(aaPath string, in io.Reader, visit func(PayloadEntry) error) error {
	cmd := spawn.Command(aaPath, "list", "-list-format", "json")
	cmd.Stdin = in
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("aa list failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	var entries []aaListEntry
	if err := json.Unmarshal(out, &entries); err != nil {
		return fmt.Errorf("failed to parse aa list output: %w", err)
	}
	for _, e := range entries {
		entry := PayloadEntry{
			Mode: e.Mode, UID: e.UID, GID: e.GID, Size: e.Size, Path: e.Path, Link: e.Link,
		}
		if len(e.Type) == 1 {
			entry.Type = e.Type[0]
		}
		if e.ModTime != "" {
			// Seconds with a nine-digit fraction; a float64 would round it.
			sec, frac, _ := strings.Cut(e.ModTime.String(), ".")
			s, err := strconv.ParseInt(sec, 10, 64)
			if err != nil {
				return fmt.Errorf("failed to parse aa list time %q: %w", e.ModTime, err)
			}
			ns, err := strconv.ParseInt((frac + "000000000")[:9], 10, 64)
			if err != nil {
				return fmt.Errorf("failed to parse aa list time %q: %w", e.ModTime, err)
			}
			entry.ModTime = time.Unix(s, ns)
		}
		if err := visit(entry); err != nil {
			return err
		}
	}
	return nil
}

func listPayloadGo(in io.Reader, head string, visit func(PayloadEntry) error) (err error) {
	tmp, err := os.CreateTemp("", "ota_payload_list")
	if err != nil {
		return err
	}
	defer func() {
		_ = tmp.Close()
		if rerr := os.Remove(tmp.Name()); err == nil {
			err = rerr
		}
	}()
	if head == "pbzx" {
		if err := pbzx.Extract(context.Background(), in, tmp, runtime.NumCPU()); err != nil {
			return fmt.Errorf("failed to decode payload: %w", err)
		}
	} else if _, err := io.Copy(tmp, in); err != nil {
		return err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	var archive yaa.YAA
	if err := archive.Parse(tmp); err != nil {
		return fmt.Errorf("failed to parse payload: %w", err)
	}
	for _, e := range archive.Entries {
		entry := PayloadEntry{
			Type: byte(e.Type), Mode: uint32(e.Mod.Perm()), UID: uint32(e.Uid), GID: uint32(e.Gid),
			Size: e.Size, ModTime: e.Mtm, Path: e.Path, Link: e.Link,
		}
		if err := visit(entry); err != nil {
			return err
		}
	}
	return nil
}

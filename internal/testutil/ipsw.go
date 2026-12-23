package testutil

import (
	"archive/zip"
	"bytes"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// IPSWMember is a file of a synthetic IPSW.
type IPSWMember struct {
	Data    []byte
	Deflate bool
}

// WriteIPSW writes an IPSW for the products Mac99,1 and up. Each has one
// identity, which maps manifest components such as "Cryptex1,AppOS" to paths.
func WriteIPSW(
	t testing.TB, members map[string]IPSWMember, identities ...map[string]string,
) string {
	t.Helper()
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	add := func(name string, member IPSWMember) {
		header := &zip.FileHeader{Name: name}
		if member.Deflate {
			header.Method = zip.Deflate
		}
		w, err := zw.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(member.Data); err != nil {
			t.Fatal(err)
		}
	}
	add("BuildManifest.plist", IPSWMember{Data: buildManifest(identities)})
	for _, name := range slices.Sorted(maps.Keys(members)) {
		add(name, members[name])
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(t.TempDir(), "synthetic.ipsw")
	if err := os.WriteFile(name, archive.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

func buildManifest(identities []map[string]string) []byte {
	var products, list strings.Builder
	for n, components := range identities {
		fmt.Fprintf(&products, "<string>Mac99,%d</string>", n+1)
		fmt.Fprintf(&list, "<dict><key>Ap,ProductType</key><string>Mac99,%d</string>"+
			"<key>Info</key><dict><key>DeviceClass</key><string>j99%dap</string></dict>"+
			"<key>Manifest</key><dict>", n+1, n+1)
		for _, component := range slices.Sorted(maps.Keys(components)) {
			fmt.Fprintf(&list, "<key>%s</key><dict><key>Info</key><dict><key>Path</key>"+
				"<string>%s</string></dict></dict>", component, components[component])
		}
		list.WriteString("</dict></dict>")
	}
	return []byte(`<plist version="1.0"><dict><key>ProductVersion</key><string>99.0</string>` +
		`<key>ProductBuildVersion</key><string>99A1</string><key>SupportedProductTypes</key><array>` +
		products.String() + "</array><key>BuildIdentities</key><array>" +
		list.String() + "</array></dict></plist>")
}

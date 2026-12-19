package diff

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blacktop/go-plist"
)

func writeFeatureFile(t *testing.T, root, name string, data []byte) {
	t.Helper()
	path := filepath.Join(root, "System/Library/FeatureFlags", name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func binaryFeature(t *testing.T, mode string) []byte {
	t.Helper()
	data, err := plist.Marshal(map[string]any{
		"Mode": mode, "Value": []byte{0, 255, 128}, "Enabled": true,
	}, plist.BinaryFormat)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func scanFeatures(t *testing.T, source, oldRoot, newRoot string) (*Diff, error) {
	t.Helper()
	d := New(&Config{Title: "Features", Output: t.TempDir()})
	if source == "folder" {
		d.Old.InputMode = inputModeDirectory
		d.Old.Mount["filesystem"] = mount{MountPath: oldRoot}
		d.New.Mount["filesystem"] = mount{MountPath: newRoot}
		return d, d.parseFeatureFlags()
	}
	j := newFeaturesJob(d)
	if err := j.ProcessVolume("fs", oldRoot, newRoot); err != nil {
		return nil, err
	}
	return d, j.Finalize()
}

func featureJSON(t *testing.T, d *Diff) *PlistDiff {
	t.Helper()
	if err := d.ToJSON(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(d.conf.Output, d.TitleToFilename()+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var result Diff
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if result.Features["filesystem"] == nil {
		t.Fatal("missing filesystem feature changes")
	}
	return result.Features["filesystem"]
}

func TestFeaturePlistReport(t *testing.T) {
	oldRoot, newRoot := t.TempDir(), t.TempDir()
	writeFeatureFile(t, oldRoot, "Mode.plist", binaryFeature(t, "Day"))
	writeFeatureFile(t, newRoot, "Mode.plist", binaryFeature(t, "Night"))
	writeFeatureFile(t, newRoot, "Added.plist", binaryFeature(t, "Soleil ☀"))
	const xml = "<plist>\r\n  <string>Unmodified</string>\r\n</plist>\n"
	writeFeatureFile(t, newRoot, "XML.plist", []byte(xml))
	for _, source := range []string{"job", "folder"} {
		t.Run(source, func(t *testing.T) {
			d, err := scanFeatures(t, source, oldRoot, newRoot)
			if err != nil {
				t.Fatal(err)
			}
			result := featureJSON(t, d)
			if result.New["XML.plist"] != xml {
				t.Errorf("XML bytes changed: %q", result.New["XML.plist"])
			}
			var md strings.Builder
			if err := newFeaturesRenderer(d.Features).Markdown(&md, d.conf.Output); err != nil {
				t.Fatal(err)
			}
			checkAddedPlist(t, result.New["Added.plist"], md.String())
			checkUpdatedPlist(t, result.Updated["Mode.plist"], md.String(), d.conf.Output)
		})
	}
}

func checkAddedPlist(t *testing.T, added, md string) {
	t.Helper()
	var value struct {
		Mode    string
		Value   []byte
		Enabled bool
	}
	format, err := plist.Unmarshal([]byte(added), &value)
	if err != nil || format != plist.XMLFormat {
		t.Errorf("added plist after JSON: format %d, %v", format, err)
	}
	if value.Mode != "Soleil ☀" || !value.Enabled || string(value.Value) != "\x00\xff\x80" {
		t.Errorf("added values changed: %+v", value)
	}
	if !strings.Contains(md, "```xml\n"+added+"\n```") {
		t.Error("missing XML-fenced addition")
	}
}

func checkUpdatedPlist(t *testing.T, patch, md, dir string) {
	t.Helper()
	if !strings.Contains(patch, "Day") || !strings.Contains(patch, "Night") {
		t.Errorf("missing Day to Night patch: %s", patch)
	}
	const link = "FEATURES/filesystem/Mode.plist.md"
	if !strings.Contains(md, "]("+link+")") {
		t.Errorf("missing patch link in %s", md)
	}
	body, err := os.ReadFile(filepath.Join(dir, link))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(patch, "```diff\n") || !strings.Contains(string(body), patch) {
		t.Error("missing Markdown patch")
	}
}

func TestFeaturePlistDecodeFailure(t *testing.T) {
	oldRoot, newRoot := t.TempDir(), t.TempDir()
	for _, data := range []string{"bplist00truncated", "<plist><dict>"} {
		writeFeatureFile(t, newRoot, "Broken.plist", []byte(data))
		for _, source := range []string{"job", "folder"} {
			_, err := scanFeatures(t, source, oldRoot, newRoot)
			if err == nil || !strings.Contains(err.Error(), "Broken.plist") {
				t.Errorf("%s: expected decode error naming Broken.plist, got %v", source, err)
			}
		}
	}
}

func TestFeaturePlistOpenStep(t *testing.T) {
	oldRoot, newRoot := t.TempDir(), t.TempDir()
	writeFeatureFile(t, oldRoot, "Style.plist", []byte(`{ Z = "last"; A = "first"; }`))
	writeFeatureFile(t, newRoot, "Style.plist", []byte(`{ A = first; Z = last; }`))
	for _, source := range []string{"job", "folder"} {
		d, err := scanFeatures(t, source, oldRoot, newRoot)
		if err != nil {
			t.Fatal(err)
		}
		if len(d.Features) != 0 {
			t.Errorf("%s reported a formatting-only OpenStep change", source)
		}
	}
}

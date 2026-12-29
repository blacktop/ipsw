package explore

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/blacktop/go-apfs/pkg/disk/dmg"
	"github.com/blacktop/go-apfs/types"
	"github.com/blacktop/ipsw/internal/testutil"
	"github.com/blacktop/ipsw/pkg/aea"
)

const localFile, localData = "folder/file", "synthetic file"

type localMember struct {
	name   string
	method uint16
	data   []byte
}

// localIPSW writes an archive and points the temp folder at an empty one.
func localIPSW(t *testing.T, members ...localMember) string {
	t.Helper()
	RegisterImageReader(nil)
	testutil.SetTempDir(t, t.TempDir())
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	for _, m := range members {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: m.name, Method: m.method})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(m.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return writeLocalIPSW(t, archive.Bytes())
}

func writeLocalIPSW(t *testing.T, data []byte) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "fake.ipsw")
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

func openLocal(t *testing.T, name string) *LocalIPSW {
	t.Helper()
	archive, err := OpenLocalIPSW(t.Context(), name, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = archive.Close() })
	return archive
}

func wantNoTempFiles(t *testing.T) {
	t.Helper()
	left, err := filepath.Glob(filepath.Join(os.TempDir(), "ipsw_*"))
	if err != nil || len(left) != 0 {
		t.Fatalf("temp folder holds %v, %v", left, err)
	}
}

// sealAEA encrypts data. The archive carries stored as its key, or no key.
func sealAEA(t *testing.T, data, key, stored []byte) []byte {
	t.Helper()
	name := filepath.Join(t.TempDir(), "image")
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var auth []byte
	if stored != nil {
		field := "encryption_key\x00" + hex.EncodeToString(stored)
		auth = append(binary.LittleEndian.AppendUint32(nil, uint32(4+len(field))), field...)
	}
	conf := &aea.EncryptConfig{Output: filepath.Dir(name), SymmetricKey: key, AuthData: auth}
	if err := aea.Encrypt(name, conf); err != nil {
		t.Fatal(err)
	}
	sealed, err := os.ReadFile(name + ".aea")
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

func readLocalFile(image Image, id uint64) (string, error) {
	for name := range strings.SplitSeq(localFile, "/") {
		entries, err := image.ReadDir(id)
		if err != nil {
			return "", err
		}
		found := false
		for _, e := range entries {
			if e.Name == name {
				id, found = e.ID, true
			}
		}
		if !found {
			return "", fmt.Errorf("no %s among %v", name, entries)
		}
	}
	file, size, err := image.Open(id)
	if err != nil {
		return "", err
	}
	data, err := io.ReadAll(io.NewSectionReader(file, 0, size))
	return string(data), err
}

func TestLocalImageFormats(t *testing.T) {
	volume := testutil.APFSImage(t, map[string]string{localFile: localData})
	key := bytes.Repeat([]byte{5}, 32)
	methods := map[uint16]string{zip.Store: "stored", zip.Deflate: "deflated"}
	for format, image := range map[string][]byte{
		"raw":  volume,
		"GPT":  testutil.GPTImage("Apple_APFS", volume),
		"UDIF": testutil.UDIFImage(t, volume),
	} {
		sealed := sealAEA(t, image, key, key)
		for name, data := range map[string][]byte{"plain": image, "AEA": sealed} {
			for method, packed := range methods {
				t.Run(format+"/"+name+"/"+packed, func(t *testing.T) {
					testLocalImage(t, localMember{"image.dmg", method, data})
				})
			}
		}
	}
}

// testLocalImage reads the image with several handles at once.
func testLocalImage(t *testing.T, member localMember) {
	archive := openLocal(t, localIPSW(t, member))
	source, err := archive.Image(member.name)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			image, root, err := source.Open(ImageOpenOptions{CacheBytes: 1 << 20, Threads: 1})
			if err != nil {
				t.Error(err)
				return
			}
			got, err := readLocalFile(image, root)
			if err := errors.Join(err, image.Close()); err != nil || got != localData {
				t.Errorf("read %q, %v", got, err)
			}
		})
	}
	wg.Wait()
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	wantNoTempFiles(t)
}

// TestLocalImageUnsupported separates formats that call for a mount from
// images that are damaged, which must never be mounted instead.
func TestLocalImageUnsupported(t *testing.T) {
	le := binary.LittleEndian
	hfs := make([]byte, 8192)
	copy(hfs[1024:], "H+")
	partitionMap := make([]byte, 8192)
	copy(partitionMap, "ER")
	copy(partitionMap[512:], "PM")
	volume := func(change func(block []byte)) []byte {
		image := testutil.APFSImage(t, map[string]string{localFile: localData})
		change(image[:4096])
		return image
	}
	second := func(block []byte) { le.PutUint64(block[192:], 101) }
	for _, tc := range []struct {
		name        string
		image       []byte
		unsupported bool
	}{
		{"HFS+", hfs, true},
		{"HFS+ in a DMG", testutil.UDIFImage(t, hfs), true},
		{"HFS+ partition", testutil.GPTImage("Apple_HFS", hfs), true},
		{"partition map", partitionMap, true},
		{"large blocks", testutil.APFSContainer(16384), true},
		{"largest blocks", testutil.APFSContainer(65536), true},
		{"blocks too large", testutil.APFSContainer(131072), false},
		{"block size not a power of two", testutil.APFSContainer(12288), false},
		{"large blocks, cut short", testutil.APFSContainer(16384)[:8192], false},
		{"large blocks, bad checksum", volume(func(b []byte) {
			le.PutUint32(b[36:], 16384)
		}), false},
		{"block size zero", volume(func(b []byte) {
			le.PutUint32(b[36:], 0)
			le.PutUint64(b, types.CreateChecksum(b[8:]))
		}), false},
		{"two volumes", volume(func(b []byte) {
			second(b)
			le.PutUint64(b, types.CreateChecksum(b[8:]))
		}), true},
		{"two volumes, bad checksum", volume(second), false},
		{"damaged container", volume(func(b []byte) { b[100] ^= 1 }), false},
		{"unknown bytes", bytes.Repeat([]byte{0xa5}, 8192), false},
		{"short", bytes.Repeat([]byte{0xa5}, 600), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			archive := openLocal(t, localIPSW(t, localMember{"a.dmg", zip.Store, tc.image}))
			source, err := archive.Image("a.dmg")
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = source.Open(ImageOpenOptions{})
			if err == nil || errors.Is(err, ErrUnsupportedImage) != tc.unsupported {
				t.Fatalf("open = %v, want unsupported %t", err, tc.unsupported)
			}
		})
	}
}

func TestLocalImageKeys(t *testing.T) {
	volume := testutil.APFSImage(t, map[string]string{localFile: localData})
	key, other := bytes.Repeat([]byte{5}, 32), bytes.Repeat([]byte{6}, 32)
	archive := openLocal(t, localIPSW(t,
		localMember{"none.aea", zip.Store, sealAEA(t, volume, key, nil)},
		localMember{"wrong.aea", zip.Store, sealAEA(t, volume, key, other)},
	))
	if _, err := archive.Image("none.aea"); err == nil || errors.Is(err, ErrUnsupportedImage) {
		t.Fatalf("missing key: %v", err)
	}
	source, err := archive.Image("wrong.aea")
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = source.Open(ImageOpenOptions{})
	if err == nil || errors.Is(err, ErrUnsupportedImage) {
		t.Fatalf("wrong key: %v", err)
	}
}

func TestLocalImageLegacyEncryption(t *testing.T) {
	name := filepath.Join(t.TempDir(), "encrypted")
	testutil.WriteEncryptedDMG(t, name, make([]byte, 4096))
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	archive := openLocal(t, localIPSW(t, localMember{"old.dmg", zip.Deflate, data}))
	if _, err := archive.Image("old.dmg"); !errors.Is(err, ErrEncryptedImage) {
		t.Fatalf("encrypted image: %v", err)
	}
	wantNoTempFiles(t) // refused by its header, before unpacking
}

func TestLocalMemberName(t *testing.T) {
	data := bytes.Repeat([]byte{1}, 64)
	archive := openLocal(t, localIPSW(t,
		localMember{"exact.dmg", zip.Store, data}, localMember{"EXACT.dmg", zip.Store, data},
		localMember{"Folder/Nested.dmg", zip.Store, data},
		localMember{"a/twice.dmg", zip.Store, data}, localMember{"b/twice.dmg", zip.Store, data},
	))
	// A file of that name in the working folder has nothing to do with the IPSW.
	t.Chdir(t.TempDir())
	if err := os.WriteFile("absent.dmg", data, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"exact.dmg": "exact.dmg", "nested.dmg": "Folder/Nested.dmg",
		"folder/nested.dmg": "Folder/Nested.dmg",
		"twice.dmg":         "", "Exact.DMG": "", "absent.dmg": "",
	} {
		image, err := archive.Image(name)
		if want == "" {
			if err == nil {
				t.Errorf("%s = %s, want an error", name, image.Name)
			}
			continue
		}
		if err != nil || image.Name != want {
			t.Errorf("%s = %v, %v, want %s", name, image, err, want)
		}
	}
}

func TestLocalStoredMemberBounds(t *testing.T) {
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	for name, sizes := range map[string][2]uint64{
		"unequal.dmg": {64, 65}, "outside.dmg": {1 << 40, 1 << 40},
	} {
		w, err := zw.CreateRaw(&zip.FileHeader{
			Name: name, Method: zip.Store, CompressedSize64: sizes[0], UncompressedSize64: sizes[1],
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(bytes.Repeat([]byte{1}, 64)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	local := openLocal(t, writeLocalIPSW(t, archive.Bytes()))
	for name, want := range map[string]string{
		"unequal.dmg": "lists 64 stored and 65 uncompressed bytes",
		"outside.dmg": "passes the archive's",
	} {
		if _, err := local.Image(name); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", name, err, want)
		}
	}
}

// TestLocalUnpackFailures checks that a compressed image is not used unless
// all of it was unpacked and verified, and that no part of it is left behind.
func TestLocalUnpackFailures(t *testing.T) {
	volume := testutil.APFSImage(t, map[string]string{localFile: localData})
	name := localIPSW(t, localMember{"image.dmg", zip.Deflate, volume})
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	directory := bytes.Index(data, []byte("PK\x01\x02"))
	for field, at := range map[string]int{"checksum": 16, "size": 24} {
		t.Run(field, func(t *testing.T) {
			damaged := bytes.Clone(data)
			damaged[directory+at] ^= 1
			archive := openLocal(t, writeLocalIPSW(t, damaged))
			if _, err := archive.Image("image.dmg"); err == nil {
				t.Fatal("accepted a member that does not match its " + field)
			}
			if err := archive.Close(); err != nil {
				t.Fatal(err)
			}
			wantNoTempFiles(t)
		})
	}
}

// TestLocalUnpackZeroChecksum covers a recorded checksum of zero without a data
// descriptor, which can be wrong or, as any other value, right.
func TestLocalUnpackZeroChecksum(t *testing.T) {
	volume := testutil.APFSImage(t, map[string]string{localFile: localData})
	for name, tc := range map[string]struct {
		data []byte
		want error
	}{"wrong": {volume, zip.ErrChecksum}, "right": {withZeroChecksum(volume), nil}} {
		t.Run(name, func(t *testing.T) {
			archive := openLocal(t, zeroChecksumIPSW(t, "image.dmg", tc.data))
			_, err := archive.Image("image.dmg")
			if !errors.Is(err, tc.want) {
				t.Fatalf("unpacked with %v, want %v", err, tc.want)
			}
			if err := archive.Close(); err != nil {
				t.Fatal(err)
			}
			wantNoTempFiles(t)
		})
	}
}

// withZeroChecksum appends the four bytes that bring the CRC-32 of data to 0.
func withZeroChecksum(data []byte) []byte {
	state := ^crc32.ChecksumIEEE(data)
	want := ^uint32(0)
	var index [4]byte
	for i := range index { // from the last byte to the first
		for n, entry := range crc32.IEEETable {
			if entry>>24 == want>>24 {
				index[3-i], want = byte(n), (want^entry)<<8
				break
			}
		}
	}
	out := bytes.Clone(data)
	for _, n := range index {
		out = append(out, n^byte(state))
		state = crc32.IEEETable[n] ^ state>>8
	}
	return out
}

func zeroChecksumIPSW(t *testing.T, name string, data []byte) string {
	t.Helper()
	RegisterImageReader(nil)
	testutil.SetTempDir(t, t.TempDir())
	var packed, archive bytes.Buffer
	fw, err := flate.NewWriter(&packed, flate.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := fw.Close(); err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(&archive)
	w, err := zw.CreateRaw(&zip.FileHeader{
		Name: name, Method: zip.Deflate,
		CompressedSize64: uint64(packed.Len()), UncompressedSize64: uint64(len(data)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(packed.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return writeLocalIPSW(t, archive.Bytes())
}

// TestLocalImageUnpack checks that the image of a mount is the one Image chose,
// without its encryption.
func TestLocalImageUnpack(t *testing.T) {
	key := bytes.Repeat([]byte{5}, 32)
	data := bytes.Repeat([]byte("image"), 1000)
	sealed := sealAEA(t, data, key, key)
	archive := openLocal(t, localIPSW(t,
		localMember{"a/stored.dmg", zip.Store, data},
		localMember{"packed.dmg", zip.Deflate, data},
		localMember{"stored.dmg.aea", zip.Store, sealed},
		localMember{"packed.dmg.aea", zip.Deflate, sealed},
	))
	for name, want := range map[string]string{
		"a/stored.dmg": "stored.dmg", "packed.dmg": "packed.dmg",
		"stored.dmg.aea": "stored.dmg", "packed.dmg.aea": "packed.dmg",
	} {
		image, err := archive.Image(name)
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		got, err := image.Unpack(dir)
		if err != nil || got != filepath.Join(dir, want) {
			t.Fatalf("%s: unpacked to %s, %v", name, got, err)
		}
		if read, err := os.ReadFile(got); err != nil || !bytes.Equal(read, data) {
			t.Errorf("%s: unpacked %d other bytes, %v", name, len(read), err)
		}
		if _, err := image.Unpack(dir); !errors.Is(err, os.ErrExist) {
			t.Errorf("%s: replaced a file: %v", name, err)
		}
	}
}

func TestLocalImageUnpackFailures(t *testing.T) {
	name := localIPSW(t, localMember{"image.dmg", zip.Store, bytes.Repeat([]byte{1}, 5000)})
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	data[1000] ^= 1
	image, err := openLocal(t, writeLocalIPSW(t, data)).Image("image.dmg")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := image.Unpack(t.TempDir()); !errors.Is(err, zip.ErrChecksum) {
		t.Errorf("damaged image: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	archive, err := OpenLocalIPSW(ctx, name, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = archive.Close() }()
	if image, err = archive.Image("image.dmg"); err != nil {
		t.Fatal(err)
	}
	cancel()
	if _, err := image.Unpack(t.TempDir()); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled: %v", err)
	}
	if _, err := archive.Image("image.dmg"); !errors.Is(err, context.Canceled) {
		t.Errorf("image after cancellation: %v", err)
	}
}

// sourceFunc is an image source that a test controls.
type sourceFunc func([]byte, int64) (int, error)

func (f sourceFunc) ReadAt(p []byte, off int64) (int, error) { return f(p, off) }

// openAEA opens an encrypted image of several segments. It returns the image's
// plaintext and its size in the archive.
func openAEA(t *testing.T, ctx context.Context) (image *LocalImage, data []byte, size int64) {
	t.Helper()
	key := bytes.Repeat([]byte{5}, 32)
	data = make([]byte, 5<<20+17)
	rand.New(rand.NewSource(1)).Read(data)
	sealed := sealAEA(t, data, key, key)
	name := localIPSW(t, localMember{"image.dmg.aea", zip.Store, sealed})
	archive, err := OpenLocalIPSW(ctx, name, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = archive.Close() })
	image, err = archive.Image("image.dmg.aea")
	if err != nil {
		t.Fatal(err)
	}
	return image, data, int64(len(sealed))
}

func TestLocalImageUnpackAEA(t *testing.T) {
	image, data, _ := openAEA(t, t.Context())
	got, err := image.Unpack(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if read, err := os.ReadFile(got); err != nil || !bytes.Equal(read, data) {
		t.Fatalf("unpacked %d other bytes, %v", len(read), err)
	}
}

// TestLocalImageUnpackAEAFailures checks that a failure leaves no part of the
// image under its name.
func TestLocalImageUnpackAEAFailures(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	image, _, size := openAEA(t, ctx)
	source, half := image.source, size/2
	wantFailure := func(want string) {
		t.Helper()
		dir := t.TempDir()
		if _, err := image.Unpack(dir); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("unpacked with %v, want %s", err, want)
		}
		if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
			t.Errorf("%s: left %v, %v", want, left, err)
		}
	}
	image.source = sourceFunc(func(p []byte, off int64) (int, error) {
		n, err := source.ReadAt(p, off)
		if off > half && n > 0 {
			p[0] ^= 1
		}
		return n, err
	})
	wantFailure("the image may be damaged")
	image.source = sourceFunc(func(p []byte, off int64) (int, error) {
		if off > half {
			cancel()
		}
		return source.ReadAt(p, off)
	})
	wantFailure(context.Canceled.Error())
}

func TestLocalUnpackCanceled(t *testing.T) {
	volume := testutil.APFSImage(t, map[string]string{localFile: localData})
	name := localIPSW(t, localMember{"image.dmg", zip.Deflate, volume})
	t.Run("canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		archive, err := OpenLocalIPSW(ctx, name, "")
		if err != nil {
			t.Fatal(err)
		}
		cancel()
		if _, err := archive.Image("image.dmg"); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled: %v", err)
		}
		if err := archive.Close(); err != nil {
			t.Fatal(err)
		}
		wantNoTempFiles(t)
	})
	t.Run("no temp folder", func(t *testing.T) {
		testutil.SetTempDir(t, filepath.Join(t.TempDir(), "missing"))
		if _, err := openLocal(t, name).Image("image.dmg"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("no temp folder: %v", err)
		}
	})
}

// TestSpoolWriteFailure stands in for a full disk: the temp file refuses the
// first write.
func TestSpoolWriteFailure(t *testing.T) {
	name := filepath.Join(t.TempDir(), "spool")
	if err := os.WriteFile(name, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	p := &spool{
		session: &Session{ctx: t.Context()}, size: 4, file: file,
		in: io.NopCloser(strings.NewReader("data")),
	}
	for range 2 {
		if _, err := p.fill(4); err == nil {
			t.Fatal("filled a file that cannot be written")
		}
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(name); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("spool file left behind: %v", err)
	}
}

// fakeOptions is a fakeImage whose reader also takes options.
type fakeOptions struct {
	fakeImage
	opts ImageOpenOptions
}

func (f *fakeOptions) OpenImageWithOptions(
	source io.ReaderAt, size int64, key []byte, opts ImageOpenOptions,
) (Image, uint64, error) {
	f.opts = opts
	return f.OpenImage(source, size, key)
}

// TestLocalImageRegisteredReader checks that a registered reader gets the
// member as it is in the archive, with its key.
func TestLocalImageRegisteredReader(t *testing.T) {
	key := bytes.Repeat([]byte{5}, 32)
	data := sealAEA(t, []byte("anything"), key, key)
	plain := &fakeImage{}
	optional := &fakeOptions{}
	for _, tc := range []struct {
		reader ImageReader
		fake   *fakeImage
	}{{plain, plain}, {optional, &optional.fakeImage}} {
		archive := openLocal(t, localIPSW(t, localMember{"image.dmg.aea", zip.Store, data}))
		RegisterImageReader(tc.reader)
		t.Cleanup(func() { RegisterImageReader(nil) })
		source, err := archive.Image("image.dmg.aea")
		if err != nil {
			t.Fatal(err)
		}
		_, root, err := source.Open(ImageOpenOptions{CacheBytes: 7, Threads: 1})
		same := bytes.Equal(tc.fake.key, key) && bytes.Equal(tc.fake.image, data)
		if err != nil || root != fakeRoot || !same {
			t.Fatalf("%T: root %d, key %x, %v", tc.reader, root, tc.fake.key, err)
		}
	}
	if want := (ImageOpenOptions{CacheBytes: 7, Threads: 1}); optional.opts != want {
		t.Fatalf("options %+v, want %+v", optional.opts, want)
	}
}

func TestUDIFVolumeCacheBound(t *testing.T) {
	image := testutil.UDIFImage(t, make([]byte, 1<<20))
	for cache, want := range map[int64]int64{8 << 20: 8 << 20, 1: 1, 0: 0} {
		volume, size, err := udifVolume(bytes.NewReader(image), int64(len(image)), cache)
		if err != nil || size != 1<<20 {
			t.Fatalf("volume of %d bytes, %v", size, err)
		}
		if got := volume.(*dmg.Partition).CacheBytes; got != want {
			t.Errorf("%d cache bytes set a budget of %d, want %d", cache, got, want)
		}
	}
}

func TestImageHandles(t *testing.T) {
	for work, most := range map[int]int{0: 1, 1: 1, 3: 3, 1000: maxImageHandles} {
		if got := ImageHandles(work); got < 1 || got > most {
			t.Errorf("ImageHandles(%d) = %d, want 1 to %d", work, got, most)
		}
	}
}

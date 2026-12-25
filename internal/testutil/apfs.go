package testutil

import (
	"crypto/sha256"
	"encoding/binary"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/blacktop/go-apfs/types"
)

const apfsBlock = 4096

type apfsRecord struct{ key, value []byte }

type apfsBuilder struct {
	image  []byte
	files  map[string]string
	next   uint64 // inode number
	end    int    // block after the free ones; file data grows down from it
	tree   []apfsRecord
	extent []apfsRecord
}

// APFSImage returns a small synthetic sealed APFS volume of 8 MiB holding
// files, by slash-separated path. Their data is near the volume's end. The
// records of all files must fit in one 4 KiB node. No Apple data is used.
func APFSImage(t testing.TB, files map[string]string) []byte {
	t.Helper()
	b := &apfsBuilder{image: make([]byte, 8<<20), files: files, next: 3}
	b.end = len(b.image) / apfsBlock
	b.inode(2, 0o040755, 0)
	b.folder(2, "")
	b.superblocks()
	b.node(2, 3, 0, []apfsRecord{apfsMapping(100, 3)})
	b.node(5, 3, 0, []apfsRecord{apfsMapping(200, 6), apfsMapping(201, 7), apfsMapping(202, 9)})
	byObject := func(a, b apfsRecord) int {
		return int(binary.LittleEndian.Uint32(a.key)) - int(binary.LittleEndian.Uint32(b.key))
	}
	slices.SortStableFunc(b.tree, byObject)
	b.node(7, 0x12, 0, b.tree)
	hash := sha256.Sum256(b.block(7))
	child := append(binary.LittleEndian.AppendUint64(nil, 1), hash[:]...)
	b.node(6, 9, 1, []apfsRecord{{b.tree[0].key[:8], child}})
	b.node(8, 3, 0, b.extent)
	return b.image
}

func (b *apfsBuilder) block(index int) []byte {
	return b.image[index*apfsBlock : (index+1)*apfsBlock]
}

func sealAPFSBlock(block []byte) {
	binary.LittleEndian.PutUint64(block, types.CreateChecksum(block[8:]))
}

func (b *apfsBuilder) superblocks() {
	le := binary.LittleEndian
	container := b.block(0)
	copy(container[32:], types.NX_MAGIC)
	le.PutUint32(container[36:], apfsBlock)
	le.PutUint64(container[40:], uint64(len(b.image)/apfsBlock))
	le.PutUint64(container[16:], 1)
	le.PutUint64(container[160:], 1)
	le.PutUint64(container[184:], 100)
	sealAPFSBlock(container)
	le.PutUint64(b.block(1)[48:], 2)
	sealAPFSBlock(b.block(1))
	volume := b.block(3)
	copy(volume[32:], types.APFS_MAGIC)
	le.PutUint64(volume[56:], uint64(types.APFS_INCOMPAT_SEALED_VOLUME))
	le.PutUint64(volume[128:], 4)
	le.PutUint64(volume[136:], 200)
	le.PutUint64(volume[1024:], 202) // apfs_integrity_meta_oid
	le.PutUint64(volume[1032:], 8)
	sealAPFSBlock(volume)
	le.PutUint64(b.block(4)[48:], 5)
	le.PutUint64(b.block(4)[16:], 1)
	sealAPFSBlock(b.block(4))
	integrity := b.block(9)
	le.PutUint32(integrity[24:], uint32(types.OBJECT_TYPE_INTEGRITY_META))
	le.PutUint32(integrity[32:], types.INTEGRITY_META_VERSION_2)
	le.PutUint32(integrity[40:], uint32(types.APFS_HASH_SHA256))
	sealAPFSBlock(integrity)
}

func apfsMapping(object, physical uint64) apfsRecord {
	key := binary.LittleEndian.AppendUint64(nil, object)
	value := make([]byte, 8)
	return apfsRecord{
		binary.LittleEndian.AppendUint64(key, 1), binary.LittleEndian.AppendUint64(value, physical),
	}
}

func apfsKey(object, kind uint64) []byte {
	return binary.LittleEndian.AppendUint64(nil, object|kind<<types.OBJ_TYPE_SHIFT)
}

// folder adds the records of the folder at prefix and of all below it.
func (b *apfsBuilder) folder(id uint64, prefix string) {
	children := make(map[string]bool) // whether each is a folder
	for name := range b.files {
		if rest, ok := strings.CutPrefix(name, prefix); ok {
			child, _, nested := strings.Cut(rest, "/")
			children[child] = nested
		}
	}
	for _, name := range slices.Sorted(maps.Keys(children)) {
		child := b.next
		b.next++
		key := binary.LittleEndian.AppendUint32(apfsKey(id, 9), uint32(len(name)+1))
		value := make([]byte, 18)
		binary.LittleEndian.PutUint64(value, child)
		value[16] = byte(types.DT_REG)
		if children[name] {
			value[16] = byte(types.DT_DIR)
		}
		b.tree = append(b.tree, apfsRecord{append(append(key, name...), 0), value})
		if children[name] {
			b.inode(child, 0o040755, 0)
			b.folder(child, prefix+name+"/")
		} else {
			b.file(child, b.files[prefix+name])
		}
	}
}

func (b *apfsBuilder) inode(id uint64, mode uint16, size int) {
	inode := make([]byte, 92)
	binary.LittleEndian.PutUint64(inode[8:], id)
	binary.LittleEndian.PutUint16(inode[80:], mode)
	binary.LittleEndian.PutUint64(inode[84:], uint64(size))
	b.tree = append(b.tree, apfsRecord{apfsKey(id, 3), inode})
}

func (b *apfsBuilder) file(id uint64, data string) {
	b.inode(id, 0o100755, len(data))
	b.end -= max(1, (len(data)+apfsBlock-1)/apfsBlock)
	copy(b.image[b.end*apfsBlock:], data)
	key := make([]byte, 16)
	binary.LittleEndian.PutUint64(key, id)
	value := binary.LittleEndian.AppendUint64(nil, uint64(len(data)))
	value = binary.LittleEndian.AppendUint64(value, uint64(b.end))
	b.extent = append(b.extent, apfsRecord{key, value})
}

func (b *apfsBuilder) node(index int, flags, level uint16, records []apfsRecord) {
	le := binary.LittleEndian
	block := b.block(index)
	le.PutUint16(block[32:], flags)
	le.PutUint16(block[34:], level)
	le.PutUint32(block[36:], uint32(len(records)))
	le.PutUint16(block[42:], uint16(len(records)*8))
	keys := 56 + len(records)*8
	end := apfsBlock
	if flags&1 != 0 {
		end -= 40
	}
	key, value := 0, end
	for i, r := range records {
		slot := block[56+i*8:]
		value -= len(r.value)
		if keys+key+len(r.key) > value {
			panic("synthetic APFS records do not fit in one node")
		}
		le.PutUint16(slot, uint16(key))
		le.PutUint16(slot[2:], uint16(len(r.key)))
		le.PutUint16(slot[4:], uint16(end-value))
		le.PutUint16(slot[6:], uint16(len(r.value)))
		copy(block[keys+key:], r.key)
		copy(block[value:], r.value)
		key += len(r.key)
	}
	if flags&0x10 == 0 {
		sealAPFSBlock(block)
	}
}

// APFSContainer returns only the superblock of a container with blocks of the
// given size, which its checksum covers.
func APFSContainer(blockSize int) []byte {
	le := binary.LittleEndian
	block := make([]byte, blockSize)
	le.PutUint64(block[8:], 1)
	le.PutUint64(block[16:], 1)
	le.PutUint32(block[24:], uint32(types.OBJECT_TYPE_NX_SUPERBLOCK))
	copy(block[32:], types.NX_MAGIC)
	le.PutUint32(block[36:], uint32(blockSize))
	le.PutUint64(block[40:], 1)
	le.PutUint64(block[184:], 100)
	sealAPFSBlock(block)
	return block
}

// GPTImage puts volume in a partition of the given type, named as in
// go-apfs/pkg/disk/gpt.
func GPTImage(partition string, volume []byte) []byte {
	const first = 8
	le := binary.LittleEndian
	image := append(make([]byte, first*512), volume...)
	image = append(image, make([]byte, 512)...)
	copy(image[512:], "EFI PART")
	le.PutUint64(image[512+72:], 2)   // first LBA of the table
	le.PutUint32(image[512+80:], 4)   // entries
	le.PutUint32(image[512+84:], 128) // size of each
	kind := map[string]string{"Apple_APFS": "\xefW4|", "Apple_HFS": "\x00SFH"}[partition]
	entry := image[2*512:]
	copy(entry, kind+"\x00\x00\xaa\x11\xaa\x11\x00\x30\x65\x43\xec\xac")
	le.PutUint64(entry[32:], first)
	le.PutUint64(entry[40:], uint64(first+len(volume)/512-1))
	return image
}

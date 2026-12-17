//go:build darwin && cgo

package ridiff

/*
#include <stdint.h>
#include <stdlib.h>
#include <dlfcn.h>

typedef struct
{
    int64_t unknown1;
    int64_t unknown2;
    char *input;
    char *output;
    char *patch;
    uint32_t not_cryptex_cache;
    uint32_t threads; // 0 means use all hw.physicalcpu
    uint32_t verbose;
} RawImage;

typedef int32_t RawImagePatch(RawImage *);

enum { PatchOK, PatchUnavailable, CloseFailed };

static int ParseRawImage(char *input, char *output, char *patch,
                         uint32_t verbose, int32_t *result) {
    void *handle = dlopen("/usr/lib/libParallelCompression.dylib", RTLD_LAZY);
    if (!handle) {
        return PatchUnavailable;
    }

    RawImagePatch *apply = dlsym(handle, "RawImagePatch");
    if (!apply) {
        dlclose(handle);
        return PatchUnavailable;
    }

    RawImage ri = {
        .unknown1 = 0,
        .unknown2 = 0,
        .input = input,
        .output = output,
        .patch = patch,
        .not_cryptex_cache = 0,
        .threads = 0,
        .verbose = verbose,
    };

    *result = apply(&ri);
    return dlclose(handle) == 0 ? PatchOK : CloseFailed;
}
*/
import "C"
import (
	"errors"
	"fmt"
	"unsafe"

	"github.com/blacktop/ipsw/pkg/ota/lzraven"
)

// RawImagePatch rebuilds an APFS image at output from patch and an optional input image.
// It uses a registered patcher only when the system cannot apply this format.
func RawImagePatch(input, patch, output string, verbose uint32) error {
	// Hosts without LZRaven were reported to segfault inside
	// libParallelCompression on such a patch, so refuse it before calling in.
	if err := lzraven.CheckRIDIFF(patch); err != nil {
		if errors.Is(err, lzraven.ErrUnsupported) {
			return fallbackPatch(input, patch, output, verbose, err)
		}
		return err
	}

	i := C.CString(input)
	defer C.free(unsafe.Pointer(i))

	p := C.CString(patch)
	defer C.free(unsafe.Pointer(p))

	o := C.CString(output)
	defer C.free(unsafe.Pointer(o))

	// Once patching has started, even a failure may have changed output.
	var result C.int32_t
	status := C.ParseRawImage(i, o, p, C.uint32_t(verbose), &result)
	if status == C.PatchUnavailable {
		err := errors.New("system raw image patcher unavailable")
		return fallbackPatch(input, patch, output, verbose, err)
	}
	if result != 0 {
		return fmt.Errorf("RawImagePatch failed for %q with status %d", patch, result)
	}
	if status == C.CloseFailed {
		return errors.New("failed to close system raw image patcher")
	}
	return nil
}

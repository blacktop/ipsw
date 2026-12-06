#ifndef IPSW_FP_H
#define IPSW_FP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define IPSW_FP_ABI_VERSION UINT32_C(1)
#define IPSW_FP_PATH_MAX ((size_t)4096)
#define IPSW_FP_PARENT_SYNC_UNCONFIRMED UINT32_C(1)
/* The result is complete as written, but at least one encrypted slice in an
 * unsupported layout was copied through still encrypted. */
#define IPSW_FP_SLICES_LEFT_ENCRYPTED UINT32_C(32)
/* At least one decrypted slice carries no page hashes that cover it in full,
 * so its content was not checked. */
#define IPSW_FP_OUTPUT_UNCHECKED UINT32_C(64)

#define IPSW_FP_OK INT32_C(0)
#define IPSW_FP_INVALID_ARGUMENT INT32_C(1)
#define IPSW_FP_LICENSE_ABSENT INT32_C(2)
#define IPSW_FP_UNSUPPORTED INT32_C(3)
#define IPSW_FP_PERMISSION INT32_C(4)
#define IPSW_FP_IO INT32_C(5)
#define IPSW_FP_PROCESSING INT32_C(6)
#define IPSW_FP_PANIC INT32_C(7)
#define IPSW_FP_BUFFER_TOO_SMALL INT32_C(8)
/* 9 to 18 and 28 to 2299 belong to ipsw_fp_ext.h. The two below name no path:
 * the result's parent is a symbolic link, not a directory, another user's, or
 * writable by group or others; the selected IPA is a symbolic link, not a
 * regular file, or over the size bound. */
#define IPSW_FP_OUTPUT_REJECTED INT32_C(19)
#define IPSW_FP_INPUT_REJECTED INT32_C(20)
/* Reasons a decryption stopped. IPSW_FP_PROCESSING remains the status for a
 * failure none of them names. */
/* The IPA's structure is not one this library handles. */
#define IPSW_FP_IPA_LAYOUT INT32_C(21)
/* The license inside the IPA uses a format this version does not support. */
#define IPSW_FP_LICENSE_FORMAT INT32_C(22)
/* The authorization file was read, but its contents were not accepted. */
#define IPSW_FP_AUTH_CONTENTS INT32_C(23)
/* 2300 to 2399 is IPSW_FP_AUTH_CONTENTS carrying a support code. A caller may
 * treat any status in that range as IPSW_FP_AUTH_CONTENTS. */
#define IPSW_FP_AUTH_CONTENTS_DETAIL_BASE INT32_C(2300)
/* The authorization holds a record for the IPA's Apple ID, but not one usable
 * for this license. */
#define IPSW_FP_LICENSE_RECORD INT32_C(24)
/* The authorization does not unlock this license. */
#define IPSW_FP_LICENSE_MISMATCH INT32_C(25)
/* The app's binaries could not be processed. */
#define IPSW_FP_APP_CONTENT INT32_C(26)
/* The result failed its final check and was not published. */
#define IPSW_FP_RESULT_CHECK INT32_C(27)

/* No function retains a pointer or transfers ownership of an allocation.
 * All nonempty spans must lie within one live allocation for the whole call.
 * Readable bytes must remain initialized and stable. Writable spans must be
 * exclusively accessible, and output cells must have their native alignment.
 * Rust cannot validate arbitrary nonnull pointers or concurrent access; these
 * are caller obligations. Detected null, alignment, extent and overlap errors
 * return IPSW_FP_INVALID_ARGUMENT without dereferencing invalid spans.
 *
 * These functions do not log errors or install a process-wide panic hook.
 * IPSW_FP_PANIC catches unwinding Rust panics only. The host's existing panic
 * hook still runs; aborts and invalid caller memory cannot be recovered here.
 * Opaque panic payloads are quarantined without running their destructors and
 * may retain an exceptional allocation until process exit. After IPSW_FP_PANIC,
 * the caller MUST retire the hosting process without retrying this backend.
 */
uint32_t ipsw_fp_abi_version(void);

/* Returns the maximum serialized authorization size without reading files. */
size_t ipsw_fp_auth_capacity(void);

/* Paths are nonempty Unix byte strings, without a terminating or embedded NUL,
 * and at most IPSW_FP_PATH_MAX bytes each. They may contain non-UTF-8 bytes.
 * flags must name a distinct writable uint32_t, disjoint from every input span.
 * After structural memory validation, flags is cleared before path content or
 * I/O validation. On success the word holds IPSW_FP_PARENT_SYNC_UNCONFIRMED,
 * IPSW_FP_SLICES_LEFT_ENCRYPTED and IPSW_FP_OUTPUT_UNCHECKED as they apply; all
 * other bits are zero. The output directory must be new; it is not replaced.
 * No raw error text, account material or source paths cross this ABI.
 */
int32_t ipsw_fp_decrypt_v1(const uint8_t *ipa, size_t ipa_len,
                         const uint8_t *auth, size_t auth_len,
                         const uint8_t *out, size_t out_len, uint32_t *flags);

/* out and written must be disjoint writable storage. capacity must equal
 * ipsw_fp_auth_capacity(); smaller buffers return IPSW_FP_BUFFER_TOO_SMALL.
 * out may be NULL only when capacity is zero. Oversized buffers are rejected.
 * After structural memory validation, written is cleared; it remains zero on
 * failure and output bytes are unchanged. On success it reports the initialized
 * prefix of out; the remaining bytes are unchanged. No allocation is returned.
 *
 * Snapshots existing local authorization only: no output file, uid/gid change
 * or other credential mutation. macOS permission is required; other platforms
 * return IPSW_FP_UNSUPPORTED. Run only in an explicit short-lived helper for
 * privileged reads, never as a privilege-drop operation in a Go process.
 */
int32_t ipsw_fp_capture_auth_v1(uint8_t *out, size_t capacity, size_t *written);

#ifdef __cplusplus
}
#endif

#endif

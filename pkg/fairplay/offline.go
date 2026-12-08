// Package fairplay provides local application decryption helpers.
package fairplay

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

const (
	authorizationHeaderBytes = 22
	// AuthorizationMaxBytes bounds a serialized local authorization snapshot.
	AuthorizationMaxBytes = (16 << 20) + authorizationHeaderBytes
	offlinePathMax        = 4096
	parentSyncUnconfirmed = 1
	slicesLeftEncrypted   = 32
	outputUnchecked       = 64
)

var authorizationMagic = []byte{'F', 'P', 'A', 'U', 'T', 'H', 0, 0}

var (
	ErrOfflineUnavailable = errors.New("offline decryption is unavailable in this build")
	ErrOfflineABI         = errors.New("offline decryption is incompatible with this build")
	ErrOfflineArgument    = errors.New("invalid offline operation argument")
	ErrLicenseAbsent      = errors.New("matching license record was not found")
	ErrOfflineUnsupported = errors.New("platform or input format is not supported")
	ErrOfflinePermission  = errors.New("authorization access or file permissions were rejected")
	ErrOfflineIO          = errors.New("offline operation could not read or write its files")
	ErrOfflineProcessing  = errors.New("offline processing failed")
	// ErrOfflineOutputRejected reports ABI status 19: the directory that will
	// contain the output is a symbolic link, is not a directory, belongs to
	// another user, or is writable by group or others.
	ErrOfflineOutputRejected = errors.New("output location was rejected: " +
		"its parent must be a real directory that you own and that others cannot write to")
	// ErrOfflineInputRejected reports ABI status 20: the IPA is a symbolic link,
	// is not a regular file, or is larger than the engine accepts.
	ErrOfflineInputRejected = errors.New("input IPA was rejected: " +
		"it must be a regular file, not a symbolic link, and no larger than 1 TiB")
	// ErrOfflinePanic reports ABI status 7. The caller must retire the process
	// without retrying; an opaque panic payload is quarantined until exit.
	ErrOfflinePanic  = errors.New("offline decryption encountered an internal failure")
	ErrOfflineBuffer = errors.New("authorization capture buffer is too small")
)

// ABI statuses 21 to 27 name why a decryption stopped.
var (
	ErrOfflineIPALayout     = errors.New("IPA's layout is not supported by this version of ipsw")
	ErrOfflineLicenseFormat = errors.New("IPA's license format is not supported " +
		"by this version of ipsw")
	ErrOfflineAuthorizationContents = errors.New("authorization file contents were not accepted; " +
		"export it again")
	ErrOfflineLicenseRecord = errors.New("authorization has a record for the IPA's Apple ID " +
		"that does not fit this IPA")
	ErrOfflineLicenseMismatch = errors.New("authorization does not unlock this IPA's license")
	ErrOfflineAppContent      = errors.New("the app's binaries could not be decrypted")
	ErrOfflineResultCheck     = errors.New("the decrypted app failed its final check")
)

// Result describes successful offline publication.
type Result struct {
	// ParentSyncUnconfirmed means publication succeeded without confirmed directory durability.
	ParentSyncUnconfirmed bool
	// SlicesLeftEncrypted means at least one binary was copied into the result still encrypted.
	SlicesLeftEncrypted bool
	// OutputUnchecked means at least one decrypted binary could not be verified.
	OutputUnchecked bool
}

// Warnings returns one message for each part of a published result that is incomplete.
func (r Result) Warnings() []string {
	var warnings []string
	if r.SlicesLeftEncrypted {
		warnings = append(warnings, "Some of this app's binaries are in an older format and were left encrypted")
	}
	if r.OutputUnchecked {
		warnings = append(warnings, "This app carries no code checksums, so the decrypted result could not be verified")
	}
	return warnings
}

// ValidAuthorization checks the snapshot envelope; the contents remain opaque.
func ValidAuthorization(data []byte) bool {
	return len(data) > authorizationHeaderBytes && len(data) <= AuthorizationMaxBytes &&
		bytes.Equal(data[:8], authorizationMagic) &&
		binary.BigEndian.Uint32(data[8:12]) == 1 &&
		uint64(binary.BigEndian.Uint32(data[12:16])) == uint64(len(data)-authorizationHeaderBytes)
}

// OfflineAvailable checks whether this build has a compatible offline engine.
// It does not read authorization files or start a service.
func OfflineAvailable() error { return offlineAvailable() }

// DecryptIPA runs the whole offline IPA pipeline using an explicit authorization
// file. output must be a new directory; existing output is never overwritten.
// After ErrOfflinePanic, the caller must retire the process without retrying.
func DecryptIPA(ipa, authorization, output string) (Result, error) {
	for _, path := range []string{ipa, authorization, output} {
		if path == "" || len(path) > offlinePathMax || strings.ContainsRune(path, 0) {
			return Result{}, ErrOfflineArgument
		}
	}
	return offlineDecrypt(ipa, authorization, output)
}

// CaptureAuthorization returns a bounded opaque snapshot of existing local
// authorization. Privileged callers must use a short-lived helper process.
// This function never changes process credentials or writes an output file.
// After ErrOfflinePanic, the caller must retire the process without retrying.
func CaptureAuthorization() ([]byte, error) { return offlineCapture() }

func offlineStatus(status int32) error {
	// 2300 to 2399 are status 23 carrying a support code for the user to quote.
	if status >= 2300 && status <= 2399 {
		return fmt.Errorf("%w (code %d)", ErrOfflineAuthorizationContents, status)
	}
	switch status {
	case 0:
		return nil
	case 1:
		return ErrOfflineArgument
	case 2:
		return ErrLicenseAbsent
	case 3:
		return ErrOfflineUnsupported
	case 4:
		return ErrOfflinePermission
	case 5:
		return ErrOfflineIO
	case 6:
		return ErrOfflineProcessing
	case 7:
		return ErrOfflinePanic
	case 8:
		return ErrOfflineBuffer
	// 9 to 18 and 28 to 2299 belong to the online entries and never come from these calls.
	case 19:
		return ErrOfflineOutputRejected
	case 20:
		return ErrOfflineInputRejected
	case 21:
		return ErrOfflineIPALayout
	case 22:
		return ErrOfflineLicenseFormat
	case 23:
		return ErrOfflineAuthorizationContents
	case 24:
		return ErrOfflineLicenseRecord
	case 25:
		return ErrOfflineLicenseMismatch
	case 26:
		return ErrOfflineAppContent
	case 27:
		return ErrOfflineResultCheck
	default:
		return fmt.Errorf("offline decryption returned an unknown status (%d)", status)
	}
}

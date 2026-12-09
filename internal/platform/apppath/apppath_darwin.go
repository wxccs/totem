//go:build darwin

package apppath

import (
	"bytes"
	"strings"
	"syscall"

	"github.com/ebitengine/purego"
)

const (
	coreFoundationPath = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"
	securityPath       = "/System/Library/Frameworks/Security.framework/Security"
	// cfStringEncodingUTF8 is kCFStringEncodingUTF8.
	cfStringEncodingUTF8 = 0x08000100
)

// originalExecutable asks Security.framework's translocation SPI for the
// pre-translocation URL when macOS is running the app from a temporary
// location. Any failure returns executable unchanged.
func originalExecutable(executable string) (original string) {
	if executable == "" || !isTranslocated(executable) {
		return executable
	}
	return resolveOriginal(executable)
}

// isTranslocated reports whether the path is inside macOS's
// AppTranslocation temporary directory.
func isTranslocated(executable string) bool {
	return strings.Contains(executable, "/AppTranslocation/")
}

// resolveOriginal calls SecTranslocateCreateOriginalPathForURL and falls
// back to executable on every error path, including missing symbols.
func resolveOriginal(executable string) (original string) {
	original = executable
	defer func() {
		if recover() != nil {
			original = executable
		}
	}()

	coreFoundation, err := purego.Dlopen(coreFoundationPath, purego.RTLD_LAZY|purego.RTLD_GLOBAL)
	if err != nil {
		return executable
	}
	security, err := purego.Dlopen(securityPath, purego.RTLD_LAZY|purego.RTLD_GLOBAL)
	if err != nil {
		return executable
	}

	var createURL func(alloc uintptr, buf *byte, length int64, isDirectory uint8) uintptr
	if err := registerLibFunc(&createURL, coreFoundation, "CFURLCreateFromFileSystemRepresentation"); err != nil {
		return executable
	}
	var copyPath func(url uintptr, style int64) uintptr
	if err := registerLibFunc(&copyPath, coreFoundation, "CFURLCopyFileSystemPath"); err != nil {
		return executable
	}
	var getCString func(value uintptr, buf *byte, size int64, encoding uint32) uint8
	if err := registerLibFunc(&getCString, coreFoundation, "CFStringGetCString"); err != nil {
		return executable
	}
	var releaseRef func(ref uintptr)
	if err := registerLibFunc(&releaseRef, coreFoundation, "CFRelease"); err != nil {
		return executable
	}
	var createOriginal func(url uintptr, err uintptr) uintptr
	if err := registerLibFunc(&createOriginal, security, "SecTranslocateCreateOriginalPathForURL"); err != nil {
		return executable
	}

	path, err := syscall.BytePtrFromString(executable)
	if err != nil {
		return executable
	}
	url := createURL(0, path, int64(len(executable)), 0)
	if url == 0 {
		return executable
	}
	defer releaseRef(url)

	originalURL := createOriginal(url, 0)
	if originalURL == 0 {
		return executable
	}
	defer releaseRef(originalURL)

	pathString := copyPath(originalURL, 0)
	if pathString == 0 {
		return executable
	}
	defer releaseRef(pathString)

	buffer := make([]byte, 8192)
	if getCString(pathString, &buffer[0], int64(len(buffer)), cfStringEncodingUTF8) == 0 {
		return executable
	}
	end := bytes.IndexByte(buffer, 0)
	if end < 0 {
		end = len(buffer)
	}
	if end == 0 {
		return executable
	}
	return string(buffer[:end])
}

// registerLibFunc binds a symbol, converting a missing symbol error into a
// regular error instead of a panic.
func registerLibFunc(fptr any, handle uintptr, name string) error {
	address, err := purego.Dlsym(handle, name)
	if err != nil {
		return err
	}
	purego.RegisterFunc(fptr, address)
	return nil
}

//go:build darwin

package settings

import (
	"bytes"
	"errors"
	"fmt"
	"syscall"

	"github.com/ebitengine/purego"
)

const (
	ioKitFrameworkPath = "/System/Library/Frameworks/IOKit.framework/IOKit"
	coreFoundationPath = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"
	// cfStringEncodingUTF8 is kCFStringEncodingUTF8.
	cfStringEncodingUTF8 = 0x08000100
)

// platformMachineID reads IOPlatformUUID from IOKit.
func platformMachineID() (id string, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			id, err = "", fmt.Errorf("settings: reading IOPlatformUUID: %v", recovered)
		}
	}()

	ioKit, err := purego.Dlopen(ioKitFrameworkPath, purego.RTLD_LAZY|purego.RTLD_GLOBAL)
	if err != nil {
		return "", fmt.Errorf("settings: loading IOKit: %w", err)
	}
	coreFoundation, err := purego.Dlopen(coreFoundationPath, purego.RTLD_LAZY|purego.RTLD_GLOBAL)
	if err != nil {
		return "", fmt.Errorf("settings: loading CoreFoundation: %w", err)
	}

	var serviceMatching func(name *byte) uintptr
	var getMatchingService func(port uint32, matching uintptr) uint32
	var releaseObject func(object uint32) uint32
	var createProperty func(entry uint32, key uintptr, allocator uintptr, options uint32) uintptr
	var createString func(allocator uintptr, cString *byte, encoding uint32) uintptr
	var getString func(value uintptr, buffer *byte, size int64, encoding uint32) uint8
	var release func(ref uintptr)

	if err := registerLibFunc(&serviceMatching, ioKit, "IOServiceMatching"); err != nil {
		return "", err
	}
	if err := registerLibFunc(&getMatchingService, ioKit, "IOServiceGetMatchingService"); err != nil {
		return "", err
	}
	if err := registerLibFunc(&releaseObject, ioKit, "IOObjectRelease"); err != nil {
		return "", err
	}
	if err := registerLibFunc(&createProperty, ioKit, "IORegistryEntryCreateCFProperty"); err != nil {
		return "", err
	}
	if err := registerLibFunc(&createString, coreFoundation, "CFStringCreateWithCString"); err != nil {
		return "", err
	}
	if err := registerLibFunc(&getString, coreFoundation, "CFStringGetCString"); err != nil {
		return "", err
	}
	if err := registerLibFunc(&release, coreFoundation, "CFRelease"); err != nil {
		return "", err
	}

	className, err := syscall.BytePtrFromString("IOPlatformExpertDevice")
	if err != nil {
		return "", fmt.Errorf("settings: encoding the IOKit class name: %w", err)
	}
	matching := serviceMatching(className)
	if matching == 0 {
		return "", errors.New("settings: IOKit did not match IOPlatformExpertDevice")
	}
	service := getMatchingService(0, matching)
	if service == 0 {
		return "", errors.New("settings: IOPlatformExpertDevice is unavailable")
	}
	defer releaseObject(service)

	keyName, err := syscall.BytePtrFromString("IOPlatformUUID")
	if err != nil {
		return "", fmt.Errorf("settings: encoding the property name: %w", err)
	}
	key := createString(0, keyName, cfStringEncodingUTF8)
	if key == 0 {
		return "", errors.New("settings: could not create the property key")
	}
	defer release(key)

	value := createProperty(service, key, 0, 0)
	if value == 0 {
		return "", errors.New("settings: IOPlatformUUID is unavailable")
	}
	defer release(value)

	buffer := make([]byte, 256)
	if getString(value, &buffer[0], int64(len(buffer)), cfStringEncodingUTF8) == 0 {
		return "", errors.New("settings: could not read IOPlatformUUID")
	}
	end := bytes.IndexByte(buffer, 0)
	if end < 0 {
		end = len(buffer)
	}
	if end == 0 {
		return "", errors.New("settings: IOPlatformUUID is empty")
	}
	return string(buffer[:end]), nil
}

// registerLibFunc binds a C symbol, converting a missing symbol into an
// error instead of a panic.
func registerLibFunc(fptr any, handle uintptr, name string) error {
	address, err := purego.Dlsym(handle, name)
	if err != nil {
		return fmt.Errorf("settings: resolving %s: %w", name, err)
	}
	purego.RegisterFunc(fptr, address)
	return nil
}

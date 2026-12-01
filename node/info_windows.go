//go:build windows

package node

import (
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// machineNames names the IMAGE_FILE_MACHINE values of IsWow64Process2 as Windows names them in
// PROCESSOR_ARCHITECTURE.
var machineNames = map[uint16]string{0x8664: "AMD64", 0xAA64: "ARM64", 0x014C: "x86"}

// platformFacts on Windows: the machine (the native one, also for a binary of another arch under emulation), the
// version <major>.<minor>.<build> (RtlGetVersion: 10.0.26100 is Windows 11 24H2), the time since boot and the physical
// memory. Windows keeps no load average, so load1 stays null.
func platformFacts() systemInfo {
	var info systemInfo
	var process, native uint16
	if windows.IsWow64Process2(windows.CurrentProcess(), &process, &native) == nil {
		arch, named := machineNames[native]
		if !named {
			arch = fmt.Sprintf("0x%04X", native)
		}
		info.Arch = &arch
	}
	version := windows.RtlGetVersion()
	kernel := fmt.Sprintf("%d.%d.%d", version.MajorVersion, version.MinorVersion, version.BuildNumber)
	info.Kernel = &kernel
	uptime := int64(windows.DurationSinceBoot() / time.Second)
	info.UptimeS = &uptime
	info.MemTotalMB, info.MemAvailableMB = physicalMemoryMB()
	return info
}

// memoryStatusEx is MEMORYSTATUSEX of sysinfoapi.h, which GlobalMemoryStatusEx fills.
type memoryStatusEx struct {
	length               uint32
	memoryLoad           uint32
	totalPhys            uint64
	availPhys            uint64
	totalPageFile        uint64
	availPageFile        uint64
	totalVirtual         uint64
	availVirtual         uint64
	availExtendedVirtual uint64
}

// globalMemoryStatusEx is kernel32's GlobalMemoryStatusEx, which golang.org/x/sys/windows does not wrap.
var globalMemoryStatusEx = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalMemoryStatusEx")

// physicalMemoryMB is the physical memory in all and the part available now, in MiB, or nil and nil.
func physicalMemoryMB() (total, available *int64) {
	status := memoryStatusEx{length: uint32(unsafe.Sizeof(memoryStatusEx{}))}
	if ok, _, _ := globalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&status))); ok == 0 {
		return nil, nil
	}
	totalMB, availableMB := int64(status.totalPhys/mib), int64(status.availPhys/mib)
	return &totalMB, &availableMB
}

// rootFreeMB is the space on the system drive (C:\, where exec runs: Windows's "/") available to this user, in MiB.
func rootFreeMB() *int64 {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return nil
	}
	root, err := windows.UTF16PtrFromString(driveRoot(system))
	if err != nil {
		return nil
	}
	var available, total, free uint64
	if windows.GetDiskFreeSpaceEx(root, &available, &total, &free) != nil {
		return nil
	}
	value := int64(available / mib)
	return &value
}

//go:build linux

package node

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// platformFacts reads uname(2), /proc/uptime, /proc/loadavg and /proc/meminfo.
func platformFacts() systemInfo {
	var info systemInfo
	var uts syscall.Utsname
	if syscall.Uname(&uts) == nil {
		arch, kernel := utsString(uts.Machine[:]), utsString(uts.Release[:])
		info.Arch, info.Kernel = &arch, &kernel
	}
	if uptime, ok := firstNumber("/proc/uptime"); ok {
		seconds := int64(uptime)
		info.UptimeS = &seconds
	}
	if load1, ok := firstNumber("/proc/loadavg"); ok {
		info.Load1 = &load1
	}
	info.MemTotalMB = meminfoMB("MemTotal")
	info.MemAvailableMB = meminfoMB("MemAvailable")
	return info
}

// utsString turns a NUL-terminated utsname field into a string; the element type differs between architectures.
func utsString[T int8 | uint8](field []T) string {
	var text strings.Builder
	for _, char := range field {
		if char == 0 {
			break
		}
		text.WriteByte(byte(char))
	}
	return text.String()
}

func firstNumber(path string) (float64, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0, false
	}
	value, err := strconv.ParseFloat(fields[0], 64)
	return value, err == nil
}

// meminfoMB reads one "<key>: <n> kB" line of /proc/meminfo, in MiB.
func meminfoMB(key string) *int64 {
	file, err := os.Open("/proc/meminfo")
	if err != nil {
		return nil
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 3 || fields[0] != key+":" || fields[2] != "kB" {
			continue
		}
		kib, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			return nil
		}
		value := kib * 1024 / mib
		return &value
	}
	return nil
}

package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

func writeTextFile(path, content string, perm os.FileMode) error {
	return os.WriteFile(path, []byte(content), perm)
}

func readTextFile(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func fileSize(path string) int64 {
	fi, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return fi.Size()
}

// runSh runs a line through sh and returns trimmed combined output.
func runSh(line string) (string, error) {
	out, err := exec.Command("/bin/sh", "-c", line).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func uciSet(section, key, val string) {
	exec.Command("uci", "set", section+"."+key+"="+val).Run()
}

func uciCommit() {
	runSh("uci commit vless")
}

func overlayFreeKB() string {
	out, _ := runSh("df -k /overlay | awk 'NR==2{print $4}'")
	return out
}

func memFreeKB() string {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "MemFree:") {
			f := strings.Fields(line)
			if len(f) > 1 {
				return f[1]
			}
		}
	}
	return ""
}

func logTail(n int) []string {
	out, _ := runSh(fmt.Sprintf("logread -e vlessclient | tail -n %d", n))
	if out == "" {
		return nil
	}
	return strings.Split(out, "\n")
}

// scheduleRestart restarts the whole service shortly after the HTTP response.
func scheduleRestart() {
	go func() {
		time.Sleep(600 * time.Millisecond)
		exec.Command("/bin/sh", "-c", "/etc/init.d/vless restart >/dev/null 2>&1 &").Start()
	}()
}

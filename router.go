package main

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// writeTextFile replaces a file atomically: readers either see the old content
// or the complete new one, never a truncated file after a crash or power loss.
func writeTextFile(path, content string, perm os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := func() {
		if tmp != "" {
			os.Remove(tmp)
		}
	}
	defer cleanup()
	if _, err := f.WriteString(content); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	tmp = ""
	return nil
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

// uciGet returns a UCI option, or "" if uci is unavailable.
func uciGet(key string) string {
	out, err := exec.Command("uci", "-q", "get", key).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// uciSet stores one option. Errors are logged instead of silently ignored.
func uciSet(section, key, val string) {
	if out, err := exec.Command("uci", "set", section+"."+key+"="+val).CombinedOutput(); err != nil {
		log.Printf("uci set %s.%s: %v %s", section, key, err, strings.TrimSpace(string(out)))
	}
}

// uciCommit commits the given config name, not a hardcoded one.
func uciCommit(conf string) error {
	if conf == "" {
		conf = "vless"
	}
	out, err := exec.Command("uci", "commit", conf).CombinedOutput()
	if err != nil {
		log.Printf("uci commit %s: %v %s", conf, err, strings.TrimSpace(string(out)))
	}
	return err
}

// wgetTo downloads url into dst without a shell, so neither the URL nor the
// destination can be interpreted as shell syntax.
func wgetTo(url, dst string) error {
	out, err := exec.Command("wget", "-q", "-T", "40", "-O", dst, url).CombinedOutput()
	if err != nil {
		return fmt.Errorf("wget: %v: %s", err, strings.TrimSpace(string(out)))
	}
	if s := strings.TrimSpace(string(out)); s != "" {
		return fmt.Errorf("wget: %s", s)
	}
	return nil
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

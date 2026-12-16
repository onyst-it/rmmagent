//go:build !windows

package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kardianos/service"
)

func sameUpdatePath(a, b string) bool { return filepath.Clean(a) == filepath.Clean(b) }

func stopManagedAgent(target service.Service, _ string) error { return target.Stop() }

func secureUpdateDirectory(path string) error {
	if os.Geteuid() != 0 {
		return errors.New("agent updates must run as root")
	}
	if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	for _, name := range []string{path, filepath.Dir(path)} {
		info, err := os.Lstat(name)
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode().Perm()&0022 != 0 {
			return fmt.Errorf("update directory is not root-owned and protected: %s", name)
		}
	}
	return nil
}

func atomicUpdateReplace(from, to string) error {
	if err := os.Rename(from, to); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(to))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func installUpdateBinary(from, to string) error {
	if err := copyUpdateFile(from, to, 0755); err != nil {
		return err
	}
	return applyUpdateBinaryPolicy(to)
}

func applyUpdateBinaryPolicy(to string) error {
	if runtime.GOOS == "linux" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if status, err := exec.CommandContext(ctx, "getenforce").Output(); err == nil && strings.TrimSpace(string(status)) == "Enforcing" {
			if err := exec.CommandContext(ctx, "restorecon", to).Run(); err != nil {
				return fmt.Errorf("restore SELinux context: %w", err)
			}
		}
	}
	return nil
}

var launchdUpdatePID = regexp.MustCompile(`"PID"\s*=\s*(\d+);`)

func activeUpdatePID(name string) int {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var value string
	if runtime.GOOS == "darwin" {
		out, err := exec.CommandContext(ctx, "launchctl", "list", name).Output()
		match := launchdUpdatePID.FindSubmatch(out)
		if err != nil || len(match) != 2 {
			return 0
		}
		value = string(match[1])
	} else {
		out, err := exec.CommandContext(ctx, "systemctl", "show", "--property=MainPID", "--value", name+".service").Output()
		if err != nil {
			return 0
		}
		value = strings.TrimSpace(string(out))
	}
	pid, err := strconv.Atoi(value)
	if err != nil || pid <= 0 || syscall.Kill(pid, 0) != nil {
		return 0
	}
	return pid
}

func updateServiceAlreadyStopped(err error) bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "could not find specified service") ||
		strings.Contains(message, "could not find service")
}

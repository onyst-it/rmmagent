//go:build !windows

package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

func sameUpdatePath(a, b string) bool { return filepath.Clean(a) == filepath.Clean(b) }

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

func updateProcessAlive(pid int) bool { return pid > 0 && syscall.Kill(pid, 0) == nil }

func updateServiceAlreadyStopped(err error) bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "could not find specified service") ||
		strings.Contains(message, "could not find service")
}

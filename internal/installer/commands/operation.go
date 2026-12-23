package commands

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func writeLock(lock, name string) error {
	if err := os.WriteFile(filepath.Join(lock, "pid"), []byte(strconv.Itoa(os.Getpid())+"\n"), 0o644); err != nil { // #nosec G306 -- config/script file, no secrets
		return err
	}
	return os.WriteFile(filepath.Join(lock, "action"), []byte(name+"\n"), 0o644) // #nosec G306 -- config/script file, no secrets
}

func (c *Config) operationBegin(name string) error {
	lock := filepath.Join(c.DataBase, ".operation.lock")
	if err := os.MkdirAll(c.DataBase, 0o755); err != nil { // #nosec G301 -- install tree must be traversable by the runtime user
		return err
	}
	if err := os.Mkdir(lock, 0o700); err == nil {
		if err := writeLock(lock, name); err != nil {
			_ = os.RemoveAll(lock)
			return err
		}
		return nil
	}
	ownerBytes, _ := os.ReadFile(filepath.Join(lock, "pid")) // #nosec G304 -- path is built from fixed fsx paths and validated config
	owner := strings.TrimSpace(string(ownerBytes))
	if pid, err := strconv.Atoi(owner); err == nil && killProcess(pid) {
		return fmt.Errorf("another maintenance operation is running (process %d); if it is not, remove %s", pid, lock)
	}
	if owner != "" {
		_ = os.RemoveAll(lock)
		if err := os.Mkdir(lock, 0o700); err == nil {
			if err := writeLock(lock, name); err != nil {
				_ = os.RemoveAll(lock)
				return err
			}
			return nil
		}
	}
	return fmt.Errorf("another maintenance operation is running; if it is not, remove %s", lock)
}

func (c *Config) operationEnd() {
	_ = os.RemoveAll(filepath.Join(c.DataBase, ".operation.lock"))
}

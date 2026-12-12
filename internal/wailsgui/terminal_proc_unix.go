//go:build !windows

package wailsgui

import (
	"os/exec"
	"syscall"
	"time"
)

func configureTerminalCmdProc(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		// Negative PID signals the entire process group so child processes
		// (e.g. adb logcat, ping, tail -f, sleep) do not leak as orphans.
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if err == syscall.ESRCH {
			return nil
		}
		return err
	}
	cmd.WaitDelay = 2 * time.Second
}

//go:build !windows

package runner

import (
	"context"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const killGracePeriod = 3 * time.Second

// Terminal-attribute ioctl requests. The encoding differs per OS (and, on
// Linux, per architecture), and x/sys/unix exposes TCGETS/TIOCGETA only on
// their own OS, so pick the stable ABI value at runtime.
const (
	termiosTCGETS         = 0x5401     // Linux TCGETS on sysv-style architectures
	termiosTIOCGETABSD    = 0x402c7413 // TIOCGETA on *BSD; TCGETS on Linux ppc64
	termiosTIOCGETADarwin = 0x40487413 // TIOCGETA on Darwin
)

// termiosGetRequest returns the "get terminal attributes" ioctl request for
// the current platform, or false where the ABI is unknown.
func termiosGetRequest() (uint, bool) {
	switch runtime.GOOS {
	case "darwin":
		return termiosTIOCGETADarwin, true
	case "freebsd", "dragonfly", "netbsd", "openbsd":
		return termiosTIOCGETABSD, true
	case "linux", "android":
		switch runtime.GOARCH {
		case "ppc64", "ppc64le":
			return termiosTIOCGETABSD, true
		case "mips", "mipsle", "mips64", "mips64le":
			return 0, false
		}
		return termiosTCGETS, true
	}
	return 0, false
}

func configureCmd(cmd *exec.Cmd, stdin io.Reader) bool {
	// Keep interactive TTY sessions in the foreground process group so the child
	// can read stdin and configure terminal raw mode without SIGTTIN/SIGTTOU.
	if isTerminalReader(stdin) {
		return false
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return true
}

func isTerminalReader(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok || f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	// Termios ioctls succeed only on a real terminal; /dev/null and pipes
	// fail with ENOTTY (ModeCharDevice alone misclassifies /dev/null as a TTY).
	if req, ok := termiosGetRequest(); ok {
		_, err := unix.IoctlGetTermios(int(f.Fd()), req)
		return err == nil
	}
	// Unknown ioctl ABI: keep the char-device check but reject the null device.
	nullInfo, err := os.Stat(os.DevNull)
	return err != nil || !os.SameFile(fi, nullInfo)
}

// cleanupProcessGroup best-effort kills any surviving members of the
// child's process group after the direct child has exited.
func cleanupProcessGroup(cmd *exec.Cmd, usePGID bool) {
	if !usePGID || cmd.Process == nil || cmd.Process.Pid <= 0 {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}

func watchSignals(ctx context.Context, cmd *exec.Cmd, usePGID bool) func() {
	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)

	done := make(chan struct{})
	exited := make(chan struct{})

	go func() {
		defer close(exited)
		interrupts := 0
		var lastInterrupt time.Time
		for {
			select {
			case <-done:
				return
			case sig := <-sigCh:
				if sig == syscall.SIGINT {
					now := time.Now()
					if lastInterrupt.IsZero() || now.Sub(lastInterrupt) > 5*time.Second {
						interrupts = 0
					}
					lastInterrupt = now
					interrupts++
					if !usePGID && interrupts == 1 {
						// Foreground TTY group already receives SIGINT from the kernel.
						continue
					}
					if interrupts >= 2 {
						signalChild(cmd, usePGID, syscall.SIGTERM)
						timer := time.NewTimer(killGracePeriod)
						select {
						case <-done:
							timer.Stop()
							return
						case <-timer.C:
							signalChild(cmd, usePGID, syscall.SIGKILL)
							<-done
							return
						}
					}
				}
				if s, ok := sig.(syscall.Signal); ok {
					signalChild(cmd, usePGID, s)
				}
			case <-ctx.Done():
				signalChild(cmd, usePGID, syscall.SIGTERM)
				timer := time.NewTimer(killGracePeriod)
				select {
				case <-done:
					timer.Stop()
					return
				case <-timer.C:
					signalChild(cmd, usePGID, syscall.SIGKILL)
					<-done
					return
				}
			}
		}
	}()

	return func() {
		signal.Stop(sigCh)
		close(done)
		<-exited
	}
}

func signalChild(cmd *exec.Cmd, usePGID bool, sig syscall.Signal) {
	if cmd.Process == nil {
		return
	}
	if usePGID && cmd.Process.Pid > 0 {
		if err := syscall.Kill(-cmd.Process.Pid, sig); err == nil {
			return
		}
	}
	_ = cmd.Process.Signal(sig)
}

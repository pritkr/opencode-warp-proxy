//go:build windows

package runner

import (
	"context"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	ctrlBreakEvent  = 1
	killGracePeriod = 3 * time.Second
)

var (
	kernel32                = syscall.NewLazyDLL("kernel32.dll")
	procGenerateConsoleCtrl = kernel32.NewProc("GenerateConsoleCtrlEvent")
)

func configureCmd(cmd *exec.Cmd, _ io.Reader) bool {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP,
	}
	return true
}

func watchSignals(ctx context.Context, cmd *exec.Cmd, _ bool) func() {
	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	// Best-effort Job Object so closing the last handle (our exit cleanup
	// below, or the OS closing handles when this wrapper is hard-killed)
	// terminates the child and any descendants it spawned. The spawn-to-
	// assign window is accepted; failure falls back to process-group-only
	// teardown (direct child only).
	job := assignProcessToJob(cmd)
	if job == 0 {
		log.Print("opencode-warp: job assignment failed, only direct child cleanup available")
	}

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
				if sig == os.Interrupt {
					now := time.Now()
					if lastInterrupt.IsZero() || now.Sub(lastInterrupt) > 5*time.Second {
						interrupts = 0
					}
					lastInterrupt = now
					interrupts++
					if interrupts == 1 {
						if err := sendCtrlBreak(cmd.Process); err == nil {
							continue
						}
					}
					// The child ignored (or could not receive) CTRL_BREAK:
					// escalate a second interrupt to a hard kill.
					if cmd.Process != nil {
						_ = cmd.Process.Kill()
					}
					continue
				}
				terminateChild(cmd, done)
				return
			case <-ctx.Done():
				terminateChild(cmd, done)
				return
			}
		}
	}()

	return func() {
		signal.Stop(sigCh)
		close(done)
		<-exited
		// Called only after cmd.Wait in runProcess: closing the last job
		// handle kills any descendants still in the job.
		if job != 0 {
			_ = windows.CloseHandle(job)
		}
	}
}

// assignProcessToJob assigns the just-started child to a new Job Object
// limited by JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE. It returns 0 on any failure;
// callers then keep the previous direct-child-only teardown behavior.
func assignProcessToJob(cmd *exec.Cmd) windows.Handle {
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 {
		return 0
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{
		LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
	}}
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		_ = windows.CloseHandle(job)
		return 0
	}
	proc, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = windows.CloseHandle(job)
		return 0
	}
	assignErr := windows.AssignProcessToJobObject(job, proc)
	_ = windows.CloseHandle(proc)
	if assignErr != nil {
		_ = windows.CloseHandle(job)
		return 0
	}
	return job
}

// cleanupProcessGroup is a no-op on Windows: the child's Job Object handle is
// closed by the watchSignals stop func, which terminates surviving descendants.
func cleanupProcessGroup(*exec.Cmd, bool) {}

func terminateChild(cmd *exec.Cmd, done <-chan struct{}) {
	if cmd.Process == nil {
		return
	}
	if err := sendCtrlBreak(cmd.Process); err != nil {
		_ = cmd.Process.Kill()
		<-done
		return
	}
	timer := time.NewTimer(killGracePeriod)
	select {
	case <-done:
		timer.Stop()
	case <-timer.C:
		_ = cmd.Process.Kill()
		<-done
	}
}

func sendCtrlBreak(p *os.Process) error {
	if p == nil || p.Pid <= 0 {
		return nil
	}
	r1, _, err := procGenerateConsoleCtrl.Call(uintptr(ctrlBreakEvent), uintptr(p.Pid))
	if r1 == 0 {
		return err
	}
	return nil
}

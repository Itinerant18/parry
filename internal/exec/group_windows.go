package exec

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/Itinerant18/parry/internal/shell"
	"golang.org/x/sys/windows"
)

func foregroundTTY(f *os.File) bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(f.Fd()), &mode) == nil
}

func directoryArgs(command string) ([]string, bool) {
	args, ok := shell.LiteralArgs(command)
	if !ok {
		return nil, false
	}
	args[0] = strings.ToLower(args[0])
	switch args[0] {
	case "cd..":
		return []string{"cd", ".."}, len(args) == 1
	case "cd", "chdir", "set-location":
		args[0] = "cd"
		if len(args) > 1 && strings.EqualFold(args[1], "/d") {
			args = append(args[:1], args[2:]...)
		}
	case "pushd", "push-location":
		args[0] = "pushd"
	case "popd", "pop-location":
		args[0] = "popd"
	case "dirs":
	default:
		return nil, false
	}
	if (args[0] == "cd" || args[0] == "pushd") && len(args) == 3 && (strings.EqualFold(args[1], "-Path") || strings.EqualFold(args[1], "-LiteralPath")) {
		args = []string{args[0], args[2]}
	}
	if len(args) > 1 && strings.ContainsAny(args[1], "*?[]") {
		return nil, false
	}
	if len(args) == 2 && (args[1] == "~" || strings.HasPrefix(args[1], `~\`) || strings.HasPrefix(args[1], "~/")) {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, false
		}
		args[1] = home + args[1][1:]
	}
	return args, true
}

func directoryTarget(cwd, target string) string { return shell.Absolute(cwd, target) }

func runInteractiveTTY(ctx context.Context, c *exec.Cmd) Result {
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	return runGroup(ctx, c, os.Stderr)
}

var setConsoleCtrlHandler = windows.NewLazySystemDLL("kernel32.dll").NewProc("SetConsoleCtrlHandler")

// Start suspended so no child can escape before assignment. The job lives
// through Wait, including when the shell exits before its descendants.
func startGroup(c *exec.Cmd) (stop, closeGroup func(), err error) {
	// Launchers can pass down an ignore-Ctrl+C flag independently of Go's
	// signal handler. Restore delivery after runGroup registers for SIGINT.
	// Detached processes have no console and still use context cancellation.
	_, _, _ = setConsoleCtrlHandler.Call(0, 0)
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, nil, err
	}
	closeGroup = func() { _ = windows.CloseHandle(job) }
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	_, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits)))
	if err != nil {
		closeGroup()
		return nil, nil, err
	}
	if c.SysProcAttr == nil {
		c.SysProcAttr = &syscall.SysProcAttr{}
	}
	c.SysProcAttr.CreationFlags |= windows.CREATE_SUSPENDED
	c.WaitDelay = 2 * time.Second
	if err = c.Start(); err != nil {
		closeGroup()
		return nil, nil, err
	}
	if err = attachAndResume(job, uint32(c.Process.Pid)); err != nil {
		_ = c.Process.Kill()
		closeGroup()
		_ = c.Wait()
		return nil, nil, err
	}
	return func() {
		if strings.EqualFold(filepath.Base(c.Path), "pwsh.exe") {
			attachPowerShellChildren(job, uint32(c.Process.Pid))
		}
		_ = windows.TerminateJobObject(job, 130)
	}, closeGroup, nil
}

// Store PowerShell can spawn native processes outside the inherited job.
// At teardown, include live descendants before terminating the job. A
// snapshot alone isn't authoritative: pin each parent, check its job and
// creation time, and verify each child's current parent via its handle.
func attachPowerShellChildren(job windows.Handle, root uint32) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return
	}
	defer func() { _ = windows.CloseHandle(snap) }()
	children := make(map[uint32][]uint32)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		children[e.ParentProcessID] = append(children[e.ParentProcessID], e.ProcessID)
	}
	inJob := windows.NewLazySystemDLL("kernel32.dll").NewProc("IsProcessInJob")
	var visit func(uint32, uint32, int64)
	visit = func(pid, parent uint32, since int64) {
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, pid)
		if err != nil {
			return
		}
		defer func() { _ = windows.CloseHandle(h) }()
		var created, exited, kernel, user windows.Filetime
		if windows.GetProcessTimes(h, &created, &exited, &kernel, &user) != nil || created.Nanoseconds() < since {
			return
		}
		var member int32
		if ok, _, _ := inJob.Call(uintptr(h), uintptr(job), uintptr(unsafe.Pointer(&member))); ok == 0 {
			return
		}
		if member == 0 {
			var info windows.PROCESS_BASIC_INFORMATION
			if parent == 0 || windows.NtQueryInformationProcess(h, windows.ProcessBasicInformation, unsafe.Pointer(&info), uint32(unsafe.Sizeof(info)), nil) != nil ||
				info.InheritedFromUniqueProcessId != uintptr(parent) || windows.AssignProcessToJobObject(job, h) != nil {
				return
			}
		}
		next := children[pid]
		delete(children, pid)
		for _, child := range next {
			visit(child, pid, created.Nanoseconds())
		}
	}
	visit(root, 0, 0)
}

func attachAndResume(job windows.Handle, pid uint32) error {
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	if err = windows.AssignProcessToJobObject(job, h); err != nil {
		return err
	}
	// os/exec closes the primary thread handle. A suspended new process has
	// exactly one thread before its loader runs.
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(snap) }()
	var entry windows.ThreadEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	for err = windows.Thread32First(snap, &entry); err == nil; err = windows.Thread32Next(snap, &entry) {
		if entry.OwnerProcessID != pid {
			continue
		}
		thread, e := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, entry.ThreadID)
		if e != nil {
			return e
		}
		defer func() { _ = windows.CloseHandle(thread) }()
		_, e = windows.ResumeThread(thread)
		return e
	}
	return err
}

func exitCodeFromErr(err error) int {
	if err == nil {
		return 0
	}
	var e *exec.ExitError
	if errors.As(err, &e) {
		if uint32(e.ExitCode()) == 0xc000013a {
			return 130
		}
		return e.ExitCode()
	}
	return 1
}

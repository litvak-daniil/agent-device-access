package node

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// A service, not a scheduled task: a task's restart on failure needs an XML definition, it stops after 72 hours and on
// battery, and schtasks prints its state in the system's language.

var (
	logTail   = "Get-Content -Tail 50 " + logFile
	logFollow = "Get-Content -Wait -Tail 50 " + logFile
)

const (
	serviceDisplayName = "device-access node"
	serviceDescription = "agent-device-access node: the agent's hand on this device"
	// Every later crash gets the same delay (the last recovery action repeats); the count resets after a day.
	serviceRestartDelay = time.Second
	serviceResetPeriodS = 24 * 60 * 60
	serviceStopWait     = 30 * time.Second
	// Full control for SYSTEM and Administrators, inherited inside, none from above: %ProgramData% is readable by all.
	privateDirSDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
)

func serviceArgs(dir string) []string { return []string{"run", "--dir", dir} }

// Quoted as mgr.CreateService quotes it.
func serviceCommandLine(dir string) string {
	parts := []string{syscall.EscapeArg(installed.binary)}
	for _, arg := range serviceArgs(dir) {
		parts = append(parts, syscall.EscapeArg(arg))
	}
	return strings.Join(parts, " ")
}

func requireAdmin() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("this must run as Administrator: run it in PowerShell opened with Run as administrator")
	}
	return nil
}

// Not checked: %ProgramFiles% is the Administrators' alone by default.
func requireRootOnly(string) error { return nil }

func requireServiceManager() error {
	if !filepath.IsAbs(installed.binary) || !filepath.IsAbs(installed.stateDir) {
		return fmt.Errorf("%%ProgramData%% and %%ProgramFiles%% must name directories, but the install would go to %s and %s", installed.stateDir, installed.binary)
	}
	return nil
}

func replaceBinary(staged, target string) error { return replaceMovingAside(staged, target) }

// A crash restart between our stop and start runs the new binary too, so "already running" is no failure.
func startService(dir string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to the service manager: %w", err)
	}
	defer m.Disconnect()
	config := mgr.Config{
		ServiceType: windows.SERVICE_WIN32_OWN_PROCESS, StartType: mgr.StartAutomatic, ErrorControl: mgr.ErrorNormal,
		BinaryPathName: serviceCommandLine(dir), DisplayName: serviceDisplayName, Description: serviceDescription,
	}
	s, err := m.OpenService(serviceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		s, err = m.CreateService(serviceName, installed.binary, config, serviceArgs(dir)...)
	}
	if err != nil {
		return fmt.Errorf("create the service %s: %w", serviceName, err)
	}
	defer s.Close()
	if err := s.UpdateConfig(config); err != nil {
		return fmt.Errorf("set the definition of the service %s: %w", serviceName, err)
	}
	restart := []mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: serviceRestartDelay}}
	if err := s.SetRecoveryActions(restart, serviceResetPeriodS); err != nil {
		return fmt.Errorf("set the restart of the service %s: %w", serviceName, err)
	}
	if err := stopAndWait(s); err != nil {
		return err
	}
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("start the service %s: %w", serviceName, err)
	}
	if err := os.Remove(installed.binary + ".old"); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("the node runs, but %s, the binary it ran from before, could not be removed (the next join removes it): %v", installed.binary+".old", err)
	}
	return nil
}

func restartService() error {
	return withService(func(s *mgr.Service) error {
		if err := stopAndWait(s); err != nil {
			return err
		}
		if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return fmt.Errorf("start the service %s: %w", serviceName, err)
		}
		return nil
	})
}

// The service manager ends only the service's own process: a process the node started goes on.
func stopService() error {
	return withService(stopAndWait)
}

func serviceInstalled() bool {
	return withService(func(*mgr.Service) error { return nil }) == nil
}

// It outlives the node: the service manager ends only the service's process, and closing exec's job handle ends none.
func detachUpgrade(program string, args []string, logPath string) (string, error) {
	attributes := &syscall.SysProcAttr{CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP}
	return startInBackground(program, args, logPath, attributes)
}

func nodeLogTail() string { return fileTail(logFile, 40) }

var stateNames = map[svc.State]string{
	svc.Stopped: "stopped", svc.StartPending: "starting", svc.StopPending: "stopping", svc.Running: "running",
	svc.ContinuePending: "continuing", svc.PausePending: "pausing", svc.Paused: "paused",
}

func serviceState() (running bool, line string) {
	var status svc.Status
	err := withService(func(s *mgr.Service) error {
		var err error
		status, err = s.Query()
		return err
	})
	if errors.Is(err, errNoService) {
		return false, fmt.Sprintf("service %s is not installed", serviceName)
	}
	if err != nil {
		return false, fmt.Sprintf("service %s: %v", serviceName, err)
	}
	line = fmt.Sprintf("service %s is %s", serviceName, stateNames[status.State])
	if status.State == svc.Running {
		line += fmt.Sprintf(", pid %d", status.ProcessId)
	}
	return status.State == svc.Running, line
}

// A running .exe cannot be deleted but can be moved; Windows deletes the moved file at the next restart.
func removeService() ([]string, error) {
	var removed []string
	err := withService(func(s *mgr.Service) error {
		if err := stopAndWait(s); err != nil {
			return err
		}
		if err := s.Delete(); err != nil {
			return fmt.Errorf("delete the service %s: %w", serviceName, err)
		}
		removed = append(removed, "the service "+serviceName)
		return nil
	})
	if err != nil && !errors.Is(err, errNoService) {
		return nil, err
	}
	self, err := os.Executable()
	if err != nil {
		return removed, err
	}
	if !strings.EqualFold(filepath.Dir(self), filepath.Dir(installed.binary)) {
		return removed, nil
	}
	aside := filepath.Join(os.TempDir(), fmt.Sprintf("device-access-uninstalled-%d.exe", os.Getpid()))
	if err := os.Rename(self, aside); err != nil {
		return removed, fmt.Errorf("move the running %s out of its directory: %w", self, err)
	}
	from, err := windows.UTF16PtrFromString(aside)
	if err == nil {
		err = windows.MoveFileEx(from, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
	}
	if err != nil {
		return removed, fmt.Errorf("moved the running binary to %s, but Windows will not delete it at the next restart: %w", aside, err)
	}
	fmt.Printf("moved the running binary to %s; Windows deletes it at the next restart\n", aside)
	return removed, nil
}

var errNoService = errors.New("no such service")

func withService(use func(s *mgr.Service) error) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to the service manager: %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return errNoService
	}
	if err != nil {
		return fmt.Errorf("open the service %s: %w", serviceName, err)
	}
	defer s.Close()
	return use(s)
}

func stopAndWait(s *mgr.Service) error {
	status, err := s.Query()
	if err != nil {
		return fmt.Errorf("query the service %s: %w", serviceName, err)
	}
	deadline := time.Now().Add(serviceStopWait)
	for status.State == svc.StartPending && time.Now().Before(deadline) { // a starting service takes no stop
		time.Sleep(200 * time.Millisecond)
		if status, err = s.Query(); err != nil {
			return fmt.Errorf("query the service %s: %w", serviceName, err)
		}
	}
	if status.State == svc.Stopped {
		return nil
	}
	pid := status.ProcessId
	if status.State != svc.StopPending {
		if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return fmt.Errorf("stop the service %s: %w", serviceName, err)
		}
	}
	for status.State != svc.Stopped {
		if time.Now().After(deadline) {
			return fmt.Errorf("the service %s did not stop within %v", serviceName, serviceStopWait)
		}
		time.Sleep(200 * time.Millisecond)
		if status, err = s.Query(); err != nil {
			return fmt.Errorf("query the service %s: %w", serviceName, err)
		}
	}
	if pid == 0 {
		return nil
	}
	process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(process)
	if event, err := windows.WaitForSingleObject(process, uint32(serviceStopWait.Milliseconds())); err != nil || event != windows.WAIT_OBJECT_0 {
		return fmt.Errorf("the process %d of the service %s did not end within %v", pid, serviceName, serviceStopWait)
	}
	return nil
}

// As a service, the log and stderr, where a panic goes, are appended to <dir>\node.log: a service has no console.
func runService(ctx context.Context, dir string, node func(context.Context)) {
	isService, err := svc.IsWindowsService()
	if err != nil {
		log.Fatalf("cannot tell whether the service manager started this process: %v", err)
	}
	if !isService {
		node(ctx)
		return
	}
	file, err := os.OpenFile(filepath.Join(dir, logName), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		// Nowhere to say it: the service manager records the unexpected end in the System event log.
		os.Exit(1)
	}
	log.SetOutput(file)
	os.Stderr = file
	if err := windows.SetStdHandle(windows.STD_ERROR_HANDLE, windows.Handle(file.Fd())); err != nil {
		log.Printf("stderr stays the service's own: %v", err)
	}
	if err := svc.Run(serviceName, nodeService{ctx: ctx, node: node}); err != nil {
		log.Fatalf("the service control protocol: %v", err)
	}
}

// The node returns only once its context ends; a failure is log.Fatal, which the service manager takes as a crash and
// restarts. A stop ends the context, so the running command is killed and answered interrupted, as on a SIGTERM.
type nodeService struct {
	ctx  context.Context
	node func(context.Context)
}

func (n nodeService) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(n.ctx)
	defer cancel()
	stopped := make(chan struct{})
	go func() {
		n.node(ctx)
		close(stopped)
	}()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for request := range requests {
		switch request.Cmd {
		case svc.Interrogate:
			status <- request.CurrentStatus
		case svc.Stop, svc.Shutdown:
			status <- svc.Status{State: svc.StopPending, WaitHint: uint32(serviceStopWait.Milliseconds())}
			cancel()
			select {
			case <-stopped:
			case <-time.After(serviceStopWait):
			}
			return false, 0
		}
	}
	return false, 0
}

// A dir that exists must be a plain directory owned by SYSTEM, the Administrators or this user: any local user may make
// one in %ProgramData% before the install, and could change its DACL back or swap what is inside.
func privateDir(dir string) error {
	private, err := windows.SecurityDescriptorFromString(privateDirSDDL)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return err
	}
	path, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	attributes := windows.SecurityAttributes{SecurityDescriptor: private}
	attributes.Length = uint32(unsafe.Sizeof(attributes))
	err = windows.CreateDirectory(path, &attributes)
	if err == nil {
		return nil
	}
	if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return fmt.Errorf("make %s: %w", dir, err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	data, ok := info.Sys().(*syscall.Win32FileAttributeData)
	if !info.IsDir() || !ok || data.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("%s is not a plain directory (a junction or a link?): someone else made it before the install; remove it and run the line again", dir)
	}
	current, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read the owner of %s: %w", dir, err)
	}
	owner, _, err := current.Owner()
	if err != nil {
		return fmt.Errorf("read the owner of %s: %w", dir, err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	if !owner.IsWellKnown(windows.WinLocalSystemSid) && !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) && !owner.Equals(user.User.Sid) {
		return fmt.Errorf("%s belongs to %s, not to SYSTEM, the Administrators or you: someone else made it before the install; remove it and run the line again", dir, owner)
	}
	dacl, _, err := private.DACL()
	if err != nil {
		return err
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("make %s readable only by SYSTEM and the Administrators: %w", dir, err)
	}
	return nil
}

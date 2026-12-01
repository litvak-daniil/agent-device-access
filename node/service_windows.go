package node

import (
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

// The node as a Windows service: LocalSystem (SYSTEM), started automatically at boot with nobody logged in, restarted
// by the service control manager a second after it ends without having been stopped, its log in logFile. The binary
// speaks the service control protocol itself (runService). install.go says what each function here does for join,
// check and uninstall.
//
// A scheduled task at startup would need no protocol, but its restart on failure needs an XML definition, it stops
// a task after 72 hours and on battery unless told otherwise, and schtasks prints its state in the system's language;
// the service manager restarts on any crash and answers check through its API.

var (
	logTail   = "Get-Content -Tail 50 " + logFile
	logFollow = "Get-Content -Wait -Tail 50 " + logFile
)

const (
	serviceDisplayName = "device-access node"
	serviceDescription = "agent-device-access node: the agent's hand on this device"
	// serviceRestartDelay is how long the service manager waits before it starts the node again after a crash; every
	// later crash gets the same (the last recovery action repeats), and the count resets after a day without one.
	serviceRestartDelay = time.Second
	serviceResetPeriodS = 24 * 60 * 60
	// serviceStopWait bounds the wait for the node to stop and its process to end.
	serviceStopWait = 30 * time.Second
	// privateDirSDDL: full control for SYSTEM (SY) and Administrators (BA), inherited by every file and directory made
	// inside (OICI), nothing inherited from above (P): %ProgramData% lets every local user read what is made in it.
	privateDirSDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
)

// serviceArgs are the arguments the service manager starts the binary with.
func serviceArgs() []string { return []string{"run", "--env-file", installed.envFile} }

// serviceCommandLine is the service's command line as the service manager keeps it, quoted as mgr.CreateService
// quotes it.
func serviceCommandLine() string {
	parts := []string{syscall.EscapeArg(installed.binary)}
	for _, arg := range serviceArgs() {
		parts = append(parts, syscall.EscapeArg(arg))
	}
	return strings.Join(parts, " ")
}

func requireAdmin() error {
	if !filepath.IsAbs(installed.binary) || !filepath.IsAbs(installed.stateDir) {
		return fmt.Errorf("%%ProgramData%% and %%ProgramFiles%% must name directories, but the install would go to %s and %s", installed.stateDir, installed.binary)
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("install must run as Administrator: run it in PowerShell opened with Run as administrator")
	}
	return nil
}

// beforeBinaryCopy moves the installed binary aside to <binary>.old: Windows does not let a file replace a running
// .exe, but lets it be renamed, so the running node goes on from the .old file until startService restarts the
// service on the new binary, and a join that fails before leaves it running. An .old that a join before left behind
// goes first; it is still running only if that join never got to restart the service, and then this fails loud. Join
// run from the installed binary copies nothing (installBinary), so nothing moves.
func beforeBinaryCopy() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if strings.EqualFold(filepath.Clean(self), filepath.Clean(installed.binary)) {
		return nil
	}
	old := installed.binary + ".old"
	if err := os.Remove(old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s, which an earlier join moved aside: %w", old, err)
	}
	if err := os.Rename(installed.binary, old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("move the installed binary aside to %s: %w", old, err)
	}
	return nil
}

// startService creates the service when there is none, sets its definition (the same again after a create, an
// earlier install's otherwise), stops the node running from the binary beforeBinaryCopy moved aside, removes that
// binary, and starts the service. A start the service manager made between the stop and ours (its restart after a
// crash) runs the new binary as well, so "already running" is no failure.
func startService() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to the service manager: %w", err)
	}
	defer m.Disconnect()
	config := mgr.Config{
		ServiceType: windows.SERVICE_WIN32_OWN_PROCESS, StartType: mgr.StartAutomatic, ErrorControl: mgr.ErrorNormal,
		BinaryPathName: serviceCommandLine(), DisplayName: serviceDisplayName, Description: serviceDescription,
	}
	s, err := m.OpenService(serviceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		s, err = m.CreateService(serviceName, installed.binary, config, serviceArgs()...)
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
	if err := os.Remove(installed.binary + ".old"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove the binary the node ran from before: %w", err)
	}
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("start the service %s: %w", serviceName, err)
	}
	return nil
}

// restartService stops the service and starts it again with its definition as the service manager holds it: a
// restore puts back the binary it runs, and the definition is the same for every version (startService).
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

// stopService stops the node and waits until its process has ended, so that its .exe can be replaced. The service
// manager ends only the service's own process: a process the node started goes on.
func stopService() error {
	return withService(stopAndWait)
}

func serviceInstalled() bool {
	return withService(func(*mgr.Service) error { return nil }) == nil
}

// detachUpgrade starts the program as a detached process of its own process group, with no console, stdin and stdout
// NUL and stderr appended to the upgrade's log. It outlives the node: the service manager ends only the service's
// own process when it stops it, and the job object exec runs the order in (exec_windows.go) does not end its
// processes when its handle is closed. It returns at once.
func detachUpgrade(program string, args []string, logPath string) (string, error) {
	attributes := &syscall.SysProcAttr{CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP}
	return startInBackground(program, args, logPath, attributes)
}

// nodeLogTail is the end of the node's log, for the upgrade's log before a restore puts back the state directory,
// which holds the log.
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

// removeService stops and deletes the service. Uninstall run from the installed binary then moves that binary out of
// the way: a running .exe cannot be deleted, but it can be moved, so the install directory can go now; Windows
// deletes the moved file at the next restart.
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

// withService opens the service and calls use with it; errNoService when there is none.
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

// stopAndWait stops the service and waits until its process has ended, so that its .exe can be replaced or moved.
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
		return nil // the process has ended already
	}
	defer windows.CloseHandle(process)
	if event, err := windows.WaitForSingleObject(process, uint32(serviceStopWait.Milliseconds())); err != nil || event != windows.WAIT_OBJECT_0 {
		return fmt.Errorf("the process %d of the service %s did not end within %v", pid, serviceName, serviceStopWait)
	}
	return nil
}

// runService runs the node under the service manager when it started this process, else (run in a console) as any
// program. As a service, the log and stderr, where a panic goes, are appended to logFile: a service has no console.
func runService(node func()) {
	isService, err := svc.IsWindowsService()
	if err != nil {
		log.Fatalf("cannot tell whether the service manager started this process: %v", err)
	}
	if !isService {
		node()
		return
	}
	file, err := os.OpenFile(logFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		// Nowhere to say it: the service manager records the unexpected end in the System event log, and check says
		// the service is not running.
		os.Exit(1)
	}
	log.SetOutput(file)
	os.Stderr = file
	if err := windows.SetStdHandle(windows.STD_ERROR_HANDLE, windows.Handle(file.Fd())); err != nil {
		log.Printf("stderr stays the service's own: %v", err)
	}
	if err := svc.Run(serviceName, nodeService{node: node}); err != nil {
		log.Fatalf("the service control protocol: %v", err)
	}
}

// nodeService answers the service manager: running once the node started, stopped when asked. The node itself never
// returns; when it fails it ends the process (log.Fatal), which the service manager takes as a crash and restarts.
type nodeService struct{ node func() }

func (n nodeService) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	go n.node()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for request := range requests {
		switch request.Cmd {
		case svc.Interrogate:
			status <- request.CurrentStatus
		case svc.Stop, svc.Shutdown:
			status <- svc.Status{State: svc.StopPending}
			return false, 0
		}
	}
	return false, 0
}

// privateDir makes dir with a DACL of its own (privateDirSDDL) from its first moment. A dir that is there already must
// be a plain directory, not a junction or a link, owned by SYSTEM, the Administrators or this user, and then gets the
// same DACL: any local user may make a directory in %ProgramData% before the install, would own it, and could change
// its DACL back or swap what is inside.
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

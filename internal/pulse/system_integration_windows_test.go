//go:build windows

package pulse

import (
	"strings"
	"testing"
)

func TestAdminRelaunchPowerShellCommandOmitsEmptyArgumentList(t *testing.T) {
	command := adminRelaunchPowerShellCommand(`E:\Tools\Pulse\Pulse.exe`, `E:\Tools\Pulse`, nil)
	if strings.Contains(command, "-ArgumentList") {
		t.Fatalf("empty args should omit ArgumentList, got %q", command)
	}
	if !strings.Contains(command, "-Verb RunAs") {
		t.Fatalf("command should request elevation, got %q", command)
	}
}

func TestAdminRelaunchPowerShellCommandIncludesArguments(t *testing.T) {
	command := adminRelaunchPowerShellCommand(`E:\Tools\Pulse\Pulse.exe`, `E:\Tools\Pulse`, []string{"clash://install-config?url=https%3A%2F%2Fexample.com"})
	if !strings.Contains(command, "-ArgumentList") {
		t.Fatalf("args should include ArgumentList, got %q", command)
	}
	if !strings.Contains(command, "install-config") {
		t.Fatalf("args should be preserved, got %q", command)
	}
}

func TestBuildAdminRelaunchArgsStripsHiddenAndAddsWaitPID(t *testing.T) {
	args := buildAdminRelaunchArgs([]string{"--start-hidden", "--wait-pid", "99", "clash://install-config?url=a"}, nil, 4321)
	joined := strings.Join(args, " ")
	if strings.Contains(joined, "--start-hidden") {
		t.Fatalf("expected --start-hidden to be stripped, got %v", args)
	}
	if !strings.Contains(joined, "--start-visible") {
		t.Fatalf("expected --start-visible to be present, got %v", args)
	}
	if !strings.Contains(joined, "--wait-pid 4321") {
		t.Fatalf("expected --wait-pid 4321, got %v", args)
	}
	if !strings.Contains(joined, "install-config") {
		t.Fatalf("expected custom args to be preserved, got %v", args)
	}
}

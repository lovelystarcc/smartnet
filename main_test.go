package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestIsSafePurgeDir(t *testing.T) {
	safe := []string{
		"/etc/smartnet",
		"/etc/smartdns",
		"/Users/timur/.config/smartnet",
		"/Users/timur/.smartdns",
		"/home/alice/.smartnet",
		filepath.Join("C:", "ProgramData", "SmartNet"),
	}
	for _, d := range safe {
		if !isSafePurgeDir(d) {
			t.Errorf("isSafePurgeDir(%q) = false; want true", d)
		}
	}

	unsafe := []string{
		"",
		".",
		"/",
		"/etc",
		"/Users/timur",
		"/Users/timur/Downloads",
		"/usr/local/bin",
		"/Users/timur/smartnet-repo",
		"/Users/timur/develop/smartnet_backup",
	}
	for _, d := range unsafe {
		if isSafePurgeDir(d) {
			t.Errorf("isSafePurgeDir(%q) = true; want false", d)
		}
	}
}

func TestBuildWindowsUninstallCommand(t *testing.T) {
	// Unsafe directory (not named smartnet/smartdns): must NOT recurse delete execDir
	cmdUnsafe := buildWindowsUninstallCommand(`C:\Users\timur\Desktop\smartnet-dev\smartnet.exe`, `C:\Users\timur\Desktop\smartnet-dev`)
	if !strings.Contains(cmdUnsafe, `-LiteralPath 'C:\Users\timur\Desktop\smartnet-dev\smartnet.exe'`) {
		t.Errorf("expected -LiteralPath for execPath, got: %s", cmdUnsafe)
	}
	if strings.Contains(cmdUnsafe, "-Recurse") {
		t.Errorf("must NOT include -Recurse for non-dedicated directory, got: %s", cmdUnsafe)
	}

	// Safe directory with single quote in path: must escape single quotes and allow -Recurse
	cmdSafe := buildWindowsUninstallCommand(`C:\Users\O'Connor\AppData\Local\Programs\SmartNet\smartnet.exe`, `C:\Users\O'Connor\AppData\Local\Programs\SmartNet`)
	if !strings.Contains(cmdSafe, `O''Connor`) {
		t.Errorf("expected escaped single quote O''Connor, got: %s", cmdSafe)
	}
	if !strings.Contains(cmdSafe, `-Recurse`) {
		t.Errorf("expected -Recurse for dedicated SmartNet directory, got: %s", cmdSafe)
	}
}

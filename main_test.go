package main

import (
	"os"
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

func TestVerifyReleaseChecksum(t *testing.T) {
	checksums := `
4295529ae3339e76bb462ec39a42905b63197f3ef80fb50f29963f81dcf54cf3  smartnet-darwin-amd64
cc98e1975d909253c46ee7350646ea95133424b2542b1f0836cdc9fdb8fa9361 *smartnet-darwin-arm64
`
	// Valid match
	exp, err := verifyReleaseChecksum(checksums, "smartnet-darwin-amd64", "4295529AE3339E76BB462EC39A42905B63197F3EF80FB50F29963F81DCF54CF3")
	if err != nil || exp == "" {
		t.Fatalf("expected valid checksum match, got exp=%q err=%v", exp, err)
	}

	// Valid match with leading '*' binary mode indicator
	exp2, err := verifyReleaseChecksum(checksums, "smartnet-darwin-arm64", "cc98e1975d909253c46ee7350646ea95133424b2542b1f0836cdc9fdb8fa9361")
	if err != nil || exp2 == "" {
		t.Fatalf("expected valid checksum match with * prefix, got exp=%q err=%v", exp2, err)
	}

	// Mismatch must return non-empty expected hash and error
	expBad, err := verifyReleaseChecksum(checksums, "smartnet-darwin-amd64", "0000000000000000000000000000000000000000000000000000000000000000")
	if err == nil || expBad == "" {
		t.Fatalf("expected mismatch error with non-empty expected hash, got exp=%q err=%v", expBad, err)
	}

	// Missing asset must return empty expected hash and error
	expMiss, err := verifyReleaseChecksum(checksums, "smartnet-linux-amd64", "1111")
	if err == nil || expMiss != "" {
		t.Fatalf("expected missing asset error with empty expected hash, got exp=%q err=%v", expMiss, err)
	}
}

func TestRotatingLogWriter(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "smartnet.log")

	w, err := newRotatingLogWriter(logPath, 32)
	if err != nil {
		t.Fatalf("newRotatingLogWriter failed: %v", err)
	}

	if _, err := w.Write([]byte("12345678901234567890\n")); err != nil {
		t.Fatalf("first write failed: %v", err)
	}
	if _, err := w.Write([]byte("abcdefghijklmnopqrst\n")); err != nil {
		t.Fatalf("second write (triggers rotation) failed: %v", err)
	}
	_ = w.Close()

	rotated, err := os.ReadFile(logPath + ".1")
	if err != nil {
		t.Fatalf("expected rotated backup log %s.1: %v", logPath, err)
	}
	if string(rotated) != "12345678901234567890\n" {
		t.Errorf("unexpected rotated content: %q", string(rotated))
	}

	current, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("expected current log %s: %v", logPath, err)
	}
	if string(current) != "abcdefghijklmnopqrst\n" {
		t.Errorf("unexpected current log content: %q", string(current))
	}
}

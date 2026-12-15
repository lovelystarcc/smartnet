package tester

import (
	"strings"
	"testing"
)

func TestVisibleLen(t *testing.T) {
	if got := visibleLen("hello"); got != 5 {
		t.Errorf("visibleLen('hello') = %d; want 5", got)
	}
	colored := Green + "12.3 ms" + Reset
	if got := visibleLen(colored); got != 7 {
		t.Errorf("visibleLen(colored) = %d; want 7", got)
	}
	// Multibyte UTF-8 runes must be counted by rune, not byte length
	if got := visibleLen("──"); got != 2 {
		t.Errorf("visibleLen('──') = %d; want 2", got)
	}
}

func TestPadUsesSpacesAndNoNUL(t *testing.T) {
	padded := pad("abc", 8)
	if padded != "abc     " {
		t.Fatalf("pad('abc', 8) = %q; want 'abc     '", padded)
	}
	if strings.ContainsRune(padded, '\x00') {
		t.Fatal("pad produced NUL bytes")
	}

	colored := Cyan + "ok" + Reset
	paddedColor := pad(colored, 6)
	if !strings.HasSuffix(paddedColor, "    ") || strings.ContainsRune(paddedColor, '\x00') {
		t.Fatalf("pad(colored, 6) = %q; expected trailing spaces and no NUL bytes", paddedColor)
	}

	unchanged := pad("toolongstring", 5)
	if unchanged != "toolongstring" {
		t.Fatalf("expected unchanged string when >= width, got %q", unchanged)
	}
}

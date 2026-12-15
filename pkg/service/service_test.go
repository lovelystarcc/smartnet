package service

import "testing"

func TestParseOtherPID(t *testing.T) {
	tests := []struct {
		name       string
		output     string
		currentPID int
		wantPID    int
		wantOK     bool
	}{
		{
			name:       "only self PID",
			output:     "12345\n",
			currentPID: 12345,
			wantPID:    0,
			wantOK:     false,
		},
		{
			name:       "self PID first then daemon PID",
			output:     "12345\n67890\n",
			currentPID: 12345,
			wantPID:    67890,
			wantOK:     true,
		},
		{
			name:       "empty and invalid lines ignored",
			output:     "\n  \nabc\n-1\n0\n12345\n  4242  \n",
			currentPID: 12345,
			wantPID:    4242,
			wantOK:     true,
		},
		{
			name:       "empty output",
			output:     "",
			currentPID: 100,
			wantPID:    0,
			wantOK:     false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotPID, gotOK := parseOtherPID(tc.output, tc.currentPID)
			if gotOK != tc.wantOK || gotPID != tc.wantPID {
				t.Errorf("parseOtherPID(%q, %d) = (%d, %v); want (%d, %v)",
					tc.output, tc.currentPID, gotPID, gotOK, tc.wantPID, tc.wantOK)
			}
		})
	}
}

func TestFindDaemonPIDFromPgrepFiltersNonDaemon(t *testing.T) {
	output := "100\n200\n300\n"
	pid, ok := findDaemonPIDFromPgrep(output, 100, func(p int) bool {
		return p == 300 // e.g., 200 is "smartnet log -f", 300 is "smartnet daemon"
	})
	if !ok || pid != 300 {
		t.Fatalf("expected daemon PID 300, got (%d, %v)", pid, ok)
	}
}

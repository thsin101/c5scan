package finding

import "testing"

func TestStatusFailing(t *testing.T) {
	tests := []struct {
		status Status
		strict bool
		want   bool
	}{
		{StatusPass, false, false},
		{StatusPass, true, false},
		{StatusFail, false, true},
		{StatusFail, true, true},
		{StatusUnknown, false, false},
		{StatusUnknown, true, true},
		{StatusWarn, false, false},
		{StatusWarn, true, false},
		{Status("bogus"), false, true},
	}

	for _, tt := range tests {
		if got := tt.status.Failing(tt.strict); got != tt.want {
			t.Errorf("%q.Failing(strict=%v) = %v, want %v", tt.status, tt.strict, got, tt.want)
		}
	}
}

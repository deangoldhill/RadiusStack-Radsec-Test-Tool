package testprofile

import "testing"

func TestDelayMatchesTransactionBoundary(t *testing.T) {
	p := dummy()
	for _, v := range []string{"0", "90000", "90001", "3600000"} {
		p.Delay = v
		if err := Validate(p); err != nil {
			t.Errorf("delay %s rejected: %v", v, err)
		}
	}
	for _, v := range []string{"-1", "3600001", "abc"} {
		p.Delay = v
		if err := Validate(p); err == nil {
			t.Errorf("delay %s accepted", v)
		}
	}
}

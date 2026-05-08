package common

import "testing"

var ratioSyncTestPorts = []string{"80", "443", "8080", "8443"}

func TestValidateURLForRatioSyncFetch_Schemes(t *testing.T) {
	if err := ValidateURLForRatioSyncFetch("file:///etc/passwd", false, false, nil, nil, ratioSyncTestPorts, true); err == nil {
		t.Fatal("expected file:// to be rejected")
	}
	if err := ValidateURLForRatioSyncFetch("gopher://x/", false, false, nil, nil, ratioSyncTestPorts, true); err == nil {
		t.Fatal("expected gopher:// to be rejected")
	}
}

func TestValidateURLForRatioSyncFetch_LoopbackIP(t *testing.T) {
	if err := ValidateURLForRatioSyncFetch("http://127.0.0.1/api", false, false, nil, nil, ratioSyncTestPorts, true); err == nil {
		t.Fatal("expected loopback to be rejected")
	}
}

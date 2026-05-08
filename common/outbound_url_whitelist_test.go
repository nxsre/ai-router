package common

import "testing"

func TestMatchURLHostAgainstOutboundWhitelist_Disabled(t *testing.T) {
	if err := MatchURLHostAgainstOutboundWhitelist("http://127.0.0.1/x", false, nil, nil); err != nil {
		t.Fatalf("expected nil when disabled, got %v", err)
	}
}

func TestMatchURLHostAgainstOutboundWhitelist_Domain(t *testing.T) {
	if err := MatchURLHostAgainstOutboundWhitelist(
		"https://api.openai.com/v1",
		true,
		[]string{"api.openai.com"},
		nil,
	); err != nil {
		t.Fatal(err)
	}
	if err := MatchURLHostAgainstOutboundWhitelist(
		"https://evil.com/",
		true,
		[]string{"api.openai.com"},
		nil,
	); err == nil {
		t.Fatal("expected error for non-whitelisted domain")
	}
}

func TestRunGlobalNoPanicWhenUnset(t *testing.T) {
	if err := runGlobalOutboundCheck("https://a.com"); err != nil {
		t.Fatalf("no hook: %v", err)
	}
}

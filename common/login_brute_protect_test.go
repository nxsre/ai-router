package common

import (
	"fmt"
	"testing"
	"time"
)

func TestLoginBruteMemoryPairLock(t *testing.T) {
	RedisEnabled = false
	RDB = nil
	t.Cleanup(func() { RedisEnabled = true })

	const ip = "10.0.0.1"
	const user = "testuser@local"

	ClearLoginBruteState(ip, "")
	ClearLoginBruteState(ip, user)
	if IsLoginBruteLocked(ip, user) {
		t.Fatal("should not be locked initially")
	}
	for i := 0; i < LoginBrutePairFailMax-1; i++ {
		RecordLoginBruteFailure(ip, user)
		if IsLoginBruteLocked(ip, user) {
			t.Fatalf("locked too early at %d", i)
		}
	}
	RecordLoginBruteFailure(ip, user)
	if !IsLoginBruteLocked(ip, user) {
		t.Fatal("expected lock after max pair failures")
	}
	ClearLoginBruteState(ip, user)
	if IsLoginBruteLocked(ip, user) {
		t.Fatal("expected unlocked after clear")
	}
}

func TestLoginBruteMemoryDifferentIPSameUser(t *testing.T) {
	RedisEnabled = false
	RDB = nil
	t.Cleanup(func() { RedisEnabled = true })

	const user = "alice@local"
	ip1, ip2 := "10.0.0.1", "10.0.0.2"
	ClearLoginBruteState(ip1, "")
	ClearLoginBruteState(ip2, "")
	ClearLoginBruteState(ip1, user)
	ClearLoginBruteState(ip2, user)
	for i := 0; i < LoginBrutePairFailMax; i++ {
		RecordLoginBruteFailure(ip1, user)
	}
	if !IsLoginBruteLocked(ip1, user) {
		t.Fatal("expected ip1+user locked")
	}
	if IsLoginBruteLocked(ip2, user) {
		t.Fatal("ip2+user should not share pair lock with ip1+user")
	}
}

func TestLoginBruteMemoryIPAggregate(t *testing.T) {
	RedisEnabled = false
	RDB = nil
	t.Cleanup(func() { RedisEnabled = true })

	ip := "10.0.0.9"
	ClearLoginBruteState(ip, "")
	for i := 0; i < LoginBruteIPFailMax; i++ {
		RecordLoginBruteFailure(ip, fmt.Sprintf("distinct%d@x", i))
	}
	if !IsLoginBruteLocked(ip, "distinct0@x") {
		t.Fatal("expected IP-wide lock after enough failures across users")
	}
}

func TestLoginBruteCompositeKeyStable(t *testing.T) {
	ip := "203.0.113.5"
	a := loginBruteCompositeShortKey(ip, "  User@Example.COM  ")
	b := loginBruteCompositeShortKey(ip, "user@example.com")
	if a != b {
		t.Fatalf("key mismatch: %q vs %q", a, b)
	}
	if a == loginBruteCompositeShortKey("203.0.113.6", "user@example.com") {
		t.Fatal("different ip must yield different composite key")
	}
}

func TestResolveClientIPForLoginBruteXFF(t *testing.T) {
	prev := LoginBruteTrustXForwardedFor
	t.Cleanup(func() { LoginBruteTrustXForwardedFor = prev })

	LoginBruteTrustXForwardedFor = false
	if got := ResolveClientIPForLoginBrute("203.0.113.1, 10.0.0.1", "192.168.0.2"); got != "192.168.0.2" {
		t.Fatalf("trust off: got %q want gin ip", got)
	}

	LoginBruteTrustXForwardedFor = true
	if got := ResolveClientIPForLoginBrute("203.0.113.1, 10.0.0.1", "192.168.0.2"); got != "203.0.113.1" {
		t.Fatalf("trust on: got %q want first xff hop", got)
	}
	if got := ResolveClientIPForLoginBrute("", "192.168.0.2"); got != "192.168.0.2" {
		t.Fatalf("empty xff: got %q", got)
	}
}

func TestLoginBruteLockDurationSane(t *testing.T) {
	if LoginBruteLockDuration < 30*time.Second || LoginBruteLockDuration > 24*time.Hour {
		t.Fatalf("unexpected lock duration: %v", LoginBruteLockDuration)
	}
}

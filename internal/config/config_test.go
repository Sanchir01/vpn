package config

import (
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/Sanchir01/vpn/internal/xray"
)

func unsetEnv(t *testing.T, key string) {
	t.Helper()
	old, ok := os.LookupEnv(key)
	if err := os.Unsetenv(key); err != nil {
		t.Fatalf("unset %s: %v", key, err)
	}
	t.Cleanup(func() {
		if ok {
			_ = os.Setenv(key, old)
		} else {
			_ = os.Unsetenv(key)
		}
	})
}

func setMinimalEnv(t *testing.T) {
	t.Helper()
	t.Setenv("CONFIG_PATH", "")
	t.Setenv("HTTP_TOKEN", "test-token")
	t.Setenv("AWG_ENDPOINT", "127.0.0.1:51820")
	t.Setenv("XRAY_ENABLED", "false")
}

func TestLoadDefaultsFingerprintPQAndLinks(t *testing.T) {
	setMinimalEnv(t)
	unsetEnv(t, "XRAY_FINGERPRINT")

	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Xray.Fingerprint != "pq" {
		t.Fatalf("default XRAY_FINGERPRINT = %q, want pq", cfg.Xray.Fingerprint)
	}

	p := xray.LinkParams{
		Host:        "203.0.113.7",
		Port:        443,
		PublicKey:   "PBK",
		ShortID:     "0123",
		SNIs:        []string{"www.microsoft.com"},
		Fingerprint: cfg.Xray.Fingerprint,
	}
	link := p.Links("11111111-2222-3333-4444-555555555555", "test")[0]
	u, err := url.Parse(link)
	if err != nil {
		t.Fatalf("parse link: %v", err)
	}
	if got := u.Query().Get("fp"); got != "pq" {
		t.Fatalf("link fp = %q, want pq; link=%s", got, link)
	}
	if !strings.Contains(link, "fp=pq") {
		t.Fatalf("link does not contain fp=pq: %s", link)
	}
}

func TestLoadRejectsNonPQFingerprint(t *testing.T) {
	setMinimalEnv(t)
	t.Setenv("XRAY_FINGERPRINT", "chrome")

	_, err := Load("")
	if err == nil {
		t.Fatal("Load accepted XRAY_FINGERPRINT=chrome, want error")
	}
	if !strings.Contains(err.Error(), "pq") {
		t.Fatalf("error does not explain pq requirement: %v", err)
	}
}

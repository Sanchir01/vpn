package xray

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestXHTTPPathForDeterministicAndUnique(t *testing.T) {
	a := XHTTPPathFor("public-key-one")
	b := XHTTPPathFor("public-key-one")
	c := XHTTPPathFor("public-key-two")
	if a != b {
		t.Fatalf("path not deterministic: %q != %q", a, b)
	}
	if a == c {
		t.Fatalf("different keys produced same path %q", a)
	}
	if !strings.HasPrefix(a, "/") || len(a) < 8 {
		t.Fatalf("path looks unsafe or templated: %q", a)
	}
	for _, bad := range []string{"/", "/ray"} {
		if a == bad {
			t.Fatalf("path equals recognizable default %q", bad)
		}
	}
}

func TestServerConfigXHTTPInbound(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	data, err := ServerConfig{
		Port:      443,
		XHTTPPort: 2083,
		APIAddr:   "127.0.0.1:10085",
		Target:    "www.example.com:443",
		Identity:  id,
	}.JSON()
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	var cfg struct {
		Inbounds []struct {
			Tag            string         `json:"tag"`
			Port           int            `json:"port"`
			StreamSettings map[string]any `json:"streamSettings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("unmarshal config: %v", err)
	}
	if len(cfg.Inbounds) != 2 {
		t.Fatalf("want 2 inbounds, got %d", len(cfg.Inbounds))
	}
	x := cfg.Inbounds[1]
	if x.Tag != XHTTPInboundTag || x.Port != 2083 {
		t.Fatalf("unexpected xhttp inbound: %+v", x)
	}
	if x.StreamSettings["network"] != "xhttp" {
		t.Fatalf("xhttp inbound network = %v", x.StreamSettings["network"])
	}
	xs, ok := x.StreamSettings["xhttpSettings"].(map[string]any)
	if !ok || xs["path"] != XHTTPPathFor(id.PublicKey()) {
		t.Fatalf("xhttp path mismatch: %v", x.StreamSettings["xhttpSettings"])
	}
}

func TestServerConfigRejectsBadXHTTPPort(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	for _, port := range []int{-1, 70000, 443} {
		_, err := ServerConfig{
			Port:      443,
			XHTTPPort: port,
			APIAddr:   "127.0.0.1:10085",
			Target:    "www.example.com:443",
			Identity:  id,
		}.JSON()
		if err == nil {
			t.Fatalf("JSON accepted bad XHTTPPort=%d", port)
		}
	}
}

func TestLinkParamsXHTTPMatchesServer(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	p := LinkParams{
		Host:        "203.0.113.7",
		Port:        443,
		XHTTPPort:   2083,
		PublicKey:   id.PublicKey(),
		ShortID:     id.ShortID,
		SNIs:        []string{"www.example.com"},
		Fingerprint: "chrome",
	}
	links := p.Links("11111111-2222-3333-4444-555555555555", "test")
	if len(links) != 2 {
		t.Fatalf("want 2 links, got %d: %v", len(links), links)
	}
	u, err := url.Parse(links[1])
	if err != nil {
		t.Fatalf("parse xhttp link: %v", err)
	}
	q := u.Query()
	if u.Port() != "2083" || q.Get("type") != "xhttp" || q.Get("path") != XHTTPPathFor(id.PublicKey()) {
		t.Fatalf("bad xhttp link: %s", links[1])
	}
	if q.Get("flow") != "" {
		t.Fatalf("xhttp link must not carry xtls-rprx-vision flow: %s", links[1])
	}
}

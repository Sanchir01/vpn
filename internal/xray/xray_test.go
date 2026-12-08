package xray

import (
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/core"
	// Регистрирует все протоколы и загрузчик JSON — как в бинарнике xray.
	_ "github.com/xtls/xray-core/main/distro/all"
)

func TestIdentity(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if err := id.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(id.ShortID) != 16 {
		t.Fatalf("short id %q: want 16 hex chars", id.ShortID)
	}

	// Ключ переживает сохранение в БД (строка) и обратно.
	parsed, err := ParsePrivateKey(id.PrivateKeyString())
	if err != nil || parsed != id.PrivateKey {
		t.Fatalf("round trip: %v", err)
	}

	// Публичный ключ — X25519 от приватного в base64 RawURL (как у `xray x25519`).
	k, _ := ecdh.X25519().NewPrivateKey(id.PrivateKey[:])
	want := base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes())
	if id.PublicKey() != want {
		t.Fatalf("public key = %s, want %s", id.PublicKey(), want)
	}

	// PQ-ключи: seed переживает БД, клиентский ключ детерминирован и совпадает с `xray mlkem768`.
	if seed, err := ParseMLKEMSeed(base64.RawURLEncoding.EncodeToString(id.MLKEMSeed[:])); err != nil || seed != id.MLKEMSeed {
		t.Fatalf("seed round trip: %v", err)
	}
	dk, _ := mlkem.NewDecapsulationKey768(id.MLKEMSeed[:])
	if want := "mlkem768x25519plus.native.0rtt." + base64.RawURLEncoding.EncodeToString(dk.EncapsulationKey().Bytes()); id.EncryptionString() != want {
		t.Fatalf("encryption = %s", id.EncryptionString())
	}
	if want := "mlkem768x25519plus.native.600s." + base64.RawURLEncoding.EncodeToString(id.MLKEMSeed[:]); id.DecryptionString() != want {
		t.Fatalf("decryption = %s", id.DecryptionString())
	}

	if err := (Identity{ShortID: "abc"}).Validate(); err == nil {
		t.Fatal("odd-length short id must be rejected")
	}
	if err := (Identity{ShortID: "zz"}).Validate(); err == nil {
		t.Fatal("non-hex short id must be rejected")
	}
}

func TestLink(t *testing.T) {
	p := LinkParams{Host: "203.0.113.7", Port: 443, PublicKey: "PBK", ShortID: "0123", SNIs: []string{"www.microsoft.com", "www.xbox.com"}, Fingerprint: "chrome"}
	links := p.Links("11111111-2222-3333-4444-555555555555", "Вася phone")
	if len(links) != 2 || !strings.Contains(links[1], "sni=www.xbox.com") || !strings.HasSuffix(links[1], "#"+url.PathEscape("Вася phone · www.xbox.com")) {
		t.Fatalf("links = %v", links)
	}
	p.Label = "🇩🇪 DE"
	if l := p.Links("11111111-2222-3333-4444-555555555555", "Вася")[0]; !strings.HasSuffix(l, "#"+url.PathEscape("🇩🇪 DE · Вася")) {
		t.Fatalf("label link = %s", l)
	}
	p.Label = ""
	link := links[0]

	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "vless" || u.User.Username() != "11111111-2222-3333-4444-555555555555" || u.Host != "203.0.113.7:443" {
		t.Fatalf("bad link: %s", link)
	}
	if u.Fragment != "Вася phone" {
		t.Fatalf("fragment = %q", u.Fragment)
	}
	q := u.Query()
	for k, v := range map[string]string{
		"encryption": "none", "flow": Flow, "security": "reality", "sni": "www.microsoft.com",
		"fp": "chrome", "pbk": "PBK", "sid": "0123", "type": "tcp",
	} {
		if q.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, q.Get(k), v)
		}
	}

	// PQ: после обычных ссылок те же SNI на PQ-порту с encryption.
	p.PQPort, p.Encryption = 2053, "mlkem768x25519plus.native.0rtt.KEY"
	pq := p.Links("x", "n")
	if len(pq) != 4 || pq[0] != p.Links("x", "n")[0] {
		t.Fatalf("pq links = %v", pq)
	}
	if u, _ := url.Parse(pq[2]); u.Port() != "2053" || u.Query().Get("encryption") != p.Encryption || u.Fragment != "n · PQ" {
		t.Fatalf("pq link = %s", pq[2])
	}
	if u, _ := url.Parse(pq[0]); u.Port() != "443" || u.Query().Get("encryption") != "none" {
		t.Fatalf("plain link changed: %s", pq[0])
	}
	p.PQPort = 0

	// XHTTP: без flow (Vision только поверх raw TCP), транспорт xhttp.
	p.XHTTPPort = 8444
	xh := p.Links("x", "n")
	if u, _ := url.Parse(xh[2]); len(xh) != 4 || u.Port() != "8444" || u.Query().Get("type") != "xhttp" ||
		u.Query().Get("flow") != "" || u.Query().Get("path") != XHTTPPath || u.Fragment != "n · XHTTP" {
		t.Fatalf("xhttp links = %v", xh)
	}
	p.XHTTPPort = 0

	// IPv6-адрес должен быть в скобках.
	p.Host = "2001:db8::1"
	if u, _ := url.Parse(p.Links("x", "n")[0]); u.Host != "[2001:db8::1]:443" {
		t.Fatalf("ipv6 host = %q", u.Host)
	}
}

func TestConfigValidate(t *testing.T) {
	id, _ := GenerateIdentity()
	bad := ServerConfig{Port: 0, APIAddr: "nope", Target: "no-port", Identity: id}
	if _, err := bad.JSON(); err == nil {
		t.Fatal("want validation error")
	}
	same := ServerConfig{Port: 443, PQPort: 443, APIAddr: "127.0.0.1:10085", Target: "a.example:443", Identity: id}
	if _, err := same.JSON(); err == nil {
		t.Fatal("pq port == port must be rejected")
	}
	same = ServerConfig{Port: 443, PQPort: 1443, XHTTPPort: 1443, APIAddr: "127.0.0.1:10085", Target: "a.example:443", Identity: id}
	if _, err := same.JSON(); err == nil {
		t.Fatal("xhttp port == pq port must be rejected")
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// TestRealXray запускает настоящее ядро Xray из нашего конфига и управляет им через Client.
func TestRealXray(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	apiAddr := "127.0.0.1:" + strconv.Itoa(freePort(t))
	data, err := ServerConfig{
		Listen:    "127.0.0.1",
		Port:      freePort(t),
		PQPort:    freePort(t),
		XHTTPPort: freePort(t),
		APIAddr:   apiAddr,
		Target:    "www.microsoft.com:443",
		Identity:  id,
		LogLevel:  "none",
	}.JSON()
	if err != nil {
		t.Fatal(err)
	}

	inst, err := core.StartInstance("json", data)
	if err != nil {
		t.Fatalf("xray отклонил конфиг: %v\n%s", err, data)
	}
	defer inst.Close()

	c, err := Dial(apiAddr, InboundTag, PQInboundTag, XHTTPInboundTag)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, err := c.Uptime(ctx); err != nil {
		t.Fatalf("uptime: %v", err)
	}

	u := User{Email: "user-1", UUID: "11111111-2222-3333-4444-555555555555"}
	if err := c.AddUser(ctx, u); err != nil {
		t.Fatalf("add: %v", err)
	}
	if err := c.AddUser(ctx, u); err != nil {
		t.Fatalf("повторное добавление должно быть идемпотентным: %v", err)
	}
	if _, err := c.Stats(ctx); err != nil {
		t.Fatalf("stats: %v", err)
	}
	if err := c.RemoveUser(ctx, u.Email); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := c.RemoveUser(ctx, u.Email); err != nil {
		t.Fatalf("повторное удаление должно быть идемпотентным: %v", err)
	}

	// После остановки Xray ошибки помечаются как ErrUnavailable.
	inst.Close()
	err = c.AddUser(ctx, u)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("после остановки: %v, want ErrUnavailable", err)
	}
}

func TestConfigBlocksPrivateNets(t *testing.T) {
	id, _ := GenerateIdentity()
	data, err := ServerConfig{Port: 443, APIAddr: "127.0.0.1:10085", Target: "a.example:443", Identity: id}.JSON()
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		API     struct{ Listen string }
		Routing struct {
			Rules []struct {
				IP          []string
				OutboundTag string
			}
		}
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.API.Listen != "127.0.0.1:10085" {
		t.Fatalf("api listen = %q", cfg.API.Listen)
	}
	found := false
	for _, r := range cfg.Routing.Rules {
		for _, ip := range r.IP {
			if ip == "127.0.0.0/8" && r.OutboundTag == "block" {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("клиенты не должны иметь доступ к localhost сервера (gRPC API Xray)")
	}
}

type fakeUptime struct {
	up  atomic.Int64
	err atomic.Bool
}

func (f *fakeUptime) Uptime(context.Context) (time.Duration, error) {
	if f.err.Load() {
		return 0, ErrUnavailable
	}
	return time.Duration(f.up.Load()), nil
}

func TestWatchResyncsAfterRestart(t *testing.T) {
	f := &fakeUptime{}
	f.up.Store(int64(100 * time.Second))
	var syncs atomic.Int32

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		Watch(ctx, f, func(context.Context) error { syncs.Add(1); return nil }, 5*time.Millisecond, slog.New(slog.DiscardHandler))
		close(done)
	}()

	waitFor := func(n int32) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for syncs.Load() < n {
			if time.Now().After(deadline) {
				t.Fatalf("syncs = %d, want %d", syncs.Load(), n)
			}
			time.Sleep(time.Millisecond)
		}
	}

	waitFor(1) // первый запуск
	f.up.Store(int64(200 * time.Second))
	time.Sleep(30 * time.Millisecond)
	if syncs.Load() != 1 {
		t.Fatalf("рост uptime не должен вызывать синхронизацию, syncs = %d", syncs.Load())
	}

	f.up.Store(int64(time.Second)) // uptime уменьшился — перезапуск
	waitFor(2)

	f.err.Store(true) // Xray упал
	time.Sleep(20 * time.Millisecond)
	f.err.Store(false) // и поднялся
	waitFor(3)

	cancel()
	<-done
}

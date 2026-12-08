package xray

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/xtls/xray-core/core"
)

// TestE2ELinks поднимает сервер со всеми inbound'ами и для каждой выданной ссылки — клиентский
// Xray, и проверяет, что трафик реально проходит. Нужен интернет (REALITY ходит на target), поэтому
// запускается только с XRAY_E2E=1.
func TestE2ELinks(t *testing.T) {
	if os.Getenv("XRAY_E2E") == "" {
		t.Skip("XRAY_E2E не задан: тесту нужен интернет")
	}
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	srv := ServerConfig{
		Listen: "127.0.0.1", Port: freePort(t), PQPort: freePort(t), XHTTPPort: freePort(t),
		APIAddr: "127.0.0.1:" + strconv.Itoa(freePort(t)), Target: "dl.google.com:443", Identity: id, LogLevel: "none",
	}
	data, err := srv.JSON()
	if err != nil {
		t.Fatal(err)
	}
	inst, err := core.StartInstance("json", data)
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()

	c, err := Dial(srv.APIAddr, InboundTag, PQInboundTag, XHTTPInboundTag)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	const uuid = "11111111-2222-3333-4444-555555555555"
	if err := c.AddUser(ctx, User{Email: "u", UUID: uuid}); err != nil {
		t.Fatal(err)
	}

	p := LinkParams{
		Host: "127.0.0.1", Port: srv.Port, PublicKey: id.PublicKey(), ShortID: id.ShortID, SNIs: []string{"dl.google.com"},
		Fingerprint: "chrome", PQPort: srv.PQPort, Encryption: id.EncryptionString(), XHTTPPort: srv.XHTTPPort,
	}
	for _, link := range p.Links(uuid, "e2e") {
		u, _ := url.Parse(link)
		t.Run(u.Fragment, func(t *testing.T) { fetchVia(t, u) })
	}
}

// fetchVia запускает клиентский Xray по ссылке с HTTP-прокси на входе и делает запрос через него.
func fetchVia(t *testing.T, u *url.URL) {
	q := u.Query()
	port, _ := strconv.Atoi(u.Port())
	stream := map[string]any{
		"network":  q.Get("type"),
		"security": "reality",
		"realitySettings": map[string]any{
			"serverName": q.Get("sni"), "fingerprint": q.Get("fp"), "password": q.Get("pbk"), "shortId": q.Get("sid"),
		},
	}
	if q.Get("type") == "xhttp" {
		stream["xhttpSettings"] = map[string]any{"path": q.Get("path"), "mode": q.Get("mode")}
	}
	proxyPort := freePort(t)
	cfg, _ := json.Marshal(map[string]any{
		"log":      map[string]any{"loglevel": "none"},
		"inbounds": []any{map[string]any{"listen": "127.0.0.1", "port": proxyPort, "protocol": "http"}},
		"outbounds": []any{map[string]any{
			"protocol": "vless",
			"settings": map[string]any{"vnext": []any{map[string]any{
				"address": u.Hostname(), "port": port,
				"users": []any{map[string]any{"id": u.User.Username(), "encryption": q.Get("encryption"), "flow": q.Get("flow")}},
			}}},
			"streamSettings": stream,
		}},
	})
	cl, err := core.StartInstance("json", cfg)
	if err != nil {
		t.Fatalf("клиентский конфиг: %v", err)
	}
	defer cl.Close()

	proxy, _ := url.Parse("http://127.0.0.1:" + strconv.Itoa(proxyPort))
	hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}, Timeout: 20 * time.Second}
	resp, err := hc.Get("https://www.gstatic.com/generate_204")
	if err != nil {
		t.Fatalf("запрос через %s: %v", u.Fragment, err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("код %d", resp.StatusCode)
	}
}

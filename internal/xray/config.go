package xray

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
)

const (
	// InboundTag — тег VLESS-inbound, к нему обращается API при добавлении пользователей.
	InboundTag = "vless-in"
	// Flow — XTLS-Vision: убирает признак «TLS внутри TLS».
	Flow = "xtls-rprx-vision"
)

// privateNets — куда клиентам VPN ходить нельзя: localhost сервера (там gRPC API Xray,
// Postgres), локальные сети датацентра, link-local (метаданные облака).
var privateNets = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10",
}

// ServerConfig — параметры серверного конфига Xray.
type ServerConfig struct {
	Listen  string // адрес VLESS-inbound, обычно 0.0.0.0
	Port    int    // обычно 443
	APIAddr string // адрес gRPC API, только localhost: 127.0.0.1:10085
	// Target — настоящий сайт с TLS 1.3 + HTTP/2, под который маскируется REALITY (host:port).
	Target string
	// ServerNames — допустимые SNI; клиент шлёт один из них. Пусто — хост из Target.
	ServerNames []string
	Identity    Identity
	LogLevel    string // debug, info, warning, error, none
}

func (c ServerConfig) serverNames() []string {
	if len(c.ServerNames) > 0 {
		return c.ServerNames
	}
	host, _, _ := net.SplitHostPort(c.Target)
	return []string{host}
}

// Validate проверяет то, на чём Xray упадёт при старте.
func (c ServerConfig) Validate() error {
	var errs []error
	if c.Port <= 0 || c.Port > 65535 {
		errs = append(errs, errors.New("xray: port must be 1..65535"))
	}
	if host, port, err := net.SplitHostPort(c.Target); err != nil || host == "" || port == "" {
		errs = append(errs, fmt.Errorf("xray: reality target %q must be host:port", c.Target))
	}
	if host, _, err := net.SplitHostPort(c.APIAddr); err != nil {
		errs = append(errs, fmt.Errorf("xray: api addr %q must be host:port", c.APIAddr))
	} else if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		// API без авторизации даёт полный контроль над Xray — наружу его открывать нельзя.
		errs = append(errs, fmt.Errorf("xray: api addr %q must be on localhost", c.APIAddr))
	}
	if err := c.Identity.Validate(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// JSON собирает конфиг Xray. Список клиентов пустой: пользователи добавляются
// через API после старта (см. Watch).
func (c ServerConfig) JSON() ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	logLevel := c.LogLevel
	if logLevel == "" {
		logLevel = "warning"
	}
	listen := c.Listen
	if listen == "" {
		listen = "0.0.0.0"
	}

	cfg := map[string]any{
		// access: none — не пишем, куда ходят пользователи.
		"log": map[string]any{"loglevel": logLevel, "access": "none", "dnsLog": false},
		"api": map[string]any{
			"tag":      "api",
			"listen":   c.APIAddr,
			"services": []string{"HandlerService", "StatsService"},
		},
		"stats": map[string]any{},
		"policy": map[string]any{
			"levels": map[string]any{
				"0": map[string]any{"statsUserUplink": true, "statsUserDownlink": true},
			},
		},
		"inbounds": []any{map[string]any{
			"tag":      InboundTag,
			"listen":   listen,
			"port":     c.Port,
			"protocol": "vless",
			"settings": map[string]any{"clients": []any{}, "decryption": "none"},
			"streamSettings": map[string]any{
				"network":  "tcp",
				"security": "reality",
				"realitySettings": map[string]any{
					"show":        false,
					"target":      c.Target,
					"xver":        0,
					"serverNames": c.serverNames(),
					"privateKey":  c.Identity.PrivateKeyString(),
					"shortIds":    []string{c.Identity.ShortID},
				},
			},
			"sniffing": map[string]any{"enabled": true, "destOverride": []string{"http", "tls", "quic"}},
		}},
		"outbounds": []any{
			map[string]any{"tag": "direct", "protocol": "freedom"},
			map[string]any{"tag": "block", "protocol": "blackhole"},
		},
		"routing": map[string]any{
			// IPIfNonMatch: домены (например localhost) резолвятся и тоже попадают под IP-правило.
			"domainStrategy": "IPIfNonMatch",
			"rules": []any{
				map[string]any{"type": "field", "ip": privateNets, "outboundTag": "block"},
			},
		},
	}
	return json.MarshalIndent(cfg, "", "  ")
}

// WriteConfig записывает конфиг атомарно с правами 0600 (в нём приватный ключ).
func WriteConfig(path string, c ServerConfig) error {
	data, err := c.JSON()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("xray: config dir: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("xray: write config: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("xray: write config: %w", err)
	}
	return nil
}

// LinkParams — общая для всех пользователей часть vless://-ссылки.
type LinkParams struct {
	Host        string // публичный адрес сервера
	Port        int
	PublicKey   string // Identity.PublicKey()
	ShortID     string
	SNIs        []string // ServerNames: по ссылке на каждый, клиент пробует их по очереди
	Fingerprint string   // uTLS-отпечаток: только pq (строгая REALITY-сборка; другие значения отклоняются конфигом)
	Label       string   // подпись сервера перед именем пользователя, например «🇩🇪 Германия»
}

// Links возвращает ссылки для импорта в клиент (v2rayN, Hiddify, AmneziaVPN, v2rayNG, Streisand),
// по одной на каждый SNI: если провайдер режет один, клиент возьмёт следующий.
func (p LinkParams) Links(uuid, name string) []string {
	if p.Label != "" {
		name = p.Label + " · " + name
	}
	links := make([]string, len(p.SNIs))
	for i, sni := range p.SNIs {
		tag := name
		if i > 0 {
			tag += " · " + sni
		}
		links[i] = p.link(uuid, tag, sni)
	}
	return links
}

func (p LinkParams) link(uuid, name, sni string) string {
	q := "encryption=none" +
		"&flow=" + Flow +
		"&security=reality" +
		"&sni=" + url.QueryEscape(sni) +
		"&fp=" + url.QueryEscape(p.Fingerprint) +
		"&pbk=" + url.QueryEscape(p.PublicKey) +
		"&sid=" + url.QueryEscape(p.ShortID) +
		"&type=tcp"
	return "vless://" + uuid + "@" + net.JoinHostPort(p.Host, strconv.Itoa(p.Port)) + "?" + q + "#" + url.PathEscape(name)
}

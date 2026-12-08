// Package pqtest contains the local, loopback-only harness for the strict
// VLESS + REALITY post-quantum profile.
//
// The harness starts the custom Xray binary (bin/xray-pq-strict.exe) as server
// and client, a local TLS target, a raw TCP relay that records both ClientHello
// and ServerHello, and a local HTTP origin. Every socket is bound or dialed on
// 127.0.0.1. No system proxy, route, DNS, external target, or real credential is
// used. Test-generated REALITY keys are ephemeral.
package pqtest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sanchir01/vpn/internal/xray"
)

const (
	originBody = "pq-loopback-origin-ok"

	// TLS 1.3 wire identifiers.
	tls13Version        = 0x0304
	suiteAES256GCM384   = 0x1302
	groupX25519MLKEM768 = 0x11ec
	groupX25519         = 0x001d
	pqHybridKeyShareLen = 1216
	pqHybridShareLen    = 1120
)

type targetKind int

const (
	targetStrict targetKind = iota
	targetNoHybrid
	targetMalformed
	targetWeakerSuite
	targetClassicalGroup
)

type scenario struct {
	name              string
	clientFingerprint string
	target            targetKind
	wantSuccess       bool
}

func TestPQRealityLoopback(t *testing.T) {
	bin := xrayBinary(t)
	if _, err := os.Stat(bin); err != nil {
		if os.Getenv("PQ_REQUIRE_BINARY") == "1" {
			t.Fatalf("strict Xray binary not found at %s; build it first (task install-xray-pq-strict / task test-pq)", bin)
		}
		t.Skipf("custom Xray binary not found at %s; build it first (task install-xray-pq-strict / task test-pq)", bin)
	}

	scenarios := []scenario{
		{
			name:              "strict-pq-hybrid-aes256",
			clientFingerprint: "pq",
			target:            targetStrict,
			wantSuccess:       true,
		},
		{
			// Stock Chrome offers AES-128/AES-256/ChaCha20 and classical groups.
			// The server must reject the authenticated ClientHello before
			// completing a handshake.
			name:              "reject-stock-chrome",
			clientFingerprint: "chrome",
			target:            targetStrict,
		},
		{
			// A real TLS 1.3 target that does not support the hybrid group.
			name:              "fail-closed-target-no-hybrid",
			clientFingerprint: "pq",
			target:            targetNoHybrid,
		},
		{
			// Structurally invalid target response: the authenticated client
			// must not be relayed to Dest (regression for the old fail-open path).
			name:              "fail-closed-malformed-target",
			clientFingerprint: "pq",
			target:            targetMalformed,
		},
		{
			// Synthetic target ServerHello selects hybrid but AES-128-GCM.
			name:              "fail-closed-target-aes128",
			clientFingerprint: "pq",
			target:            targetWeakerSuite,
		},
		{
			// Synthetic target ServerHello selects AES-256-GCM but classical
			// X25519 instead of the hybrid group.
			name:              "fail-closed-target-classical-group",
			clientFingerprint: "pq",
			target:            targetClassicalGroup,
		},
	}

	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			runScenario(t, bin, sc)
		})
	}

	t.Run("unauthenticated-probe-fallback", func(t *testing.T) {
		runProbeFallback(t, bin)
	})
}

// runProbeFallback verifies the anti-probe path is unchanged: a plain TLS
// client without REALITY authentication is relayed to the configured Dest.
func runProbeFallback(t *testing.T, bin string) {
	t.Helper()

	artifacts := artifactDir(t)
	targetAddr := startTLSTarget(t, nil)
	realityPort := freePort(t)
	id, err := xray.GenerateIdentity()
	if err != nil {
		t.Fatalf("generate reality identity: %v", err)
	}

	serverConfig := map[string]any{
		"log": map[string]any{"loglevel": "debug", "access": "none"},
		"inbounds": []any{map[string]any{
			"tag":      "vless-pq",
			"listen":   "127.0.0.1",
			"port":     realityPort,
			"protocol": "vless",
			"settings": map[string]any{
				"clients":    []any{},
				"decryption": "none",
			},
			"streamSettings": map[string]any{
				"network":  "tcp",
				"security": "reality",
				"realitySettings": map[string]any{
					"show":        false,
					"target":      targetAddr,
					"xver":        0,
					"serverNames": []string{"localhost"},
					"privateKey":  id.PrivateKeyString(),
					"shortIds":    []string{id.ShortID},
				},
			},
		}},
		"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom"}},
	}

	serverPath := filepath.Join(artifacts, "probe-server.json")
	writeJSON(t, serverPath, serverConfig)
	validateXrayConfig(t, bin, serverPath)
	serverLog := startXray(t, bin, serverPath, filepath.Join(artifacts, "probe-server.log"))
	defer stopXray(t, serverLog)

	addr := fmt.Sprintf("127.0.0.1:%d", realityPort)
	waitTCP(t, addr, 15*time.Second)

	probe, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{
		ServerName:         "localhost",
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("unauthenticated TLS probe was not relayed to Dest: %v\nserver log:\n%s", err, readLog(t, serverLog))
	}
	defer probe.Close()
	if got := probe.ConnectionState().Version; got != tls.VersionTLS13 {
		t.Fatalf("probe negotiated TLS version 0x%04x, want 0x%04x", got, tls.VersionTLS13)
	}
	t.Log("unauthenticated probe completed TLS with Dest (anti-probe fallback unchanged)")
}

func runScenario(t *testing.T, bin string, sc scenario) {
	t.Helper()

	artifacts := artifactDir(t)
	origin := startOrigin(t)

	var dest string
	var raw *rawTarget
	switch sc.target {
	case targetStrict:
		dest = startTLSTarget(t, []tls.CurveID{tls.X25519MLKEM768})
	case targetNoHybrid:
		dest = startTLSTarget(t, []tls.CurveID{tls.X25519})
	case targetMalformed:
		raw = startRawTarget(t, []byte{0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00})
		dest = raw.addr
	case targetWeakerSuite:
		raw = startRawTarget(t, syntheticServerHello(0x1301, groupX25519MLKEM768, pqHybridShareLen))
		dest = raw.addr
	case targetClassicalGroup:
		raw = startRawTarget(t, syntheticServerHello(suiteAES256GCM384, groupX25519, 32))
		dest = raw.addr
	default:
		t.Fatalf("unknown target kind %d", sc.target)
	}

	realityPort := freePort(t)
	proxyPort := freePort(t)
	relay := startCaptureRelay(t, realityPort)
	t.Cleanup(func() {
		_ = os.WriteFile(filepath.Join(artifacts, "capture_c2s.bin"), relay.c2s(), 0o600)
		_ = os.WriteFile(filepath.Join(artifacts, "capture_s2c.bin"), relay.s2c(), 0o600)
	})

	id, err := xray.GenerateIdentity()
	if err != nil {
		t.Fatalf("generate reality identity: %v", err)
	}
	userID := newUUID(t)

	serverConfig := map[string]any{
		"log": map[string]any{"loglevel": "debug", "access": "none"},
		"inbounds": []any{map[string]any{
			"tag":      "vless-pq",
			"listen":   "127.0.0.1",
			"port":     realityPort,
			"protocol": "vless",
			"settings": map[string]any{
				"clients": []any{map[string]any{
					"id":   userID,
					"flow": "xtls-rprx-vision",
				}},
				"decryption": "none",
			},
			"streamSettings": map[string]any{
				"network":  "tcp",
				"security": "reality",
				"realitySettings": map[string]any{
					"show":        false,
					"target":      dest,
					"xver":        0,
					"serverNames": []string{"localhost"},
					"privateKey":  id.PrivateKeyString(),
					"shortIds":    []string{id.ShortID},
				},
			},
		}},
		"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom"}},
	}

	clientConfig := map[string]any{
		"log": map[string]any{"loglevel": "debug", "access": "none"},
		"inbounds": []any{map[string]any{
			"tag":      "http-in",
			"listen":   "127.0.0.1",
			"port":     proxyPort,
			"protocol": "http",
		}},
		"outbounds": []any{map[string]any{
			"tag":      "vless-pq",
			"protocol": "vless",
			"settings": map[string]any{
				"vnext": []any{map[string]any{
					"address": "127.0.0.1",
					"port":    relay.port,
					"users": []any{map[string]any{
						"id":         userID,
						"encryption": "none",
						"flow":       "xtls-rprx-vision",
					}},
				}},
			},
			"streamSettings": map[string]any{
				"network":  "tcp",
				"security": "reality",
				"realitySettings": map[string]any{
					"serverName":  "localhost",
					"fingerprint": sc.clientFingerprint,
					"publicKey":   id.PublicKey(),
					"shortId":     id.ShortID,
					"spiderX":     "/",
				},
			},
		}},
	}

	serverPath := filepath.Join(artifacts, "server.json")
	clientPath := filepath.Join(artifacts, "client.json")
	writeJSON(t, serverPath, serverConfig)
	writeJSON(t, clientPath, clientConfig)
	validateXrayConfig(t, bin, serverPath)
	validateXrayConfig(t, bin, clientPath)

	serverLog := startXray(t, bin, serverPath, filepath.Join(artifacts, "server.log"))
	defer stopXray(t, serverLog)
	clientLog := startXray(t, bin, clientPath, filepath.Join(artifacts, "client.log"))
	defer stopXray(t, clientLog)

	waitTCP(t, fmt.Sprintf("127.0.0.1:%d", proxyPort), 15*time.Second)

	httpClient := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", proxyPort)}),
		},
		Timeout: 10 * time.Second,
	}
	resp, reqErr := httpClient.Get(fmt.Sprintf("http://127.0.0.1:%d/", origin.port))
	if resp != nil {
		defer resp.Body.Close()
	}

	if sc.wantSuccess {
		if reqErr != nil {
			t.Fatalf("HTTP request through VLESS+REALITY failed: %v\nserver log:\n%s", reqErr, readLog(t, serverLog))
		}
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || string(body) != originBody {
			t.Fatalf("unexpected HTTP response: status=%d body=%q", resp.StatusCode, body)
		}
		if got := origin.count.Load(); got == 0 {
			t.Fatalf("origin was not reached")
		}

		clientHello, err := parseClientHello(relay.c2s())
		if err != nil {
			t.Fatalf("parse captured ClientHello: %v", err)
		}
		assertClientHelloPolicy(t, clientHello)

		serverHello, err := parseServerHello(relay.s2c())
		if err != nil {
			t.Fatalf("parse captured ServerHello: %v\nraw head: % x", err, head(relay.s2c(), 64))
		}
		if serverHello.version != tls13Version {
			t.Fatalf("ServerHello TLS version = 0x%04x, want TLS 1.3 (0x0304)", serverHello.version)
		}
		if serverHello.suite != suiteAES256GCM384 {
			t.Fatalf("ServerHello cipher suite = 0x%04x, want 0x%04x", serverHello.suite, suiteAES256GCM384)
		}
		if serverHello.group != groupX25519MLKEM768 {
			t.Fatalf("ServerHello key_share group = 0x%04x, want 0x%04x", serverHello.group, groupX25519MLKEM768)
		}
		if len(serverHello.share) != pqHybridShareLen {
			t.Fatalf("ServerHello hybrid share length = %d, want %d", len(serverHello.share), pqHybridShareLen)
		}
		t.Logf("verified ClientHello offer and ServerHello: TLS 1.3, suite 0x%04x, group 0x%04x, c2s=%d s2c=%d",
			serverHello.suite, serverHello.group, len(relay.c2s()), len(relay.s2c()))
		return
	}

	// Negative cases: no payload may reach the origin and the server must log a
	// strict-policy rejection. Stop the processes before reading the log.
	if resp != nil && resp.StatusCode == http.StatusOK {
		t.Fatalf("weaker handshake unexpectedly returned HTTP 200\nserver log:\n%s", readLog(t, serverLog))
	}
	if got := origin.count.Load(); got != 0 {
		t.Fatalf("origin was reached %d time(s) during a negative case", got)
	}
	stopXray(t, clientLog)
	stopXray(t, serverLog)
	logText := readLog(t, serverLog)
	if !strings.Contains(logText, "reality-pq:") {
		t.Fatalf("strict policy rejection not found in server log:\n%s", logText)
	}
	if raw != nil {
		extra := raw.extraBytes()
		if hasApplicationData(extra) {
			t.Fatalf("authenticated client application data was relayed to dest: % x", extra)
		}
		t.Logf("dest received %d post-ClientHello byte(s), no application data", len(extra))
	}
	_ = reqErr
}

type originServer struct {
	port  int
	count atomic.Int64
}

func startOrigin(t *testing.T) *originServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen origin: %v", err)
	}
	o := &originServer{port: ln.Addr().(*net.TCPAddr).Port}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o.count.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, originBody)
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return o
}

func startTLSTarget(t *testing.T, curves []tls.CurveID) string {
	t.Helper()
	cert := selfSignedCert(t)
	cfg := &tls.Config{
		Certificates:           []tls.Certificate{cert},
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       curves,
		NextProtos:             []string{"h2", "http/1.1"},
		SessionTicketsDisabled: true,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("listen TLS target: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
				_, _ = io.Copy(io.Discard, c)
			}(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().String()
}

type rawTarget struct {
	addr  string
	mu    sync.Mutex
	extra []byte
}

// startRawTarget reads one TLS record (the ClientHello) and then sends response.
// It records every byte received after the ClientHello so a regression test can
// detect authenticated client traffic being relayed to dest.
func startRawTarget(t *testing.T, response []byte) *rawTarget {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen raw target: %v", err)
	}
	rt := &rawTarget{addr: ln.Addr().String()}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				header := make([]byte, 5)
				if _, err := io.ReadFull(c, header); err != nil {
					return
				}
				body := make([]byte, int(binary.BigEndian.Uint16(header[3:5])))
				if _, err := io.ReadFull(c, body); err != nil {
					return
				}
				if len(response) > 0 {
					_, _ = c.Write(response)
				}
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				extra, _ := io.ReadAll(c)
				rt.mu.Lock()
				rt.extra = append(rt.extra, extra...)
				rt.mu.Unlock()
			}(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return rt
}

func (r *rawTarget) extraBytes() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]byte, len(r.extra))
	copy(out, r.extra)
	return out
}

// syntheticServerHello builds the minimum TLS 1.3 ServerHello that REALITY's
// parser accepts, so a test can force an otherwise impossible target choice.
func syntheticServerHello(suite, group uint16, shareLen int) []byte {
	body := []byte{0x03, 0x03}               // legacy_version TLS 1.2
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0x00)                // empty session ID
	body = append(body, byte(suite>>8), byte(suite))
	body = append(body, 0x00) // compression none

	var exts []byte
	exts = append(exts, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04) // supported_versions = TLS 1.3
	ks := []byte{byte(group >> 8), byte(group), byte(shareLen >> 8), byte(shareLen)}
	ks = append(ks, make([]byte, shareLen)...)
	exts = append(exts, 0x00, 0x33, byte(len(ks)>>8), byte(len(ks)))
	exts = append(exts, ks...)
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)

	hs := []byte{0x02, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)
	rec := []byte{0x16, 0x03, 0x03, byte(len(hs) >> 8), byte(len(hs))}
	rec = append(rec, hs...)

	// REALITY only calls handshake() after it has the target's ServerHello,
	// a ChangeCipherSpec, and more than 512 bytes of "encrypted" flight. Send
	// opaque filler so the policy check is reached; it rejects before using it.
	rec = append(rec, 0x14, 0x03, 0x03, 0x00, 0x01, 0x01)
	filler := make([]byte, 600)
	rec = append(rec, 0x17, 0x03, 0x03, byte(len(filler)>>8), byte(len(filler)))
	return append(rec, filler...)
}

type captureRelay struct {
	port   int
	mu     sync.Mutex
	c2sBuf bytes.Buffer
	s2cBuf bytes.Buffer
}

func startCaptureRelay(t *testing.T, targetPort int) *captureRelay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen capture relay: %v", err)
	}
	r := &captureRelay{port: ln.Addr().(*net.TCPAddr).Port}
	go func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				upstream, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", targetPort))
				if err != nil {
					return
				}
				defer upstream.Close()
				go func() {
					_, _ = io.Copy(&relayWriter{w: upstream, buf: &r.c2sBuf, mu: &r.mu}, c)
				}()
				_, _ = io.Copy(&relayWriter{w: c, buf: &r.s2cBuf, mu: &r.mu}, upstream)
			}(client)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return r
}

type relayWriter struct {
	w   io.Writer
	buf *bytes.Buffer
	mu  *sync.Mutex
}

func (w *relayWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	_, _ = w.buf.Write(p)
	w.mu.Unlock()
	return w.w.Write(p)
}

func (r *captureRelay) c2s() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]byte, r.c2sBuf.Len())
	copy(out, r.c2sBuf.Bytes())
	return out
}

func (r *captureRelay) s2c() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]byte, r.s2cBuf.Len())
	copy(out, r.s2cBuf.Bytes())
	return out
}

type keyShareOffer struct {
	group uint16
	data  []byte
}

type clientHelloOffer struct {
	version           uint16
	sessionIDLen      int
	cipherSuites      []uint16
	groups            []uint16
	keyShares         []keyShareOffer
	supportedVersions []uint16
}

func parseClientHello(data []byte) (*clientHelloOffer, error) {
	for len(data) >= 5 {
		typ := data[0]
		n := int(binary.BigEndian.Uint16(data[3:5]))
		if 5+n > len(data) {
			return nil, fmt.Errorf("truncated TLS record")
		}
		body := data[5 : 5+n]
		data = data[5+n:]
		if typ != 0x16 || len(body) < 4 {
			continue
		}
		hsLen := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
		if hsLen+4 > len(body) || body[0] != 0x01 {
			continue
		}
		msg := body[4 : 4+hsLen]
		if len(msg) < 2+32+1 {
			return nil, fmt.Errorf("short ClientHello")
		}
		offer := &clientHelloOffer{version: binary.BigEndian.Uint16(msg[:2])}
		p := 2 + 32
		offer.sessionIDLen = int(msg[p])
		p++
		if p+offer.sessionIDLen+2 > len(msg) {
			return nil, fmt.Errorf("short session ID")
		}
		p += offer.sessionIDLen
		csLen := int(binary.BigEndian.Uint16(msg[p : p+2]))
		p += 2
		if p+csLen+1+2 > len(msg) {
			return nil, fmt.Errorf("short cipher suites")
		}
		for i := 0; i < csLen; i += 2 {
			offer.cipherSuites = append(offer.cipherSuites, binary.BigEndian.Uint16(msg[p+i:p+i+2]))
		}
		p += csLen
		compLen := int(msg[p])
		p++
		p += compLen
		if p+2 > len(msg) {
			return nil, fmt.Errorf("short extensions length")
		}
		extLen := int(binary.BigEndian.Uint16(msg[p : p+2]))
		p += 2
		if p+extLen > len(msg) {
			return nil, fmt.Errorf("short extensions")
		}
		ext := msg[p : p+extLen]
		for len(ext) >= 4 {
			typ := binary.BigEndian.Uint16(ext[0:2])
			n := int(binary.BigEndian.Uint16(ext[2:4]))
			if 4+n > len(ext) {
				return nil, fmt.Errorf("truncated extension")
			}
			val := ext[4 : 4+n]
			switch typ {
			case 0x000a: // supported_groups
				if len(val) >= 2 {
					l := int(binary.BigEndian.Uint16(val[:2]))
					for i := 2; i+1 < 2+l && i+1 < len(val); i += 2 {
						offer.groups = append(offer.groups, binary.BigEndian.Uint16(val[i:i+2]))
					}
				}
			case 0x0033: // key_share
				if len(val) >= 2 {
					l := int(binary.BigEndian.Uint16(val[:2]))
					ks := val[2:]
					if l < len(ks) {
						ks = ks[:l]
					}
					for len(ks) >= 4 {
						group := binary.BigEndian.Uint16(ks[:2])
						kl := int(binary.BigEndian.Uint16(ks[2:4]))
						ks = ks[4:]
						if kl > len(ks) {
							return nil, fmt.Errorf("truncated key share")
						}
						offer.keyShares = append(offer.keyShares, keyShareOffer{group: group, data: ks[:kl]})
						ks = ks[kl:]
					}
				}
			case 0x002b: // supported_versions
				if len(val) >= 1 {
					l := int(val[0])
					for i := 1; i+1 < 1+l && i+1 < len(val); i += 2 {
						offer.supportedVersions = append(offer.supportedVersions, binary.BigEndian.Uint16(val[i:i+2]))
					}
				}
			}
			ext = ext[4+n:]
		}
		return offer, nil
	}
	return nil, fmt.Errorf("ClientHello not found in %d bytes", len(data))
}

type serverHelloInfo struct {
	version uint16
	suite   uint16
	group   uint16
	share   []byte
}

func parseServerHello(data []byte) (*serverHelloInfo, error) {
	for len(data) >= 5 {
		typ := data[0]
		n := int(binary.BigEndian.Uint16(data[3:5]))
		if 5+n > len(data) {
			return nil, fmt.Errorf("truncated TLS record")
		}
		body := data[5 : 5+n]
		data = data[5+n:]
		if typ != 0x16 || len(body) < 4 || body[0] != 0x02 {
			continue
		}
		hsLen := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
		if hsLen+4 > len(body) {
			return nil, fmt.Errorf("truncated ServerHello")
		}
		msg := body[4 : 4+hsLen]
		if len(msg) < 2+32+1 {
			return nil, fmt.Errorf("short ServerHello")
		}
		p := 2 + 32
		sidLen := int(msg[p])
		p++
		if p+sidLen+2+1+2 > len(msg) {
			return nil, fmt.Errorf("short ServerHello fields")
		}
		p += sidLen
		info := &serverHelloInfo{suite: binary.BigEndian.Uint16(msg[p : p+2])}
		p += 2 + 1
		extLen := int(binary.BigEndian.Uint16(msg[p : p+2]))
		p += 2
		if p+extLen > len(msg) {
			return nil, fmt.Errorf("short ServerHello extensions")
		}
		ext := msg[p : p+extLen]
		for len(ext) >= 4 {
			typ := binary.BigEndian.Uint16(ext[0:2])
			n := int(binary.BigEndian.Uint16(ext[2:4]))
			if 4+n > len(ext) {
				return nil, fmt.Errorf("truncated extension")
			}
			val := ext[4 : 4+n]
			switch typ {
			case 0x002b:
				if len(val) >= 2 {
					info.version = binary.BigEndian.Uint16(val[:2])
				}
			case 0x0033:
				if len(val) >= 4 {
					info.group = binary.BigEndian.Uint16(val[:2])
					kl := int(binary.BigEndian.Uint16(val[2:4]))
					if 4+kl <= len(val) {
						info.share = val[4 : 4+kl]
					}
				}
			}
			ext = ext[4+n:]
		}
		return info, nil
	}
	return nil, fmt.Errorf("ServerHello not found in %d bytes", len(data))
}

func assertClientHelloPolicy(t *testing.T, offer *clientHelloOffer) {
	t.Helper()
	if offer.sessionIDLen != 32 {
		t.Fatalf("ClientHello session ID length = %d, want 32", offer.sessionIDLen)
	}
	suites := nonGREASE(offer.cipherSuites)
	if len(suites) != 1 || suites[0] != suiteAES256GCM384 {
		t.Fatalf("ClientHello non-GREASE cipher suites = %04x, want exactly [1302]", suites)
	}
	groups := nonGREASE(offer.groups)
	if len(groups) != 1 || groups[0] != groupX25519MLKEM768 {
		t.Fatalf("ClientHello non-GREASE supported groups = %04x, want exactly [11ec]", groups)
	}
	var shares []keyShareOffer
	for _, ks := range offer.keyShares {
		if !isGREASE(ks.group) {
			shares = append(shares, ks)
		}
	}
	if len(shares) != 1 || shares[0].group != groupX25519MLKEM768 {
		t.Fatalf("ClientHello non-GREASE key shares = %+v, want exactly one 11ec", shares)
	}
	if len(shares[0].data) != pqHybridKeyShareLen {
		t.Fatalf("ClientHello hybrid key share length = %d, want %d", len(shares[0].data), pqHybridKeyShareLen)
	}
	versions := nonGREASE(offer.supportedVersions)
	if len(versions) != 1 || versions[0] != tls13Version {
		t.Fatalf("ClientHello non-GREASE supported versions = %04x, want exactly [0304]", versions)
	}
}

func nonGREASE(vals []uint16) []uint16 {
	out := make([]uint16, 0, len(vals))
	for _, v := range vals {
		if !isGREASE(v) {
			out = append(out, v)
		}
	}
	return out
}

func isGREASE(v uint16) bool {
	return v&0x0f0f == 0x0a0a
}

func hasApplicationData(b []byte) bool {
	for len(b) >= 5 {
		n := int(binary.BigEndian.Uint16(b[3:5]))
		if b[0] == 0x17 {
			return true
		}
		if 5+n > len(b) {
			return false
		}
		b = b[5+n:]
	}
	return false
}

func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func newUUID(t *testing.T) string {
	t.Helper()
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("uuid: %v", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free port: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func waitTCP(t *testing.T, addr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", addr)
}

type xrayProcess struct {
	cmd *exec.Cmd
	log *os.File
}

func validateXrayConfig(t *testing.T, bin, path string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "run", "-test", "-c", path).CombinedOutput()
	if err != nil {
		t.Fatalf("xray config %s is invalid: %v\n%s", path, err, out)
	}
	if !bytes.Contains(out, []byte("Configuration OK.")) {
		t.Fatalf("xray config %s: unexpected output:\n%s", path, out)
	}
}

func startXray(t *testing.T, bin, configPath, logPath string) *xrayProcess {
	t.Helper()
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("create log: %v", err)
	}
	cmd := exec.Command(bin, "run", "-c", configPath)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		t.Fatalf("start xray: %v", err)
	}
	return &xrayProcess{cmd: cmd, log: logFile}
}

func stopXray(t *testing.T, p *xrayProcess) {
	t.Helper()
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return
	}
	_ = p.cmd.Process.Kill()
	_ = p.cmd.Wait()
	if p.log != nil {
		_ = p.log.Close()
	}
	p.cmd = nil
}

func readLog(t *testing.T, p *xrayProcess) string {
	t.Helper()
	if p == nil || p.log == nil {
		return ""
	}
	path := p.log.Name()
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(data)
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
}

func xrayBinary(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	name := "xray-pq-strict"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(root, "bin", name)
}

func artifactDir(t *testing.T) string {
	t.Helper()
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		base = os.TempDir()
	}
	name := strings.NewReplacer("/", "_", "\\", "_", ":", "_").Replace(t.Name())
	dir := filepath.Join(base, "Temp", "opencode", "pq-loopback-test", fmt.Sprintf("%s-%d", name, time.Now().UnixNano()))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("create artifact dir: %v", err)
	}
	t.Logf("artifacts: %s", dir)
	return dir
}

func head(b []byte, n int) []byte {
	if len(b) > n {
		return b[:n]
	}
	return b
}

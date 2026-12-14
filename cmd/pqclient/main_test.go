package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Sanchir01/vpn/internal/pq"
)

const (
	testToken = "secret"
	testUser  = "11111111-1111-1111-1111-111111111111"
)

// fakeServer повторяет контракт API: те же пути и формат JSON, что у internal/httpserver.
func fakeServer(t *testing.T, key *pq.ServerKey, serverPSK *[32]byte) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/pq/server-key", func(w http.ResponseWriter, _ *http.Request) {
		pub := key.Public()
		_ = json.NewEncoder(w).Encode(map[string]string{
			"x25519":   base64.StdEncoding.EncodeToString(pub.X25519),
			"mlkem768": base64.StdEncoding.EncodeToString(pub.MLKEM),
		})
	})
	mux.HandleFunc("POST /api/v1/users/{id}/pq", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Cipher, Client_x25519, Mlkem_ciphertext string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		x, _ := base64.StdEncoding.DecodeString(in.Client_x25519)
		ct, _ := base64.StdEncoding.DecodeString(in.Mlkem_ciphertext)
		c, _ := pq.ParseCipher(in.Cipher)
		keys, conf, err := key.Respond(pq.Request{Cipher: c, ClientX25519: x, MLKEMCiphertext: ct}, []byte("user:"+r.PathValue("id")))
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		*serverPSK = keys.PSK
		_ = json.NewEncoder(w).Encode(map[string]string{"cipher": string(c), "confirmation": base64.StdEncoding.EncodeToString(conf)})
	})
	mux.HandleFunc("GET /api/v1/users/{id}/awg", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("[Peer]\nPublicKey = abc\n# PresharedKey = <из обмена>\nEndpoint = 1.2.3.4:51820\n"))
	})
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			http.Error(w, "unauthorized", 401)
			return
		}
		mux.ServeHTTP(w, r)
	}))
}

func TestClientEndToEnd(t *testing.T) {
	key, _ := pq.GenerateServerKey()
	var serverPSK [32]byte
	srv := fakeServer(t, key, &serverPSK)
	defer srv.Close()
	fp := key.Public().Fingerprint()

	for _, cipher := range []string{"chacha20-poly1305", "aes-256-gcm"} {
		out := filepath.Join(t.TempDir(), "vpn.conf")
		var stderr bytes.Buffer
		err := run([]string{"-api", srv.URL, "-token", testToken, "-user", testUser, "-cipher", cipher, "-fingerprint", fp, "-out", out}, nil, &stderr)
		if err != nil {
			t.Fatalf("%s: %v\n%s", cipher, err, stderr.String())
		}
		b, _ := os.ReadFile(out)
		want := "PresharedKey = " + base64.StdEncoding.EncodeToString(serverPSK[:])
		if !strings.Contains(string(b), "\n"+want+"\n") || strings.Contains(string(b), "<из обмена>") {
			t.Fatalf("%s: в .conf нет PSK сервера:\n%s", cipher, b)
		}
		if st, _ := os.Stat(out); st.Mode().Perm() != 0o600 {
			t.Fatalf("права файла %v, want 0600", st.Mode().Perm())
		}
	}
}

func TestClientRefusesWrongFingerprintAndMissingArgs(t *testing.T) {
	key, _ := pq.GenerateServerKey()
	var psk [32]byte
	srv := fakeServer(t, key, &psk)
	defer srv.Close()

	base := []string{"-api", srv.URL, "-token", testToken, "-user", testUser}
	// Ключ подменили: отпечаток другой — обмен не должен начаться.
	other, _ := pq.GenerateServerKey()
	err := run(append(base, "-fingerprint", other.Public().Fingerprint()), nil, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "отпечаток") {
		t.Fatalf("чужой отпечаток принят: %v", err)
	}
	if psk != [32]byte{} {
		t.Fatal("обмен начался несмотря на неверный отпечаток")
	}
	if err := run(base, nil, &bytes.Buffer{}); err == nil {
		t.Fatal("без отпечатка и без -trust-on-first-use должна быть ошибка")
	}
	if err := run([]string{"-api", srv.URL, "-token", "bad", "-user", testUser, "-trust-on-first-use"}, nil, &bytes.Buffer{}); err == nil ||
		!strings.Contains(err.Error(), "401") {
		t.Fatalf("неверный токен: %v", err)
	}
	var out bytes.Buffer
	if err := run(append(base, "-trust-on-first-use"), &out, &bytes.Buffer{}); err != nil || !strings.Contains(out.String(), "\nPresharedKey = ") {
		t.Fatalf("TOFU: %v\n%s", err, out.String())
	}
}

func TestClientDetectsServerWithOtherKey(t *testing.T) {
	// Сервер отдаёт один ключ, а отвечает другим: подтверждение не сойдётся.
	shown, _ := pq.GenerateServerKey()
	real, _ := pq.GenerateServerKey()
	var psk [32]byte
	inner := fakeServer(t, real, &psk)
	defer inner.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/pq/server-key" {
			pub := shown.Public()
			_ = json.NewEncoder(w).Encode(map[string]string{
				"x25519":   base64.StdEncoding.EncodeToString(pub.X25519),
				"mlkem768": base64.StdEncoding.EncodeToString(pub.MLKEM),
			})
			return
		}
		inner.Config.Handler.ServeHTTP(w, r)
	}))
	defer srv.Close()

	err := run([]string{"-api", srv.URL, "-token", testToken, "-user", testUser, "-fingerprint", shown.Public().Fingerprint()}, nil, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "confirmation") {
		t.Fatalf("подмена ключа не замечена: %v", err)
	}
}

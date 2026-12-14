package httpserver

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Sanchir01/vpn/internal/feature/user"
	"github.com/Sanchir01/vpn/internal/pq"
)

type fakeSvc struct {
	users map[uuid.UUID]user.User
	pq    *pq.ServerKey // nil — PQ выключен
	psk   [pq.PSKSize]byte
}

func (f *fakeSvc) Create(_ context.Context, in user.CreateInput) (user.User, error) {
	if in.Name == "" {
		return user.User{}, fmt.Errorf("%w: name", user.ErrInvalidInput)
	}
	u := user.User{ID: uuid.New(), Name: in.Name, Enabled: true, CreatedAt: time.Now(), VLESS: &user.VLESSClient{UUID: uuid.New()}}
	f.users[u.ID] = u
	return u, nil
}

func (f *fakeSvc) Get(_ context.Context, id uuid.UUID) (user.User, error) {
	u, ok := f.users[id]
	if !ok {
		return user.User{}, user.ErrNotFound
	}
	return u, nil
}

func (f *fakeSvc) List(context.Context) ([]user.User, error) {
	var res []user.User
	for _, u := range f.users {
		res = append(res, u)
	}
	return res, nil
}

func (f *fakeSvc) SetEnabled(ctx context.Context, id uuid.UUID, enabled bool) (user.User, error) {
	u, err := f.Get(ctx, id)
	u.Enabled = enabled
	f.users[id] = u
	return u, err
}

func (f *fakeSvc) Delete(ctx context.Context, id uuid.UUID) error {
	_, err := f.Get(ctx, id)
	delete(f.users, id)
	return err
}

func (f *fakeSvc) AWGConfig(ctx context.Context, id uuid.UUID) (string, error) {
	u, err := f.Get(ctx, id)
	if err != nil {
		return "", err
	}
	if u.AWG == nil {
		return "", user.ErrNoProtocol
	}
	return "[Interface]\n", nil
}

func (f *fakeSvc) VLESSLinks(ctx context.Context, id uuid.UUID) ([]string, error) {
	if _, err := f.Get(ctx, id); err != nil {
		return nil, err
	}
	return []string{"vless://x@h:443", "vless://y@h:443"}, nil
}

func (f *fakeSvc) Stats(context.Context, uuid.UUID) (user.Stats, error) {
	return user.Stats{VLESS: &user.VLESSStats{UplinkBytes: 1, DownlinkBytes: 2}}, nil
}

const token = "secret"

func (f *fakeSvc) PQServerKey() (pq.PublicKey, error) {
	if f.pq == nil {
		return pq.PublicKey{}, user.ErrPQDisabled
	}
	return f.pq.Public(), nil
}

func (f *fakeSvc) PQEnroll(_ context.Context, id uuid.UUID, in user.PQEnrollInput) (user.PQEnrollResult, error) {
	if f.pq == nil {
		return user.PQEnrollResult{}, user.ErrPQDisabled
	}
	if _, ok := f.users[id]; !ok {
		return user.PQEnrollResult{}, user.ErrNotFound
	}
	cipher, err := pq.ParseCipher(in.Cipher)
	if err != nil {
		return user.PQEnrollResult{}, fmt.Errorf("%w: %v", user.ErrInvalidInput, err)
	}
	keys, conf, err := f.pq.Respond(pq.Request{Cipher: cipher, ClientX25519: in.ClientX25519, MLKEMCiphertext: in.MLKEMCiphertext}, []byte(id.String()))
	if err != nil {
		return user.PQEnrollResult{}, fmt.Errorf("%w: %v", user.ErrInvalidInput, err)
	}
	f.psk = keys.PSK
	return user.PQEnrollResult{Cipher: cipher, Confirmation: conf}, nil
}

func do(t *testing.T, h http.Handler, method, path, body string, auth bool) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if auth {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAPI(t *testing.T) {
	h := New(&fakeSvc{users: map[uuid.UUID]user.User{}}, token, "", slog.New(slog.DiscardHandler))

	if rec := do(t, h, "GET", "/healthz", "", false); rec.Code != 200 {
		t.Fatalf("healthz = %d", rec.Code)
	}
	if rec := do(t, h, "GET", "/api/v1/users", "", false); rec.Code != 401 {
		t.Fatalf("без токена = %d, want 401", rec.Code)
	}
	req := httptest.NewRequest("GET", "/api/v1/users", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("неверный токен = %d, want 401", rec.Code)
	}

	rec = do(t, h, "POST", "/api/v1/users", `{"name":"phone","protocols":["vless"]}`, true)
	if rec.Code != 201 {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	var created struct {
		ID    string          `json:"id"`
		AWG   json.RawMessage `json:"awg"`
		VLESS struct{ UUID string }
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if string(created.AWG) != "null" || created.VLESS.UUID == "" {
		t.Fatalf("bad body: %s", rec.Body)
	}
	base := "/api/v1/users/" + created.ID

	cases := []struct {
		method, path, body string
		want               int
	}{
		{"POST", "/api/v1/users", `{"name":""}`, 400},
		{"POST", "/api/v1/users", `{"nme":"x"}`, 400},
		{"GET", "/api/v1/users", "", 200},
		{"GET", base, "", 200},
		{"GET", "/api/v1/users/not-a-uuid", "", 400},
		{"GET", "/api/v1/users/" + uuid.NewString(), "", 404},
		{"GET", base + "/vless", "", 200},
		{"GET", base + "/vless?format=qr", "", 200},
		{"GET", base + "/awg", "", 404}, // у пользователя нет AWG
		{"GET", base + "/stats", "", 200},
		{"PATCH", base, `{}`, 400},
		{"PATCH", base, `{"enabled":false}`, 200},
		{"DELETE", base, "", 204},
		{"DELETE", base, "", 404},
	}
	for _, c := range cases {
		rec := do(t, h, c.method, c.path, c.body, true)
		if rec.Code != c.want {
			t.Errorf("%s %s %s = %d, want %d: %s", c.method, c.path, c.body, rec.Code, c.want, rec.Body)
		}
	}

	rec = do(t, h, "GET", "/api/v1/users", "", true)
	if strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("пустой список должен быть [], а не null: %s", rec.Body)
	}
}

func TestAdminPage(t *testing.T) {
	h := New(&fakeSvc{}, token, "", slog.New(slog.DiscardHandler))

	rec := do(t, h, "GET", "/", "", false)
	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("админка = %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
	if strings.Contains(rec.Body.String(), token) {
		t.Fatal("токен не должен попадать в страницу")
	}
	if rec := do(t, h, "GET", "/unknown", "", false); rec.Code != 404 {
		t.Fatalf("неизвестный путь = %d, want 404", rec.Code)
	}
}

func TestConfName(t *testing.T) {
	for in, want := range map[string]string{
		"":                     "",
		"🇩🇪 Германия":          "",
		"🇩🇪 Germany Frankfurt": "Germany-Frankfu",
		" nl-1 ":               "nl-1",
	} {
		if got := confName(in); got != want {
			t.Errorf("confName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPQAPI(t *testing.T) {
	key, err := pq.GenerateServerKey()
	if err != nil {
		t.Fatal(err)
	}
	svc := &fakeSvc{users: map[uuid.UUID]user.User{}, pq: key}
	h := New(svc, token, "", slog.New(slog.DiscardHandler))

	if rec := do(t, h, "GET", "/api/v1/pq/server-key", "", false); rec.Code != 401 {
		t.Fatalf("server-key без токена = %d, want 401", rec.Code)
	}
	rec := do(t, h, "GET", "/api/v1/pq/server-key", "", true)
	if rec.Code != 200 {
		t.Fatalf("server-key = %d %s", rec.Code, rec.Body)
	}
	var sk struct {
		X25519, Mlkem768, Fingerprint string
		Ciphers                       []string
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &sk); err != nil {
		t.Fatal(err)
	}
	x, _ := base64.StdEncoding.DecodeString(sk.X25519)
	m, _ := base64.StdEncoding.DecodeString(sk.Mlkem768)
	pub, err := pq.ParsePublicKey(x, m)
	if err != nil {
		t.Fatal(err)
	}
	if pub.Fingerprint() != sk.Fingerprint || len(sk.Ciphers) != 2 {
		t.Fatalf("server-key: %+v", sk)
	}

	u, _ := svc.Create(context.Background(), user.CreateInput{Name: "laptop"})
	path := "/api/v1/users/" + u.ID.String() + "/pq"

	for _, cipher := range []string{"", "chacha20-poly1305", "aes-256-gcm"} {
		c, _ := pq.ParseCipher(cipher)
		req, keys, err := pq.Initiate(pub, []byte(u.ID.String()), c)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(map[string]string{
			"cipher":           cipher,
			"client_x25519":    base64.StdEncoding.EncodeToString(req.ClientX25519),
			"mlkem_ciphertext": base64.StdEncoding.EncodeToString(req.MLKEMCiphertext),
		})
		rec := do(t, h, "POST", path, string(body), true)
		if rec.Code != 200 {
			t.Fatalf("pq (%q) = %d %s", cipher, rec.Code, rec.Body)
		}
		var res struct{ Cipher, Confirmation string }
		if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		if res.Cipher != string(c) || strings.Contains(rec.Body.String(), base64.StdEncoding.EncodeToString(keys.PSK[:])) {
			t.Fatalf("ответ: %s", rec.Body)
		}
		conf, _ := base64.StdEncoding.DecodeString(res.Confirmation)
		if err := keys.VerifyConfirmation(conf); err != nil {
			t.Fatalf("подтверждение (%q): %v", cipher, err)
		}
		if svc.psk != keys.PSK {
			t.Fatal("PSK на сервере не совпал с клиентским")
		}
	}

	for name, c := range map[string]struct {
		path, body string
		want       int
	}{
		"not base64":     {path, `{"client_x25519":"!!","mlkem_ciphertext":""}`, 400},
		"bad lengths":    {path, `{"client_x25519":"AAAA","mlkem_ciphertext":"AAAA"}`, 400},
		"unknown cipher": {path, `{"cipher":"rc4","client_x25519":"AAAA","mlkem_ciphertext":"AAAA"}`, 400},
		"unknown field":  {path, `{"foo":1}`, 400},
		"unknown user":   {"/api/v1/users/" + uuid.NewString() + "/pq", `{"client_x25519":"AAAA","mlkem_ciphertext":"AAAA"}`, 404},
	} {
		if rec := do(t, h, "POST", c.path, c.body, true); rec.Code != c.want {
			t.Errorf("%s: = %d, want %d: %s", name, rec.Code, c.want, rec.Body)
		}
	}

	off := New(&fakeSvc{users: map[uuid.UUID]user.User{}}, token, "", slog.New(slog.DiscardHandler))
	if rec := do(t, off, "GET", "/api/v1/pq/server-key", "", true); rec.Code != 404 {
		t.Fatalf("PQ выключен: server-key = %d, want 404", rec.Code)
	}
}

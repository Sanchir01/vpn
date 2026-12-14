// Package httpserver — HTTP API управления пользователями VPN (Bearer-токен).
package httpserver

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/skip2/go-qrcode"

	"github.com/Sanchir01/vpn/internal/feature/user"
	"github.com/Sanchir01/vpn/internal/ipam"
	"github.com/Sanchir01/vpn/internal/pq"
)

// UserService — то, что API использует из user.Service.
type UserService interface {
	Create(ctx context.Context, in user.CreateInput) (user.User, error)
	Get(ctx context.Context, id uuid.UUID) (user.User, error)
	List(ctx context.Context) ([]user.User, error)
	SetEnabled(ctx context.Context, id uuid.UUID, enabled bool) (user.User, error)
	Delete(ctx context.Context, id uuid.UUID) error
	AWGConfig(ctx context.Context, id uuid.UUID) (string, error)
	VLESSLinks(ctx context.Context, id uuid.UUID) ([]string, error)
	Stats(ctx context.Context, id uuid.UUID) (user.Stats, error)
	PQServerKey() (pq.PublicKey, error)
	PQEnroll(ctx context.Context, id uuid.UUID, in user.PQEnrollInput) (user.PQEnrollResult, error)
}

type handler struct {
	svc      UserService
	log      *slog.Logger
	confName string // имя .conf без расширения; пусто — base-<id>
}

// confName оставляет из подписи только символы, допустимые в имени туннеля WireGuard/awg-quick
// ([A-Za-z0-9_=+.-], не длиннее 15 — лимит имени интерфейса Linux): клиент называет туннель по файлу.
func confName(label string) string {
	b := make([]byte, 0, 15)
	for _, r := range strings.TrimSpace(label) {
		switch {
		case len(b) == 15:
			return string(b)
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune("_=+.-", r):
			b = append(b, byte(r))
		case r == ' ' && len(b) > 0 && b[len(b)-1] != '-':
			b = append(b, '-')
		}
	}
	return strings.Trim(string(b), "-")
}

// New собирает роутер. /healthz и страница админки / открыты, всё под /api/ требует Authorization: Bearer <token>.
// label — подпись сервера; её ASCII-часть становится именем скачиваемого .conf.
func New(svc UserService, token, label string, log *slog.Logger) http.Handler {
	h := &handler{svc: svc, log: log, confName: confName(label)}

	api := http.NewServeMux()
	api.HandleFunc("POST /api/v1/users", h.create)
	api.HandleFunc("GET /api/v1/users", h.list)
	api.HandleFunc("GET /api/v1/users/{id}", h.get)
	api.HandleFunc("PATCH /api/v1/users/{id}", h.patch)
	api.HandleFunc("DELETE /api/v1/users/{id}", h.delete)
	api.HandleFunc("GET /api/v1/users/{id}/awg", h.awgConfig)
	api.HandleFunc("GET /api/v1/users/{id}/vless", h.vlessLink)
	api.HandleFunc("GET /api/v1/users/{id}/stats", h.stats)
	api.HandleFunc("GET /api/v1/pq/server-key", h.pqServerKey)
	api.HandleFunc("POST /api/v1/users/{id}/pq", h.pqEnroll)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("GET /{$}", adminPage)
	mux.Handle("/api/", requireToken(token, api))
	return logRequests(log, mux)
}

//go:embed admin.html
var adminHTML []byte

// adminPage отдаёт админку. Секретов в ней нет: данные она берёт из API с токеном, который вводит администратор.
func adminPage(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "+
		"img-src blob:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	_, _ = w.Write(adminHTML)
}

// --- DTO ---

type userDTO struct {
	ID        uuid.UUID  `json:"id"`
	Name      string     `json:"name"`
	Enabled   bool       `json:"enabled"`
	CreatedAt time.Time  `json:"created_at"`
	LastSeen  *time.Time `json:"last_seen_at"` // null — ещё не подключался
	AWG       *awgDTO    `json:"awg"`
	VLESS     *vlessDTO  `json:"vless"`
}

type awgDTO struct {
	Address   string `json:"address"`
	PublicKey string `json:"public_key"`
	// PQ — PresharedKey получен из гибридного обмена X25519 + ML-KEM-768 (в .conf его нет).
	PQ       bool       `json:"pq"`
	PQCipher string     `json:"pq_cipher,omitempty"`
	PQAt     *time.Time `json:"pq_at,omitempty"`
}

type vlessDTO struct {
	UUID uuid.UUID `json:"uuid"`
}

func toDTO(u user.User) userDTO {
	d := userDTO{ID: u.ID, Name: u.Name, Enabled: u.Enabled, CreatedAt: u.CreatedAt, LastSeen: u.LastSeen}
	if u.AWG != nil {
		d.AWG = &awgDTO{Address: u.AWG.Address.String(), PublicKey: u.AWG.PublicKey.String()}
		if u.AWG.PQ() {
			at := u.AWG.PQAt
			d.AWG.PQ, d.AWG.PQCipher, d.AWG.PQAt = true, u.AWG.PQCipher, &at
		}
	}
	if u.VLESS != nil {
		d.VLESS = &vlessDTO{UUID: u.VLESS.UUID}
	}
	return d
}

type statsDTO struct {
	AWG *struct {
		Endpoint      string     `json:"endpoint,omitempty"`
		LastHandshake *time.Time `json:"last_handshake"`
		RxBytes       int64      `json:"rx_bytes"`
		TxBytes       int64      `json:"tx_bytes"`
		Online        bool       `json:"online"`
	} `json:"awg"`
	VLESS *struct {
		UplinkBytes   int64 `json:"uplink_bytes"`
		DownlinkBytes int64 `json:"downlink_bytes"`
	} `json:"vless"`
}

// --- handlers ---

func (h *handler) create(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name      string          `json:"name"`
		Protocols []user.Protocol `json:"protocols"`
	}
	if !decode(w, r, &req) {
		return
	}
	u, err := h.svc.Create(r.Context(), user.CreateInput{Name: req.Name, Protocols: req.Protocols})
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, toDTO(u))
}

func (h *handler) list(w http.ResponseWriter, r *http.Request) {
	us, err := h.svc.List(r.Context())
	if err != nil {
		h.fail(w, err)
		return
	}
	res := make([]userDTO, 0, len(us))
	for _, u := range us {
		res = append(res, toDTO(u))
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *handler) get(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	u, err := h.svc.Get(r.Context(), id)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toDTO(u))
}

func (h *handler) patch(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Enabled == nil {
		writeError(w, http.StatusBadRequest, "field \"enabled\" is required")
		return
	}
	u, err := h.svc.SetEnabled(r.Context(), id, *req.Enabled)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toDTO(u))
}

func (h *handler) delete(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := h.svc.Delete(r.Context(), id); err != nil {
		h.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// awgConfig отдаёт .conf; ?format=qr — PNG с QR-кодом для мобильного клиента.
func (h *handler) awgConfig(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	conf, err := h.svc.AWGConfig(r.Context(), id)
	if err != nil {
		h.fail(w, err)
		return
	}
	if r.URL.Query().Get("format") == "qr" {
		h.writeQR(w, conf)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	name := h.confName
	if name == "" {
		name = "base-" + id.String()[:8]
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.conf"`, name))
	_, _ = w.Write([]byte(conf))
}

// vlessLink отдаёт {"link": первая, "links": [по одной на SNI]}; ?format=qr — PNG с QR первой.
// "link" оставлен для клиентов, которые знают только одну ссылку.
func (h *handler) vlessLink(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	links, err := h.svc.VLESSLinks(r.Context(), id)
	if err != nil {
		h.fail(w, err)
		return
	}
	if r.URL.Query().Get("format") == "qr" {
		h.writeQR(w, links[0])
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"link": links[0], "links": links})
}

func (h *handler) stats(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	st, err := h.svc.Stats(r.Context(), id)
	if err != nil {
		h.fail(w, err)
		return
	}
	var d statsDTO
	if a := st.AWG; a != nil {
		d.AWG = &struct {
			Endpoint      string     `json:"endpoint,omitempty"`
			LastHandshake *time.Time `json:"last_handshake"`
			RxBytes       int64      `json:"rx_bytes"`
			TxBytes       int64      `json:"tx_bytes"`
			Online        bool       `json:"online"`
		}{Endpoint: a.Endpoint, RxBytes: a.RxBytes, TxBytes: a.TxBytes, Online: a.Online}
		if !a.LastHandshake.IsZero() {
			t := a.LastHandshake
			d.AWG.LastHandshake = &t
		}
	}
	if v := st.VLESS; v != nil {
		d.VLESS = &struct {
			UplinkBytes   int64 `json:"uplink_bytes"`
			DownlinkBytes int64 `json:"downlink_bytes"`
		}{UplinkBytes: v.UplinkBytes, DownlinkBytes: v.DownlinkBytes}
	}
	writeJSON(w, http.StatusOK, d)
}

// pqServerKey отдаёт долговременный публичный ключ сервера для гибридного обмена.
// Клиент обязан сверить fingerprint с тем, что сервер пишет в лог при старте.
func (h *handler) pqServerKey(w http.ResponseWriter, _ *http.Request) {
	pub, err := h.svc.PQServerKey()
	if err != nil {
		h.fail(w, err)
		return
	}
	ciphers := make([]string, 0, 2)
	for _, c := range pq.Ciphers() {
		ciphers = append(ciphers, string(c))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":     pq.Version,
		"kem":         "X25519+ML-KEM-768",
		"kdf":         "HKDF-SHA-384",
		"ciphers":     ciphers,
		"x25519":      base64.StdEncoding.EncodeToString(pub.X25519),
		"mlkem768":    base64.StdEncoding.EncodeToString(pub.MLKEM),
		"fingerprint": pub.Fingerprint(),
	})
}

// pqEnroll принимает сообщение клиента (эфемерный X25519 + шифртекст ML-KEM-768),
// выводит из него PresharedKey пира и возвращает подтверждение. Сам ключ не передаётся.
func (h *handler) pqEnroll(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		Cipher          string `json:"cipher"`
		ClientX25519    string `json:"client_x25519"`
		MLKEMCiphertext string `json:"mlkem_ciphertext"`
	}
	if !decode(w, r, &req) {
		return
	}
	x, err := base64.StdEncoding.DecodeString(req.ClientX25519)
	if err != nil {
		writeError(w, http.StatusBadRequest, `field "client_x25519" must be base64`)
		return
	}
	ct, err := base64.StdEncoding.DecodeString(req.MLKEMCiphertext)
	if err != nil {
		writeError(w, http.StatusBadRequest, `field "mlkem_ciphertext" must be base64`)
		return
	}
	res, err := h.svc.PQEnroll(r.Context(), id, user.PQEnrollInput{Cipher: req.Cipher, ClientX25519: x, MLKEMCiphertext: ct})
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"cipher":       string(res.Cipher),
		"confirmation": base64.StdEncoding.EncodeToString(res.Confirmation),
	})
}

func (h *handler) writeQR(w http.ResponseWriter, text string) {
	png, err := qrcode.Encode(text, qrcode.Medium, 512)
	if err != nil {
		h.fail(w, fmt.Errorf("qr: %w", err))
		return
	}
	w.Header().Set("Content-Type", "image/png")
	_, _ = w.Write(png)
}

// --- helpers ---

func (h *handler) fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, user.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, user.ErrInvalidInput):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, user.ErrNoProtocol), errors.Is(err, user.ErrPQDisabled):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ipam.ErrExhausted), errors.Is(err, user.ErrAddressTaken):
		writeError(w, http.StatusConflict, err.Error())
	default:
		h.log.Error("ошибка обработки запроса", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
	}
}

func pathID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid user id")
		return uuid.Nil, false
	}
	return id, true
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false) // иначе & в vless://-ссылке превращается в &
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func requireToken(token string, next http.Handler) http.Handler {
	want := []byte(token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(got), want) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func logRequests(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		if r.URL.Path == "/healthz" {
			return
		}
		log.Debug("http", "method", r.Method, "path", r.URL.Path, "status", rec.status, "dur", time.Since(start))
	})
}

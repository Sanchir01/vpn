// pqclient — клиентская сторона постквантового гибридного обмена (X25519 + ML-KEM-768).
//
// Утилита получает у сервера публичный ключ, выполняет обмен для пользователя, проверяет
// подтверждение сервера и скачивает .conf, вписывая в него PresharedKey, который
// получен только из обмена и по сети не передавался.
//
//	HTTP_TOKEN=... pqclient -api https://vpn.example.com -user <uuid> -fingerprint <hex> -out vpn.conf
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Sanchir01/vpn/internal/pq"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "pqclient:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("pqclient", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		api    = fs.String("api", "http://127.0.0.1:8080", "адрес HTTP API сервера")
		token  = fs.String("token", "", "Bearer-токен (по умолчанию из переменной HTTP_TOKEN)")
		userID = fs.String("user", "", "UUID пользователя (обязательно)")
		cipher = fs.String("cipher", string(pq.ChaCha20Poly1305), "AEAD подтверждения: chacha20-poly1305 или aes-256-gcm")
		fp     = fs.String("fingerprint", "", "ожидаемый отпечаток ключа сервера (из лога сервера при старте)")
		tofu   = fs.Bool("trust-on-first-use", false, "принять ключ сервера без сверки отпечатка (небезопасно)")
		out    = fs.String("out", "", "куда записать .conf (по умолчанию stdout)")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *token == "" {
		*token = os.Getenv("HTTP_TOKEN")
	}
	if *userID == "" || *token == "" {
		return errors.New("нужны -user и токен (-token или HTTP_TOKEN)")
	}
	if *fp == "" && !*tofu {
		return errors.New("задайте -fingerprint (см. лог сервера) или явно -trust-on-first-use")
	}
	c, err := pq.ParseCipher(*cipher)
	if err != nil {
		return err
	}

	cl := &client{base: strings.TrimRight(*api, "/"), token: *token, http: &http.Client{Timeout: 30 * time.Second}}

	// 1. Публичный ключ сервера.
	var sk struct {
		X25519      string `json:"x25519"`
		MLKEM768    string `json:"mlkem768"`
		Fingerprint string `json:"fingerprint"`
	}
	if err := cl.json("GET", "/api/v1/pq/server-key", nil, &sk); err != nil {
		return err
	}
	x, err1 := base64.StdEncoding.DecodeString(sk.X25519)
	m, err2 := base64.StdEncoding.DecodeString(sk.MLKEM768)
	if err := errors.Join(err1, err2); err != nil {
		return fmt.Errorf("ключ сервера: %w", err)
	}
	pub, err := pq.ParsePublicKey(x, m)
	if err != nil {
		return err
	}
	// Отпечаток считаем сами: заявленному сервером значению доверять нельзя.
	got := pub.Fingerprint()
	if *fp != "" && !strings.EqualFold(strings.TrimSpace(*fp), got) {
		return fmt.Errorf("отпечаток ключа сервера не совпал: ожидали %s, получили %s", *fp, got)
	}
	if *fp == "" {
		fmt.Fprintf(stderr, "ВНИМАНИЕ: отпечаток %s не сверен\n", got)
	}

	// 2. Обмен. Контекст (ID пользователя) входит в вывод ключей.
	req, keys, err := pq.Initiate(pub, []byte("user:"+*userID), c)
	if err != nil {
		return err
	}
	var res struct {
		Cipher       string `json:"cipher"`
		Confirmation string `json:"confirmation"`
	}
	err = cl.json("POST", "/api/v1/users/"+*userID+"/pq", map[string]string{
		"cipher":           string(c),
		"client_x25519":    base64.StdEncoding.EncodeToString(req.ClientX25519),
		"mlkem_ciphertext": base64.StdEncoding.EncodeToString(req.MLKEMCiphertext),
	}, &res)
	if err != nil {
		return err
	}
	conf, err := base64.StdEncoding.DecodeString(res.Confirmation)
	if err != nil {
		return fmt.Errorf("подтверждение: %w", err)
	}
	if err := keys.VerifyConfirmation(conf); err != nil {
		return fmt.Errorf("%w: сервер вывел другой ключ (чужой сервер или подмена)", err)
	}

	// 3. .conf с PSK из обмена.
	raw, err := cl.raw("GET", "/api/v1/users/"+*userID+"/awg")
	if err != nil {
		return err
	}
	text, err := withPSK(string(raw), base64.StdEncoding.EncodeToString(keys.PSK[:]))
	if err != nil {
		return err
	}
	fmt.Fprintf(stderr, "обмен выполнен (X25519 + ML-KEM-768, HKDF-SHA-384, %s), отпечаток сервера %s\n", res.Cipher, got)
	if *out == "" {
		_, err = io.WriteString(stdout, text)
		return err
	}
	return os.WriteFile(*out, []byte(text), 0o600)
}

const pskPlaceholder = "# PresharedKey = "

// withPSK заменяет строку-подсказку в .conf на настоящий PresharedKey.
func withPSK(conf, psk string) (string, error) {
	lines := strings.Split(conf, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, pskPlaceholder) {
			lines[i] = "PresharedKey = " + psk
			return strings.Join(lines, "\n"), nil
		}
	}
	return "", errors.New("в .conf нет строки-подсказки PresharedKey: сервер не пометил пир как PQ")
}

type client struct {
	base, token string
	http        *http.Client
}

func (c *client) raw(method, path string) ([]byte, error) {
	return c.do(method, path, nil)
}

func (c *client) json(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	b, err := c.do(method, path, body)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

func (c *client) do(method, path string, body io.Reader) ([]byte, error) {
	req, err := http.NewRequest(method, c.base+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, strings.TrimSpace(string(b)))
	}
	return b, nil
}

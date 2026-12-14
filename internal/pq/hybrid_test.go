package pq

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

func TestHandshakeBothCiphers(t *testing.T) {
	srv, err := GenerateServerKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range Ciphers() {
		t.Run(string(c), func(t *testing.T) {
			req, ck, err := Initiate(srv.Public(), []byte("user-1"), c)
			if err != nil {
				t.Fatal(err)
			}
			if len(req.ClientX25519) != X25519Size || len(req.MLKEMCiphertext) != MLKEMCiphertextSize {
				t.Fatalf("размеры: x=%d ct=%d", len(req.ClientX25519), len(req.MLKEMCiphertext))
			}
			sk, conf, err := srv.Respond(req, []byte("user-1"))
			if err != nil {
				t.Fatal(err)
			}
			if ck.PSK != sk.PSK {
				t.Fatal("PSK клиента и сервера различаются")
			}
			if ck.PSK == [PSKSize]byte{} {
				t.Fatal("PSK нулевой")
			}
			if err := ck.VerifyConfirmation(conf); err != nil {
				t.Fatalf("подтверждение: %v", err)
			}
		})
	}
}

func TestFreshKeysEveryHandshake(t *testing.T) {
	srv, _ := GenerateServerKey()
	_, a, _ := Initiate(srv.Public(), nil, ChaCha20Poly1305)
	_, b, _ := Initiate(srv.Public(), nil, ChaCha20Poly1305)
	if a.PSK == b.PSK {
		t.Fatal("два обмена дали одинаковый PSK")
	}
}

func TestTamperingBreaksConfirmation(t *testing.T) {
	srv, _ := GenerateServerKey()
	info := []byte("user-1")

	cases := map[string]func(r *Request) []byte{
		"ml-kem ciphertext": func(r *Request) []byte { r.MLKEMCiphertext[10] ^= 1; return info },
		"cipher":            func(r *Request) []byte { r.Cipher = AES256GCM; return info },
		"info":              func(*Request) []byte { return []byte("user-2") },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			req, ck, err := Initiate(srv.Public(), info, ChaCha20Poly1305)
			if err != nil {
				t.Fatal(err)
			}
			srvInfo := mutate(&req)
			sk, conf, err := srv.Respond(req, srvInfo)
			if err != nil {
				t.Fatal(err) // implicit rejection: ошибки нет, ключи просто другие
			}
			if sk.PSK == ck.PSK {
				t.Fatal("PSK совпал после подмены")
			}
			if err := ck.VerifyConfirmation(conf); !errors.Is(err, ErrConfirmation) {
				t.Fatalf("ожидали ErrConfirmation, получили %v", err)
			}
		})
	}
}

func TestOnlyX25519OrOnlyKEMIsNotEnough(t *testing.T) {
	// Атакующий, знающий только один из двух секретов, не получает PSK.
	srvPub := PublicKey{X25519: bytes.Repeat([]byte{1}, 32), MLKEM: []byte("m")}
	req := Request{Cipher: ChaCha20Poly1305, ClientX25519: []byte("c"), MLKEMCiphertext: []byte("t")}
	ssPQ, ssX := bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{9}, 32)
	full, _ := derive(ssPQ, ssX, srvPub, req, nil)
	wrongX, _ := derive(ssPQ, bytes.Repeat([]byte{0}, 32), srvPub, req, nil)
	wrongPQ, _ := derive(bytes.Repeat([]byte{0}, 32), ssX, srvPub, req, nil)
	if full.PSK == wrongX.PSK || full.PSK == wrongPQ.PSK || wrongX.PSK == wrongPQ.PSK {
		t.Fatal("PSK не зависит от обоих секретов")
	}
}

func TestWrongServerKeyFails(t *testing.T) {
	real, _ := GenerateServerKey()
	fake, _ := GenerateServerKey()
	req, ck, _ := Initiate(real.Public(), nil, ChaCha20Poly1305)
	// «Сервер» с чужим ключом не может получить те же секреты.
	sk, conf, err := fake.Respond(req, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sk.PSK == ck.PSK || ck.VerifyConfirmation(conf) == nil {
		t.Fatal("чужой сервер выдал себя за настоящий")
	}
}

func TestRespondRejectsBadInput(t *testing.T) {
	srv, _ := GenerateServerKey()
	good, _, _ := Initiate(srv.Public(), nil, ChaCha20Poly1305)

	bad := map[string]Request{
		"short ciphertext": {Cipher: good.Cipher, ClientX25519: good.ClientX25519, MLKEMCiphertext: good.MLKEMCiphertext[:100]},
		"short x25519":     {Cipher: good.Cipher, ClientX25519: good.ClientX25519[:31], MLKEMCiphertext: good.MLKEMCiphertext},
		"zero x25519":      {Cipher: good.Cipher, ClientX25519: make([]byte, 32), MLKEMCiphertext: good.MLKEMCiphertext}, // точка малого порядка
		"unknown cipher":   {Cipher: "rot13", ClientX25519: good.ClientX25519, MLKEMCiphertext: good.MLKEMCiphertext},
	}
	for name, r := range bad {
		if _, _, err := srv.Respond(r, nil); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: ожидали ErrInvalid, получили %v", name, err)
		}
	}
}

func TestServerKeyRoundTripAndPublicKey(t *testing.T) {
	k, _ := GenerateServerKey()
	x, seed := k.Bytes()
	if len(x) != 32 || len(seed) != MLKEMSeedSize {
		t.Fatalf("размеры секретов: %d, %d", len(x), len(seed))
	}
	k2, err := ServerKeyFromBytes(x, seed)
	if err != nil {
		t.Fatal(err)
	}
	p1, p2 := k.Public(), k2.Public()
	if !bytes.Equal(p1.X25519, p2.X25519) || !bytes.Equal(p1.MLKEM, p2.MLKEM) || p1.Fingerprint() != p2.Fingerprint() {
		t.Fatal("восстановленный ключ даёт другой публичный ключ")
	}
	if len(p1.MLKEM) != MLKEMPublicSize {
		t.Fatalf("размер ML-KEM public: %d", len(p1.MLKEM))
	}
	if _, err := ParsePublicKey(p1.X25519, p1.MLKEM); err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePublicKey(p1.X25519, p1.MLKEM[:10]); !errors.Is(err, ErrInvalid) {
		t.Fatalf("короткий ML-KEM ключ принят: %v", err)
	}
	if _, err := ServerKeyFromBytes(x, seed[:10]); !errors.Is(err, ErrInvalid) {
		t.Fatalf("короткий seed принят: %v", err)
	}
}

// Вектор посчитан независимо на Python (hmac + hashlib, свой HKDF-SHA-384),
// чтобы не сверять реализацию саму с собой.
func TestDeriveKnownAnswer(t *testing.T) {
	seq := func(start, n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(start + i)
		}
		return b
	}
	srv := PublicKey{X25519: bytes.Repeat([]byte{0xAA}, 32), MLKEM: bytes.Repeat([]byte{0xBB}, 64)}
	req := Request{
		Cipher:          ChaCha20Poly1305,
		ClientX25519:    bytes.Repeat([]byte{0xCC}, 32),
		MLKEMCiphertext: bytes.Repeat([]byte{0xDD}, 48),
	}
	k, err := derive(seq(1, 32), seq(101, 32), srv, req, []byte("user-1"))
	if err != nil {
		t.Fatal(err)
	}
	const (
		wantPSK     = "9ddf9a82cf742db24e77b1d70e407dd5e195378f3619e7f7ef34e9f242bcd55b"
		wantConfirm = "4708ea281209cf6f1c05ae9e011170d6a19ea04e224f6d2c0fe9f1a7f482ba7c"
	)
	if got := hex.EncodeToString(k.PSK[:]); got != wantPSK {
		t.Errorf("PSK = %s, want %s", got, wantPSK)
	}
	if got := hex.EncodeToString(k.confirm[:]); got != wantConfirm {
		t.Errorf("confirm = %s, want %s", got, wantConfirm)
	}
}

func TestAEAD(t *testing.T) {
	key := bytes.Repeat([]byte{3}, 32)
	for _, c := range Ciphers() {
		sealed, err := Seal(c, key, []byte("hello"), []byte("aad"))
		if err != nil {
			t.Fatal(err)
		}
		if pt, err := Open(c, key, sealed, []byte("aad")); err != nil || string(pt) != "hello" {
			t.Fatalf("%s: round trip: %q %v", c, pt, err)
		}
		if _, err := Open(c, key, sealed, []byte("other")); err == nil {
			t.Errorf("%s: чужой AAD принят", c)
		}
		sealed[len(sealed)-1] ^= 1
		if _, err := Open(c, key, sealed, []byte("aad")); err == nil {
			t.Errorf("%s: испорченный тег принят", c)
		}
		if _, err := Open(c, key, []byte{1, 2}, nil); err == nil {
			t.Errorf("%s: короткое сообщение принято", c)
		}
	}
	if _, err := ParseCipher("rc4"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("rc4: %v", err)
	}
	if c, err := ParseCipher(""); err != nil || c != ChaCha20Poly1305 {
		t.Fatalf("default cipher: %v %v", c, err)
	}
}

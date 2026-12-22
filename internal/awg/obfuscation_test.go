package awg

import (
	"bytes"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn/bindtest"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
)

const testI1 = "<b 0xc00000000108><r 8><b 0x000044d0><r 1232>" // как env-default AWG_I1

// TestServerAndClientTalk: сервер и клиент с маскировкой из GenerateObfuscation проходят
// handshake и передают пакеты в обе стороны, а amneziawg-go применяет параметры без изменений.
func TestServerAndClientTalk(t *testing.T) {
	for range 20 {
		o, err := GenerateObfuscation()
		if err != nil {
			t.Fatal(err)
		}
		o.I1 = testI1
		talk(t, o)
	}
}

func talk(t *testing.T, o Obfuscation) {
	t.Helper()
	srvKey, _ := GeneratePrivateKey()
	cliKey, _ := GeneratePrivateKey()
	srvIP, cliIP := netip.MustParseAddr("10.8.0.1"), netip.MustParseAddr("10.8.0.2")

	binds := bindtest.NewChannelBinds()
	srvTUN, cliTUN := tuntest.NewChannelTUN(), tuntest.NewChannelTUN()
	logger := device.NewLogger(device.LogLevelSilent, "")
	srv := device.NewDevice(srvTUN.TUN(), binds[0], logger)
	defer srv.Close()
	cli := device.NewDevice(cliTUN.TUN(), binds[1], logger)
	defer cli.Close()

	if err := srv.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=0\n", srvKey.Hex()) + o.uapi() +
		fmt.Sprintf("public_key=%s\nallowed_ip=%s/32\n", cliKey.PublicKey().Hex(), cliIP)); err != nil {
		t.Fatalf("%+v: %v", o, err)
	}
	if err := srv.Up(); err != nil {
		t.Fatal(err)
	}
	got, _ := srv.IpcGet()
	for _, line := range strings.Split(strings.TrimSpace(o.uapi()), "\n") {
		// Флаги IpcGet не отдаёт.
		if !strings.HasPrefix(line, "random_trailers=") && !strings.HasPrefix(line, "disable_cookies=") &&
			!strings.Contains(got, line+"\n") {
			t.Fatalf("IpcGet без %q:\n%s", line, got)
		}
	}
	port := regexp.MustCompile(`listen_port=(\d+)`).FindStringSubmatch(got)[1]

	if err := cli.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=0\n", cliKey.Hex()) + o.uapi() +
		fmt.Sprintf("public_key=%s\nendpoint=127.0.0.1:%s\nallowed_ip=%s/32\n", srvKey.PublicKey().Hex(), port, srvIP)); err != nil {
		t.Fatal(err)
	}
	if err := cli.Up(); err != nil {
		t.Fatal(err)
	}

	send := func(from, to *tuntest.ChannelTUN, dst, src netip.Addr) {
		msg := tuntest.Ping(dst, src)
		from.Outbound <- msg
		select {
		case recv := <-to.Inbound:
			if !bytes.Equal(msg, recv) {
				t.Fatalf("%s -> %s: пакет изменился", src, dst)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s -> %s: пакет не дошёл, %+v", src, dst, o)
		}
	}
	send(cliTUN, srvTUN, srvIP, cliIP)
	send(srvTUN, cliTUN, cliIP, srvIP)
}

func TestValidateRequiresEqualPaddings(t *testing.T) {
	o, err := GenerateObfuscation()
	if err != nil {
		t.Fatal(err)
	}
	o.S4++
	if o.Validate() == nil {
		t.Fatal("Validate пропустил разные S1..S4")
	}
}

// AmneziaVPN-значения по умолчанию, которые раньше были зашиты константами
// и служили отпечатком на всех серверах.
var amneziaDefaults = map[string]string{
	"content_padding_addition": "10-100",
	"rekey_after_time":         "100-120",
	"rekey_timeout":            "3-7",
	"reject_after_time":        "150-180",
	"keepalive_timeout":        "5-15",
	"max_handshake_attempts":   "15-20",
}

func TestGenerateObfuscationRandomSender(t *testing.T) {
	a, err := GenerateObfuscation()
	if err != nil {
		t.Fatalf("GenerateObfuscation: %v", err)
	}
	b, err := GenerateObfuscation()
	if err != nil {
		t.Fatalf("GenerateObfuscation: %v", err)
	}

	uapi := a.uapi()
	for key, def := range amneziaDefaults {
		if !strings.Contains(uapi, key+"=") {
			t.Fatalf("uapi missing sender key %q:\n%s", key, uapi)
		}
		if strings.Contains(uapi, key+"="+def) {
			t.Fatalf("uapi still uses AmneziaVPN default %s=%s", key, def)
		}
	}
	if uapi == b.uapi() {
		t.Fatal("two generations produced identical UAPI sender params")
	}
	if strings.Contains(uapi, "i1=") {
		t.Fatal("default I1 must be empty (QUIC Initial signature is recognizable)")
	}

	conf := ClientConfig{Obfuscation: a}.Render()
	for key := range amneziaDefaults {
		if !strings.Contains(conf, awgQuickKey(key)+" = ") {
			t.Fatalf("client conf missing %s:\n%s", awgQuickKey(key), conf)
		}
	}
}

func TestRandomizeSenderKeepsSharedIdentity(t *testing.T) {
	o, err := GenerateObfuscation()
	if err != nil {
		t.Fatalf("GenerateObfuscation: %v", err)
	}
	before := o
	if err := o.RandomizeSender(); err != nil {
		t.Fatalf("RandomizeSender: %v", err)
	}
	if o.S1 != before.S1 || o.S2 != before.S2 || o.S3 != before.S3 || o.S4 != before.S4 {
		t.Fatal("RandomizeSender changed shared S1..S4")
	}
	if o.H1 != before.H1 || o.H2 != before.H2 || o.H3 != before.H3 || o.H4 != before.H4 {
		t.Fatal("RandomizeSender changed shared H1..H4")
	}
	if o.HeaderProtectionKey != before.HeaderProtectionKey {
		t.Fatal("RandomizeSender changed HeaderProtectionKey")
	}
	if err := o.Validate(); err != nil {
		t.Fatalf("Validate after RandomizeSender: %v", err)
	}
}

func TestAwgQuickKey(t *testing.T) {
	if got := awgQuickKey("content_padding_addition"); got != "ContentPaddingAddition" {
		t.Fatalf("awgQuickKey = %q", got)
	}
}

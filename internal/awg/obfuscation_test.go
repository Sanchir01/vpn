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

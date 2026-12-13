package awg

import (
	"os"
	"strings"
	"testing"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/device"
	"github.com/amnezia-vpn/amneziawg-go/tun"
)

// TestGeneratedObfuscationAcceptedByAmneziaWG: сгенерированные параметры и I1 по умолчанию
// принимает настоящий amneziawg-go и отдаёт их обратно без изменений.
func TestGeneratedObfuscationAcceptedByAmneziaWG(t *testing.T) {
	for range 100 {
		o, err := GenerateObfuscation()
		if err != nil {
			t.Fatal(err)
		}
		o.I1 = "<b 0xc00000000108><r 8><b 0x000044d0><r 1232>" // как env-default AWG_I1

		dev := device.NewDevice(newFakeTUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
		err = dev.IpcSet(o.uapi())
		got, _ := dev.IpcGet()
		dev.Close()
		if err != nil {
			t.Fatalf("%+v: %v", o, err)
		}
		for _, line := range strings.Split(strings.TrimSpace(o.uapi()), "\n") {
			if !strings.Contains(got, line+"\n") {
				t.Fatalf("IpcGet без %q:\n%s", line, got)
			}
		}
	}
}

func TestValidateRejectsHandshakeSizeOfDataPacket(t *testing.T) {
	o, err := GenerateObfuscation()
	if err != nil {
		t.Fatal(err)
	}
	// Init совпадает по размеру с пакетом данных из 16 байт открытого текста.
	o.S4 = messageInitiationSize + o.S1 - messageTransportSize - paddingMultiple
	if o.Validate() == nil {
		t.Fatal("Validate пропустил совпадение размеров")
	}
}

// fakeTUN — TUN без ОС: устройству для IpcSet он нужен, но пакеты не ходят.
type fakeTUN struct {
	closed chan struct{}
	events chan tun.Event
}

func newFakeTUN() *fakeTUN {
	return &fakeTUN{closed: make(chan struct{}), events: make(chan tun.Event)}
}

func (f *fakeTUN) File() *os.File { return nil }

func (f *fakeTUN) Read([][]byte, []int, int) (int, error) {
	<-f.closed
	return 0, os.ErrClosed
}

func (f *fakeTUN) Write(bufs [][]byte, _ int) (int, error) { return len(bufs), nil }
func (f *fakeTUN) MTU() (int, error)                       { return 1420, nil }
func (f *fakeTUN) Name() (string, error)                   { return "fake", nil }
func (f *fakeTUN) Events() <-chan tun.Event                { return f.events }
func (f *fakeTUN) BatchSize() int                          { return 1 }

func (f *fakeTUN) Close() error {
	close(f.closed)
	close(f.events)
	return nil
}

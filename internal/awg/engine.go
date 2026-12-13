package awg

import (
	"bufio"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

// PeerSpec — что нужно устройству, чтобы принимать трафик клиента.
type PeerSpec struct {
	PublicKey    Key
	PresharedKey Key
	AllowedIP    netip.Prefix
}

// PeerStats — живая статистика пира из устройства.
type PeerStats struct {
	Endpoint      string
	LastHandshake time.Time
	RxBytes       int64
	TxBytes       int64
}

// Tunnel — абстракция над устройством AmneziaWG (позволяет подменять его в тестах
// и запускать API без настоящего туннеля).
type Tunnel interface {
	AddPeer(p PeerSpec) error
	RemovePeer(pub Key) error
	Stats() (map[Key]PeerStats, error)
	Close() error
}

// EngineOptions — параметры серверного интерфейса.
type EngineOptions struct {
	Interface   string
	MTU         int
	ListenPort  int
	PrivateKey  Key
	Obfuscation Obfuscation
	Verbose     bool
	Logger      *slog.Logger
}

// Engine — userspace-устройство amneziawg-go поверх TUN-интерфейса ОС.
type Engine struct {
	dev  *device.Device
	name string
	once sync.Once
}

// StartEngine создаёт TUN, поднимает устройство AmneziaWG и применяет ключ и маскировку.
// Адрес интерфейса, маршруты и NAT настраивает пакет netsetup.
func StartEngine(opts EngineOptions) (*Engine, error) {
	if err := opts.Obfuscation.Validate(); err != nil {
		return nil, err
	}

	tdev, err := tun.CreateTUN(opts.Interface, opts.MTU)
	if err != nil {
		return nil, fmt.Errorf("create tun %q: %w", opts.Interface, err)
	}
	name, err := tdev.Name()
	if err != nil {
		name = opts.Interface
	}

	dev := device.NewDevice(tdev, conn.NewDefaultBind(), newDeviceLogger(opts.Logger, opts.Verbose))

	uapi := fmt.Sprintf("private_key=%s\nlisten_port=%d\n", opts.PrivateKey.Hex(), opts.ListenPort) +
		opts.Obfuscation.uapi()
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		return nil, fmt.Errorf("configure device: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("device up: %w", err)
	}
	return &Engine{dev: dev, name: name}, nil
}

// Name — фактическое имя интерфейса в ОС.
func (e *Engine) Name() string { return e.name }

// AddPeer добавляет или обновляет пира.
func (e *Engine) AddPeer(p PeerSpec) error {
	uapi := fmt.Sprintf("public_key=%s\npreshared_key=%s\nreplace_allowed_ips=true\nallowed_ip=%s\n",
		p.PublicKey.Hex(), p.PresharedKey.Hex(), p.AllowedIP)
	if err := e.dev.IpcSet(uapi); err != nil {
		return fmt.Errorf("add peer: %w", err)
	}
	return nil
}

// RemovePeer удаляет пира (отсутствующий пир — не ошибка).
func (e *Engine) RemovePeer(pub Key) error {
	if err := e.dev.IpcSet(fmt.Sprintf("public_key=%s\nremove=true\n", pub.Hex())); err != nil {
		return fmt.Errorf("remove peer: %w", err)
	}
	return nil
}

// Stats возвращает статистику всех пиров.
func (e *Engine) Stats() (map[Key]PeerStats, error) {
	raw, err := e.dev.IpcGet()
	if err != nil {
		return nil, fmt.Errorf("ipc get: %w", err)
	}
	return parseStats(raw)
}

// Close останавливает устройство и удаляет TUN.
func (e *Engine) Close() error {
	e.once.Do(e.dev.Close)
	return nil
}

// parseStats разбирает ответ UAPI "get": блоки пиров начинаются с public_key=.
func parseStats(raw string) (map[Key]PeerStats, error) {
	res := map[Key]PeerStats{}
	var (
		cur     Key
		st      PeerStats
		inPeer  bool
		sec, ns int64
	)
	flush := func() {
		if inPeer {
			if sec > 0 || ns > 0 {
				st.LastHandshake = time.Unix(sec, ns)
			}
			res[cur] = st
		}
	}

	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key":
			flush()
			key, err := ParseHexKey(v)
			if err != nil {
				return nil, err
			}
			cur, st, inPeer, sec, ns = key, PeerStats{}, true, 0, 0
		case "endpoint":
			st.Endpoint = v
		case "last_handshake_time_sec":
			sec, _ = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			ns, _ = strconv.ParseInt(v, 10, 64)
		case "rx_bytes":
			st.RxBytes, _ = strconv.ParseInt(v, 10, 64)
		case "tx_bytes":
			st.TxBytes, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	flush()
	return res, sc.Err()
}

func newDeviceLogger(l *slog.Logger, verbose bool) *device.Logger {
	if l == nil {
		l = slog.Default()
	}
	l = l.With("component", "awg")
	dl := &device.Logger{
		Verbosef: device.DiscardLogf,
		Errorf:   func(f string, a ...any) { l.Error(fmt.Sprintf(f, a...)) },
	}
	if verbose {
		dl.Verbosef = func(f string, a ...any) { l.Debug(fmt.Sprintf(f, a...)) }
	}
	return dl
}

// NoopTunnel — заглушка для разработки API без туннеля (например, на Windows без прав админа).
type NoopTunnel struct {
	mu    sync.Mutex
	peers map[Key]struct{}
}

func NewNoopTunnel() *NoopTunnel { return &NoopTunnel{peers: map[Key]struct{}{}} }

func (n *NoopTunnel) AddPeer(p PeerSpec) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.peers[p.PublicKey] = struct{}{}
	return nil
}

func (n *NoopTunnel) RemovePeer(pub Key) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.peers, pub)
	return nil
}

func (n *NoopTunnel) Stats() (map[Key]PeerStats, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	res := make(map[Key]PeerStats, len(n.peers))
	for k := range n.peers {
		res[k] = PeerStats{}
	}
	return res, nil
}

func (n *NoopTunnel) Close() error { return nil }

package user

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Sanchir01/vpn/internal/awg"
	"github.com/Sanchir01/vpn/internal/ipam"
	"github.com/Sanchir01/vpn/internal/xray"
)

// memRepo — Repo в памяти.
type memRepo struct {
	mu    sync.Mutex
	users map[uuid.UUID]User
	order []uuid.UUID
}

func newMemRepo() *memRepo { return &memRepo{users: map[uuid.UUID]User{}} }

func (r *memRepo) Create(_ context.Context, u User) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, x := range r.users {
		if u.AWG != nil && x.AWG != nil && x.AWG.Address == u.AWG.Address {
			return ErrAddressTaken
		}
	}
	r.users[u.ID] = u
	r.order = append(r.order, u.ID)
	return nil
}

func (r *memRepo) Get(_ context.Context, id uuid.UUID) (User, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.users[id]
	if !ok {
		return User{}, ErrNotFound
	}
	return u, nil
}

func (r *memRepo) List(context.Context) ([]User, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var res []User
	for _, id := range r.order {
		if u, ok := r.users[id]; ok {
			res = append(res, u)
		}
	}
	return res, nil
}

func (r *memRepo) UsedAddresses(context.Context) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var res []netip.Addr
	for _, u := range r.users {
		if u.AWG != nil {
			res = append(res, u.AWG.Address.Addr())
		}
	}
	return res, nil
}

func (r *memRepo) SetEnabled(_ context.Context, id uuid.UUID, enabled bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.users[id]
	if !ok {
		return ErrNotFound
	}
	u.Enabled = enabled
	r.users[id] = u
	return nil
}

func (r *memRepo) Delete(_ context.Context, id uuid.UUID) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.users[id]; !ok {
		return ErrNotFound
	}
	delete(r.users, id)
	return nil
}

func (r *memRepo) SetPQ(_ context.Context, id uuid.UUID, psk awg.Key, cipher string, at time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.users[id]
	if !ok || u.AWG == nil {
		return ErrNoProtocol
	}
	p := *u.AWG
	p.PresharedKey, p.PQCipher, p.PQAt = psk, cipher, at
	u.AWG = &p
	r.users[id] = u
	return nil
}

func (r *memRepo) TouchLastSeen(_ context.Context, seen map[uuid.UUID]time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, t := range seen {
		if u, ok := r.users[id]; ok && (u.LastSeen == nil || u.LastSeen.Before(t)) {
			u.LastSeen = &t
			r.users[id] = u
		}
	}
	return nil
}

// statsTunnel и statsProxy отдают заданную статистику.
type statsTunnel struct {
	*awg.NoopTunnel
	st map[awg.Key]awg.PeerStats
}

func (t statsTunnel) Stats() (map[awg.Key]awg.PeerStats, error) { return t.st, nil }

type statsProxy struct {
	*xray.NoopProxy
	st  map[string]xray.Traffic
	err error
}

func (p *statsProxy) Stats(context.Context) (map[string]xray.Traffic, error) { return p.st, p.err }

func TestTrackActivity(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	both, err := f.svc.Create(ctx, CreateInput{Name: "both"})
	if err != nil {
		t.Fatal(err)
	}
	idle, err := f.svc.Create(ctx, CreateInput{Name: "idle", Protocols: []Protocol{VLESS}})
	if err != nil {
		t.Fatal(err)
	}
	hs := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	proxy := &statsProxy{NoopProxy: f.proxy, st: map[string]xray.Traffic{
		both.xrayEmail(): {Uplink: 10}, idle.xrayEmail(): {Uplink: 5},
	}}
	f.svc.d.Tunnel = statsTunnel{NoopTunnel: f.tunnel, st: map[awg.Key]awg.PeerStats{both.AWG.PublicKey: {LastHandshake: hs}}}
	f.svc.d.Proxy = proxy
	lastSeen := func(id uuid.UUID) *time.Time { u, _ := f.repo.Get(ctx, id); return u.LastSeen }

	prev := map[string]int64{}
	t1 := hs.Add(time.Hour)
	if err := f.svc.trackOnce(ctx, prev, t1); err != nil {
		t.Fatal(err)
	}
	// AWG — сразу по handshake; VLESS при первом наблюдении только запоминается.
	if got := lastSeen(both.ID); got == nil || !got.Equal(hs) {
		t.Fatalf("both after 1st = %v, want handshake %v", got, hs)
	}
	if got := lastSeen(idle.ID); got != nil {
		t.Fatalf("idle after 1st = %v, want nil", got)
	}

	// Трафик both вырос — время проверки; idle не изменился — пусто. Xray лёг — AWG всё равно учитывается.
	proxy.st[both.xrayEmail()] = xray.Traffic{Uplink: 10, Downlink: 7}
	t2 := t1.Add(time.Minute)
	if err := f.svc.trackOnce(ctx, prev, t2); err != nil {
		t.Fatal(err)
	}
	if got := lastSeen(both.ID); got == nil || !got.Equal(t2) {
		t.Fatalf("both after traffic = %v, want %v", got, t2)
	}
	if got := lastSeen(idle.ID); got != nil {
		t.Fatalf("idle without traffic = %v, want nil", got)
	}

	// Старый handshake не откатывает время назад.
	proxy.err = xray.ErrUnavailable
	if err := f.svc.trackOnce(ctx, prev, t2.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := lastSeen(both.ID); got == nil || !got.Equal(t2) {
		t.Fatalf("both moved back to %v", got)
	}
}

// downProxy имитирует лежащий Xray.
type downProxy struct{ *xray.NoopProxy }

func (downProxy) AddUser(context.Context, xray.User) error {
	return xray.ErrUnavailable
}

type fixture struct {
	svc    *Service
	repo   *memRepo
	tunnel *awg.NoopTunnel
	proxy  *xray.NoopProxy
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	pool, err := ipam.New("10.8.0.0/29") // 5 адресов клиентам
	if err != nil {
		t.Fatal(err)
	}
	obf, err := awg.GenerateObfuscation()
	if err != nil {
		t.Fatal(err)
	}
	f := fixture{repo: newMemRepo(), tunnel: awg.NewNoopTunnel(), proxy: xray.NewNoopProxy()}
	f.svc = NewService(Deps{
		Repo: f.repo, Tunnel: f.tunnel, Proxy: f.proxy, Pool: pool,
		AWG:   AWGProfile{Obfuscation: obf, Endpoint: "203.0.113.7:51820", AllowedIPs: []string{"0.0.0.0/0"}},
		VLESS: xray.LinkParams{Host: "203.0.113.7", Port: 443, PublicKey: "PBK", ShortID: "ab", SNIs: []string{"www.microsoft.com", "www.xbox.com"}, Fingerprint: "chrome"},
		Log:   slog.New(slog.DiscardHandler),
	})
	return f
}

func (f fixture) counts(t *testing.T) (peers, users int) {
	t.Helper()
	ps, _ := f.tunnel.Stats()
	us, _ := f.proxy.Stats(context.Background())
	return len(ps), len(us)
}

func TestCreateBothProtocols(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	u, err := f.svc.Create(ctx, CreateInput{Name: "  phone  "})
	if err != nil {
		t.Fatal(err)
	}
	if u.Name != "phone" || !u.Enabled || u.AWG == nil || u.VLESS == nil {
		t.Fatalf("unexpected user: %+v", u)
	}
	if got := u.AWG.Address.String(); got != "10.8.0.2/32" {
		t.Fatalf("address = %s, want 10.8.0.2/32", got)
	}
	if p, x := f.counts(t); p != 1 || x != 1 {
		t.Fatalf("tunnel peers = %d, xray users = %d, want 1/1", p, x)
	}

	conf, err := f.svc.AWGConfig(ctx, u.ID)
	if err != nil || !strings.Contains(conf, "Address = 10.8.0.2/32") || !strings.Contains(conf, "Endpoint = 203.0.113.7:51820") {
		t.Fatalf("awg config: %v\n%s", err, conf)
	}
	links, err := f.svc.VLESSLinks(ctx, u.ID)
	if err != nil || len(links) != 2 || !strings.HasPrefix(links[0], "vless://"+u.VLESS.UUID.String()+"@203.0.113.7:443?") ||
		!strings.Contains(links[0], "sni=www.microsoft.com") || !strings.Contains(links[1], "sni=www.xbox.com") {
		t.Fatalf("vless links: %v %v", err, links)
	}
}

func TestCreateSingleProtocol(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	u, err := f.svc.Create(ctx, CreateInput{Name: "only-vless", Protocols: []Protocol{VLESS}})
	if err != nil {
		t.Fatal(err)
	}
	if u.AWG != nil || u.VLESS == nil {
		t.Fatalf("want only vless: %+v", u)
	}
	if _, err := f.svc.AWGConfig(ctx, u.ID); !errors.Is(err, ErrNoProtocol) {
		t.Fatalf("awg config for vless-only user: %v, want ErrNoProtocol", err)
	}
}

func TestCreateValidation(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	for _, in := range []CreateInput{
		{Name: ""},
		{Name: strings.Repeat("я", 65)},
		{Name: "x", Protocols: []Protocol{"wireguard"}},
	} {
		if _, err := f.svc.Create(ctx, in); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("Create(%+v) = %v, want ErrInvalidInput", in, err)
		}
	}
}

func TestPoolExhausted(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	for i := range 5 {
		if _, err := f.svc.Create(ctx, CreateInput{Name: "u", Protocols: []Protocol{AWG}}); err != nil {
			t.Fatalf("user %d: %v", i, err)
		}
	}
	if _, err := f.svc.Create(ctx, CreateInput{Name: "u", Protocols: []Protocol{AWG}}); !errors.Is(err, ipam.ErrExhausted) {
		t.Fatalf("want ErrExhausted, got %v", err)
	}
	// VLESS адресов не требует.
	if _, err := f.svc.Create(ctx, CreateInput{Name: "u", Protocols: []Protocol{VLESS}}); err != nil {
		t.Fatal(err)
	}
}

func TestDisableEnableDelete(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	u, _ := f.svc.Create(ctx, CreateInput{Name: "laptop"})

	if _, err := f.svc.SetEnabled(ctx, u.ID, false); err != nil {
		t.Fatal(err)
	}
	if p, x := f.counts(t); p != 0 || x != 0 {
		t.Fatalf("after disable: %d/%d, want 0/0", p, x)
	}

	// Отключённый не попадает в туннель при синхронизации.
	if err := f.svc.SyncAWG(ctx); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.SyncVLESS(ctx); err != nil {
		t.Fatal(err)
	}
	if p, x := f.counts(t); p != 0 || x != 0 {
		t.Fatalf("after sync: %d/%d, want 0/0", p, x)
	}

	if _, err := f.svc.SetEnabled(ctx, u.ID, true); err != nil {
		t.Fatal(err)
	}
	if p, x := f.counts(t); p != 1 || x != 1 {
		t.Fatalf("after enable: %d/%d, want 1/1", p, x)
	}

	if err := f.svc.Delete(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if p, x := f.counts(t); p != 0 || x != 0 {
		t.Fatalf("after delete: %d/%d, want 0/0", p, x)
	}
	if err := f.svc.Delete(ctx, u.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: %v, want ErrNotFound", err)
	}
}

func TestXrayDownDoesNotFailCreate(t *testing.T) {
	f := newFixture(t)
	f.svc.d.Proxy = downProxy{NoopProxy: xray.NewNoopProxy()}
	u, err := f.svc.Create(context.Background(), CreateInput{Name: "x"})
	if err != nil {
		t.Fatalf("недоступный Xray не должен ломать создание (Watch догрузит): %v", err)
	}
	if _, err := f.repo.Get(context.Background(), u.ID); err != nil {
		t.Fatal(err)
	}
}

func TestDefaultProtocols(t *testing.T) {
	f := newFixture(t)
	f.svc.d.DefaultProtocols = []Protocol{AWG}
	u, err := f.svc.Create(context.Background(), CreateInput{Name: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if u.AWG == nil || u.VLESS != nil {
		t.Fatalf("want only awg by default: %+v", u)
	}
}

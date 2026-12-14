package user

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/Sanchir01/vpn/internal/awg"
	"github.com/Sanchir01/vpn/internal/ipam"
	"github.com/Sanchir01/vpn/internal/pq"
	"github.com/Sanchir01/vpn/internal/xray"
)

// onlineWindow — handshake свежее этого считается «онлайн».
const onlineWindow = 3 * time.Minute

const maxNameLen = 64

// Repo — хранилище пользователей (реализация: pg.UserRepo).
type Repo interface {
	Create(ctx context.Context, u User) error
	Get(ctx context.Context, id uuid.UUID) (User, error)
	List(ctx context.Context) ([]User, error)
	UsedAddresses(ctx context.Context) ([]netip.Addr, error)
	SetEnabled(ctx context.Context, id uuid.UUID, enabled bool) error
	Delete(ctx context.Context, id uuid.UUID) error
	// TouchLastSeen сдвигает last_seen вперёд (назад — никогда).
	TouchLastSeen(ctx context.Context, seen map[uuid.UUID]time.Time) error
	// SetPQ заменяет PresharedKey AWG-пира ключом из постквантового обмена.
	SetPQ(ctx context.Context, userID uuid.UUID, psk awg.Key, cipher string, at time.Time) error
}

// AWGProfile — общая для всех клиентов часть AWG-конфига.
type AWGProfile struct {
	ServerPublic awg.Key
	Obfuscation  awg.Obfuscation
	Endpoint     string
	DNS          []string
	MTU          int
	AllowedIPs   []string
	Keepalive    string
}

type Deps struct {
	Repo   Repo
	Tunnel awg.Tunnel
	Proxy  xray.Proxy
	Pool   *ipam.Pool
	AWG    AWGProfile
	VLESS  xray.LinkParams
	// PQ — долговременный гибридный ключ сервера; nil — постквантовый обмен выключен.
	PQ *pq.ServerKey
	// DefaultProtocols — что создаётся, если в запросе протоколы не указаны.
	DefaultProtocols []Protocol
	Log              *slog.Logger
}

type Service struct {
	d Deps
	// mu сериализует изменения: выдачу IP и применение к туннелю/Xray, чтобы
	// синхронизация не вернула только что удалённого пользователя.
	mu sync.Mutex
}

func NewService(d Deps) *Service {
	if d.Log == nil {
		d.Log = slog.Default()
	}
	if len(d.DefaultProtocols) == 0 {
		d.DefaultProtocols = []Protocol{AWG, VLESS}
	}
	return &Service{d: d}
}

type CreateInput struct {
	Name      string
	Protocols []Protocol // пусто — DefaultProtocols
}

// Create сохраняет пользователя и сразу включает его в туннеле и Xray.
func (s *Service) Create(ctx context.Context, in CreateInput) (User, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" || utf8.RuneCountInString(name) > maxNameLen {
		return User{}, fmt.Errorf("%w: name must be 1..%d characters", ErrInvalidInput, maxNameLen)
	}
	protos := in.Protocols
	if len(protos) == 0 {
		protos = s.d.DefaultProtocols
	}
	for _, p := range protos {
		if p != AWG && p != VLESS {
			return User{}, fmt.Errorf("%w: unknown protocol %q", ErrInvalidInput, p)
		}
	}

	u := User{ID: uuid.New(), Name: name, Enabled: true}
	if slices.Contains(protos, VLESS) {
		u.VLESS = &VLESSClient{UUID: uuid.New()}
	}
	if slices.Contains(protos, AWG) {
		peer, err := newAWGPeer()
		if err != nil {
			return User{}, err
		}
		u.AWG = &peer
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// Адрес выбирается по занятым в БД; гонку с другим процессом ловит UNIQUE.
	for attempt := 0; ; attempt++ {
		if u.AWG != nil {
			used, err := s.d.Repo.UsedAddresses(ctx)
			if err != nil {
				return User{}, err
			}
			if u.AWG.Address, err = s.d.Pool.Next(used); err != nil {
				return User{}, err
			}
		}
		err := s.d.Repo.Create(ctx, u)
		if errors.Is(err, ErrAddressTaken) && attempt < 3 {
			continue
		}
		if err != nil {
			return User{}, err
		}
		break
	}

	if err := s.apply(ctx, u); err != nil {
		return u, err
	}
	created, err := s.d.Repo.Get(ctx, u.ID)
	if err != nil {
		return u, err
	}
	return created, nil
}

func newAWGPeer() (AWGPeer, error) {
	priv, err := awg.GeneratePrivateKey()
	if err != nil {
		return AWGPeer{}, err
	}
	psk, err := awg.GeneratePresharedKey()
	if err != nil {
		return AWGPeer{}, err
	}
	return AWGPeer{ID: uuid.New(), PrivateKey: priv, PublicKey: priv.PublicKey(), PresharedKey: psk}, nil
}

func (s *Service) Get(ctx context.Context, id uuid.UUID) (User, error) { return s.d.Repo.Get(ctx, id) }

func (s *Service) List(ctx context.Context) ([]User, error) { return s.d.Repo.List(ctx) }

// SetEnabled включает или блокирует пользователя во всех протоколах.
func (s *Service) SetEnabled(ctx context.Context, id uuid.UUID, enabled bool) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.d.Repo.SetEnabled(ctx, id, enabled); err != nil {
		return User{}, err
	}
	u, err := s.d.Repo.Get(ctx, id)
	if err != nil {
		return User{}, err
	}
	if enabled {
		return u, s.apply(ctx, u)
	}
	return u, s.unapply(ctx, u)
}

// Delete удаляет пользователя из БД, туннеля и Xray.
func (s *Service) Delete(ctx context.Context, id uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	u, err := s.d.Repo.Get(ctx, id)
	if err != nil {
		return err
	}
	if err := s.d.Repo.Delete(ctx, id); err != nil {
		return err
	}
	return s.unapply(ctx, u)
}

// AWGConfig — текст .conf для AmneziaVPN / AmneziaWG.
func (s *Service) AWGConfig(ctx context.Context, id uuid.UUID) (string, error) {
	u, err := s.d.Repo.Get(ctx, id)
	if err != nil {
		return "", err
	}
	if u.AWG == nil {
		return "", fmt.Errorf("%w: awg", ErrNoProtocol)
	}
	p := s.d.AWG
	return awg.ClientConfig{
		PrivateKey:   u.AWG.PrivateKey,
		Address:      u.AWG.Address,
		DNS:          p.DNS,
		MTU:          p.MTU,
		Obfuscation:  p.Obfuscation,
		ServerPublic: p.ServerPublic,
		PresharedKey: u.AWG.PresharedKey,
		PSKFromPQ:    u.AWG.PQ(),
		Endpoint:     p.Endpoint,
		AllowedIPs:   p.AllowedIPs,
		Keepalive:    p.Keepalive,
	}.Render(), nil
}

// VLESSLinks — vless://-ссылки для импорта в клиент, по одной на каждый SNI.
func (s *Service) VLESSLinks(ctx context.Context, id uuid.UUID) ([]string, error) {
	u, err := s.d.Repo.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if u.VLESS == nil {
		return nil, fmt.Errorf("%w: vless", ErrNoProtocol)
	}
	return s.d.VLESS.Links(u.VLESS.UUID.String(), u.Name), nil
}

// Stats — живая статистика пользователя из туннеля и Xray.
func (s *Service) Stats(ctx context.Context, id uuid.UUID) (Stats, error) {
	u, err := s.d.Repo.Get(ctx, id)
	if err != nil {
		return Stats{}, err
	}
	var res Stats
	if u.AWG != nil {
		all, err := s.d.Tunnel.Stats()
		if err != nil {
			return Stats{}, err
		}
		st := all[u.AWG.PublicKey]
		res.AWG = &AWGStats{
			Endpoint:      st.Endpoint,
			LastHandshake: st.LastHandshake,
			RxBytes:       st.RxBytes,
			TxBytes:       st.TxBytes,
			Online:        !st.LastHandshake.IsZero() && time.Since(st.LastHandshake) < onlineWindow,
		}
	}
	if u.VLESS != nil {
		all, err := s.d.Proxy.Stats(ctx)
		if err != nil {
			return Stats{}, err
		}
		t := all[u.xrayEmail()]
		res.VLESS = &VLESSStats{UplinkBytes: t.Uplink, DownlinkBytes: t.Downlink}
	}
	return res, nil
}

// TrackActivity раз в interval записывает в БД, когда пользователи последний раз пользовались VPN.
// AWG — по времени handshake, VLESS — по росту трафика с прошлой проверки (время подключения Xray не сообщает).
// Блокируется до отмены ctx.
func (s *Service) TrackActivity(ctx context.Context, interval time.Duration) {
	prev := map[string]int64{} // email Xray → трафик на прошлой проверке
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			if err := s.trackOnce(ctx, prev, now); err != nil && ctx.Err() == nil {
				s.d.Log.Warn("учёт активности пользователей", "err", err)
			}
		}
	}
}

func (s *Service) trackOnce(ctx context.Context, prev map[string]int64, now time.Time) error {
	list, err := s.d.Repo.List(ctx)
	if err != nil {
		return err
	}
	seen := map[uuid.UUID]time.Time{}
	if awgStats, err := s.d.Tunnel.Stats(); err == nil {
		for _, u := range list {
			if u.AWG != nil {
				if hs := awgStats[u.AWG.PublicKey].LastHandshake; !hs.IsZero() {
					seen[u.ID] = hs
				}
			}
		}
	} else {
		s.d.Log.Warn("статистика AWG", "err", err)
	}
	// Лежащий Xray не мешает учёту AWG.
	if vlessStats, err := s.d.Proxy.Stats(ctx); err == nil {
		for _, u := range list {
			if u.VLESS == nil {
				continue
			}
			t := vlessStats[u.xrayEmail()]
			total := t.Uplink + t.Downlink
			// Первое наблюдение — только запоминаем; меньше прошлого — Xray перезапустился.
			if old, ok := prev[u.xrayEmail()]; ok && total > old {
				seen[u.ID] = now
			}
			prev[u.xrayEmail()] = total
		}
	}
	if len(seen) == 0 {
		return nil
	}
	return s.d.Repo.TouchLastSeen(ctx, seen)
}

// SyncAWG загружает всех включённых пользователей в туннель (он пустой после старта).
func (s *Service) SyncAWG(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	list, err := s.d.Repo.List(ctx)
	if err != nil {
		return err
	}
	n := 0
	for _, u := range list {
		if !u.Enabled || u.AWG == nil {
			continue
		}
		if err := s.d.Tunnel.AddPeer(u.AWG.spec()); err != nil {
			return fmt.Errorf("add awg peer %s: %w", u.ID, err)
		}
		n++
	}
	s.d.Log.Info("пиры загружены в туннель AWG", "count", n)
	return nil
}

// SyncVLESS загружает всех включённых пользователей в Xray. Вызывается из
// xray.Watch после каждого (пере)запуска Xray.
func (s *Service) SyncVLESS(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	list, err := s.d.Repo.List(ctx)
	if err != nil {
		return err
	}
	n := 0
	for _, u := range list {
		if !u.Enabled || u.VLESS == nil {
			continue
		}
		if err := s.d.Proxy.AddUser(ctx, u.xrayUser()); err != nil {
			return fmt.Errorf("add vless user %s: %w", u.ID, err)
		}
		n++
	}
	s.d.Log.Info("пользователи загружены в Xray", "count", n)
	return nil
}

// apply включает пользователя в туннеле и Xray. Недоступность Xray не ошибка:
// Watch загрузит пользователя, когда Xray поднимется.
func (s *Service) apply(ctx context.Context, u User) error {
	if !u.Enabled {
		return nil
	}
	if u.AWG != nil {
		if err := s.d.Tunnel.AddPeer(u.AWG.spec()); err != nil {
			return err
		}
	}
	if u.VLESS != nil {
		if err := s.d.Proxy.AddUser(ctx, u.xrayUser()); err != nil {
			if !errors.Is(err, xray.ErrUnavailable) {
				return err
			}
			s.d.Log.Warn("Xray недоступен, пользователь будет добавлен после его запуска", "user", u.ID)
		}
	}
	return nil
}

// unapply отключает пользователя в туннеле и Xray.
func (s *Service) unapply(ctx context.Context, u User) error {
	if u.AWG != nil {
		if err := s.d.Tunnel.RemovePeer(u.AWG.PublicKey); err != nil {
			return err
		}
	}
	if u.VLESS != nil {
		// Если Xray лежит, после запуска он и так не получит этого пользователя.
		if err := s.d.Proxy.RemoveUser(ctx, u.xrayEmail()); err != nil && !errors.Is(err, xray.ErrUnavailable) {
			return err
		}
	}
	return nil
}

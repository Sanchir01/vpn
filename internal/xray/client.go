package xray

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	handlercmd "github.com/xtls/xray-core/app/proxyman/command"
	statscmd "github.com/xtls/xray-core/app/stats/command"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy/vless"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

// ErrUnavailable — Xray не отвечает (не запущен или перезапускается).
// Пользователи догрузятся автоматически, когда он поднимется (см. Watch).
var ErrUnavailable = errors.New("xray: api unavailable")

// User — VLESS-клиент. Email — уникальный ключ пользователя в Xray (по нему же
// считается статистика), у нас это id пользователя.
type User struct {
	Email string
	UUID  string
}

// Traffic — счётчики трафика пользователя с момента запуска Xray.
type Traffic struct {
	Uplink   int64
	Downlink int64
}

// Proxy — абстракция над сервером Xray (позволяет подменять его в тестах
// и запускать API без Xray).
type Proxy interface {
	AddUser(ctx context.Context, u User) error
	RemoveUser(ctx context.Context, email string) error
	Stats(ctx context.Context) (map[string]Traffic, error)
}

// Client — Proxy поверх gRPC API Xray.
type Client struct {
	conn    *grpc.ClientConn
	handler handlercmd.HandlerServiceClient
	stats   statscmd.StatsServiceClient
	tags    []string // inbound'ы, в которые добавляются пользователи
}

// Dial создаёт клиента. Соединение ленивое: Xray может подняться позже.
// tags — inbound'ы для пользователей; по умолчанию только InboundTag.
func Dial(addr string, tags ...string) (*Client, error) {
	if len(tags) == 0 {
		tags = []string{InboundTag}
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, fmt.Errorf("xray: dial api: %w", err)
	}
	return &Client{
		conn:    conn,
		handler: handlercmd.NewHandlerServiceClient(conn),
		stats:   statscmd.NewStatsServiceClient(conn),
		tags:    tags,
	}, nil
}

// AddUser добавляет пользователя; уже существующий — не ошибка.
func (c *Client) AddUser(ctx context.Context, u User) error {
	for _, tag := range c.tags {
		flow := Flow
		if tag == XHTTPInboundTag {
			flow = "" // Vision без VLESS Encryption на XHTTP не работает, а аккаунт с Vision отклонит клиента без flow
		}
		op := &handlercmd.AddUserOperation{User: &protocol.User{
			Email: u.Email,
			Account: serial.ToTypedMessage(&vless.Account{
				Id:         u.UUID,
				Flow:       flow,
				Encryption: "none",
			}),
		}}
		_, err := c.handler.AlterInbound(ctx, &handlercmd.AlterInboundRequest{
			Tag:       tag,
			Operation: serial.ToTypedMessage(op),
		})
		if err != nil && !strings.Contains(err.Error(), "already exists") {
			return wrapErr("add user", err)
		}
	}
	return nil
}

// RemoveUser удаляет пользователя; отсутствующий — не ошибка.
func (c *Client) RemoveUser(ctx context.Context, email string) error {
	for _, tag := range c.tags {
		_, err := c.handler.AlterInbound(ctx, &handlercmd.AlterInboundRequest{
			Tag:       tag,
			Operation: serial.ToTypedMessage(&handlercmd.RemoveUserOperation{Email: email}),
		})
		if err != nil && !strings.Contains(err.Error(), "not found") {
			return wrapErr("remove user", err)
		}
	}
	return nil
}

// Stats возвращает трафик по email. Счётчики обнуляются при перезапуске Xray.
func (c *Client) Stats(ctx context.Context) (map[string]Traffic, error) {
	resp, err := c.stats.QueryStats(ctx, &statscmd.QueryStatsRequest{Pattern: "user>>>"})
	if err != nil {
		return nil, wrapErr("query stats", err)
	}
	res := map[string]Traffic{}
	for _, s := range resp.GetStat() {
		// user>>>EMAIL>>>traffic>>>uplink
		parts := strings.Split(s.GetName(), ">>>")
		if len(parts) != 4 || parts[0] != "user" || parts[2] != "traffic" {
			continue
		}
		t := res[parts[1]]
		switch parts[3] {
		case "uplink":
			t.Uplink = s.GetValue()
		case "downlink":
			t.Downlink = s.GetValue()
		}
		res[parts[1]] = t
	}
	return res, nil
}

// Uptime — время работы процесса Xray; по его уменьшению Watch замечает перезапуск.
func (c *Client) Uptime(ctx context.Context) (time.Duration, error) {
	resp, err := c.stats.GetSysStats(ctx, &statscmd.SysStatsRequest{})
	if err != nil {
		return 0, wrapErr("sys stats", err)
	}
	return time.Duration(resp.GetUptime()) * time.Second, nil
}

func (c *Client) Close() error { return c.conn.Close() }

func wrapErr(op string, err error) error {
	if status.Code(err) == codes.Unavailable {
		return fmt.Errorf("%w: %s: %v", ErrUnavailable, op, err)
	}
	return fmt.Errorf("xray: %s: %w", op, err)
}

// NoopProxy — заглушка для разработки без Xray.
type NoopProxy struct {
	mu    sync.Mutex
	users map[string]struct{}
}

func NewNoopProxy() *NoopProxy { return &NoopProxy{users: map[string]struct{}{}} }

func (n *NoopProxy) AddUser(_ context.Context, u User) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.users[u.Email] = struct{}{}
	return nil
}

func (n *NoopProxy) RemoveUser(_ context.Context, email string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.users, email)
	return nil
}

func (n *NoopProxy) Stats(context.Context) (map[string]Traffic, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	res := make(map[string]Traffic, len(n.users))
	for e := range n.users {
		res[e] = Traffic{}
	}
	return res, nil
}

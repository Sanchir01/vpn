// Package ipam выдаёт клиентам адреса внутри VPN-подсети.
package ipam

import (
	"errors"
	"fmt"
	"net/netip"
)

var ErrExhausted = errors.New("ipam: no free addresses in subnet")

// Pool — IPv4-подсеть VPN. Первый адрес хоста (.1) занимает сервер.
type Pool struct {
	subnet netip.Prefix
	server netip.Addr
}

func New(subnet string) (*Pool, error) {
	p, err := netip.ParsePrefix(subnet)
	if err != nil {
		return nil, fmt.Errorf("ipam: parse subnet: %w", err)
	}
	p = p.Masked()
	if !p.Addr().Is4() {
		return nil, errors.New("ipam: only IPv4 subnets are supported")
	}
	if p.Bits() > 30 {
		return nil, errors.New("ipam: subnet is too small, need at least /30")
	}
	return &Pool{subnet: p, server: p.Addr().Next()}, nil
}

// Subnet — сама подсеть (например 10.8.0.0/24).
func (p *Pool) Subnet() netip.Prefix { return p.subnet }

// ServerPrefix — адрес сервера с маской подсети (например 10.8.0.1/24), вешается на интерфейс.
func (p *Pool) ServerPrefix() netip.Prefix { return netip.PrefixFrom(p.server, p.subnet.Bits()) }

// Next возвращает наименьший свободный адрес клиента (/32), пропуская сеть, сервер и broadcast.
func (p *Pool) Next(used []netip.Addr) (netip.Prefix, error) {
	taken := make(map[netip.Addr]bool, len(used))
	for _, a := range used {
		taken[a] = true
	}
	broadcast := lastAddr(p.subnet)
	for a := p.server.Next(); p.subnet.Contains(a) && a != broadcast; a = a.Next() {
		if !taken[a] {
			return netip.PrefixFrom(a, 32), nil
		}
	}
	return netip.Prefix{}, ErrExhausted
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	hostBits := 32 - p.Bits()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	v |= (1 << hostBits) - 1
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

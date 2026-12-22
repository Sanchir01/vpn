package awg

import (
	"fmt"
	"net/netip"
	"strings"
)

// ClientConfig — всё, что нужно для .conf, который импортируется в
// AmneziaVPN / AmneziaWG (Windows, macOS, Android, iOS, Linux awg-quick).
type ClientConfig struct {
	PrivateKey   Key
	Address      netip.Prefix
	DNS          []string
	MTU          int
	Obfuscation  Obfuscation
	ServerPublic Key
	PresharedKey Key
	Endpoint     string
	AllowedIPs   []string
	// Keepalive — интервал PersistentKeepalive в секундах, число или диапазон "25-35".
	Keepalive string
}

// Render возвращает текст конфигурации в формате awg-quick.
func (c ClientConfig) Render() string {
	var b strings.Builder
	o := c.Obfuscation

	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", c.PrivateKey)
	fmt.Fprintf(&b, "Address = %s\n", c.Address)
	if len(c.DNS) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(c.DNS, ", "))
	}
	if c.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", c.MTU)
	}
	fmt.Fprintf(&b, "Jc = %d\nJmin = %d\nJmax = %d\n", o.Jc, o.Jmin, o.Jmax)
	fmt.Fprintf(&b, "S1 = %d\nS2 = %d\nS3 = %d\nS4 = %d\n", o.S1, o.S2, o.S3, o.S4)
	fmt.Fprintf(&b, "H1 = %s\nH2 = %s\nH3 = %s\nH4 = %s\n", o.H1, o.H2, o.H3, o.H4)
	if o.I1 != "" {
		fmt.Fprintf(&b, "I1 = %s\n", o.I1)
	}
	fmt.Fprintf(&b, "HeaderProtectionKey = %s\nRandomTrailers = on\nDisableCookies = on\n", o.HeaderProtectionKey)
	// Отправительские диапазоны: рандомизируются при запуске сервера, в БД не хранятся.
	// Уже выданные конфиги сохраняют свои значения и продолжают работать.
	for _, p := range o.senderParams() {
		if p[1] != "" {
			fmt.Fprintf(&b, "%s = %s\n", awgQuickKey(p[0]), p[1])
		}
	}

	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", c.ServerPublic)
	fmt.Fprintf(&b, "PresharedKey = %s\n", c.PresharedKey)
	fmt.Fprintf(&b, "Endpoint = %s\n", c.Endpoint)
	fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(c.AllowedIPs, ", "))
	if c.Keepalive != "" {
		fmt.Fprintf(&b, "PersistentKeepalive = %s\n", c.Keepalive)
	}
	return b.String()
}

// awgQuickKey переводит UAPI-ключ (content_padding_addition) в формат awg-quick
// (ContentPaddingAddition).
func awgQuickKey(uapiKey string) string {
	parts := strings.Split(uapiKey, "_")
	for i, p := range parts {
		if p != "" {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, "")
}

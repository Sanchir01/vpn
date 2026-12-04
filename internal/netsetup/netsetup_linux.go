//go:build linux

package netsetup

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
)

// Configure требует root или CAP_NET_ADMIN и утилиты ip, iptables.
func Configure(opts Options, log *slog.Logger) (Teardown, error) {
	wan := opts.WAN
	if wan == "" {
		var err error
		if wan, err = defaultRouteInterface(); err != nil {
			return nil, err
		}
	}
	log.Info("configuring network", "iface", opts.Interface, "addr", opts.ServerPrefix, "wan", wan)

	if err := run("ip", "address", "replace", opts.ServerPrefix.String(), "dev", opts.Interface); err != nil {
		return nil, err
	}
	if err := run("ip", "link", "set", "up", "dev", opts.Interface); err != nil {
		return nil, err
	}
	// В Docker /proc/sys только для чтения: ip_forward включается через sysctls в compose.
	if cur, _ := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); strings.TrimSpace(string(cur)) != "1" {
		if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644); err != nil {
			return nil, fmt.Errorf("enable ip_forward: %w", err)
		}
	}

	subnet := opts.Subnet.String()
	rules := [][]string{
		{"-t", "nat", "POSTROUTING", "-s", subnet, "-o", wan, "-j", "MASQUERADE"},
		{"-t", "filter", "FORWARD", "-i", opts.Interface, "-j", "ACCEPT"},
		{"-t", "filter", "FORWARD", "-o", opts.Interface, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
		// Клиентские TCP-сессии с MTU туннеля меньше обычного: подрезаем MSS, иначе "висят" сайты.
		{"-t", "mangle", "FORWARD", "-o", opts.Interface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"},
		{"-t", "mangle", "FORWARD", "-i", opts.Interface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"},
	}

	var added [][]string
	teardown := func() error {
		var errs []error
		for i := len(added) - 1; i >= 0; i-- {
			if err := iptables("-D", added[i]); err != nil {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	}

	for _, r := range rules {
		if iptables("-C", r) == nil {
			continue // правило уже есть (например, после падения) — не дублируем
		}
		if err := iptables("-I", r); err != nil {
			_ = teardown()
			return nil, err
		}
		added = append(added, r)
	}
	return teardown, nil
}

// iptables вызывает iptables <-t table> <op> <chain> <spec...>.
func iptables(op string, rule []string) error {
	args := append([]string{rule[0], rule[1], op}, rule[2:]...)
	return run("iptables", append([]string{"-w"}, args...)...)
}

func defaultRouteInterface() (string, error) {
	out, err := exec.Command("ip", "-4", "route", "show", "default").Output()
	if err != nil {
		return "", fmt.Errorf("detect default route: %w", err)
	}
	f := strings.Fields(string(out))
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "dev" {
			return f[i+1], nil
		}
	}
	return "", errors.New("detect default route: no default IPv4 route, set awg.wan_interface")
}

func run(name string, args ...string) error {
	var stderr bytes.Buffer
	cmd := exec.Command(name, args...)
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

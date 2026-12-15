// Package reach checks TCP ports and, when permitted, ICMP echo.
package reach

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"

	"github.com/trawn3333/dinf/internal/model"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// CommonPorts are the light-touch TCP checks used outside --quick.
var CommonPorts = []int{22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 8080, 8443}

// WebPorts are checked even in --quick.
var WebPorts = []int{80, 443}

// Scan opens one TCP connection per port.
func Scan(ctx context.Context, ip string, ports []int, timeout time.Duration) []model.Port {
	if timeout <= 0 {
		timeout = 1200 * time.Millisecond
	}
	out := make([]model.Port, 0, len(ports))
	for _, p := range ports {
		if ctx.Err() != nil {
			break
		}
		out = append(out, dialPort(ctx, ip, p, timeout))
	}
	return out
}

func dialPort(ctx context.Context, ip string, port int, timeout time.Duration) model.Port {
	res := model.Port{Port: port, State: "filtered"}
	d := net.Dialer{Timeout: timeout}
	start := time.Now()
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := d.DialContext(cctx, "tcp", net.JoinHostPort(ip, fmt.Sprint(port)))
	if err != nil {
		res.State = classifyDial(err)
		res.Open = false
		return res
	}
	conn.Close()
	res.Open = true
	res.State = "open"
	res.LatencyMS = time.Since(start).Milliseconds()
	if res.LatencyMS < 0 {
		res.LatencyMS = 0
	}
	return res
}

func classifyDial(err error) string {
	if err == nil {
		return "open"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "filtered"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "filtered"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "closed"
	}
	return "filtered"
}

// Ping sends one ICMP echo. mode is "raw" or "unprivileged".
func Ping(ctx context.Context, ip string, mode string, timeout time.Duration) (model.Ping, error) {
	out := model.Ping{Method: mode}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return out, fmt.Errorf("invalid ip")
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	v4 := parsed.To4()
	if v4 == nil {
		return ping6(ctx, parsed, mode, timeout)
	}
	network := "udp4"
	if mode == "raw" {
		network = "ip4:icmp"
	}
	c, err := icmp.ListenPacket(network, "0.0.0.0")
	if err != nil {
		return out, err
	}
	defer c.Close()
	msg := icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Code: 0,
		Body: &icmp.Echo{ID: os.Getpid() & 0xffff, Seq: 1, Data: []byte("dinf-ping")},
	}
	wb, err := msg.Marshal(nil)
	if err != nil {
		return out, err
	}
	var dst net.Addr
	if network == "udp4" {
		dst = &net.UDPAddr{IP: v4}
	} else {
		dst = &net.IPAddr{IP: v4}
	}
	deadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = c.SetReadDeadline(deadline)
	start := time.Now()
	if mode == "raw" {
		pc := c.IPv4PacketConn()
		_ = pc.SetControlMessage(ipv4.FlagTTL, true)
		if _, err := pc.WriteTo(wb, nil, dst); err != nil {
			out.Error = err.Error()
			return out, err
		}
		buf := make([]byte, 1500)
		n, cm, _, err := pc.ReadFrom(buf)
		if err != nil {
			out.Error = err.Error()
			return out, err
		}
		if cm != nil {
			out.TTL = cm.TTL
		}
		if _, ok := echoReply(buf[:n]); !ok {
			out.Error = "unexpected icmp reply"
			return out, errors.New(out.Error)
		}
		out.Reachable = true
		out.RTTMS = time.Since(start).Milliseconds()
		return out, nil
	}
	if _, err := c.WriteTo(wb, dst); err != nil {
		out.Error = err.Error()
		return out, err
	}
	buf := make([]byte, 1500)
	n, _, err := c.ReadFrom(buf)
	if err != nil {
		out.Error = err.Error()
		return out, err
	}
	if _, ok := echoReply(buf[:n]); !ok {
		out.Error = "unexpected icmp reply"
		return out, errors.New(out.Error)
	}
	out.Reachable = true
	out.RTTMS = time.Since(start).Milliseconds()
	return out, nil
}

func echoReply(b []byte) (icmp.Message, bool) {
	m, err := icmp.ParseMessage(1, b)
	if err != nil || m == nil {
		return icmp.Message{}, false
	}
	if m.Type != ipv4.ICMPTypeEchoReply {
		return *m, false
	}
	return *m, true
}

func ping6(ctx context.Context, ip net.IP, mode string, timeout time.Duration) (model.Ping, error) {
	out := model.Ping{Method: mode}
	network := "udp6"
	if mode == "raw" {
		network = "ip6:ipv6-icmp"
	}
	c, err := icmp.ListenPacket(network, "::")
	if err != nil {
		return out, err
	}
	defer c.Close()
	msg := icmp.Message{
		Type: ipv6.ICMPTypeEchoRequest,
		Code: 0,
		Body: &icmp.Echo{ID: os.Getpid() & 0xffff, Seq: 1, Data: []byte("dinf-ping")},
	}
	wb, err := msg.Marshal(nil)
	if err != nil {
		return out, err
	}
	var dst net.Addr
	if network == "udp6" {
		dst = &net.UDPAddr{IP: ip}
	} else {
		dst = &net.IPAddr{IP: ip}
	}
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	start := time.Now()
	if _, err := c.WriteTo(wb, dst); err != nil {
		out.Error = err.Error()
		return out, err
	}
	buf := make([]byte, 1500)
	n, _, err := c.ReadFrom(buf)
	if err != nil {
		out.Error = err.Error()
		return out, err
	}
	parsed, perr := icmp.ParseMessage(58, buf[:n])
	if perr != nil || parsed.Type != ipv6.ICMPTypeEchoReply {
		out.Error = "unexpected icmpv6 reply"
		return out, errors.New(out.Error)
	}
	out.Reachable = true
	out.RTTMS = time.Since(start).Milliseconds()
	_ = ctx
	return out, nil
}

// Banner reads the first line a service sends, used for SSH.
func Banner(ctx context.Context, ip string, port int, timeout time.Duration) (string, error) {
	d := net.Dialer{Timeout: timeout}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := d.DialContext(cctx, "tcp", net.JoinHostPort(ip, fmt.Sprint(port)))
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if n == 0 && err != nil {
		return "", err
	}
	return string(buf[:n]), nil
}

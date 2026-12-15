// Package priv detects whether this process can open a raw ICMP socket.
package priv

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"

	"github.com/trawn3333/dinf/internal/model"
	"golang.org/x/net/icmp"
)

// Status is the privilege picture for this process.
type Status struct {
	UID           int
	EUID          int
	Root          bool
	CAPNetRaw     bool
	ICMPMode      string
	TTLObservable bool
	RawICMP       bool
}

// Detect tries raw ICMP first, then the unprivileged datagram socket.
// ICMPMode is raw, unprivileged, or unavailable.
func Detect() Status {
	st := Status{
		UID:      os.Getuid(),
		EUID:     os.Geteuid(),
		Root:     os.Geteuid() == 0,
		ICMPMode: "unavailable",
	}
	st.CAPNetRaw = capNetRaw()
	if canListen("ip4:icmp", "0.0.0.0") {
		st.ICMPMode = "raw"
		st.TTLObservable = true
		st.RawICMP = true
		st.CAPNetRaw = true
		return st
	}
	if canListen("udp4", "0.0.0.0") {
		st.ICMPMode = "unprivileged"
	}
	return st
}

func canListen(network, addr string) bool {
	c, err := icmp.ListenPacket(network, addr)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func capNetRaw() bool {
	if os.Geteuid() == 0 {
		return true
	}
	if runtime.GOOS != "linux" {
		return false
	}
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		hexpart := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
		if len(hexpart) > 16 {
			hexpart = hexpart[len(hexpart)-16:]
		}
		v, err := strconv.ParseUint(hexpart, 16, 64)
		if err != nil {
			return false
		}
		const bit = uint64(1) << 13
		return v&bit != 0
	}
	return false
}

// Model converts the status into the report object.
func (s Status) Model() model.Privileges {
	return model.Privileges{
		UID:           s.UID,
		EUID:          s.EUID,
		Root:          s.Root,
		CAPNetRaw:     s.CAPNetRaw,
		ICMPMode:      s.ICMPMode,
		TTLObservable: s.TTLObservable,
	}
}

// Warnings explains which privileged checks will be skipped.
func Warnings(s Status) []model.Warning {
	switch s.ICMPMode {
	case "raw":
		return nil
	case "unprivileged":
		return []model.Warning{{
			Code:    "ttl_requires_raw",
			Check:   "ttl_os_hint",
			Message: "TTL-based OS hints were skipped because only an unprivileged ICMP socket is available, which does not expose the IP TTL. " + enableHint() + " Ping itself ran without a raw socket.",
		}}
	default:
		return []model.Warning{{
			Code:    "icmp_unavailable",
			Check:   "icmp_ping",
			Message: "ICMP ping and TTL-based OS hints were skipped because this process cannot open a raw ICMP socket, and unprivileged ICMP is not permitted. " + enableHint() + " TCP connect checks do not need extra privileges. dinf does not send SYN probes.",
		}}
	}
}

// Skipped is the machine-readable form of Warnings.
func Skipped(s Status) []model.Skipped {
	switch s.ICMPMode {
	case "raw":
		return nil
	case "unprivileged":
		return []model.Skipped{{
			Check:  "ttl_os_hint",
			Reason: "raw ICMP socket is not available; unprivileged ping does not expose TTL",
		}}
	default:
		return []model.Skipped{
			{Check: "icmp_ping", Reason: "raw ICMP is not permitted and unprivileged ICMP is unavailable"},
			{Check: "ttl_os_hint", Reason: "TTL observation needs a raw ICMP socket (root or CAP_NET_RAW)"},
		}
	}
}

// RequireRootError is the message for --require-root / --privileged.
func RequireRootError(s Status) string {
	return fmt.Sprintf("raw ICMP is not available (icmp_mode=%s). %s", s.ICMPMode, enableHint())
}

func enableHint() string {
	if runtime.GOOS == "linux" {
		return "Re-run with sudo, or grant CAP_NET_RAW: sudo setcap cap_net_raw+ep <path-to-dinf>."
	}
	return "Re-run with sudo. ICMP ping and TTL-based OS hints need permission to open a raw socket."
}

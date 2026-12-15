package infer

import (
	"fmt"
	"regexp"
	"strings"
)

// OSGuess is a best-effort operating-system inference.
type OSGuess struct {
	Guess      string
	Confidence string
	Evidence   string
	OK         bool
}

var sshOS = regexp.MustCompile(`(?i)(ubuntu|debian|raspbian|centos|rocky|alma(?:linux)?|red\s?hat|fedora|freebsd|openbsd|netbsd|windows|darwin|amzn|amazon)`)

// SSH parses an SSH banner such as "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6".
func SSH(banner string) OSGuess {
	line := strings.TrimSpace(banner)
	if !strings.HasPrefix(line, "SSH-") {
		return OSGuess{}
	}
	low := strings.ToLower(line)
	if strings.Contains(low, "windows") || strings.Contains(low, "openssh_for_windows") {
		return OSGuess{Guess: "Windows", Confidence: "high", Evidence: line, OK: true}
	}
	if m := sshOS.FindString(line); m != "" {
		return OSGuess{Guess: "Unix-like (" + prettyOS(m) + ")", Confidence: "high", Evidence: line, OK: true}
	}
	if strings.Contains(low, "openssh") {
		return OSGuess{Guess: "Unix-like", Confidence: "low", Evidence: line, OK: true}
	}
	return OSGuess{Guess: "unknown SSH implementation", Confidence: "low", Evidence: line, OK: true}
}

func prettyOS(s string) string {
	switch strings.ToLower(strings.ReplaceAll(s, " ", "")) {
	case "ubuntu":
		return "Ubuntu"
	case "debian":
		return "Debian"
	case "raspbian":
		return "Raspberry Pi OS"
	case "centos":
		return "CentOS"
	case "rocky":
		return "Rocky Linux"
	case "alma", "almalinux":
		return "AlmaLinux"
	case "redhat":
		return "Red Hat"
	case "fedora":
		return "Fedora"
	case "freebsd":
		return "FreeBSD"
	case "openbsd":
		return "OpenBSD"
	case "netbsd":
		return "NetBSD"
	case "darwin":
		return "macOS"
	case "amzn", "amazon":
		return "Amazon Linux"
	default:
		return s
	}
}

// ServerHeader infers an OS only when the Server header actually names one.
func ServerHeader(server string) OSGuess {
	s := strings.TrimSpace(server)
	low := strings.ToLower(s)
	switch {
	case strings.Contains(low, "microsoft-iis"), strings.Contains(low, "win32"), strings.Contains(low, "win64"):
		return OSGuess{Guess: "Windows", Confidence: "medium", Evidence: "Server: " + s, OK: true}
	case strings.Contains(low, "ubuntu"):
		return OSGuess{Guess: "Unix-like (Ubuntu)", Confidence: "medium", Evidence: "Server: " + s, OK: true}
	case strings.Contains(low, "debian"):
		return OSGuess{Guess: "Unix-like (Debian)", Confidence: "medium", Evidence: "Server: " + s, OK: true}
	case strings.Contains(low, "centos"):
		return OSGuess{Guess: "Unix-like (CentOS)", Confidence: "medium", Evidence: "Server: " + s, OK: true}
	default:
		return OSGuess{}
	}
}

// TTL guesses the initial TTL class from an observed remaining TTL.
// The distance in hops is unknown, so confidence is low.
func TTL(ttl int) OSGuess {
	if ttl <= 0 || ttl > 255 {
		return OSGuess{}
	}
	var initial int
	var guess string
	switch {
	case ttl <= 64:
		initial, guess = 64, "Linux/Unix"
	case ttl <= 128:
		initial, guess = 128, "Windows"
	default:
		initial, guess = 255, "network device"
	}
	return OSGuess{
		Guess:      guess,
		Confidence: "low",
		Evidence:   fmt.Sprintf("observed TTL %d, guessed initial TTL %d", ttl, initial),
		OK:         true,
	}
}

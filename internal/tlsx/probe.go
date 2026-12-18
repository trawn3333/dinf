// Package tlsx reads a certificate without trusting it, then checks the chain separately.
package tlsx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"time"

	"github.com/trawn3333/dinf/internal/model"
	"github.com/trawn3333/dinf/internal/normalize"
	"github.com/trawn3333/dinf/internal/stable"
)

// Probe dials host:443 and records the negotiated parameters and leaf certificate.
func Probe(ctx context.Context, host string) model.TLS {
	var out model.TLS
	_ = stable.Do(ctx, func() error {
		out = probeOnce(ctx, host)
		if out.Error != "" && out.Protocol == "" && stable.Transient(errString(out.Error)) {
			return errString(out.Error)
		}
		return nil
	})
	out.Error = stable.SanitizeError(out.Error)
	out.VerifyError = stable.SanitizeError(out.VerifyError)
	if out.Error != "" && out.Protocol == "" {
		out.Error = "failed to retrieve: " + out.Error
	}
	return out
}

type errString string

func (e errString) Error() string { return string(e) }

func probeOnce(ctx context.Context, host string) model.TLS {
	out := model.TLS{Host: host, Port: 443, SANs: []string{}}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, "443"))
	if err != nil {
		out.Error = err.Error()
		return out
	}
	defer conn.Close()
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
	})
	_ = tlsConn.SetDeadline(time.Now().Add(6 * time.Second))
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		out.Error = err.Error()
		return out
	}
	state := tlsConn.ConnectionState()
	out.Protocol = versionName(state.Version)
	out.Cipher = tls.CipherSuiteName(state.CipherSuite)
	if len(state.PeerCertificates) == 0 {
		out.Error = "no certificate"
		return out
	}
	leaf := state.PeerCertificates[0]
	out.Issuer = leaf.Issuer.String()
	out.Subject = leaf.Subject.String()
	out.NotBefore = leaf.NotBefore.UTC().Format(time.RFC3339)
	out.NotAfter = leaf.NotAfter.UTC().Format(time.RFC3339)
	out.SelfSigned = leaf.CheckSignatureFrom(leaf) == nil || leaf.Issuer.String() == leaf.Subject.String()
	seen := map[string]struct{}{}
	for _, name := range leaf.DNSNames {
		n := normalize.Host(name)
		if n == "" {
			continue
		}
		if _, ok := seen[n]; ok {
			continue
		}
		seen[n] = struct{}{}
		out.SANs = append(out.SANs, n)
	}
	for _, ip := range leaf.IPAddresses {
		s := ip.String()
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out.SANs = append(out.SANs, s)
	}
	if out.SANs == nil {
		out.SANs = []string{}
	}
	if verr := verify(host, state.PeerCertificates); verr != nil {
		out.VerifyError = verr.Error()
	}
	return out
}

func verify(host string, certs []*x509.Certificate) error {
	if len(certs) == 0 {
		return fmt.Errorf("no certificate")
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	_, err = certs[0].Verify(x509.VerifyOptions{
		DNSName:       host,
		Roots:         roots,
		Intermediates: inter,
	})
	return err
}

func versionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLSv1.3"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS10:
		return "TLSv1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

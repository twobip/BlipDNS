package dnsserver

import (
	"crypto/tls"
	"testing"

	"github.com/twobip/BlipDNS/internal/certgen"
)

// TestCertTLSConfigNegotiatesHybridKEM guards the explicit CurvePreferences
// list: dropping X25519MLKEM768 silently downgrades TLS 1.3 to classical X25519.
func TestCertTLSConfigNegotiatesHybridKEM(t *testing.T) {
	certPEM, keyPEM, err := certgen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{}
	s.SetTLSCert(&cert)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", s.certTLSConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		done <- c.(*tls.Conn).Handshake()
	}()

	c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
	})
	if err != nil {
		t.Fatalf("handshake with X25519MLKEM768 only: %v", err)
	}
	defer c.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	if got := c.ConnectionState().CurveID; got != tls.X25519MLKEM768 {
		t.Fatalf("negotiated curve %v, want X25519MLKEM768", got)
	}
}

func TestTLSConfigForHardened(t *testing.T) {
	cfg := TLSConfigFor(&tls.Certificate{})
	if cfg == nil || cfg.MinVersion != tls.VersionTLS12 || len(cfg.CipherSuites) == 0 {
		t.Fatalf("TLSConfigFor = %+v, want hardened config", cfg)
	}
	if TLSConfigFor(nil) != nil {
		t.Fatal("TLSConfigFor(nil) should be nil")
	}
}

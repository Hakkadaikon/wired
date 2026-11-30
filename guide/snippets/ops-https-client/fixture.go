// The local stand-in for the internet that ops-https-client fetches from
// (the runner starts it before the snippet): a test CA written to ca.pem,
// an HTTPS server on TCP addr for api.guide.test signed by it, and a DNS
// server on UDP addr that answers every A query with 127.0.0.1.
// Usage: fixture 127.0.0.1:4434
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"time"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

// cert signs a certificate for tmpl with parent's key (self-signed when
// parent is nil) and returns it with its own new P-256 key.
func cert(tmpl, parent *x509.Certificate, signer *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	if parent == nil {
		parent, signer = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	check(err)
	c, err := x509.ParseCertificate(der)
	check(err)
	return c, key
}

// The CA (its certificate goes to ca.pem) and the api.guide.test leaf.
func pki() tls.Certificate {
	from, to := time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour)
	ca, caKey := cert(&x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "wired guide test CA"},
		NotBefore: from, NotAfter: to, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, nil)
	leaf, key := cert(&x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "api.guide.test"},
		NotBefore: from, NotAfter: to, DNSNames: []string{"api.guide.test"},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, ca, caKey)
	check(os.WriteFile("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}), 0o644))
	return tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key}
}

// RFC 1035 4.1: the reply to one A query, one answer 127.0.0.1 (a pointer
// to the question name); nil for anything else.
func dnsReply(q []byte) []byte {
	i := 12
	for i < len(q) && q[i] != 0 {
		i += int(q[i]) + 1
	}
	end := i + 5 // the root byte, QTYPE, QCLASS
	if len(q) < end || binary.BigEndian.Uint16(q[4:]) != 1 || binary.BigEndian.Uint16(q[i+1:]) != 1 {
		return nil
	}
	r := append([]byte{}, q[:end]...)
	binary.BigEndian.PutUint16(r[2:], 0x8180) // QR, RD, RA, NOERROR
	binary.BigEndian.PutUint16(r[6:], 1)      // ANCOUNT
	binary.BigEndian.PutUint32(r[8:], 0)      // NSCOUNT, ARCOUNT
	return append(r, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1)
}

func main() {
	addr := os.Args[1]
	ln, err := tls.Listen("tcp", addr, &tls.Config{Certificates: []tls.Certificate{pki()}})
	check(err)
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/nostr.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		w.Write([]byte(`{"names":{"alice":"b0635d6a9851d3aed0cd6c495b282167acf761729078d975fc341b22650b07b9"}}`))
	})
	go func() { check(http.Serve(ln, mux)) }()
	// Bound last: the runner starts the snippet once this UDP port is bound.
	udp, err := net.ListenPacket("udp", addr)
	check(err)
	buf := make([]byte, 512)
	for {
		n, from, err := udp.ReadFrom(buf)
		check(err)
		if r := dnsReply(buf[:n]); r != nil {
			udp.WriteTo(r, from)
		}
	}
}

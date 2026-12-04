package tlsutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/ojuny-project/nix-builder-discovery/internal/identity"
)

func identities(t *testing.T) (*identity.Identity, *identity.Identity, tls.Certificate, tls.Certificate) {
	t.Helper()
	serverIdentity, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("server identity: %v", err)
	}
	clientIdentity, err := identity.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("client identity: %v", err)
	}
	serverCertificate, err := serverIdentity.TLSCertificate()
	if err != nil {
		t.Fatalf("server certificate: %v", err)
	}
	clientCertificate, err := clientIdentity.TLSCertificate()
	if err != nil {
		t.Fatalf("client certificate: %v", err)
	}
	return serverIdentity, clientIdentity, serverCertificate, clientCertificate
}

func handshake(serverConfig, clientConfig *tls.Config) (error, error) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	deadline := time.Now().Add(5 * time.Second)
	clientConn.SetDeadline(deadline)
	serverConn.SetDeadline(deadline)

	server := tls.Server(serverConn, serverConfig)
	client := tls.Client(clientConn, clientConfig)

	serverErrors := make(chan error, 1)
	go func() { serverErrors <- server.Handshake() }()

	clientErr := client.Handshake()
	serverErr := <-serverErrors
	return clientErr, serverErr
}

func TestPinnedHandshake(t *testing.T) {
	serverIdentity, clientIdentity, serverCertificate, clientCertificate := identities(t)
	serverConfig := ServerConfig(serverCertificate)
	clientConfig := ClientConfig(clientCertificate, serverIdentity.Fingerprint())

	// INVENTORY: tls.1.1
	if serverConfig.ClientAuth != tls.RequireAnyClientCert {
		t.Fatalf("ClientAuth = %v, want RequireAnyClientCert", serverConfig.ClientAuth)
	}

	// INVENTORY: tls.1.2
	if serverConfig.MinVersion != tls.VersionTLS13 {
		t.Fatalf("server MinVersion = %x, want TLS 1.3", serverConfig.MinVersion)
	}

	// INVENTORY: tls.2.2
	if !clientConfig.InsecureSkipVerify {
		t.Fatal("client does not skip chain verification")
	}
	if clientConfig.VerifyPeerCertificate == nil {
		t.Fatal("client has no fingerprint verifier")
	}

	// INVENTORY: tls.2.1
	if len(clientConfig.Certificates) != 1 {
		t.Fatalf("client certificates = %d, want the device certificate", len(clientConfig.Certificates))
	}

	// INVENTORY: tls.2.6
	if clientConfig.MinVersion != tls.VersionTLS13 {
		t.Fatalf("client MinVersion = %x, want TLS 1.3", clientConfig.MinVersion)
	}

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	deadline := time.Now().Add(5 * time.Second)
	clientConn.SetDeadline(deadline)
	serverConn.SetDeadline(deadline)

	server := tls.Server(serverConn, serverConfig)
	client := tls.Client(clientConn, clientConfig)

	serverErrors := make(chan error, 1)
	go func() { serverErrors <- server.Handshake() }()

	if err := client.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-serverErrors; err != nil {
		t.Fatalf("server handshake: %v", err)
	}

	// INVENTORY: tls.1.3
	serverState := server.ConnectionState()
	if len(serverState.PeerCertificates) != 1 || serverState.Version != tls.VersionTLS13 {
		t.Fatalf("server state: %#v, want the device certificate over TLS 1.3", serverState)
	}

	serverState = server.ConnectionState()
	fingerprint, err := PeerFingerprint(&serverState)
	if err != nil {
		t.Fatalf("peer fingerprint: %v", err)
	}

	// INVENTORY: tls.3.2
	if fingerprint != clientIdentity.Fingerprint() {
		t.Fatalf("peer fingerprint = %s, want %s", fingerprint, clientIdentity.Fingerprint())
	}

	// INVENTORY: tls.3.4
	if fingerprint != identity.FingerprintOf(clientIdentity.PublicKey()) {
		t.Fatal("peer fingerprint differs from FingerprintOf of the peer key")
	}

	// INVENTORY: tls.2.7
	message := []byte("round trip")
	go func() {
		client.Write(message)
	}()
	buffer := make([]byte, len(message))
	if _, err := server.Read(buffer); err != nil {
		t.Fatalf("server read: %v", err)
	}
	if string(buffer) != string(message) {
		t.Fatalf("round trip = %q, want %q", buffer, message)
	}
}

func TestWrongPinnedFingerprintFails(t *testing.T) {
	serverIdentity, _, serverCertificate, clientCertificate := identities(t)
	clientErr, serverErr := handshake(
		ServerConfig(serverCertificate),
		ClientConfig(clientCertificate, "WRONG"),
	)
	if clientErr == nil && serverErr == nil {
		t.Fatal("expected the pinned fingerprint check to fail")
	}

	// INVENTORY: tls.2.3
	message := clientErr
	if message == nil {
		message = serverErr
	}
	if !strings.Contains(message.Error(), "tls: server fingerprint ") {
		t.Fatalf("error = %v, want the tls: server fingerprint prefix", message)
	}
	if !strings.Contains(message.Error(), "WRONG") || !strings.Contains(message.Error(), serverIdentity.Fingerprint()) {
		t.Fatalf("error = %v, want both fingerprints", message)
	}
}

func TestNoServerCert(t *testing.T) {
	// INVENTORY: tls.2.4
	_, _, _, clientCertificate := identities(t)
	config := ClientConfig(clientCertificate, "unused")
	err := config.VerifyPeerCertificate(nil, nil)
	if err == nil || !strings.Contains(err.Error(), "tls: server sent no certificate") {
		t.Fatalf("error = %v, want tls: server sent no certificate", err)
	}
}

func TestTLS12Rejected(t *testing.T) {
	_, _, serverCertificate, clientCertificate := identities(t)
	clientConfig := &tls.Config{
		Certificates:       []tls.Certificate{clientCertificate},
		InsecureSkipVerify: true,
		MaxVersion:         tls.VersionTLS12,
	}
	// INVENTORY: tls.1.4
	clientErr, serverErr := handshake(ServerConfig(serverCertificate), clientConfig)
	if clientErr == nil && serverErr == nil {
		t.Fatal("a TLS 1.2 client completed the handshake")
	}
}

func TestNoClientCert(t *testing.T) {
	// INVENTORY: tls.1.5
	serverIdentity, _, serverCertificate, _ := identities(t)
	clientConfig := &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return nil
			}
			return nil
		},
	}
	clientErr, serverErr := handshake(ServerConfig(serverCertificate), clientConfig)
	_ = serverIdentity
	if clientErr == nil && serverErr == nil {
		t.Fatal("a client without a certificate completed the handshake")
	}
}

func TestNonEd25519Server(t *testing.T) {
	// INVENTORY: tls.2.5
	_, _, _, clientCertificate := identities(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ecdsa"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	serverCertificate := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	clientErr, serverErr := handshake(ServerConfig(serverCertificate), ClientConfig(clientCertificate, "unused"))
	message := clientErr
	if message == nil {
		message = serverErr
	}
	if message == nil || !strings.Contains(message.Error(), "ecdsa.PublicKey") {
		t.Fatalf("error = %v, want the ECDSA key type", message)
	}
}

func TestPeerFingerprint(t *testing.T) {
	// INVENTORY: tls.3.1
	if _, err := PeerFingerprint(nil); err == nil || !strings.Contains(err.Error(), "tls: connection has no peer certificate") {
		t.Fatalf("nil state error = %v", err)
	}
	empty := &tls.ConnectionState{}
	if _, err := PeerFingerprint(empty); err == nil || !strings.Contains(err.Error(), "tls: connection has no peer certificate") {
		t.Fatalf("empty chain error = %v", err)
	}

	identityA, _, _, _ := identities(t)
	identityB, _, _, _ := identities(t)
	certificateA, err := identityA.TLSCertificate()
	if err != nil {
		t.Fatalf("certificate A: %v", err)
	}
	certificateB, err := identityB.TLSCertificate()
	if err != nil {
		t.Fatalf("certificate B: %v", err)
	}

	// INVENTORY: tls.3.5
	state := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificateA.Leaf, certificateB.Leaf}}
	fingerprint, err := PeerFingerprint(state)
	if err != nil {
		t.Fatalf("peer fingerprint: %v", err)
	}
	if fingerprint != identityA.Fingerprint() {
		t.Fatalf("fingerprint = %s, want only the first certificate %s", fingerprint, identityA.Fingerprint())
	}

	// INVENTORY: tls.3.3
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "ecdsa-peer"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	_, err = PeerFingerprint(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}})
	if err == nil || !strings.Contains(err.Error(), "ecdsa.PublicKey") {
		t.Fatalf("error = %v, want the ECDSA key type", err)
	}
}

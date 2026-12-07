package ca

import (
	"crypto/ed25519"
	"crypto/rand"
	stdtls "crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/metacubex/tls"
	"github.com/stretchr/testify/require"
)

func embeddedOnly(t *testing.T) {
	t.Helper()
	system, embedded := DisableSystemCa, DisableEmbedCa
	DisableSystemCa, DisableEmbedCa = true, false
	ResetCertificate()
	t.Cleanup(func() {
		DisableSystemCa, DisableEmbedCa = system, embedded
		ResetCertificate()
	})
}

// The tag has an empty embed placeholder. This must pass without any OS roots.
func TestEmbeddedPublicCAWithoutSystemRoots(t *testing.T) {
	embeddedOnly(t)
	require.NotEmpty(t, _CaCertificates, "upstream CI embeds a public root bundle before build")
	require.GreaterOrEqual(t, len(GetCertPool().Subjects()), 100)
	intermediates := x509.NewCertPool()
	intermediates.AddCert(intermediateCert)
	options := x509.VerifyOptions{Roots: GetCertPool(), Intermediates: intermediates, DNSName: leafServerName, CurrentTime: certTime()}
	_, err := leafCert.Verify(options) // Upstream's real Google/GTS historical chain.
	require.NoError(t, err)
	options.DNSName = wrongLeafServerName
	_, err = leafCert.Verify(options)
	require.Error(t, err, "hostname verification must remain enabled")
}

func TestLocalTLSVerifiesCertificateAndHostname(t *testing.T) {
	embeddedOnly(t)
	rootPublic, rootPrivate, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	leafPublic, leafPrivate, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, rootPublic, rootPrivate)
	require.NoError(t, err)
	root, err = x509.ParseCertificate(rootDER)
	require.NoError(t, err)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), DNSNames: []string{"localhost"}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, root, leafPublic, rootPrivate)
	require.NoError(t, err)
	privateDER, err := x509.MarshalPKCS8PrivateKey(leafPrivate)
	require.NoError(t, err)
	certificate, err := stdtls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}))
	require.NoError(t, err)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "verified") }))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &stdtls.Config{Certificates: []stdtls.Certificate{certificate}}
	server.StartTLS()
	defer server.Close()
	dial := func(name string) (*tls.Conn, error) {
		configuration, configErr := GetTLSConfig(Option{TLSConfig: &tls.Config{ServerName: name}})
		if configErr != nil {
			return nil, configErr
		}
		require.False(t, configuration.InsecureSkipVerify)
		return tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", server.Listener.Addr().String(), configuration)
	}
	_, err = dial("localhost")
	require.Error(t, err, "untrusted local CA must fail")
	require.NoError(t, AddCertificate(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}))))
	connection, err := dial("localhost")
	require.NoError(t, err)
	require.True(t, connection.ConnectionState().HandshakeComplete)
	require.NotEmpty(t, connection.ConnectionState().VerifiedChains)
	require.NoError(t, connection.Close())
	_, err = dial("wrong.example")
	require.Error(t, err, "trusted CA must not bypass hostname validation")
}

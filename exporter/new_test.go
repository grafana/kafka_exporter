package exporter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IBM/sarama"
)

func TestFileTokenProvider_ReadsToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("eyJhbGciOiJSUzI1NiJ9.payload.sig"), 0600); err != nil {
		t.Fatalf("write token: %v", err)
	}

	p := &fileTokenProvider{path: path}
	tok, err := p.Token()
	if err != nil {
		t.Fatalf("Token() returned error: %v", err)
	}
	if tok.Token != "eyJhbGciOiJSUzI1NiJ9.payload.sig" {
		t.Errorf("unexpected token: %q", tok.Token)
	}
}

func TestFileTokenProvider_TrimsWhitespace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("  the-token\n"), 0600); err != nil {
		t.Fatalf("write token: %v", err)
	}

	p := &fileTokenProvider{path: path}
	tok, err := p.Token()
	if err != nil {
		t.Fatalf("Token() returned error: %v", err)
	}
	if tok.Token != "the-token" {
		t.Errorf("expected trimmed token, got %q", tok.Token)
	}
}

func TestFileTokenProvider_MissingFile(t *testing.T) {
	p := &fileTokenProvider{path: filepath.Join(t.TempDir(), "does-not-exist")}
	_, err := p.Token()
	if err == nil {
		t.Fatal("expected error for missing token file, got nil")
	}
	if !strings.Contains(err.Error(), "oauthbearer token file") {
		t.Errorf("error %q does not mention the token file context", err)
	}
}

// SASL enabled without --sasl.mechanism must connect with PLAIN, as the
// README documents, instead of rejecting the empty mechanism.
func TestNewExporter_SASLDefaultMechanism(t *testing.T) {
	for _, mechanism := range []string{"", "plain"} {
		t.Run("mechanism="+mechanism, func(t *testing.T) {
			mock := sarama.NewMockBroker(t, 0)
			t.Cleanup(mock.Close)
			mock.SetHandlerByMap(map[string]sarama.MockResponse{
				"ApiVersionsRequest": sarama.NewMockApiVersionsResponse(t).SetApiKeys([]sarama.ApiVersionsResponseKey{
					{ApiKey: 3, MaxVersion: 5},  // Metadata
					{ApiKey: 17, MaxVersion: 1}, // SaslHandshake
					{ApiKey: 36, MaxVersion: 0}, // SaslAuthenticate
				}),
				"SaslHandshakeRequest":    sarama.NewMockSaslHandshakeResponse(t).SetEnabledMechanisms([]string{sarama.SASLTypePlaintext}),
				"SaslAuthenticateRequest": sarama.NewMockSaslAuthenticateResponse(t),
				"MetadataRequest":         sarama.NewMockMetadataResponse(t).SetBroker(mock.Addr(), mock.BrokerID()),
			})

			opts := Options{
				Uri:                     []string{mock.Addr()},
				UseSASL:                 true,
				UseSASLHandshake:        true,
				SaslUsername:            "user",
				SaslPassword:            "pass",
				SaslMechanism:           mechanism,
				KafkaVersion:            "2.0.0",
				MetadataRefreshInterval: "30s",
				GroupMetricsTimeout:     "5m",
			}
			e, err := New(nil, opts, ".*", "^$", ".*", "^$")
			if err != nil {
				t.Fatalf("New returned error: %v", err)
			}
			t.Cleanup(func() { _ = e.client.Close() })
		})
	}
}

// A tls.ca-file without any PEM certificate must be rejected at startup
// instead of leaving an empty root pool that fails every handshake with
// "certificate signed by unknown authority".
func TestNewExporter_TLSCAFileWithoutCertificates(t *testing.T) {
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, []byte("not a certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	opts := Options{
		Uri:                     []string{"localhost:0"},
		UseTLS:                  true,
		TlsCAFile:               caFile,
		KafkaVersion:            "2.0.0",
		MetadataRefreshInterval: "30s",
		GroupMetricsTimeout:     "5m",
	}
	_, err := New(nil, opts, ".*", "^$", ".*", "^$")
	if err == nil || !strings.Contains(err.Error(), "no PEM certificates found") {
		t.Fatalf("New error = %v, want a no PEM certificates error", err)
	}
}

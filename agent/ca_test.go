package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func newTestCA(t *testing.T) *certAuthority {
	t.Helper()
	ca, err := generateCA()
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func TestCertCacheHitAndIdleTTL(t *testing.T) {
	ca := newTestCA(t)
	current := time.Now().Truncate(time.Second)
	ca.now = func() time.Time { return current }
	ca.idleTTL = 24 * time.Hour
	ca.maxAge = 300 * 24 * time.Hour
	ca.maxEntries = 4

	active, err := ca.certForHost("active.example.com")
	if err != nil {
		t.Fatal(err)
	}
	idle, err := ca.certForHost("idle.example.com")
	if err != nil {
		t.Fatal(err)
	}

	current = current.Add(12 * time.Hour)
	again, err := ca.certForHost("active.example.com")
	if err != nil || again != active {
		t.Fatalf("active host should stay cached: err=%v same=%v", err, again == active)
	}

	current = current.Add(13 * time.Hour) // idle 距上次访问 25h，active 距今 1h
	if _, err := ca.certForHost("fresh.example.com"); err != nil {
		t.Fatal(err)
	}
	if len(ca.cache) != 2 || ca.cache["idle.example.com"] != nil {
		t.Fatalf("idle entry not evicted, cache=%d", len(ca.cache))
	}
	if elem := ca.cache["active.example.com"]; elem == nil || elem.Value.(*leafCertEntry).cert != active {
		t.Fatal("active entry should be retained")
	}
	_ = idle
}

func TestCertCacheLRUCapacity(t *testing.T) {
	ca := newTestCA(t)
	current := time.Now().Truncate(time.Second)
	ca.now = func() time.Time { return current }
	ca.idleTTL = 24 * time.Hour
	ca.maxAge = 300 * 24 * time.Hour
	ca.maxEntries = 2

	a, err := ca.certForHost("a.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ca.certForHost("b.example.com"); err != nil {
		t.Fatal(err)
	}
	current = current.Add(time.Minute)
	again, err := ca.certForHost("a.example.com")
	if err != nil || again != a {
		t.Fatalf("a should remain cached, err=%v", err)
	}
	if _, err := ca.certForHost("c.example.com"); err != nil {
		t.Fatal(err)
	}
	if len(ca.cache) != 2 || ca.cache["a.example.com"] == nil || ca.cache["b.example.com"] != nil || ca.cache["c.example.com"] == nil {
		t.Fatal("LRU eviction kept the wrong entries")
	}
}

func TestCertCacheMaxAgeForcesReissue(t *testing.T) {
	ca := newTestCA(t)
	current := time.Now().Truncate(time.Second)
	ca.now = func() time.Time { return current }
	ca.idleTTL = 24 * time.Hour
	ca.maxAge = 300 * 24 * time.Hour
	ca.maxEntries = 4

	first, err := ca.certForHost("active.example.com")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 300; i++ {
		current = current.Add(24 * time.Hour)
		cached, err := ca.certForHost("active.example.com")
		if err != nil {
			t.Fatal(err)
		}
		if i < 299 && cached != first {
			t.Fatalf("certificate reissued too early at day %d", i+1)
		}
		if i == 299 && cached == first {
			t.Fatal("certificate was not reissued at absolute age limit")
		}
	}
}

func TestCertCacheConcurrentAccess(t *testing.T) {
	ca := newTestCA(t)
	ca.maxEntries = 8
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			host := "host" + string(rune('a'+n%6)) + ".example.com"
			for j := 0; j < 5; j++ {
				if _, err := ca.certForHost(host); err != nil {
					t.Errorf("certForHost(%s): %v", host, err)
					return
				}
			}
		}(i)
	}
	wg.Wait()
	if len(ca.cache) > ca.maxEntries {
		t.Fatalf("cache exceeded limit: %d > %d", len(ca.cache), ca.maxEntries)
	}
}

func TestLoadCA(t *testing.T) {
	dir := t.TempDir()
	ca := newTestCA(t)
	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")
	if err := os.WriteFile(certPath, ca.certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCA(certPath, keyPath); err == nil {
		t.Fatal("mismatched CA keypair should fail")
	}

	pkcs8, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCA(certPath, keyPath); err == nil {
		t.Fatal("non-CA certificate should be rejected")
	}

	serial, err := randomSerial()
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &ecKey.PublicKey, ecKey)
	if err != nil {
		t.Fatal(err)
	}
	caCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certPath, caCertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadCA(certPath, keyPath)
	if err != nil {
		t.Fatalf("loadCA: %v", err)
	}
	leaf, err := loaded.certForHost("leaf.example.com")
	if err != nil || leaf.Leaf == nil || len(leaf.Leaf.DNSNames) != 1 || leaf.Leaf.DNSNames[0] != "leaf.example.com" {
		t.Fatalf("loaded CA failed to sign leaf: err=%v", err)
	}
	if _, err := loadCA(filepath.Join(dir, "missing.crt"), keyPath); err == nil {
		t.Fatal("missing cert file should fail")
	}
	if _, err := loadCA(certPath, filepath.Join(dir, "missing.key")); err == nil {
		t.Fatal("missing key file should fail")
	}
	if err := os.WriteFile(keyPath, []byte("not pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCA(certPath, keyPath); err == nil {
		t.Fatal("invalid key PEM should fail")
	}
	if _, err := loadOrCreateCA(config{}); err == nil {
		t.Fatal("no CA configured should fail")
	}
	mirror := filepath.Join(dir, "mirror", "ca.crt")
	auto, err := loadOrCreateCA(config{AutoCA: true, CAMirrorFile: mirror})
	if err != nil {
		t.Fatalf("auto CA: %v", err)
	}
	mirrored, err := os.ReadFile(mirror)
	if err != nil || string(mirrored) != string(auto.certPEM) {
		t.Fatalf("CA mirror mismatch: err=%v", err)
	}
}

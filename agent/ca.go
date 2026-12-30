package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// certAuthority 持有 MITM 用的根 CA 与按目标主机缓存的叶子证书。
// 叶子证书在 TLS 握手时按 SNI 动态签发，因此不需要预先枚举目标域名。
type certAuthority struct {
	certPEM []byte
	cert    *x509.Certificate
	key     crypto.Signer
	cache   sync.Map // host -> *tls.Certificate
}

var serialLimit = new(big.Int).Lsh(big.NewInt(1), 128)

func randomSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, serialLimit)
}

func loadOrCreateCA(cfg config) (*certAuthority, error) {
	if cfg.CAFile != "" && cfg.CAKeyFile != "" {
		return loadCA(cfg.CAFile, cfg.CAKeyFile)
	}
	if !cfg.AutoCA {
		return nil, errors.New("no CA configured")
	}
	ca, err := generateCA()
	if err != nil {
		return nil, err
	}
	// 自动生成的 CA 公钥证书需要落盘，供 trust-manager 注入到业务 Pod 的信任库。
	if cfg.CAMirrorFile != "" {
		if err := os.MkdirAll(filepath.Dir(cfg.CAMirrorFile), 0o755); err != nil {
			return nil, fmt.Errorf("create ca mirror dir: %w", err)
		}
		if err := os.WriteFile(cfg.CAMirrorFile, ca.certPEM, 0o644); err != nil {
			return nil, fmt.Errorf("write ca mirror: %w", err)
		}
	}
	return ca, nil
}

func generateCA() (*certAuthority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "rdgw-agent-mitm-ca", Organization: []string{"rdgw-agent"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("create CA cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	_ = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return &certAuthority{certPEM: certPEM, cert: cert, key: key}, nil
}

func loadCA(certFile, keyFile string) (*certAuthority, error) {
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return nil, fmt.Errorf("read CA cert: %w", err)
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("read CA key: %w", err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse CA keypair: %w", err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse CA cert: %w", err)
	}
	if !cert.IsCA {
		return nil, errors.New("CA certificate must have IsCA=true")
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, errors.New("invalid CA key PEM")
	}
	var signer crypto.Signer
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		signer, _ = k.(crypto.Signer)
	} else if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		signer = k
	} else if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		signer = k
	}
	if signer == nil {
		return nil, errors.New("unsupported CA private key format")
	}
	return &certAuthority{certPEM: certPEM, cert: cert, key: signer}, nil
}

// tlsConfig 返回按 SNI 动态选证书的 TLS 服务端配置。
// fallbackHost 用于无 SNI 的 ClientHello（例如 IP 直连），由透明拦截层从原始目的地址补齐。
func (ca *certAuthority) tlsConfig(fallbackHost string) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			host := chi.ServerName
			if host == "" {
				host = fallbackHost
			}
			if host == "" {
				return nil, errors.New("no SNI or fallback host for MITM")
			}
			return ca.certForHost(host)
		},
	}
}

func (ca *certAuthority) certForHost(rawHost string) (*tls.Certificate, error) {
	host := normalizeCertHost(rawHost)
	if host == "" {
		return nil, errors.New("empty certificate host")
	}
	if cached, ok := ca.cache.Load(host); ok {
		return cached.(*tls.Certificate), nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(host); ip != nil {
		tpl.IPAddresses = []net.IP{ip}
	} else {
		tpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, fmt.Errorf("sign leaf cert for %s: %w", host, err)
	}
	pair := &tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: key, Leaf: tpl}
	actual, _ := ca.cache.LoadOrStore(host, pair)
	return actual.(*tls.Certificate), nil
}

func normalizeCertHost(rawHost string) string {
	host := strings.TrimSpace(rawHost)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(strings.Trim(host, "[]"))
}

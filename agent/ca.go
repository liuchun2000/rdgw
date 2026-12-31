package main

import (
	"container/list"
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

const (
	// 叶子证书有效期 365 天；缓存容量与空闲期有上限，避免任意 SNI 造成内存与 CPU 无界增长。
	defaultLeafCertMaxEntries = 4096
	defaultLeafCertIdleTTL    = 24 * time.Hour
	defaultLeafCertMaxAge     = 300 * 24 * time.Hour
)

// leafCertEntry 记录已签发叶子证书及其访问与签发时间。
type leafCertEntry struct {
	host      string
	cert      *tls.Certificate
	createdAt time.Time
	lastUsed  time.Time
}

// certAuthority 持有 MITM 用的根 CA 与按目标主机缓存的叶子证书。
// 叶子证书在 TLS 握手时按 SNI 动态签发，因此不需要预先枚举目标域名。
// 缓存采用 LRU 淘汰与空闲 TTL，并对长期活跃的证书设置绝对年龄上限以便重签。
type certAuthority struct {
	certPEM []byte
	cert    *x509.Certificate
	key     crypto.Signer

	mu         sync.Mutex
	cache      map[string]*list.Element // host -> *list.Element(leafCertEntry)
	lru        *list.List               // 前端为最近使用
	maxEntries int
	idleTTL    time.Duration
	maxAge     time.Duration
	now        func() time.Time
}

func newCertAuthority(certPEM []byte, cert *x509.Certificate, key crypto.Signer) *certAuthority {
	return &certAuthority{
		certPEM:    certPEM,
		cert:       cert,
		key:        key,
		cache:      make(map[string]*list.Element),
		lru:        list.New(),
		maxEntries: defaultLeafCertMaxEntries,
		idleTTL:    defaultLeafCertIdleTTL,
		maxAge:     defaultLeafCertMaxAge,
		now:        time.Now,
	}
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
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return newCertAuthority(certPEM, cert, key), nil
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
	return newCertAuthority(certPEM, cert, signer), nil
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
	ca.mu.Lock()
	if elem, ok := ca.cache[host]; ok {
		e := elem.Value.(*leafCertEntry)
		now := ca.now()
		if now.Sub(e.createdAt) < ca.maxAge {
			e.lastUsed = now
			ca.lru.MoveToFront(elem)
			ca.mu.Unlock()
			return e.cert, nil
		}
		ca.removeLocked(elem)
	}
	ca.mu.Unlock()

	// 密钥生成与证书签名放在锁外，避免慢签名阻塞其他 SNI 的握手。
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := ca.now()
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
	signedAt := ca.now()

	ca.mu.Lock()
	defer ca.mu.Unlock()
	now = ca.now()
	if elem, ok := ca.cache[host]; ok {
		e := elem.Value.(*leafCertEntry)
		if now.Sub(e.createdAt) < ca.maxAge {
			e.lastUsed = now
			ca.lru.MoveToFront(elem)
			return e.cert, nil
		}
		ca.removeLocked(elem)
	}
	ca.pruneLocked(now)
	elem := ca.lru.PushFront(&leafCertEntry{host: host, cert: pair, createdAt: signedAt, lastUsed: now})
	ca.cache[host] = elem
	return pair, nil
}

func (ca *certAuthority) removeLocked(elem *list.Element) {
	e := elem.Value.(*leafCertEntry)
	delete(ca.cache, e.host)
	ca.lru.Remove(elem)
}

// pruneLocked 先清理空闲超期的冷条目，再按最近使用顺序淘汰至容量上限以内。
// lru 按 lastUsed 从新到旧排列，因此命中时必须同步 MoveToFront。
func (ca *certAuthority) pruneLocked(now time.Time) {
	for elem := ca.lru.Back(); elem != nil; elem = ca.lru.Back() {
		if now.Sub(elem.Value.(*leafCertEntry).lastUsed) < ca.idleTTL {
			break
		}
		ca.removeLocked(elem)
	}
	for ca.maxEntries > 0 && len(ca.cache) >= ca.maxEntries {
		ca.removeLocked(ca.lru.Back())
	}
}

func normalizeCertHost(rawHost string) string {
	host := strings.TrimSpace(rawHost)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(strings.Trim(host, "[]"))
}

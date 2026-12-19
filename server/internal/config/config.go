// Package config loads server configuration from the environment (and an optional .env file).
package config

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

// Config holds all runtime settings for the IT-Kajigger server.
type Config struct {
	DatabaseURL string
	Listen      string
	PublicURL   string // Base URL agents and browsers use to reach this server.
	DataDir     string // Uploaded files, agent builds.
	MasterKey   []byte // 32 bytes; encrypts credentials and integration secrets at rest.
	WebDir      string // Optional path to a built SPA on disk (overrides the embedded build).
	Dev         bool
	// Workers is false when KAJIGGER_WORKERS=off: the API runs without schedulers, so a second instance
	// (a developer's machine) can share a database with the main server.
	Workers bool
	// RemoteKeyFile (KAJIGGER_REMOTE_KEY_FILE) names a file holding the remote access rendezvous server's
	// public key, so a rendezvous server on the same host is picked up without typing the key in.
	RemoteKeyFile string
	// SNMPListen (KAJIGGER_SNMP_LISTEN), such as ":162", turns on the SNMP trap receiver for backup monitoring.
	SNMPListen string
	// UpdateDir (KAJIGGER_UPDATE_DIR) is the folder shared with the updater service (docs/self-update.md);
	// "" when there is none, as in local development.
	UpdateDir string
	// TrustedProxies (KAJIGGER_TRUSTED_PROXIES) are the networks whose X-Forwarded-For headers name the client:
	// a comma-separated list of addresses or CIDR ranges, "none", or empty for the loopback and private ranges.
	// nil means the default.
	TrustedProxies []*net.IPNet
	// ClientIPHeader (KAJIGGER_CLIENT_IP_HEADER) is the header a trusted proxy names the client in: "x-forwarded-for"
	// (the default: X-Forwarded-For, or X-Real-IP when there is none) or "x-real-ip" (only X-Real-IP, for a proxy that
	// sets it and passes the client's own X-Forwarded-For along).
	ClientIPHeader string
	// JITAllowLabBrokers (KAJIGGER_JIT_ALLOW_LAB_BROKERS=1) lets JIT brokers built for lab certification be used: their
	// capability reports carry a matrix_rev ending in "-lab". Only the lab server sets it; anywhere else such a broker is
	// refused and issued nothing (docs/api/jit.md).
	JITAllowLabBrokers bool
	// BundleDir (KAJIGGER_BUNDLE_DIR; /app/bundle in the image) holds the Windows builds that come with this version
	// (deploy/bundle). The server registers them when it starts. "" when there is none, as in local development.
	BundleDir string
	// AllowBuildUploads (KAJIGGER_ALLOW_BUILD_UPLOADS=1) lets administrators upload agent, admin access, and ITKJ
	// Remote builds of their own, for development and lab servers. Off by default: a server uses the builds that come
	// with it. Uploads are always allowed when code signing is set to builds the operator signs (presigned).
	AllowBuildUploads bool
	// TLSListen (KAJIGGER_TLS_LISTEN, default ":8443") is where the server answers https itself with the
	// certificate from Administration > HTTPS (docs/https.md); "" when KAJIGGER_TLS_LISTEN=off.
	TLSListen string
	// PublishedHTTPPort and PublishedHTTPSPort (KAJIGGER_PUBLISHED_HTTP_PORT, KAJIGGER_PUBLISHED_HTTPS_PORT) are the
	// host ports Docker Compose forwards to Listen and TLSListen; 0 when unknown (no Compose, as in development) or
	// bound only to loopback. Administration > HTTPS uses them to say whether a certificate check can reach the server.
	PublishedHTTPPort  int
	PublishedHTTPSPort int
}

// Load reads configuration. Values in the process environment win over the .env file.
func Load() (*Config, error) {
	loadDotEnv(".env")
	c := &Config{
		DatabaseURL: os.Getenv("KAJIGGER_DATABASE_URL"),
		Listen:      envOr("KAJIGGER_LISTEN", ":8080"),
		PublicURL:   strings.TrimRight(envOr("KAJIGGER_PUBLIC_URL", "http://localhost:8080"), "/"),
		DataDir:     envOr("KAJIGGER_DATA_DIR", "./data"),
		WebDir:      os.Getenv("KAJIGGER_WEB_DIR"),
		Dev:         os.Getenv("KAJIGGER_DEV") == "1",
		Workers:     os.Getenv("KAJIGGER_WORKERS") != "off",

		RemoteKeyFile: os.Getenv("KAJIGGER_REMOTE_KEY_FILE"),
		SNMPListen:    strings.TrimSpace(os.Getenv("KAJIGGER_SNMP_LISTEN")),
		UpdateDir:     strings.TrimSpace(os.Getenv("KAJIGGER_UPDATE_DIR")),
		BundleDir:     strings.TrimSpace(os.Getenv("KAJIGGER_BUNDLE_DIR")),

		TLSListen:          envOr("KAJIGGER_TLS_LISTEN", ":8443"),
		PublishedHTTPPort:  portEnv("KAJIGGER_PUBLISHED_HTTP_PORT"),
		PublishedHTTPSPort: portEnv("KAJIGGER_PUBLISHED_HTTPS_PORT"),
	}
	if strings.EqualFold(strings.TrimSpace(c.TLSListen), "off") {
		c.TLSListen = ""
	}
	if c.DatabaseURL == "" {
		return nil, errors.New("KAJIGGER_DATABASE_URL is required")
	}
	key, err := hex.DecodeString(os.Getenv("KAJIGGER_MASTER_KEY"))
	if err != nil || len(key) != 32 {
		return nil, errors.New("KAJIGGER_MASTER_KEY must be 64 hex characters (32 bytes); generate one with: openssl rand -hex 32")
	}
	c.MasterKey = key
	if c.TrustedProxies, err = parseProxies(os.Getenv("KAJIGGER_TRUSTED_PROXIES")); err != nil {
		return nil, err
	}
	if c.ClientIPHeader, err = parseClientIPHeader(os.Getenv("KAJIGGER_CLIENT_IP_HEADER")); err != nil {
		return nil, err
	}
	if c.JITAllowLabBrokers, err = parseSwitch("KAJIGGER_JIT_ALLOW_LAB_BROKERS", os.Getenv("KAJIGGER_JIT_ALLOW_LAB_BROKERS")); err != nil {
		return nil, err
	}
	if c.AllowBuildUploads, err = parseSwitch("KAJIGGER_ALLOW_BUILD_UPLOADS", os.Getenv("KAJIGGER_ALLOW_BUILD_UPLOADS")); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(c.DataDir, 0o750); err != nil {
		return nil, fmt.Errorf("data dir: %w", err)
	}
	return c, nil
}

// parseProxies reads KAJIGGER_TRUSTED_PROXIES. "" returns nil (the default ranges); "none" an empty list.
func parseProxies(v string) ([]*net.IPNet, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil, nil
	}
	out := []*net.IPNet{}
	if strings.EqualFold(v, "none") {
		return out, nil
	}
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if !strings.Contains(part, "/") {
			if ip := net.ParseIP(part); ip != nil && ip.To4() != nil {
				part += "/32"
			} else {
				part += "/128"
			}
		}
		_, n, err := net.ParseCIDR(part)
		if err != nil {
			return nil, fmt.Errorf("KAJIGGER_TRUSTED_PROXIES: %q is not an address or CIDR range", part)
		}
		out = append(out, n)
	}
	return out, nil
}

// parseClientIPHeader reads KAJIGGER_CLIENT_IP_HEADER: "" or x-forwarded-for, or x-real-ip (any case).
func parseClientIPHeader(v string) (string, error) {
	switch v = strings.ToLower(strings.TrimSpace(v)); v {
	case "", "x-forwarded-for", "x-real-ip":
		return v, nil
	}
	return "", fmt.Errorf("KAJIGGER_CLIENT_IP_HEADER: %q is not x-forwarded-for or x-real-ip", v)
}

// parseSwitch reads a setting that turns something on: "1" or "true" is on, "", "0", or "false" off. Anything else
// is an error, so a mistyped value stops the server instead of being guessed.
func parseSwitch(name, v string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true":
		return true, nil
	case "", "0", "false":
		return false, nil
	}
	return false, fmt.Errorf("%s must be 1 or 0", name)
}

// portEnv reads a port number; 0 when it is unset or not a port.
func portEnv(k string) int {
	return publishedPort(os.Getenv(k))
}

// publishedPort reads a Docker Compose host port: "443", or with the address it binds to, "0.0.0.0:443" or
// "[::]:443". A port bound only to loopback ("127.0.0.1:8443", a reverse proxy on the same host in front) cannot be
// reached from other machines, so it counts as not published: 0, like anything unreadable.
func publishedPort(v string) int {
	v = strings.TrimSpace(v)
	if i := strings.LastIndex(v, ":"); i >= 0 {
		host := strings.Trim(v[:i], "[]")
		if ip := net.ParseIP(host); host == "localhost" || (ip != nil && ip.IsLoopback()) {
			return 0
		}
		v = v[i+1:]
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 65535 {
		return 0
	}
	return n
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func loadDotEnv(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if _, set := os.LookupEnv(k); !set {
			os.Setenv(k, v)
		}
	}
}

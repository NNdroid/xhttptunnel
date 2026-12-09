package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/NNdroid/xhttptunnel/tunnel"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

var (
	// version may be injected at link time with
	//   -ldflags "-X main.version=<semver>"
	// It intentionally shadows Version (kept for backward compatibility) so a
	// build script can stamp the binary without editing source.
	version string

	// Version is the human-facing version string. Prefer versionString() so a
	// linker-injected version wins over the source default. The default
	// matches the release tag family (v1.0.yyyyMMdd.<count>-<hash>, see
	// scripts/build.sh), so an unstamped dev build identifies with the
	// releases it was built from.
	Version = "1.0.0"
	// logger is the CLI's own sink for startup warnings and errors; all
	// protocol-level logging flows through the tunnel package logger, which
	// initLogger keeps in sync with this one.
	logger = zap.NewNop()
)

func versionString() string {
	if version != "" {
		return version
	}
	return Version
}

func isPlaceholderPSK(psk string) bool {
	switch strings.TrimSpace(psk) {
	case "my-secret-token", "change-me-before-use", "replace-with-a-random-secret":
		return true
	default:
		return false
	}
}

func initLogger(levelStr string) {
	config := zap.NewProductionConfig()
	config.Encoding = "console"
	var level zapcore.Level
	if err := level.UnmarshalText([]byte(strings.ToLower(levelStr))); err != nil {
		level = zap.InfoLevel
	}
	config.Level = zap.NewAtomicLevelAt(level)
	config.EncoderConfig.EncodeTime = zapcore.ISO8601TimeEncoder
	logger, _ = config.Build()
	tunnel.SetLogger(logger)
}

type FileConfig struct {
	Mode                      string              `json:"mode"`                          // "server" or "client"
	Listen                    string              `json:"listen"`                        // Server or client listen address
	Path                      string              `json:"path"`                          // Custom XHTTP path
	ServerURL                 string              `json:"server"`                        // Client upstream server URL
	Target                    string              `json:"target"`                        // Forwarding target (server default or client target)
	DefaultTarget             string              `json:"default_target"`                // Server default target (alias)
	Forward                   string              `json:"forward"`                       // Client forward target (alias)
	PSK                       string              `json:"psk"`                           // Pre-shared key / token
	ProtocolVersion           int                 `json:"protocol_version"`              // Client wire protocol: 0 = legacy, 6 = Noise/AEAD
	Cert                      string              `json:"cert"`                          // TLS certificate file
	Key                       string              `json:"key"`                           // TLS private key file
	SelfSign                  bool                `json:"selfsign"`                      // Auto self-signed cert
	SelfSignCN                string              `json:"selfsign_cn"`                   // Common name for self-signed cert
	Fallback                  string              `json:"fallback"`                      // Fallback URL for unauthorized requests
	SNI                       string              `json:"sni"`                           // TLS SNI disguise
	Host                      string              `json:"host"`                          // HTTP Host header disguise
	ALPN                      string              `json:"alpn"`                          // ALPN selection (h3, h2, h1, auto)
	Fingerprint               string              `json:"fingerprint"`                   // Expected certificate SHA256 fingerprint
	LogLevel                  string              `json:"log_level"`                     // debug, info, warn, error
	Dump                      bool                `json:"dump"`                          // Dump hex traffic
	MaxSessions               int                 `json:"max_sessions"`                  // Server max concurrent sessions
	// MaxSessionsPerIP bounds concurrent sessions from a single client address,
	// limiting one PSK holder's blast radius. 0 (default) disables.
	MaxSessionsPerIP          int                 `json:"max_sessions_per_ip"`          
	// HealthPath, when set (e.g. "/healthz"), exposes an unauthenticated JSON
	// stats endpoint on the tunnel listener. Empty disables it.
	HealthPath                string              `json:"health_path"`                  
	// MinProtoVersion rejects (HTTP 426) clients advertising an older
	// X-Ver than this, to force a fleet off a retired wire format. 0
	// (default) accepts all clients including header-less legacy ones.
	MinProtoVersion           int                 `json:"min_proto_version"`            
	MaxConns                  int                 `json:"max_conns"`                     // Client max concurrent connections
	// ChunkSizeKB is the client's requested per-request payload size. On old
	// server configs chunk_size_kb remains a compatibility alias for the cap.
	ChunkSizeKB               int                 `json:"chunk_size_kb"`                
	// MaxChunkSizeKB is the server's maximum accepted per-request payload.
	// 0 uses the process default (256 KB); valid explicit values are 16-900.
	MaxChunkSizeKB            int                 `json:"max_chunk_size_kb"`            
	// MaxConcurrentPollRequests is the client's desired v6 Poll request
	// concurrency (0 = default 8, explicit 1-32). The server may cap it.
	// On old server configs this key remains a compatibility alias for the
	// server-side limit; new server configs use max_poll_requests_per_session.
	MaxConcurrentPollRequests int                 `json:"max_concurrent_poll_requests"` 
	// MaxPollRequestsPerSession is the server's v6 Poll concurrency ceiling.
	// 0 = default 32; the authenticated handshake negotiates the lower of
	// this ceiling and the client's requested concurrency.
	MaxPollRequestsPerSession int                 `json:"max_poll_requests_per_session"`
	// MaxPollWorkers is the deprecated JSON compatibility alias.
	MaxPollWorkers            int                 `json:"max_poll_workers"`             
	// MaxIdleConnsPerHost (client) overrides the shared HTTP/1.1 transport's
	// idle keep-alive socket pool per endpoint (0 = default 512). A value
	// below the concurrent-request peak causes connection churn and fresh
	// TLS handshakes.
	MaxIdleConnsPerHost       int                 `json:"max_idle_conns_per_host"`      
	// Padding is the frame padding rule for outgoing traffic, e.g. "400-600"
	// (payloads under 400 bytes are padded up into 400..600, longer ones are
	// sent as they are), "off", or an ordered band list. Each side pads only
	// what it sends, so the peer does not have to match; an invalid rule fails
	// startup instead of silently falling back.
	Padding                   string              `json:"padding"`                      
	// WindowSizeMB is the client's requested reliable send window. On old
	// server configs window_size_mb remains a compatibility alias for the cap.
	WindowSizeMB              int                 `json:"window_size_mb"`               
	// MaxWindowSizeMB is the server's per-session window ceiling (0 = 8 MiB).
	MaxWindowSizeMB           int                 `json:"max_window_size_mb"`           
	BufferBudgetMB            int                 `json:"buffer_budget_mb"`             
	// LongPollTimeout is the server's empty-poll wait in seconds (0 = 5s default).
	LongPollTimeout           int                 `json:"long_poll_timeout"`            
	// IdleTimeout (client) drops a local connection after this many seconds
	// without traffic. Default 900. Idle SSH sessions need keepalives below it.
	IdleTimeout               int                 `json:"idle_timeout"`                 
	// AllowedTargets (server) restricts which targets clients may request.
	// Entries may be "host:port", ":port" or "host:". Empty = allow all.
	AllowedTargets            []string            `json:"allowed_targets"`              
	// StreamMode (client) selects the negotiated transport: "" / "auto" uses
	// automatic selection, "poll" forces long polling, and "stream" forces
	// continuous HTTP streaming (for v6, an authenticated GET/POST pair).
	// Invalid values fail startup.
	StreamMode                string              `json:"stream_mode"`                  
	// TrustProxyHeaders (server) makes the client address logged via
	// CF-Connecting-IP / X-Forwarded-For / X-Real-IP headers instead of the
	// socket peer. Those headers are spoofable, so keep this OFF unless the
	// server is reachable only through a trusted CDN/proxy that strips them.
	TrustProxyHeaders         bool                `json:"trust_proxy_headers"`          
	// Brutal configures TCP Brutal (Linux only) on the tunnel's TCP sockets.
	// Nested object; see the "brutal" block in the sample configs. Disabled by
	// default, so a config without this key behaves exactly as before.
	Brutal                    tunnel.BrutalConfig `json:"brutal"`                       
}

func (fc *FileConfig) UnmarshalJSON(data []byte) error {
	type Alias FileConfig
	aux := struct {
		*Alias
		RawToken     string `json:"token"`
		RawAuthToken string `json:"auth_token"`
	}{
		Alias: (*Alias)(fc),
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}

	if fc.PSK == "" {
		if aux.RawToken != "" {
			fc.PSK = aux.RawToken
		} else if aux.RawAuthToken != "" {
			fc.PSK = aux.RawAuthToken
		}
	}

	if fc.Target != "" {
		if fc.DefaultTarget == "" {
			fc.DefaultTarget = fc.Target
		}
		if fc.Forward == "" {
			fc.Forward = fc.Target
		}
	} else {
		if fc.DefaultTarget != "" {
			fc.Target = fc.DefaultTarget
		} else if fc.Forward != "" {
			fc.Target = fc.Forward
		}
	}

	return nil
}

func applyEnvOverrides(cfg *FileConfig) {
	getEnv := func(keys ...string) string {
		for _, k := range keys {
			if v := os.Getenv(k); v != "" {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}

	if v := getEnv("XHTTPTUNNEL_MODE", "MODE"); v != "" {
		cfg.Mode = v
	}
	if v := getEnv("XHTTPTUNNEL_LISTEN", "LISTEN", "PORT"); v != "" {
		if !strings.Contains(v, ":") && len(v) < 6 {
			cfg.Listen = ":" + v
		} else {
			cfg.Listen = v
		}
	}
	if v := getEnv("XHTTPTUNNEL_SERVER", "SERVER"); v != "" {
		cfg.ServerURL = v
	}
	if v := getEnv("XHTTPTUNNEL_TARGET", "TARGET"); v != "" {
		cfg.Target = v
	}
	if v := getEnv("XHTTPTUNNEL_PATH", "TUNNEL_PATH", "PROXY_PATH"); v != "" {
		cfg.Path = v
	}
	// PSKs are secrets, not ordinary text settings: preserve every byte so
	// v6 canonical decoding can reject surrounding whitespace instead of
	// silently normalising a malformed key into a valid one.
	for _, key := range []string{"XHTTPTUNNEL_PSK", "XHTTPTUNNEL_TOKEN", "PSK", "TOKEN"} {
		if value := os.Getenv(key); value != "" {
			cfg.PSK = value
			break
		}
	}
	if v := getEnv("XHTTPTUNNEL_FALLBACK", "FALLBACK"); v != "" {
		cfg.Fallback = v
	}
	if v := getEnv("XHTTPTUNNEL_LOG_LEVEL", "LOG_LEVEL", "LOGLEVEL"); v != "" {
		cfg.LogLevel = v
	}
}

// validateGenURIProtocolCompatibility prevents a v6 client config from being
// silently converted into a Stun share profile that cannot represent the
// Noise/AEAD protocol selection. The Stun profile schema has no
// protocol_version field, so a QR import cannot preserve this setting.
func validateGenURIProtocolCompatibility(cfg *FileConfig) error {
	if cfg == nil {
		return nil
	}
	if strings.EqualFold(strings.TrimSpace(cfg.Mode), "client") && cfg.ProtocolVersion == 6 {
		return fmt.Errorf("cannot generate a Stun share URI from a protocol_version 6 client config: the Stun profile format has no protocol_version field and cannot preserve the Noise/AEAD selection; share a compatible legacy profile or use a version-aware import format")
	}
	return nil
}

// genURIProtocolCompatibilityWarning explains the limitation for server-side
// configs: the generated Stun profile cannot communicate which xhttptunnel
// wire protocol a future client should select.
func genURIProtocolCompatibilityWarning(cfg *FileConfig) string {
	if cfg == nil {
		return ""
	}
	if strings.EqualFold(strings.TrimSpace(cfg.Mode), "server") {
		return "the Stun share profile has no protocol_version field; this QR code cannot force an xhttptunnel client to use v6 (Noise/AEAD)"
	}
	return ""
}

func runGenURI(args []string) {
	fs := flag.NewFlagSet("gen-uri", flag.ExitOnError)
	cfgPath := fs.String("c", "", "Path to configuration file")
	host := fs.String("host", "", "Server public IP or domain")
	port := fs.String("port", "", "Server listen port")
	path := fs.String("path", "", "Proxy path")
	target := fs.String("target", "", "Forward target")
	psk := fs.String("psk", "", "PSK token")
	sni := fs.String("sni", "", "SNI disguise")
	fingerprint := fs.String("fingerprint", "", "Server certificate SHA-256 pin")
	remark := fs.String("name", "", "Node remark name")
	insecure := fs.Bool("insecure", false, "Advertise insecure=1 in the plaintext URI (ignored when a certificate pin is set)")
	pin := fs.String("pin", "", "Share PIN (6 digits). Empty = auto-generate a random PIN")
	_ = fs.Parse(args)

	// The config file takes precedence over built-in defaults, but command-line
	// flags can override any field of the config.
	var certFile string
	var selfSigned bool
	if *cfgPath != "" {
		if fileCfg, err := loadConfigFile(*cfgPath); err == nil {
			if err := validateGenURIProtocolCompatibility(fileCfg); err != nil {
				fmt.Fprintf(os.Stderr, "Error: %v\n", err)
				os.Exit(2)
			}
			if warning := genURIProtocolCompatibilityWarning(fileCfg); warning != "" {
				fmt.Fprintf(os.Stderr, "Warning: %s\n\n", warning)
			}
			// Prefer deriving the public host/port from the client config's server URL
			if *host == "" && fileCfg.ServerURL != "" {
				if u, err := url.Parse(fileCfg.ServerURL); err == nil && u.Host != "" {
					*host = u.Hostname()
					if u.Port() != "" {
						*port = u.Port()
					} else if strings.EqualFold(u.Scheme, "http") {
						// A CDN-fronted URL usually spells no port at all; inheriting
						// the listen port instead would advertise something the node
						// never dials.
						*port = "80"
					} else if u.Scheme != "" {
						*port = "443"
					}
				}
			}
			// A server config only knows its listen address, which may carry a
			// tcp://, udp:// or tcp+udp:// prefix that net.SplitHostPort rejects
			// outright ("too many colons"). The prefix was never stripped, so the
			// port stayed empty and the URI silently advertised the 8443 default.
			// A client config's listen is the local forwarder port, not the public
			// one, so it is only consulted when there is no server URL.
			if *port == "" && fileCfg.ServerURL == "" && fileCfg.Listen != "" {
				if _, p, err := net.SplitHostPort(stripAddrScheme(fileCfg.Listen)); err == nil {
					*port = p
				}
			}
			if *path == "" && fileCfg.Path != "" {
				*path = fileCfg.Path
			}
			if *target == "" && fileCfg.Target != "" {
				*target = fileCfg.Target
			}
			if *psk == "" && fileCfg.PSK != "" {
				*psk = fileCfg.PSK
			}
			if *sni == "" && fileCfg.SNI != "" {
				*sni = fileCfg.SNI
			}
			// A server config keeps its disguise domain as selfsign_cn rather
			// than sni, so without this a share URI generated from
			// config.server.json would carry no SNI at all and the client's TLS
			// handshake to the origin would fail right after the scan. The one
			// value feeds both the SNI and the HTTP Host disguise. The check is
			// not gated on selfsign: a static cert paired with a selfsign_cn
			// still wants that domain as its disguise.
			if *sni == "" && fileCfg.SelfSignCN != "" {
				*sni = fileCfg.SelfSignCN
			}
			if *fingerprint == "" && fileCfg.Fingerprint != "" {
				*fingerprint = fileCfg.Fingerprint
			}
			certFile = fileCfg.Cert
			selfSigned = fileCfg.SelfSign
		}
	}

	// Built-in defaults as a last resort
	if *host == "" {
		*host = "your-server-ip"
	}
	if *port == "" {
		*port = "8443"
	}
	if *path == "" {
		*path = "/stream"
	}
	if *target == "" {
		*target = "127.0.0.1:22"
	}
	if *remark == "" {
		*remark = "XHTTPTunnel Node"
	}

	// A pin only helps for a certificate that stays put. A static cert file can
	// be hashed right here. gen-uri never runs applyServerDefaults, so a
	// selfsign-only config gives it nothing to hash: the pair the server writes
	// beside the config file is invisible from here.
	if *fingerprint == "" && certFile != "" {
		if fp, err := tunnel.CertFingerprint(certFile); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: could not derive the certificate fingerprint from %s (%v); the URI carries no pin\n\n", certFile, err)
		} else {
			*fingerprint = fp
		}
	} else if selfSigned && *fingerprint == "" {
		fmt.Fprintf(os.Stderr, "Warning: selfsign is on but cert is empty, so the URI carries no pin and gen-uri has nothing to hash. Point cert at the pair the server writes beside the config file, or pass -fingerprint.\n\n")
	}

	uri := tunnel.GenerateXHTTPTunnelURI(*host, *port, *path, *target, *psk, *sni, *fingerprint, *remark, *pin, *insecure)
	fmt.Printf("=== 📱 xhttptunnel Share Node ===\n")
	tunnel.PrintTerminalQR(uri)
}

// stripAddrScheme removes a leading "<scheme>://" from an address, leaving the
// bare "host:port" that net.SplitHostPort expects. Server listen addresses
// accept tcp://, udp:// and tcp+udp:// prefixes (gen-config and install.sh both
// emit them), and SplitHostPort rejects every one of them with "too many
// colons". Without this the port was silently dropped and the share URI fell
// back to the built-in default.
func stripAddrScheme(addr string) string {
	if _, rest, found := strings.Cut(addr, "://"); found {
		return rest
	}
	return addr
}

// applyClientDefaults fills the structural defaults shared by the `client`
// subcommand and the -c config.json bootstrap. The built-in default PSK is
// deliberately NOT applied here: config-file bootstrapping runs in open mode
// with a warning instead of silently using a well-known token.
func applyClientDefaults(cfg *FileConfig) {
	if cfg.Listen == "" {
		cfg.Listen = "tcp://127.0.0.1:1080"
	}
	if cfg.ServerURL == "" {
		cfg.ServerURL = "https://127.0.0.1:8443/stream"
	}
	if cfg.Target == "" {
		cfg.Target = cfg.Forward
	}
	if cfg.Target == "" {
		cfg.Target = "127.0.0.1:22"
	}
	if cfg.ALPN == "" {
		cfg.ALPN = "auto"
	}
}

// applyServerDefaults fills the structural defaults shared by the `server`
// subcommand and the -c config.json bootstrap, including self-signed
// certificate generation. configPath is the file those defaults came from,
// or "" for a flag-only run; it anchors where a generated certificate pair
// is written. PSK handling is left to the caller (see applyClientDefaults
// for the rationale).
func applyServerDefaults(cfg *FileConfig, configPath string) error {
	if cfg.Listen == "" {
		cfg.Listen = ":8443"
	}
	if cfg.Path == "" {
		cfg.Path = "/stream"
	}
	if cfg.Target == "" {
		cfg.Target = cfg.DefaultTarget
	}
	if cfg.Target == "" {
		cfg.Target = "tcp://127.0.0.1:22"
	}
	if cfg.SelfSign {
		cn := cfg.SelfSignCN
		if cn == "" {
			cn = "www.bing.com"
		}

		// The pair lands beside the config file, never in the process working
		// directory: systemd starts the binary from wherever it pleases, so a
		// CWD-relative name would scatter a private key and could not match
		// the path a deployed config advertises. An explicitly configured
		// cert/key path is honoured as the generation target, so selfsign and
		// a fixed certificate location can be combined instead of excluded.
		certPath, keyPath := cfg.Cert, cfg.Key
		if certPath == "" || keyPath == "" {
			dir := configDir(configPath)
			if certPath == "" {
				certPath = filepath.Join(dir, "cert.pem")
			}
			if keyPath == "" {
				keyPath = filepath.Join(dir, "key.pem")
			}
		}

		missing := func(p string) bool { _, err := os.Stat(p); return err != nil }
		if missing(certPath) || missing(keyPath) {
			if !missing(certPath) || !missing(keyPath) {
				// Exactly one half exists. Generating would overwrite it, so
				// refuse instead of destroying a certificate the operator has.
				return fmt.Errorf("selfsign needs a complete certificate pair: %s and %s must both be present or both absent", certPath, keyPath)
			}
			if err := tunnel.GenerateSelfSignedCert(certPath, keyPath, cn); err != nil {
				return fmt.Errorf("generate self-signed certificate: %w", err)
			}
		}
		// A complete pair already exists, so verify the requested identity before
		// reusing it. Regenerating on every boot would change a pinned
		// fingerprint; silently reusing a different CN is equally misleading.
		if !missing(certPath) && !missing(keyPath) {
			certPEM, err := os.ReadFile(certPath)
			if err != nil {
				return fmt.Errorf("read existing self-signed certificate %s: %w", certPath, err)
			}
			block, _ := pem.Decode(certPEM)
			if block == nil {
				return fmt.Errorf("existing self-signed certificate %s is not PEM; replace the pair or disable selfsign", certPath)
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return fmt.Errorf("parse existing self-signed certificate %s: %w", certPath, err)
			}
			matches := cert.Subject.CommonName == cn
			for _, name := range cert.DNSNames {
				if name == cn {
					matches = true
					break
				}
			}
			if !matches {
				return fmt.Errorf("existing self-signed certificate identity does not match selfsign_cn %q (certificate CN is %q); remove %s and %s to regenerate, or restore the original selfsign_cn", cn, cert.Subject.CommonName, certPath, keyPath)
			}
		}
		cfg.Cert, cfg.Key = certPath, keyPath
	}
	return nil
}

// configDir resolves the directory a self-signed pair is written into. A flag
// driven run has no config file, so it falls back to the working directory —
// the only directory such a run has.
func configDir(path string) string {
	if path == "" {
		return "."
	}
	if d := filepath.Dir(path); d != "" {
		return d
	}
	return "."
}

func loadConfigFile(path string) (*FileConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg FileConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	applyEnvOverrides(&cfg)
	if err := tunnel.ValidateChunkSizeKB(cfg.ChunkSizeKB); err != nil {
		return nil, err
	}
	if err := tunnel.ValidateChunkSizeKB(cfg.MaxChunkSizeKB); err != nil {
		return nil, fmt.Errorf("max_chunk_size_kb: %w", err)
	}
	if cfg.Mode == "server" {
		if cfg.MaxChunkSizeKB != 0 && cfg.ChunkSizeKB != 0 {
			return nil, fmt.Errorf("set only max_chunk_size_kb; chunk_size_kb is a deprecated server alias")
		}
		if cfg.MaxWindowSizeMB != 0 && cfg.WindowSizeMB != 0 {
			return nil, fmt.Errorf("set only max_window_size_mb; window_size_mb is a deprecated server alias")
		}
	}
	if cfg.LongPollTimeout < 0 || cfg.LongPollTimeout > 60 {
		return nil, fmt.Errorf("long_poll_timeout must be 0-60 seconds")
	}
	if err := tunnel.ValidatePadding(cfg.Padding); err != nil {
		return nil, err
	}
	windowMB := cfg.WindowSizeMB
	if cfg.Mode == "server" && cfg.MaxWindowSizeMB != 0 {
		windowMB = cfg.MaxWindowSizeMB
	}
	if err := tunnel.ValidateBufferLimits(windowMB, cfg.BufferBudgetMB); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// applyEngineTuning installs the process-wide wire knobs — the ones that shape
// this process's own egress and therefore cannot be per-session. An invalid
// padding rule is fatal: falling back to a default would leave the operator
// believing a shape is in force that is not.
//
// The CLI installs padding imperatively rather than through
// ServerConfig/ClientConfig.Padding because it runs exactly one endpoint per
// process; those fields exist so an embedder that builds configs as structs
// does not need a second, out-of-band call. Either route lands on the same
// process-wide policy, and the rule in force is logged once, here.
func applyEngineTuning(cfg *FileConfig) {
	tunnel.SetChunkSizeKB(cfg.ChunkSizeKB)
	if err := tunnel.SetPadding(cfg.Padding); err != nil {
		logger.Fatal("❌ invalid padding rule", zap.String("padding", cfg.Padding), zap.Error(err))
	}
	logger.Info("🧦 [Padding] frame padding rule",
		zap.String("rule", tunnel.PaddingSpec()),
		zap.String("config", cfg.Padding))
}

func main() {
	// Stamp the tunnel User-Agent with the CLI version.
	tunnel.Version = versionString()

	if len(os.Args) > 1 && (os.Args[1] == "-c" || os.Args[1] == "--config" || strings.HasPrefix(os.Args[1], "-c=") || strings.HasPrefix(os.Args[1], "--config=")) {
		confPath := "config.json"
		if strings.Contains(os.Args[1], "=") {
			confPath = strings.SplitN(os.Args[1], "=", 2)[1]
		} else if len(os.Args) > 2 {
			confPath = os.Args[2]
		}
		runFromConfig(confPath)
		return
	}

	if len(os.Args) < 2 {
		if _, err := os.Stat("config.json"); err == nil {
			runFromConfig("config.json")
			return
		}
		printUsage()
		os.Exit(1)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	switch os.Args[1] {
	case "gen-uri":
		runGenURI(os.Args[2:])
	case "gen-nginx":
		runGenNginx(os.Args[2:])
	case "gen-systemd":
		runGenSystemd(os.Args[2:])
	// gen-conf is the short spelling operators reach for; keep both so an
	// already-learned muscle memory still works.
	case "gen-config", "gen-conf", "gen-cfg":
		runGenConfig(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("xhttptunnel version %s\n", versionString())
	case "help", "-h", "--help":
		printUsage()
	case "server":
		cfg, cfgPath := resolveConfigForMode(os.Args[2:], "server")
		initLogger(cfg.LogLevel)
		defer logger.Sync()
		applyEngineTuning(cfg)
		if err := applyServerDefaults(cfg, cfgPath); err != nil {
			logger.Fatal("❌ server failed to start", zap.Error(err))
		}
		if cfg.PSK == "" {
			logger.Fatal("❌ PSK not configured; the server requires an explicit non-empty PSK")
		}
		if isPlaceholderPSK(cfg.PSK) {
			logger.Fatal("❌ refusing an example PSK; configure a deployment-specific strong random password")
		}
		startServer(ctx, cfg)

	case "client":
		cfg, _ := resolveConfig(os.Args[2:])
		initLogger(cfg.LogLevel)
		defer logger.Sync()
		applyEngineTuning(cfg)
		applyClientDefaults(cfg)
		if cfg.PSK == "" {
			logger.Fatal("❌ PSK not configured; the client requires the server's non-empty PSK")
		}
		if isPlaceholderPSK(cfg.PSK) {
			logger.Fatal("❌ refusing an example PSK; set the password the server actually uses")
		}
		startClient(ctx, cfg)

	default:
		fmt.Printf("Unknown command: %s\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

// resolveConfig loads the -c/--config file if specified and returns the merged
// FileConfig. The per-parameter command-line flags have been removed; the
// configuration file is now the single source of truth, and built-in defaults
// are applied per subcommand so the program still runs with zero configuration.
func resolveConfig(args []string) (*FileConfig, string) {
	return resolveConfigForMode(args, "")
}

// resolveConfigForMode also receives the subcommand because a server command
// may omit mode from its config file. The protocol-version override is client
// only, so relying solely on cfg.Mode would let server -protocol-version 6
// slip through when the config has no explicit mode.
func resolveConfigForMode(args []string, commandMode string) (*FileConfig, string) {
	fs := flag.NewFlagSet("xhttptunnel", flag.ExitOnError)
	cfgPath := fs.String("c", "", "Path to configuration file")
	confPath := fs.String("config", "", "Path to configuration file")
	protocolVersion := fs.Int("protocol-version", 0, "Client wire protocol: 0 = legacy compatibility, 6 = Noise/AEAD")
	_ = fs.Parse(args)

	protocolVersionSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "protocol-version" {
			protocolVersionSet = true
		}
	})
	if protocolVersionSet && *protocolVersion != 0 && *protocolVersion != 6 {
		fmt.Fprintf(os.Stderr, "invalid -protocol-version %d: expected 0 or 6\n", *protocolVersion)
		os.Exit(2)
	}

	cp := *cfgPath
	if cp == "" {
		cp = *confPath
	}
	cfg := &FileConfig{}
	if cp != "" {
		fileCfg, err := loadConfigFile(cp)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to load config file %s: %v\n", cp, err)
			os.Exit(1)
		}
		cfg = fileCfg
	}
	applyEnvOverrides(cfg)
	if protocolVersionSet {
		mode := strings.TrimSpace(commandMode)
		if mode == "" {
			mode = cfg.Mode
		}
		if err := validateProtocolVersionMode(mode, true); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		cfg.ProtocolVersion = *protocolVersion
	}
	return cfg, cp
}

// validateProtocolVersionMode keeps the CLI's client-only wire-version
// override out of server startup, including server subcommands whose config
// omits the optional mode field.
func validateProtocolVersionMode(mode string, explicitlySet bool) error {
	if explicitlySet && strings.EqualFold(strings.TrimSpace(mode), "server") {
		return fmt.Errorf("-protocol-version is a client-only option")
	}
	return nil
}

// startClient builds a tunnel.Client from the resolved configuration and runs
// the blocking local forwarder. It exits the process on startup failure.
func startClient(ctx context.Context, cfg *FileConfig) {
	c, err := tunnel.NewClient(tunnel.ClientConfig{
		ServerURL:                 cfg.ServerURL,
		PSK:                       cfg.PSK,
		ProtocolVersion:           cfg.ProtocolVersion,
		SNI:                       cfg.SNI,
		Host:                      cfg.Host,
		ALPN:                      cfg.ALPN,
		Fingerprint:               cfg.Fingerprint,
		Target:                    cfg.Target,
		MaxConns:                  cfg.MaxConns,
		IdleTimeout:               time.Duration(cfg.IdleTimeout) * time.Second,
		StreamMode:                cfg.StreamMode,
		WindowSizeMB:              cfg.WindowSizeMB,
		MaxConcurrentPollRequests: cfg.MaxConcurrentPollRequests,
		MaxPollWorkers:            cfg.MaxPollWorkers,
		MaxIdleConnsPerHost:       cfg.MaxIdleConnsPerHost,
		Dump:                      cfg.Dump,
		Brutal:                    cfg.Brutal,
	})
	if err != nil {
		logger.Fatal("❌ client failed to start", zap.Error(err))
	}
	if err := c.ListenAndServe(ctx, cfg.Listen); err != nil && ctx.Err() == nil {
		logger.Fatal("❌ client exited", zap.Error(err))
	}
}

// startServer builds a tunnel.Server from the resolved configuration and runs
// the blocking accept/bridge loop. It exits the process on startup failure.
func effectiveServerWindowMB(cfg *FileConfig) int {
	if cfg == nil {
		return 0
	}
	if cfg.MaxWindowSizeMB > 0 {
		return cfg.MaxWindowSizeMB
	}
	return cfg.WindowSizeMB
}

func effectiveServerChunkKB(cfg *FileConfig) int {
	if cfg == nil {
		return 0
	}
	if cfg.MaxChunkSizeKB > 0 {
		return cfg.MaxChunkSizeKB
	}
	return cfg.ChunkSizeKB
}

func startServer(ctx context.Context, cfg *FileConfig) {
	s, err := tunnel.NewServer(tunnel.ServerConfig{
		Listen:                    cfg.Listen,
		Path:                      cfg.Path,
		PSK:                       cfg.PSK,
		CertFile:                  cfg.Cert,
		KeyFile:                   cfg.Key,
		Fallback:                  cfg.Fallback,
		DefaultTarget:             cfg.Target,
		AllowedTargets:            cfg.AllowedTargets,
		TrustProxyHeaders:         cfg.TrustProxyHeaders,
		MaxSessions:               cfg.MaxSessions,
		MaxWindowSizeMB:           effectiveServerWindowMB(cfg),
		MaxChunkSizeKB:            effectiveServerChunkKB(cfg),
		BufferBudgetMB:            cfg.BufferBudgetMB,
		MaxSessionsPerIP:          cfg.MaxSessionsPerIP,
		HealthPath:                cfg.HealthPath,
		MinProtoVersion:           cfg.MinProtoVersion,
		MaxPollRequestsPerSession: cfg.MaxPollRequestsPerSession,
		MaxConcurrentPollRequests: cfg.MaxConcurrentPollRequests, // legacy server-config alias
		MaxUploadsPerSession:      cfg.MaxPollWorkers,
		LongPollTimeout:           time.Duration(cfg.LongPollTimeout) * time.Second,
		Dump:                      cfg.Dump,
		Brutal:                    cfg.Brutal,
	})
	if err != nil {
		logger.Fatal("❌ server failed to start", zap.Error(err))
	}
	if err := s.ListenAndServe(ctx); err != nil && ctx.Err() == nil {
		logger.Fatal("❌ server exited", zap.Error(err))
	}
}

func runFromConfig(path string) {
	cfg, err := loadConfigFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to read config file %s: %v\n", path, err)
		os.Exit(1)
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode != "server" && mode != "client" {
		fmt.Fprintf(os.Stderr, "Invalid mode %q in %s: expected \"server\" or \"client\"\n", cfg.Mode, path)
		os.Exit(1)
	}
	cfg.Mode = mode

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	initLogger(cfg.LogLevel)
	defer logger.Sync()

	applyEngineTuning(cfg)

	if strings.ToLower(cfg.Mode) == "client" {
		applyClientDefaults(cfg)
		if isPlaceholderPSK(cfg.PSK) {
			logger.Fatal("❌ config file contains a public example PSK; set the password the server actually uses")
		}
		if cfg.PSK == "" {
			logger.Fatal("❌ no PSK set in the config file; the tunnel is authenticated and cannot run open/unauthenticated")
		}
		startClient(ctx, cfg)
	} else {
		if err := applyServerDefaults(cfg, path); err != nil {
			logger.Fatal("❌ server failed to start", zap.Error(err))
		}
		if isPlaceholderPSK(cfg.PSK) {
			logger.Fatal("❌ config file contains a public example PSK; replace it with a deployment-specific strong random password first")
		}
		if cfg.PSK == "" {
			logger.Fatal("❌ no PSK set in the config file; the tunnel is authenticated and cannot run open/unauthenticated")
		}
		startServer(ctx, cfg)
	}
}

// runClient mirrors the historical CLI entry point: a blocking local
// forwarder with per-call parameters. The subcommands construct the tunnel
// package types directly; this shim remains for tests and quick embedding.
// It returns the startup or serve error instead of exiting, so callers can
// decide how loudly to fail.
func runClient(ctx context.Context, listenStr, serverURLStr, forwardTarget, psk, customSNI, customHost, alpn string, dump bool, fingerprint string) error {
	c, err := tunnel.NewClient(tunnel.ClientConfig{
		ServerURL:   serverURLStr,
		PSK:         psk,
		SNI:         customSNI,
		Host:        customHost,
		ALPN:        alpn,
		Fingerprint: fingerprint,
		Target:      forwardTarget,
		Dump:        dump,
	})
	if err != nil {
		return err
	}
	return c.ListenAndServe(ctx, listenStr)
}

// runServer mirrors the historical CLI entry point: a blocking server with
// per-call parameters. See startServer for the config-file driven path.
func runServer(ctx context.Context, listenAddr, path, defaultTargetStr, psk, certFile, keyFile string, dump bool, fallback string) error {
	s, err := tunnel.NewServer(tunnel.ServerConfig{
		Listen:        listenAddr,
		Path:          path,
		PSK:           psk,
		CertFile:      certFile,
		KeyFile:       keyFile,
		DefaultTarget: defaultTargetStr,
		Dump:          dump,
		Fallback:      fallback,
	})
	if err != nil {
		return err
	}
	return s.ListenAndServe(ctx)
}

func printUsage() {
	fmt.Println("Usage: xhttptunnel <command> [args] or xhttptunnel -c config.json")
	fmt.Println("\nCommands:")
	fmt.Println("  server       Start tunnel server")
	fmt.Println("  client       Start tunnel client")
	fmt.Println("  gen-uri      Generate Stun client sharing URI link & QR Code")
	fmt.Println("  gen-config   Generate a server/client configuration file (alias gen-conf)")
	fmt.Println("  gen-nginx    Generate Nginx reverse proxy configuration")
	fmt.Println("  gen-systemd  Generate a hardened Linux systemd service configuration")
	fmt.Println("  version      Show version information")
	fmt.Println("  help         Show help message")
}

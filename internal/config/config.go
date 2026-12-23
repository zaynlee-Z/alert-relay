// Package config loads, validates, and atomically publishes alert-relay configuration.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	arc "github.com/zaynlee-Z/alert-relay/internal/crypto"
	"gopkg.in/yaml.v3"
)

type TLSConfig struct {
	Enabled                bool   `yaml:"enabled" json:"enabled"`
	CertFile               string `yaml:"cert_file" json:"cert_file"`
	KeyFile                string `yaml:"key_file" json:"key_file"`
	RequireTLSOnNonPrivate bool   `yaml:"require_tls_on_non_private" json:"require_tls_on_non_private"`
	AllowInsecureWildcard  bool   `yaml:"allow_insecure_wildcard" json:"allow_insecure_wildcard"`
}
type SMTPConfig struct {
	Enabled           bool              `yaml:"enabled"`
	Listen            string            `yaml:"listen"`
	ImplicitTLSListen string            `yaml:"implicit_tls_listen"`
	Domain            string            `yaml:"domain"`
	RequireAuth       bool              `yaml:"require_auth"`
	AllowNoAuthCIDRs  []string          `yaml:"allow_no_auth_cidrs"`
	AliasRoutes       map[string]string `yaml:"alias_routes"`
	MaxMessageBytes   int64             `yaml:"max_message_bytes"`
	MaxBodyBytes      int64             `yaml:"max_body_bytes"`
	MaxRecipients     int               `yaml:"max_recipients"`
}
type ServerConfig struct {
	HTTPListen            string     `yaml:"http_listen"`
	AdminSocket           string     `yaml:"admin_socket"`
	CORSOrigins           []string   `yaml:"cors_origins"`
	MaxBodyBytes          int64      `yaml:"max_body_bytes"`
	TLS                   TLSConfig  `yaml:"tls"`
	SMTP                  SMTPConfig `yaml:"smtp"`
	AllowInsecureWildcard bool       `yaml:"allow_insecure_wildcard"`
}
type KeyConfig struct {
	Env  string `yaml:"env"`
	File string `yaml:"file"`
}
type EncryptionConfig struct {
	Enabled     bool                 `yaml:"enabled"`
	ActiveKeyID string               `yaml:"active_key_id"`
	KeyEnv      string               `yaml:"key_env"`
	KeyFile     string               `yaml:"key_file"`
	Keys        map[string]KeyConfig `yaml:"keys"`
	set         bool
}

func (e *EncryptionConfig) UnmarshalYAML(value *yaml.Node) error {
	type plain EncryptionConfig
	var p plain
	if err := value.Decode(&p); err != nil {
		return err
	}
	*e = EncryptionConfig(p)
	e.set = true
	return nil
}

type StorageConfig struct {
	DBPath             string           `yaml:"db_path"`
	MaxDBBytes         int64            `yaml:"max_db_bytes"`
	EventTTL           time.Duration    `yaml:"event_ttl"`
	SucceededRetention time.Duration    `yaml:"succeeded_retention"`
	DeadRetention      time.Duration    `yaml:"dead_retention"`
	Encryption         EncryptionConfig `yaml:"encryption"`
}
type RateLimitConfig struct {
	Burst     int `yaml:"burst"`
	PerMinute int `yaml:"per_minute"`
}
type SourceConfig struct {
	Name             string          `yaml:"name"`
	TokenEnv         string          `yaml:"token_env"`
	TokenFile        string          `yaml:"token_file"`
	HMACSecretEnv    string          `yaml:"hmac_secret_env"`
	HMACSecretFile   string          `yaml:"hmac_secret_file"`
	AllowedRoutes    []string        `yaml:"allowed_routes"`
	DefaultRoute     string          `yaml:"default_route"`
	SMTPUsername     string          `yaml:"smtp_username"`
	SMTPPasswordEnv  string          `yaml:"smtp_password_env"`
	SMTPPasswordFile string          `yaml:"smtp_password_file"`
	RateLimit        RateLimitConfig `yaml:"rate_limit"`
	DedupWindow      time.Duration   `yaml:"dedup_window"`
	TokenHash        [32]byte        `yaml:"-" json:"-"`
	HasTokenHash     bool            `yaml:"-" json:"-"`
	HMACSecret       []byte          `yaml:"-" json:"-"`
	SMTPPassword     string          `yaml:"-" json:"-"`
	SMTPPasswordHash string          `yaml:"-" json:"-"`
}
type BreakerConfig struct {
	FailureThreshold int           `yaml:"failure_threshold"`
	BaseCooldown     time.Duration `yaml:"base_cooldown"`
	MaxCooldown      time.Duration `yaml:"max_cooldown"`
}
type ChannelConfig struct {
	Type                                              string            `yaml:"type"`
	Timeout                                           time.Duration     `yaml:"timeout"`
	MaxConcurrency                                    int               `yaml:"max_concurrency"`
	Breaker                                           BreakerConfig     `yaml:"breaker"`
	Host                                              string            `yaml:"host"`
	Port                                              int               `yaml:"port"`
	TLSMode                                           string            `yaml:"tls_mode"`
	UsernameEnv                                       string            `yaml:"username_env"`
	UsernameFile                                      string            `yaml:"username_file"`
	PasswordEnv                                       string            `yaml:"password_env"`
	PasswordFile                                      string            `yaml:"password_file"`
	From                                              string            `yaml:"from"`
	To                                                []string          `yaml:"to"`
	BotTokenEnv                                       string            `yaml:"bot_token_env"`
	BotTokenFile                                      string            `yaml:"bot_token_file"`
	ChatIDEnv                                         string            `yaml:"chat_id_env"`
	ChatIDFile                                        string            `yaml:"chat_id_file"`
	APIBase                                           string            `yaml:"api_base"`
	URLEnv                                            string            `yaml:"url_env"`
	URLFile                                           string            `yaml:"url_file"`
	URL                                               string            `yaml:"url"`
	Group                                             string            `yaml:"group"`
	Headers                                           map[string]string `yaml:"headers"`
	BodyTemplate                                      string            `yaml:"body_template"`
	AllowInsecureHTTP                                 bool              `yaml:"allow_insecure_http"`
	AllowInsecurePlaintext                            bool              `yaml:"allow_insecure_plaintext"`
	InsecureSkipVerify                                bool              `yaml:"insecure_skip_verify"`
	Username, Password, BotToken, ChatID, ResolvedURL string            `yaml:"-" json:"-"`
}
type RouteRule struct {
	Severities []string `yaml:"severities"`
	Channels   []string `yaml:"channels"`
}
type FieldMap struct {
	Title     string `yaml:"title"`
	Body      string `yaml:"body"`
	Severity  string `yaml:"severity"`
	Source    string `yaml:"source"`
	Host      string `yaml:"host"`
	Tags      string `yaml:"tags"`
	Timestamp string `yaml:"timestamp"`
	DedupKey  string `yaml:"dedup_key"`
}
type RouteConfig struct {
	Rules    []RouteRule `yaml:"rules"`
	FieldMap FieldMap    `yaml:"field_map"`
}

// Config is the declarative YAML configuration.
type Config struct {
	Server        ServerConfig             `yaml:"server"`
	Storage       StorageConfig            `yaml:"storage"`
	Sources       []SourceConfig           `yaml:"sources"`
	Channels      map[string]ChannelConfig `yaml:"channels"`
	Routes        map[string]RouteConfig   `yaml:"routes"`
	StrictSecrets bool                     `yaml:"strict_secrets"`
	Keyring       *arc.Keyring             `yaml:"-" json:"-"`
}

// RuntimeConfig is a validated configuration with resolved in-memory secrets.
type RuntimeConfig struct {
	Config
}

func (c *Config) defaults() {
	if c.Server.HTTPListen == "" {
		c.Server.HTTPListen = "127.0.0.1:8080"
	}
	if !c.Server.TLS.RequireTLSOnNonPrivate {
		c.Server.TLS.RequireTLSOnNonPrivate = true
	}
	if c.Server.MaxBodyBytes == 0 {
		c.Server.MaxBodyBytes = 32768
	}
	if c.Server.TLS.RequireTLSOnNonPrivate == false { /* false is retained when explicitly requested */
	}
	if c.Server.SMTP.MaxMessageBytes == 0 {
		c.Server.SMTP.MaxMessageBytes = 262144
	}
	if c.Server.SMTP.MaxBodyBytes == 0 {
		c.Server.SMTP.MaxBodyBytes = 32768
	}
	if c.Storage.MaxDBBytes == 0 {
		c.Storage.MaxDBBytes = 4194304
	}
	if c.Storage.EventTTL == 0 {
		c.Storage.EventTTL = 24 * time.Hour
	}
	if c.Storage.SucceededRetention == 0 {
		c.Storage.SucceededRetention = 48 * time.Hour
	}
	if c.Storage.DeadRetention == 0 {
		c.Storage.DeadRetention = 168 * time.Hour
	}
	if !c.Storage.Encryption.set {
		c.Storage.Encryption.Enabled = true
	}
	if c.Storage.Encryption.ActiveKeyID == "" {
		c.Storage.Encryption.ActiveKeyID = "k1"
	}
	for name := range c.Channels {
		ch := c.Channels[name]
		if ch.Timeout == 0 {
			ch.Timeout = 10 * time.Second
		}
		if ch.MaxConcurrency == 0 {
			ch.MaxConcurrency = 2
		}
		if ch.Breaker.FailureThreshold == 0 {
			ch.Breaker.FailureThreshold = 5
		}
		if ch.Breaker.BaseCooldown == 0 {
			ch.Breaker.BaseCooldown = time.Minute
		}
		if ch.Breaker.MaxCooldown == 0 {
			ch.Breaker.MaxCooldown = 15 * time.Minute
		}
		c.Channels[name] = ch
	}
}

func resolveSecret(envName, fileName string, strict bool) (string, error) {
	if envName != "" {
		if v, ok := os.LookupEnv(envName); ok {
			return strings.TrimSuffix(v, "\n"), nil
		}
	}
	if fileName == "" {
		return "", nil
	}
	st, err := os.Lstat(fileName)
	if err != nil {
		return "", err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("secret file %s is a symlink", fileName)
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("secret file %s is not regular", fileName)
	}
	if strict && st.Mode().Perm()&0077 != 0 {
		return "", fmt.Errorf("secret file %s is group/world readable", fileName)
	}
	b, err := os.ReadFile(fileName)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

func resolveSecretFallback(envName, fileName, fallbackEnv, fallbackFile string, strict bool) (string, error) {
	if envName == "" && fileName == "" {
		if _, ok := os.LookupEnv(fallbackEnv); ok {
			return resolveSecret(fallbackEnv, "", strict)
		}
		if _, err := os.Stat(fallbackFile); err == nil {
			return resolveSecret("", fallbackFile, strict)
		}
		return "", nil
	}
	return resolveSecret(envName, fileName, strict)
}

func (c *RuntimeConfig) resolveSecrets() error {
	for i := range c.Sources {
		s := &c.Sources[i]
		name := strings.ToUpper(strings.NewReplacer("-", "_", " ", "_").Replace(s.Name))
		token, err := resolveSecretFallback(s.TokenEnv, s.TokenFile, "TOKEN_"+name, "TOKEN_"+name+"_FILE", c.StrictSecrets)
		if err != nil {
			return fmt.Errorf("source %s token: %w", s.Name, err)
		}
		if token != "" {
			s.TokenHash = arc.ConstantTimeTokenHash(token)
			s.HasTokenHash = true
		}
		hmacSecret, err := resolveSecretFallback(s.HMACSecretEnv, s.HMACSecretFile, "HMAC_SECRET_"+name, "HMAC_SECRET_"+name+"_FILE", c.StrictSecrets)
		if err != nil {
			return fmt.Errorf("source %s hmac secret: %w", s.Name, err)
		}
		s.HMACSecret = []byte(hmacSecret)
		if s.SMTPPasswordEnv != "" || s.SMTPPasswordFile != "" {
			s.SMTPPassword, err = resolveSecretFallback(s.SMTPPasswordEnv, s.SMTPPasswordFile, "SMTP_PASSWORD_"+name, "SMTP_PASSWORD_"+name+"_FILE", c.StrictSecrets)
			if err != nil {
				return err
			}
		}
	}
	keys := make(map[string][]byte)
	e := &c.Storage.Encryption
	if e.KeyEnv != "" || e.KeyFile != "" || e.Enabled {
		raw, err := resolveSecretFallback(e.KeyEnv, e.KeyFile, "ALERT_RELAY_MASTER_KEY", "ALERT_RELAY_MASTER_KEY_FILE", c.StrictSecrets)
		if err != nil {
			return err
		}
		if raw != "" {
			key, err := arc.ParseKey(raw)
			if err != nil {
				return err
			}
			keys[e.ActiveKeyID] = key
		}
	}
	for id, spec := range e.Keys {
		raw, err := resolveSecret(spec.Env, spec.File, c.StrictSecrets)
		if err != nil {
			return err
		}
		if raw == "" {
			continue
		}
		key, err := arc.ParseKey(raw)
		if err != nil {
			return fmt.Errorf("encryption key %s: %w", id, err)
		}
		keys[id] = key
	}
	if e.Enabled {
		kr, err := arc.NewKeyring(e.ActiveKeyID, keys)
		if err != nil {
			return err
		}
		c.Keyring = kr
	}
	for name, ch := range c.Channels {
		var err error
		ch.Username, err = resolveSecret(ch.UsernameEnv, ch.UsernameFile, c.StrictSecrets)
		if err != nil {
			return err
		}
		ch.Password, err = resolveSecret(ch.PasswordEnv, ch.PasswordFile, c.StrictSecrets)
		if err != nil {
			return err
		}
		ch.BotToken, err = resolveSecret(ch.BotTokenEnv, ch.BotTokenFile, c.StrictSecrets)
		if err != nil {
			return err
		}
		ch.ChatID, err = resolveSecret(ch.ChatIDEnv, ch.ChatIDFile, c.StrictSecrets)
		if err != nil {
			return err
		}
		ch.ResolvedURL, err = resolveSecret(ch.URLEnv, ch.URLFile, c.StrictSecrets)
		if err != nil {
			return err
		}
		if ch.ResolvedURL == "" {
			ch.ResolvedURL = ch.URL
		}
		c.Channels[name] = ch
	}
	return nil
}

func byteMust(v string, err error) []byte {
	if err != nil {
		return nil
	}
	return []byte(v)
}

func listenHost(address string) string {
	host, _, err := net.SplitHostPort(address)
	if err == nil {
		return host
	}
	return strings.Trim(address, "[]")
}
func privateHost(host string) bool {
	if host == "" {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	_, p10, _ := net.ParseCIDR("10.0.0.0/8")
	_, p172, _ := net.ParseCIDR("172.16.0.0/12")
	_, p192, _ := net.ParseCIDR("192.168.0.0/16")
	_, pfc, _ := net.ParseCIDR("fc00::/7")
	return p10.Contains(ip) || p172.Contains(ip) || p192.Contains(ip) || pfc.Contains(ip)
}
func (c *Config) checkListen(address string) error {
	if address == "" || !c.Server.TLS.RequireTLSOnNonPrivate {
		return nil
	}
	host := listenHost(address)
	if host == "0.0.0.0" || host == "::" || host == "" {
		if !c.Server.TLS.Enabled && !c.Server.TLS.AllowInsecureWildcard && !c.Server.AllowInsecureWildcard {
			return fmt.Errorf("wildcard listen %q requires TLS or allow_insecure_wildcard", address)
		}
		return nil
	}
	if !privateHost(host) && !c.Server.TLS.Enabled {
		return fmt.Errorf("non-private listen %q requires TLS", address)
	}
	return nil
}

// Validate checks security policy and all cross references.
func (c *Config) Validate() error {
	c.defaults()
	if err := c.checkListen(c.Server.HTTPListen); err != nil {
		return err
	}
	if c.Server.SMTP.Enabled {
		if err := c.checkListen(c.Server.SMTP.Listen); err != nil {
			return err
		}
	}
	for i, s := range c.Sources {
		if s.Name == "" {
			return fmt.Errorf("source %d has no name", i)
		}
		for _, r := range s.AllowedRoutes {
			if _, ok := c.Routes[r]; !ok {
				return fmt.Errorf("source %s references missing route %s", s.Name, r)
			}
		}
		if s.DefaultRoute != "" {
			if _, ok := c.Routes[s.DefaultRoute]; !ok {
				return fmt.Errorf("source %s references missing default route %s", s.Name, s.DefaultRoute)
			}
		}
	}
	for name, route := range c.Routes {
		for _, rule := range route.Rules {
			for _, channel := range rule.Channels {
				if _, ok := c.Channels[channel]; !ok {
					return fmt.Errorf("route %s references missing channel %s", name, channel)
				}
			}
		}
	}
	for alias, route := range c.Server.SMTP.AliasRoutes {
		if _, ok := c.Routes[route]; !ok {
			return fmt.Errorf("smtp alias %s references missing route %s", alias, route)
		}
	}
	for name, ch := range c.Channels {
		switch ch.Type {
		case "smtp":
			if ch.TLSMode != "ssl" && ch.TLSMode != "starttls" && !ch.AllowInsecurePlaintext {
				return fmt.Errorf("smtp channel %s requires ssl or starttls", name)
			}
		case "telegram":
			if ch.APIBase != "" {
				u, err := url.Parse(ch.APIBase)
				if err != nil || u.Scheme == "" || u.Host == "" {
					return fmt.Errorf("channel %s api_base: invalid URL", name)
				}
				if u.Scheme != "https" && !ch.AllowInsecureHTTP {
					return fmt.Errorf("channel %s api_base requires https", name)
				}
			}
		case "bark", "webhook":
			if ch.ResolvedURL != "" {
				u, err := url.Parse(ch.ResolvedURL)
				if err != nil {
					return fmt.Errorf("channel %s URL: %w", name, err)
				}
				if u.Scheme != "https" && !ch.AllowInsecureHTTP {
					return fmt.Errorf("channel %s requires https", name)
				}
			}
		default:
			return fmt.Errorf("channel %s has invalid type %q", name, ch.Type)
		}
	}
	if c.Storage.Encryption.Enabled && c.Keyring == nil {
		return errors.New("storage encryption requires a valid 32-byte active master key")
	}
	return nil
}

// LoadYAML parses, resolves, validates, and returns a runtime snapshot.
func LoadYAML(data []byte, strict ...bool) (*RuntimeConfig, error) {
	var c Config
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, err
	}
	if len(strict) > 0 {
		c.StrictSecrets = strict[0]
	}
	c.defaults()
	r := &RuntimeConfig{Config: c}
	if err := r.resolveSecrets(); err != nil {
		return nil, err
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return r, nil
}

// Load is an alias for LoadYAML.
func Load(data []byte, strict ...bool) (*RuntimeConfig, error) { return LoadYAML(data, strict...) }

// Parse is an alias for LoadYAML.
func Parse(data []byte, strict ...bool) (*RuntimeConfig, error) { return LoadYAML(data, strict...) }

// ResolveSecrets returns a validated runtime snapshot from a declarative config.
func (c *Config) ResolveSecrets() (*RuntimeConfig, error) {
	c.defaults()
	r := &RuntimeConfig{Config: *c}
	if err := r.resolveSecrets(); err != nil {
		return nil, err
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return r, nil
}

// LoadFile loads a YAML configuration file.
func LoadFile(path string, strict ...bool) (*RuntimeConfig, error) {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	return LoadYAML(b, strict...)
}

// RedactedSummary returns a JSON-safe summary without secret material.
func (c *RuntimeConfig) RedactedSummary() map[string]any {
	out := map[string]any{"server": map[string]any{"http_listen": c.Server.HTTPListen, "smtp_enabled": c.Server.SMTP.Enabled}, "storage": map[string]any{"db_path": c.Storage.DBPath, "encryption_enabled": c.Storage.Encryption.Enabled, "active_key_id": c.Storage.Encryption.ActiveKeyID}, "sources": []any{}, "channels": map[string]any{}, "routes": len(c.Routes)}
	ss := out["sources"].([]any)
	for _, s := range c.Sources {
		ss = append(ss, map[string]any{"name": s.Name, "allowed_routes": s.AllowedRoutes, "has_token": s.HasTokenHash})
	}
	out["sources"] = ss
	chs := out["channels"].(map[string]any)
	for name, ch := range c.Channels {
		chs[name] = map[string]any{"type": ch.Type, "host": ch.Host, "url_configured": ch.ResolvedURL != ""}
	}
	return out
}

// RedactedJSON returns the summary encoded as JSON.
func (c *RuntimeConfig) RedactedJSON() ([]byte, error) { return json.Marshal(c.RedactedSummary()) }

// Manager atomically publishes runtime configuration snapshots.
type Manager struct{ current atomic.Pointer[RuntimeConfig] }

func NewManager(initial *RuntimeConfig) *Manager {
	m := &Manager{}
	if initial != nil {
		m.current.Store(initial)
	}
	return m
}
func (m *Manager) Snapshot() *RuntimeConfig { return m.current.Load() }
func (m *Manager) Reload(data []byte, strict ...bool) error {
	next, err := LoadYAML(data, strict...)
	if err != nil {
		return err
	}
	m.current.Store(next)
	return nil
}
func (m *Manager) ReloadFile(path string, strict ...bool) error {
	next, err := LoadFile(path, strict...)
	if err != nil {
		return err
	}
	m.current.Store(next)
	return nil
}

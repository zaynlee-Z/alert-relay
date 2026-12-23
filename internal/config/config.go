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
	"sort"
	"strconv"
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
	HostEnv                                           string            `yaml:"host_env"`
	Port                                              int               `yaml:"port"`
	PortEnv                                           string            `yaml:"port_env"`
	TLSMode                                           string            `yaml:"tls_mode"`
	TLSModeEnv                                        string            `yaml:"tls_mode_env"`
	UsernameEnv                                       string            `yaml:"username_env"`
	UsernameFile                                      string            `yaml:"username_file"`
	PasswordEnv                                       string            `yaml:"password_env"`
	PasswordFile                                      string            `yaml:"password_file"`
	From                                              string            `yaml:"from"`
	FromEnv                                           string            `yaml:"from_env"`
	To                                                []string          `yaml:"to"`
	ToEnv                                             string            `yaml:"to_env"`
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

type RenderConfig struct {
	Locale string `yaml:"locale" json:"locale"`
	Theme  string `yaml:"theme" json:"theme"`
	Style  string `yaml:"style" json:"style"`
	Align  string `yaml:"align" json:"align"`
	Logo   string `yaml:"logo" json:"logo"`
}

// Config is the declarative YAML configuration.
type Config struct {
	Server        ServerConfig             `yaml:"server"`
	Storage       StorageConfig            `yaml:"storage"`
	Sources       []SourceConfig           `yaml:"sources"`
	Channels      map[string]ChannelConfig `yaml:"channels"`
	Routes        map[string]RouteConfig   `yaml:"routes"`
	Render        RenderConfig             `yaml:"render" json:"render"`
	StrictSecrets bool                     `yaml:"strict_secrets"`
	Keyring       *arc.Keyring             `yaml:"-" json:"-"`
}

// RuntimeConfig is a validated configuration with resolved in-memory secrets.
type RuntimeConfig struct {
	Config
}

func (c *Config) defaults() {
	if c.Render.Locale == "" {
		c.Render.Locale = "zh"
	}
	if c.Render.Theme == "" {
		c.Render.Theme = "apple"
	}
	if c.Render.Style == "" {
		c.Render.Style = "open"
	}
	if c.Render.Align == "" {
		c.Render.Align = "smart"
	}
	if c.Render.Logo == "" {
		c.Render.Logo = "auto"
	}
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

func splitEnvList(value string) []string {
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func applyChannelEnvRefs(ch *ChannelConfig) error {
	if ch.HostEnv != "" {
		if value, ok := os.LookupEnv(ch.HostEnv); ok && strings.TrimSpace(value) != "" {
			ch.Host = strings.TrimSpace(value)
		}
	}
	if ch.PortEnv != "" {
		if value, ok := os.LookupEnv(ch.PortEnv); ok && strings.TrimSpace(value) != "" {
			port, err := strconv.Atoi(strings.TrimSpace(value))
			if err != nil {
				return fmt.Errorf("channel port env %s: invalid integer %q", ch.PortEnv, value)
			}
			if port < 1 || port > 65535 {
				return fmt.Errorf("channel port env %s must be between 1 and 65535", ch.PortEnv)
			}
			ch.Port = port
		}
	}
	if ch.TLSModeEnv != "" {
		if value, ok := os.LookupEnv(ch.TLSModeEnv); ok && strings.TrimSpace(value) != "" {
			ch.TLSMode = strings.TrimSpace(value)
		}
	}
	if ch.FromEnv != "" {
		if value, ok := os.LookupEnv(ch.FromEnv); ok && strings.TrimSpace(value) != "" {
			ch.From = strings.TrimSpace(value)
		}
	}
	if ch.ToEnv != "" {
		if value, ok := os.LookupEnv(ch.ToEnv); ok && strings.TrimSpace(value) != "" {
			ch.To = splitEnvList(value)
		}
	}
	return nil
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
		if err = applyChannelEnvRefs(&ch); err != nil {
			return err
		}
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

// inContainer is injectable so environment-mode defaults can be tested without
// depending on the host running the tests.
var inContainer = func() bool {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return true
	}
	return os.Getenv("container") != ""
}

func wildcardListen(address string) bool {
	host := listenHost(address)
	return host == "0.0.0.0" || host == "::"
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
	c.Render.Locale = strings.ToLower(strings.TrimSpace(c.Render.Locale))
	c.Render.Theme = strings.ToLower(strings.TrimSpace(c.Render.Theme))
	c.Render.Style = strings.ToLower(strings.TrimSpace(c.Render.Style))
	c.Render.Align = strings.ToLower(strings.TrimSpace(c.Render.Align))
	c.Render.Logo = strings.ToLower(strings.TrimSpace(c.Render.Logo))
	if c.Render.Locale != "zh" && c.Render.Locale != "en" {
		return fmt.Errorf("render.locale must be zh or en, got %q", c.Render.Locale)
	}
	validThemes := map[string]bool{
		"clean": true, "linear": true, "apple": true, "github": true,
		"morandi": true, "ops": true, "slate": true, "minimal": true,
	}
	if !validThemes[c.Render.Theme] {
		return fmt.Errorf("render.theme must be clean, linear, apple, github, morandi, ops, slate, or minimal, got %q", c.Render.Theme)
	}
	if c.Render.Style != "open" && c.Render.Style != "card" {
		return fmt.Errorf("render.style must be open or card, got %q", c.Render.Style)
	}
	if c.Render.Align != "smart" && c.Render.Align != "center" && c.Render.Align != "left" {
		return fmt.Errorf("render.align must be smart, center, or left, got %q", c.Render.Align)
	}
	if c.Render.Logo != "auto" && c.Render.Logo != "off" {
		return fmt.Errorf("render.logo must be auto or off, got %q", c.Render.Logo)
	}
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
		if ch.Port < 0 || ch.Port > 65535 {
			return fmt.Errorf("channel %s port must be between 1 and 65535, or omitted", name)
		}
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

func envValue(name string) (string, bool) {
	value, ok := os.LookupEnv(name)
	if !ok || strings.TrimSpace(value) == "" {
		return "", false
	}
	return strings.TrimSpace(value), true
}

func envString(name, fallback string) string {
	if value, ok := envValue(name); ok {
		return value
	}
	return fallback
}

func envBool(name string, fallback bool) (bool, error) {
	value, ok := os.LookupEnv(name)
	if !ok || strings.TrimSpace(value) == "" {
		return fallback, nil
	}
	parsed, err := strconv.ParseBool(strings.TrimSpace(value))
	if err != nil {
		return false, fmt.Errorf("%s must be true or false", name)
	}
	return parsed, nil
}

func envInt64(name string, fallback int64) (int64, error) {
	value, ok := envValue(name)
	if !ok {
		return fallback, nil
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer", name)
	}
	return parsed, nil
}

func envInt(name string, fallback int) (int, error) {
	value, ok := envValue(name)
	if !ok {
		return fallback, nil
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer", name)
	}
	return parsed, nil
}

func envDuration(name string, fallback time.Duration) (time.Duration, error) {
	value, ok := envValue(name)
	if !ok {
		return fallback, nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("%s must be a duration", name)
	}
	return parsed, nil
}

func envChannels(name string) []string {
	if value, ok := envValue(name); ok {
		return splitEnvList(value)
	}
	return nil
}

// LoadFromEnv constructs a complete runtime configuration without requiring a YAML file.
func LoadFromEnv() (*RuntimeConfig, error) {
	container := inContainer()
	httpListenDefault := "127.0.0.1:8080"
	smtpListenDefault := "127.0.0.1:2525"
	if container {
		httpListenDefault = "0.0.0.0:8080"
		smtpListenDefault = "0.0.0.0:2525"
	}
	httpListen := envString("ALERT_RELAY_HTTP_LISTEN", httpListenDefault)
	adminSocket := envString("ALERT_RELAY_ADMIN_SOCKET", "/data/admin.sock")
	maxBodyBytes, err := envInt64("ALERT_RELAY_MAX_BODY_BYTES", 32768)
	if err != nil {
		return nil, err
	}
	tlsEnabled, err := envBool("ALERT_RELAY_TLS_ENABLED", false)
	if err != nil {
		return nil, err
	}
	smtpPasswordEnv := ""
	for _, name := range []string{"SMTP_IN_PASSWORD", "ALERT_RELAY_SMTP_PASSWORD"} {
		if _, ok := envValue(name); ok {
			smtpPasswordEnv = name
			break
		}
	}
	smtpPasswordFile := ""
	for _, name := range []string{"SMTP_IN_PASSWORD_FILE", "ALERT_RELAY_SMTP_PASSWORD_FILE"} {
		if value, ok := envValue(name); ok {
			smtpPasswordFile = value
			break
		}
	}
	smtpPasswordSet := smtpPasswordEnv != "" || smtpPasswordFile != ""
	smtpPasswordSourceEnv := smtpPasswordEnv
	if smtpPasswordSourceEnv == "" {
		smtpPasswordSourceEnv = "SMTP_IN_PASSWORD"
	}
	smtpCIDRs := envChannels("ALERT_RELAY_SMTP_ALLOW_NO_AUTH_CIDRS")
	for _, cidr := range smtpCIDRs {
		if _, _, parseErr := net.ParseCIDR(cidr); parseErr != nil {
			return nil, fmt.Errorf("ALERT_RELAY_SMTP_ALLOW_NO_AUTH_CIDRS contains invalid CIDR %q", cidr)
		}
	}
	smtpEnabledDefault := smtpPasswordSet || len(smtpCIDRs) > 0
	smtpEnabled, err := envBool("ALERT_RELAY_SMTP_ENABLED", smtpEnabledDefault)
	if err != nil {
		return nil, err
	}
	smtpRequireAuth, err := envBool("ALERT_RELAY_SMTP_REQUIRE_AUTH", true)
	if err != nil {
		return nil, err
	}
	smtpListen := envString("ALERT_RELAY_SMTP_LISTEN", smtpListenDefault)
	allowWildcardDefault := !tlsEnabled && container && (wildcardListen(httpListen) || (smtpEnabled && wildcardListen(smtpListen)))
	allowWildcard, err := envBool("ALERT_RELAY_ALLOW_INSECURE_WILDCARD", allowWildcardDefault)
	if err != nil {
		return nil, err
	}
	smtpDomain := envString("ALERT_RELAY_SMTP_DOMAIN", "alert-relay.local")
	smtpAliases := map[string]string{}
	if value, ok := envValue("ALERT_RELAY_SMTP_ALIASES"); ok {
		for _, item := range splitEnvList(value) {
			parts := strings.SplitN(item, "=", 2)
			if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
				return nil, fmt.Errorf("ALERT_RELAY_SMTP_ALIASES entry %q must be addr=route", item)
			}
			smtpAliases[strings.ToLower(strings.TrimSpace(parts[0]))] = strings.TrimSpace(parts[1])
		}
	} else {
		smtpAliases[strings.ToLower("default@"+smtpDomain)] = "default"
		smtpAliases[strings.ToLower("alerts@"+smtpDomain)] = "default"
	}

	dbMax, err := envInt64("ALERT_RELAY_MAX_DB_BYTES", 4194304)
	if err != nil {
		return nil, err
	}
	eventTTL, err := envDuration("ALERT_RELAY_EVENT_TTL", 24*time.Hour)
	if err != nil {
		return nil, err
	}
	succeededRetention, err := envDuration("ALERT_RELAY_SUCCEEDED_RETENTION", 48*time.Hour)
	if err != nil {
		return nil, err
	}
	deadRetention, err := envDuration("ALERT_RELAY_DEAD_RETENTION", 168*time.Hour)
	if err != nil {
		return nil, err
	}
	encryptionEnabled, err := envBool("ALERT_RELAY_ENCRYPTION_ENABLED", true)
	if err != nil {
		return nil, err
	}
	activeKeyID := envString("ALERT_RELAY_ACTIVE_KEY_ID", "k1")

	c := Config{
		Render: RenderConfig{
			Locale: envString("ALERT_RELAY_LOCALE", "zh"),
			Theme:  envString("ALERT_RELAY_THEME", "apple"),
			Style:  envString("ALERT_RELAY_RENDER_STYLE", "open"),
			Align:  envString("ALERT_RELAY_RENDER_ALIGN", "smart"),
			Logo:   envString("ALERT_RELAY_RENDER_LOGO", "auto"),
		},
		Server: ServerConfig{
			HTTPListen:            httpListen,
			AdminSocket:           adminSocket,
			CORSOrigins:           envChannels("ALERT_RELAY_CORS_ORIGINS"),
			MaxBodyBytes:          maxBodyBytes,
			AllowInsecureWildcard: allowWildcard,
			TLS: TLSConfig{
				Enabled:                tlsEnabled,
				CertFile:               envString("ALERT_RELAY_TLS_CERT_FILE", ""),
				KeyFile:                envString("ALERT_RELAY_TLS_KEY_FILE", ""),
				AllowInsecureWildcard:  allowWildcard,
				RequireTLSOnNonPrivate: true,
			},
			SMTP: SMTPConfig{
				Enabled:          smtpEnabled,
				Listen:           smtpListen,
				Domain:           smtpDomain,
				RequireAuth:      smtpRequireAuth,
				AllowNoAuthCIDRs: smtpCIDRs,
				AliasRoutes:      smtpAliases,
			},
		},
		Storage: StorageConfig{
			DBPath:             envString("ALERT_RELAY_DB_PATH", "/data/alert-relay.db"),
			MaxDBBytes:         dbMax,
			EventTTL:           eventTTL,
			SucceededRetention: succeededRetention,
			DeadRetention:      deadRetention,
			Encryption: EncryptionConfig{
				Enabled:     encryptionEnabled,
				ActiveKeyID: activeKeyID,
				KeyEnv:      "ALERT_RELAY_MASTER_KEY",
				KeyFile:     envString("ALERT_RELAY_MASTER_KEY_FILE", ""),
				Keys:        map[string]KeyConfig{},
			},
		},
		Sources: []SourceConfig{{
			Name:             "generic",
			TokenEnv:         "SOURCE_API_TOKEN",
			TokenFile:        envString("SOURCE_API_TOKEN_FILE", ""),
			HMACSecretEnv:    "SOURCE_HMAC_SECRET",
			HMACSecretFile:   envString("SOURCE_HMAC_SECRET_FILE", ""),
			AllowedRoutes:    []string{"default"},
			DefaultRoute:     "default",
			SMTPUsername:     envString("ALERT_RELAY_SMTP_USERNAME", "relay"),
			SMTPPasswordEnv:  smtpPasswordSourceEnv,
			SMTPPasswordFile: smtpPasswordFile,
			RateLimit:        RateLimitConfig{},
			DedupWindow:      0,
		}},
		Channels: map[string]ChannelConfig{},
		Routes:   map[string]RouteConfig{},
	}
	c.Storage.Encryption.set = true
	if prevID, ok := envValue("ALERT_RELAY_PREV_KEY_ID"); ok {
		if prevID == activeKeyID {
			return nil, fmt.Errorf("ALERT_RELAY_PREV_KEY_ID must differ from ALERT_RELAY_ACTIVE_KEY_ID")
		}
		prevEnv := "ALERT_RELAY_PREV_MASTER_KEY"
		prevFile := envString("ALERT_RELAY_PREV_MASTER_KEY_FILE", "")
		if _, envSet := envValue(prevEnv); envSet || prevFile != "" {
			c.Storage.Encryption.Keys[prevID] = KeyConfig{Env: prevEnv, File: prevFile}
		}
	}
	burst, err := envInt("SOURCE_RATE_BURST", 30)
	if err != nil {
		return nil, err
	}
	perMinute, err := envInt("SOURCE_RATE_PER_MINUTE", 120)
	if err != nil {
		return nil, err
	}
	c.Sources[0].RateLimit = RateLimitConfig{Burst: burst, PerMinute: perMinute}
	c.Sources[0].DedupWindow, err = envDuration("SOURCE_DEDUP_WINDOW", 0)
	if err != nil {
		return nil, err
	}
	if smtpEnabled && !smtpRequireAuth {
		c.Sources = append(c.Sources, SourceConfig{Name: "smtp-local", AllowedRoutes: []string{"default"}})
	}

	if host, ok := envValue("SMTP_HOST"); ok {
		port, parseErr := envInt("SMTP_PORT", 465)
		if parseErr != nil {
			return nil, parseErr
		}
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("SMTP_PORT must be between 1 and 65535")
		}
		tlsMode := envString("SMTP_TLS_MODE", "")
		if tlsMode == "" {
			tlsMode = "starttls"
			if port == 465 {
				tlsMode = "ssl"
			}
		}
		from := envString("SMTP_FROM", envString("SMTP_USERNAME", ""))
		to := envChannels("SMTP_TO")
		if len(to) == 0 && from != "" {
			to = []string{from}
		}
		timeout, parseErr := envDuration("SMTP_TIMEOUT", 15*time.Second)
		if parseErr != nil {
			return nil, parseErr
		}
		allowPlaintext, parseErr := envBool("SMTP_ALLOW_INSECURE_PLAINTEXT", false)
		if parseErr != nil {
			return nil, parseErr
		}
		skipVerify, parseErr := envBool("SMTP_INSECURE_SKIP_VERIFY", false)
		if parseErr != nil {
			return nil, parseErr
		}
		c.Channels["smtp"] = ChannelConfig{Type: "smtp", Host: host, Port: port, TLSMode: strings.ToLower(tlsMode), UsernameEnv: "SMTP_USERNAME", UsernameFile: envString("SMTP_USERNAME_FILE", ""), PasswordEnv: "SMTP_PASSWORD", PasswordFile: envString("SMTP_PASSWORD_FILE", ""), From: from, To: to, Timeout: timeout, AllowInsecurePlaintext: allowPlaintext, InsecureSkipVerify: skipVerify}
	}
	_, tokenOK := envValue("TELEGRAM_BOT_TOKEN")
	_, tokenFileOK := envValue("TELEGRAM_BOT_TOKEN_FILE")
	_, chatOK := envValue("TELEGRAM_CHAT_ID")
	_, chatFileOK := envValue("TELEGRAM_CHAT_ID_FILE")
	if (tokenOK || tokenFileOK) && (chatOK || chatFileOK) {
		allowHTTP, parseErr := envBool("TELEGRAM_ALLOW_INSECURE_HTTP", false)
		if parseErr != nil {
			return nil, parseErr
		}
		c.Channels["telegram"] = ChannelConfig{Type: "telegram", BotTokenEnv: "TELEGRAM_BOT_TOKEN", BotTokenFile: envString("TELEGRAM_BOT_TOKEN_FILE", ""), ChatIDEnv: "TELEGRAM_CHAT_ID", ChatIDFile: envString("TELEGRAM_CHAT_ID_FILE", ""), APIBase: envString("TELEGRAM_API_BASE", ""), AllowInsecureHTTP: allowHTTP}
	}
	_, barkEnvOK := envValue("BARK_URL")
	_, barkFileOK := envValue("BARK_URL_FILE")
	if barkEnvOK || barkFileOK {
		allowHTTP, parseErr := envBool("BARK_ALLOW_INSECURE_HTTP", false)
		if parseErr != nil {
			return nil, parseErr
		}
		c.Channels["bark"] = ChannelConfig{Type: "bark", URLEnv: "BARK_URL", URLFile: envString("BARK_URL_FILE", ""), Group: envString("BARK_GROUP", "alert-relay"), AllowInsecureHTTP: allowHTTP}
	}
	_, webhookEnvOK := envValue("WEBHOOK_URL")
	_, webhookFileOK := envValue("WEBHOOK_URL_FILE")
	if webhookEnvOK || webhookFileOK {
		allowHTTP, parseErr := envBool("WEBHOOK_ALLOW_INSECURE_HTTP", false)
		if parseErr != nil {
			return nil, parseErr
		}
		c.Channels["webhook"] = ChannelConfig{Type: "webhook", URLEnv: "WEBHOOK_URL", URLFile: envString("WEBHOOK_URL_FILE", ""), BodyTemplate: envString("WEBHOOK_BODY_TEMPLATE", ""), AllowInsecureHTTP: allowHTTP}
	}
	if len(c.Channels) == 0 {
		return nil, errors.New("at least one outbound channel must be configured via SMTP_HOST, TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID, BARK_URL, or WEBHOOK_URL")
	}
	defaultChannels := envChannels("ALERT_RELAY_DEFAULT_CHANNELS")
	if len(defaultChannels) == 0 {
		for name := range c.Channels {
			defaultChannels = append(defaultChannels, name)
		}
		sort.Strings(defaultChannels)
	}
	criticalChannels := envChannels("ALERT_RELAY_CRITICAL_CHANNELS")
	defaultRule := RouteConfig{FieldMap: FieldMap{Title: "title", Body: "body", Severity: "severity", Host: "host", Tags: "tags"}, Rules: []RouteRule{{Channels: defaultChannels}}}
	if len(criticalChannels) > 0 {
		defaultRule.Rules = append(defaultRule.Rules, RouteRule{Severities: []string{"critical"}, Channels: criticalChannels})
	}
	c.Routes["default"] = defaultRule

	r := &RuntimeConfig{Config: c}
	if err := r.resolveSecrets(); err != nil {
		return nil, err
	}
	hasIngress := smtpPasswordSet
	for _, source := range r.Sources {
		if source.HasTokenHash || source.SMTPPassword != "" {
			hasIngress = true
			break
		}
	}
	if !hasIngress && !(smtpEnabled && !smtpRequireAuth && len(smtpCIDRs) > 0) {
		return nil, errors.New("at least one ingress credential is required: SOURCE_API_TOKEN, SMTP_IN_PASSWORD/ALERT_RELAY_SMTP_PASSWORD, or SMTP no-auth CIDRs with require_auth=false")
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
	out := map[string]any{"server": map[string]any{"http_listen": c.Server.HTTPListen, "smtp_enabled": c.Server.SMTP.Enabled}, "storage": map[string]any{"db_path": c.Storage.DBPath, "encryption_enabled": c.Storage.Encryption.Enabled, "active_key_id": c.Storage.Encryption.ActiveKeyID}, "render": c.Render, "sources": []any{}, "channels": map[string]any{}, "routes": len(c.Routes)}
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
func (m *Manager) Publish(next *RuntimeConfig) {
	if next != nil {
		m.current.Store(next)
	}
}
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

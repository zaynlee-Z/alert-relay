package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata"

	"github.com/zaynlee-Z/alert-relay/internal/admin"
	"github.com/zaynlee-Z/alert-relay/internal/config"
	arc "github.com/zaynlee-Z/alert-relay/internal/crypto"
	"github.com/zaynlee-Z/alert-relay/internal/ingress/httpapi"
	"github.com/zaynlee-Z/alert-relay/internal/ingress/smtpin"
	"github.com/zaynlee-Z/alert-relay/internal/policy"
	"github.com/zaynlee-Z/alert-relay/internal/store"
	"github.com/zaynlee-Z/alert-relay/internal/worker"
	"gopkg.in/yaml.v3"
)

var version = "dev"
var commit = "unknown"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:])
	case "validate":
		err = validate(os.Args[2:])
	case "keygen":
		err = keygen()
	case "rekey":
		err = rekey(os.Args[2:])
	case "ctl":
		err = ctl(os.Args[2:])
	case "version":
		fmt.Printf("alert-relay %s (%s)\n", version, commit)
	case "healthcheck":
		err = healthcheck(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: alert-relay <serve|validate|keygen|rekey|ctl|healthcheck|version>")
	fmt.Fprintln(os.Stderr, "serve, validate, and rekey auto-detect -config, ALERT_RELAY_CONFIG, /config/config.yaml, or pure environment mode")
}

func healthcheck(args []string) error {
	f := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	u := f.String("url", "", "health endpoint URL")
	configPath := f.String("config", "", "optional configuration path")
	t := f.Duration("timeout", 3*time.Second, "request timeout")
	if err := f.Parse(args); err != nil {
		return err
	}
	urlProvided := false
	f.Visit(func(flag *flag.Flag) {
		if flag.Name == "url" {
			urlProvided = true
		}
	})
	autoURL := !urlProvided
	tlsEnabled := false
	if autoURL {
		var err error
		*u, tlsEnabled, err = defaultHealthcheckURL(*configPath)
		if err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), *t)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, *u, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: *t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if autoURL && tlsEnabled {
		client.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("healthcheck returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func defaultHealthcheckURL(configPath string) (string, bool, error) {
	listen, fromFile, fileTLS, err := healthcheckConfig(configPath)
	if err != nil {
		return "", false, err
	}
	tlsEnabled := fileTLS
	if !fromFile {
		tlsEnabled, err = strconv.ParseBool(strings.TrimSpace(os.Getenv("ALERT_RELAY_TLS_ENABLED")))
		if os.Getenv("ALERT_RELAY_TLS_ENABLED") == "" {
			tlsEnabled = false
		} else if err != nil {
			return "", false, fmt.Errorf("ALERT_RELAY_TLS_ENABLED must be true or false")
		}
		listen = strings.TrimSpace(os.Getenv("ALERT_RELAY_HTTP_LISTEN"))
	}
	if strings.TrimSpace(listen) == "" {
		listen = "127.0.0.1:8080"
	}
	host, port := healthcheckHostPort(listen)
	scheme := "http"
	if tlsEnabled {
		scheme = "https"
	}
	return scheme + "://" + net.JoinHostPort(host, port) + "/healthz", tlsEnabled, nil
}

func healthcheckConfig(flagPath string) (listen string, found, tlsEnabled bool, err error) {
	path := strings.TrimSpace(flagPath)
	if path == "" {
		path = strings.TrimSpace(os.Getenv("ALERT_RELAY_CONFIG"))
	}
	if path == "" {
		if _, statErr := os.Stat("/config/config.yaml"); statErr == nil {
			path = "/config/config.yaml"
		}
	}
	if path == "" {
		return "", false, false, nil
	}
	b, readErr := os.ReadFile(path)
	if readErr != nil {
		return "", true, false, readErr
	}
	var raw struct {
		Server struct {
			HTTPListen string `yaml:"http_listen"`
			TLS        struct {
				Enabled bool `yaml:"enabled"`
			} `yaml:"tls"`
		} `yaml:"server"`
	}
	if unmarshalErr := yaml.Unmarshal(b, &raw); unmarshalErr != nil {
		return "", true, false, unmarshalErr
	}
	return raw.Server.HTTPListen, true, raw.Server.TLS.Enabled, nil
}

func healthcheckHostPort(listen string) (string, string) {
	listen = strings.TrimSpace(listen)
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		if colon := strings.LastIndexByte(listen, ':'); colon >= 0 && colon+1 < len(listen) {
			host, port = listen[:colon], listen[colon+1:]
		} else {
			host, port = listen, "8080"
		}
	}
	host = strings.Trim(host, "[]")
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	if port == "" {
		port = "8080"
	}
	return host, port
}

func load(path string) (*config.RuntimeConfig, error) {
	var cfg *config.RuntimeConfig
	var err error
	if path != "" {
		cfg, err = config.LoadFile(path)
	} else if envPath := strings.TrimSpace(os.Getenv("ALERT_RELAY_CONFIG")); envPath != "" {
		cfg, err = config.LoadFile(envPath)
	} else if _, statErr := os.Stat("/config/config.yaml"); statErr == nil {
		cfg, err = config.LoadFile("/config/config.yaml")
	} else {
		cfg, err = config.LoadFromEnv()
	}
	if err != nil {
		return nil, err
	}
	if cfg.Storage.DBPath == "" {
		cfg.Storage.DBPath = "/data/alert-relay.db"
	}
	if cfg.Server.AdminSocket == "" {
		cfg.Server.AdminSocket = "/data/admin.sock"
	}
	return cfg, nil
}

func validate(args []string) error {
	f := flag.NewFlagSet("validate", flag.ContinueOnError)
	path := f.String("config", "", "optional configuration path (auto-detects file or pure environment mode)")
	if err := f.Parse(args); err != nil {
		return err
	}
	cfg, err := load(*path)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg.RedactedSummary(), "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}

func keygen() error {
	k, err := arc.Keygen()
	if err == nil {
		fmt.Println("ALERT_RELAY_MASTER_KEY=" + k)
	}
	return err
}

func rekey(args []string) error {
	f := flag.NewFlagSet("rekey", flag.ContinueOnError)
	path := f.String("config", "", "optional configuration path (auto-detects file or pure environment mode)")
	if err := f.Parse(args); err != nil {
		return err
	}
	cfg, err := load(*path)
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.Storage.DBPath, cfg.Keyring, cfg.Storage.MaxDBBytes)
	if err != nil {
		return err
	}
	defer st.Close()
	if cfg.Keyring == nil {
		return fmt.Errorf("encryption is not enabled")
	}
	res, err := st.Rekey(context.Background(), cfg.Keyring)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(res)
}

func serve(args []string) error {
	f := flag.NewFlagSet("serve", flag.ContinueOnError)
	path := f.String("config", "", "optional configuration path (auto-detects file or pure environment mode)")
	if err := f.Parse(args); err != nil {
		return err
	}
	configPath := strings.TrimSpace(*path)
	fileMode := configPath != ""
	if !fileMode {
		configPath = strings.TrimSpace(os.Getenv("ALERT_RELAY_CONFIG"))
		fileMode = configPath != ""
	}
	if !fileMode {
		if _, err := os.Stat("/config/config.yaml"); err == nil {
			configPath = "/config/config.yaml"
			fileMode = true
		}
	}
	cfg, err := load(*path)
	if err != nil {
		return err
	}
	manager := config.NewManager(cfg)
	st, err := store.Open(cfg.Storage.DBPath, cfg.Keyring, cfg.Storage.MaxDBBytes)
	if err != nil {
		return err
	}
	defer st.Close()
	lim := policy.NewRateLimiter()
	pool, err := worker.NewPool(cfg, st)
	if err != nil {
		return err
	}
	pool.Start()
	defer pool.Stop(context.Background())
	api := httpapi.NewServer(cfg, st, lim, pool.Wake)
	api.SetBreakerProbe(pool.BreakerOpen)
	httpSrv := &http.Server{Addr: cfg.Server.HTTPListen, Handler: api, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second}
	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGHUP, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sig)
	var httpLn net.Listener
	if cfg.Server.TLS.Enabled {
		tc, e := httpapi.TLSConfig(cfg.Server.TLS)
		if e != nil {
			return e
		}
		httpLn, e = net.Listen("tcp", cfg.Server.HTTPListen)
		if e != nil {
			return e
		}
		httpLn = tls.NewListener(httpLn, tc)
		go func() { _ = httpSrv.Serve(httpLn) }()
	} else {
		httpLn, err = net.Listen("tcp", cfg.Server.HTTPListen)
		if err != nil {
			return err
		}
		go func() { _ = httpSrv.Serve(httpLn) }()
	}
	adm := admin.NewServer(cfg, st, pool, pool.Wake, version)
	if err = adm.Start(); err != nil {
		_ = httpLn.Close()
		return err
	}
	defer adm.Close(context.Background())
	var smtpSrv *smtpin.Server
	if cfg.Server.SMTP.Enabled {
		smtpSrv = smtpin.NewServer(cfg, st, lim, pool.Wake)
		if err := smtpSrv.Start(); err != nil {
			_ = httpLn.Close()
			return err
		}
		defer smtpSrv.Close()
	}
	for {
		switch <-sig {
		case syscall.SIGHUP:
			var e error
			if fileMode {
				e = manager.ReloadFile(configPath)
			} else {
				var next *config.RuntimeConfig
				next, e = config.LoadFromEnv()
				if e == nil {
					manager.Publish(next)
				}
			}
			if e == nil {
				next := manager.Snapshot()
				if e = pool.Reload(next); e == nil {
					st.SetCipher(next.Keyring)
					api.SetConfig(next)
					adm.SetConfig(next)
					if smtpSrv != nil {
						smtpSrv.SetConfig(next)
					}
					cfg = next
				}
			}
		case syscall.SIGTERM, syscall.SIGINT:
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			_ = httpSrv.Shutdown(ctx)
			if smtpSrv != nil {
				_ = smtpSrv.Close()
			}
			_ = adm.Close(ctx)
			_ = pool.Stop(ctx)
			_, _ = st.RawDB().ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)")
			return nil
		}
	}
}

func ctl(args []string) error {
	socket := "/data/admin.sock"
	parts := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		if args[i] == "-socket" || args[i] == "--socket" {
			if i+1 >= len(args) {
				return fmt.Errorf("-socket requires a value")
			}
			socket = args[i+1]
			i++
			continue
		}
		parts = append(parts, args[i])
	}
	if len(parts) == 0 {
		return fmt.Errorf("ctl command is required")
	}
	c := admin.NewUnixClient(socket)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	method, path := "GET", "/admin/v1/status"
	var body any
	switch parts[0] {
	case "status":
	case "queue":
		if len(parts) < 2 {
			return fmt.Errorf("queue subcommand is required")
		}
		switch parts[1] {
		case "list":
			path = "/admin/v1/queue"
			params := []string{}
			for _, p := range parts[2:] {
				kv := strings.SplitN(strings.TrimLeft(p, "-"), "=", 2)
				if len(kv) == 2 {
					params = append(params, url.QueryEscape(kv[0])+"="+url.QueryEscape(kv[1]))
				}
			}
			if len(params) > 0 {
				path += "?" + strings.Join(params, "&")
			}
		case "show":
			if len(parts) < 3 {
				return fmt.Errorf("delivery id is required")
			}
			path = "/admin/v1/queue?delivery_id=" + url.QueryEscape(parts[2])
		case "retry":
			if len(parts) < 3 {
				return fmt.Errorf("delivery id is required")
			}
			method = "POST"
			path = "/admin/v1/queue/" + url.PathEscape(parts[2]) + "/retry"
		case "purge":
			method, path = "POST", "/admin/v1/queue/purge"
		default:
			return fmt.Errorf("unknown queue command")
		}
	case "queue-purge", "purge":
		method, path = "POST", "/admin/v1/queue/purge"
	case "replay":
		if len(parts) < 2 {
			return fmt.Errorf("event id is required")
		}
		method, path = "POST", "/admin/v1/events/"+url.PathEscape(parts[1])+"/replay"
		for _, p := range parts[2:] {
			kv := strings.SplitN(strings.TrimLeft(p, "-"), "=", 2)
			if len(kv) == 2 && kv[0] == "channels" {
				body = map[string][]string{"channels": strings.Split(kv[1], ",")}
			}
		}
	case "test":
		method, path = "POST", "/admin/v1/test"
		body = map[string]string{}
		for i := 1; i < len(parts); i++ {
			p := parts[i]
			if strings.HasPrefix(p, "-") && !strings.Contains(p, "=") {
				key := strings.TrimLeft(p, "-")
				if i+1 < len(parts) && !strings.HasPrefix(parts[i+1], "-") {
					body.(map[string]string)[key] = parts[i+1]
					i++
				}
				continue
			}
			kv := strings.SplitN(p, "=", 2)
			if len(kv) == 2 {
				body.(map[string]string)[kv[0]] = kv[1]
			}
		}
	default:
		return fmt.Errorf("unknown ctl command %q", parts[0])
	}
	v, status, err := c.Request(ctx, method, path, body)
	if err != nil {
		return err
	}
	if status >= 300 {
		return fmt.Errorf("admin API returned %d: %v", status, v)
	}
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(b))
	return nil
}

// Relay isolates Home Assistant credentials from narrowly scoped REST clients.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed web
var assets embed.FS

type Client struct {
	Until    time.Time `json:"until"`
	Learning bool      `json:"learning"`
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Created  time.Time `json:"created"`
}
type Rule struct {
	ID     string `json:"id"`
	Client string `json:"client"`
	Action string `json:"action"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Entity string `json:"entity"`
}
type Event struct {
	Source   string    `json:"source,omitempty"`
	Name     string    `json:"name,omitempty"`
	Learning bool      `json:"learning,omitempty"`
	Time     time.Time `json:"time"`
	Client   string    `json:"client"`
	Method   string    `json:"method"`
	Path     string    `json:"path"`
	Entity   string    `json:"entity"`
	Decision string    `json:"decision"`
	Reason   string    `json:"reason"`
	Status   int       `json:"status"`
}
type State struct {
	Demo    bool     `json:"demo"`
	Clients []Client `json:"clients"`
	Rules   []Rule   `json:"rules"`
	Events  []Event  `json:"events"`
}
type database struct {
	State
	Keys map[string]string `json:"keys"`
}
type app struct {
	noLearning                  bool
	proxyIP                     string
	traffic                     traffic
	login                       *login
	demo                        bool
	mu                          sync.Mutex
	db                          database
	file, admin, origin, secret string
	http                        *http.Client
	limits                      map[string]window
}
type window struct {
	start time.Time
	count int
}

func random(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
func digest(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
func bearer(r *http.Request) string {
	if len(r.Header.Values("Authorization")) != 1 {
		return ""
	}
	s, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return ""
	}
	return s
}

func load(dir, admin, origin, secret string) (*app, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.RequestURI() != "/" || u.Fragment != "" {
		return nil, errors.New("HA_URL must be an HTTP(S) origin")
	}
	if len(admin) < 32 || secret == "" || admin == secret {
		return nil, errors.New("set distinct HA_TOKEN and ADMIN_TOKEN (at least 32 characters for admin)")
	}
	a := &app{file: filepath.Join(dir, "relay.json"), admin: admin, origin: strings.TrimSuffix(origin, "/"), secret: secret, limits: map[string]window{},
		http: &http.Client{Timeout: 12 * time.Second, Transport: &http.Transport{DisableCompression: true, MaxIdleConnsPerHost: 8, IdleConnTimeout: 60 * time.Second}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(a.file)
	if errors.Is(err, os.ErrNotExist) {
		a.db = database{State{Clients: []Client{}, Rules: []Rule{}, Events: []Event{}}, map[string]string{}}
		return a, a.save(a.db)
	}
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(data, &a.db); err != nil || a.db.Keys == nil {
		return nil, errors.New("invalid storage")
	}
	return a, nil
}

// Commit under the mutex. Publish changes in memory only after atomic replacement.
func (a *app) save(d database) error {
	f, err := os.CreateTemp(filepath.Dir(a.file), ".relay-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(d)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(f.Name(), a.file)
	}
	if err == nil {
		a.db = d
	}
	return err
}
func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, status int, msg string) {
	respond(w, status, map[string]string{"error": msg})
}
func secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		next.ServeHTTP(w, r)
	})
}
func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
func credential(key string) string {
	if path := os.Getenv(key + "_FILE"); path != "" {
		b, e := os.ReadFile(path)
		if e != nil {
			log.Fatal(e)
		}
		return strings.TrimSpace(string(b))
	}
	return os.Getenv(key)
}
func main() {
	if len(os.Args) == 2 && os.Args[1] == "healthcheck" {
		healthcheck()
		return
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	dir, origin, secret := env("DATA_DIR", "data"), os.Getenv("HA_URL"), credential("HA_TOKEN")
	demo := os.Getenv("RELAY_DEMO") == "1"
	if demo {
		if origin != "" || secret != "" {
			log.Fatal("remove HA_URL and HA_TOKEN for demo mode")
		}
		dir = filepath.Join(dir, "demo")
		origin, secret = "http://demo.invalid", "simulated"
	}
	login, e := configureLogin()
	if e != nil {
		log.Fatal(e)
	}
	marker := filepath.Join(dir, "oidc-required")
	if login == nil {
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			log.Fatal("This installation requires Pocket ID")
		}
	}
	admin := credential("ADMIN_TOKEN")
	if login != nil {
		admin = random(32)
	}
	a, e := load(dir, admin, origin, secret)
	if e != nil {
		log.Fatal(e)
	}
	if login != nil {
		if err := os.WriteFile(marker, []byte("oidc"), 0600); err != nil {
			log.Fatal(err)
		}
	}
	startAudit(dir)
	a.noLearning = env("ALLOW_LEARNING", "true") != "true"
	a.proxyIP = os.Getenv("TRUSTED_PROXY_IP")
	a.login = login
	a.demo = demo
	a.db.Demo = demo
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	servers := []*http.Server{}
	for addr, h := range map[string]http.Handler{"ADMIN_ADDR": a.console(), "API_ADDR": http.HandlerFunc(a.proxy)} {
		port := "8787"
		if addr == "API_ADDR" {
			port = "8788"
		}
		s := &http.Server{Addr: env(addr, "127.0.0.1:"+port), Handler: secure(h), ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384}
		servers = append(servers, s)
		log.Printf("%s %s", addr, s.Addr)
		go func() {
			if err := s.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				log.Fatal(err)
			}
		}()
	}
	<-ctx.Done()
	stop, done := context.WithTimeout(context.Background(), 20*time.Second)
	defer done()
	for _, s := range servers {
		_ = s.Shutdown(stop)
	}
}
func (a *app) console() http.Handler {
	files, _ := fs.Sub(assets, "web")
	mux := http.NewServeMux()
	a.authRoutes(mux)
	mux.Handle("/", http.FileServer(http.FS(files)))
	mux.HandleFunc("/admin/", a.manage)
	return mux
}

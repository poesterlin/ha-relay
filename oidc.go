package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

type session struct {
	expires, idle time.Time
	subject       string
}
type login struct {
	discovery sync.Mutex
	issuer    string
	origin    string
	allowed   map[string]bool
	config    oauth2.Config
	verifier  *oidc.IDTokenVerifier
	mu        sync.Mutex
	sessions  map[string]session
}

func configureLogin() (*login, error) {
	issuer, origin, id, subjects := os.Getenv("OIDC_ISSUER"), os.Getenv("RELAY_URL"), os.Getenv("OIDC_CLIENT_ID"), os.Getenv("OIDC_SUBJECTS")
	secret := credential("OIDC_CLIENT_SECRET")
	mode := os.Getenv("AUTH_MODE")
	if mode != "" && mode != "oidc" && mode != "token" {
		return nil, errors.New("invalid AUTH_MODE")
	}
	if mode != "oidc" && issuer == "" && origin == "" && id == "" && subjects == "" && secret == "" {
		return nil, nil
	}
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Scheme+"://"+u.Host != origin ||
		(u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"))) ||
		!strings.HasPrefix(issuer, "https://") || id == "" || strings.TrimSpace(subjects) == "" {
		return nil, errors.New("set HTTPS OIDC_ISSUER, OIDC_CLIENT_ID, OIDC_SUBJECTS and RELAY_URL (origin only)")
	}
	if mode == "token" {
		return nil, errors.New("OIDC settings conflict with token mode")
	}
	allowed := map[string]bool{}
	for _, sub := range strings.Split(subjects, ",") {
		if s := strings.TrimSpace(sub); s != "" {
			allowed[s] = true
		}
	}
	if len(allowed) == 0 {
		return nil, errors.New("missing allowed OIDC subjects")
	}
	return &login{issuer: issuer, origin: origin, allowed: allowed, sessions: map[string]session{},
		config: oauth2.Config{ClientID: id, ClientSecret: secret, RedirectURL: origin + "/auth/callback", Scopes: []string{oidc.ScopeOpenID}},
	}, nil
}

// Defer discovery so a provider restart cannot take the client API offline.
func (l *login) ready(w http.ResponseWriter, r *http.Request) bool {
	l.discovery.Lock()
	defer l.discovery.Unlock()
	if l.verifier != nil {
		return true
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	provider, err := oidc.NewProvider(ctx, l.issuer)
	if err != nil {
		fail(w, 503, "Pocket ID unavailable. Retry shortly.")
		return false
	}
	l.config.Endpoint = provider.Endpoint()
	if l.config.ClientSecret == "" {
		l.config.Endpoint.AuthStyle = oauth2.AuthStyleInParams
	}
	l.verifier = provider.Verifier(&oidc.Config{ClientID: l.config.ClientID})
	return true
}
func (l *login) cookieName(n string) string {
	if strings.HasPrefix(l.origin, "https:") {
		return "__Host-" + n
	}
	return n
}
func (l *login) cookie(w http.ResponseWriter, name, value string, seconds int) {
	http.SetCookie(w, &http.Cookie{Name: l.cookieName(name), Value: value, Path: "/", HttpOnly: true, Secure: strings.HasPrefix(l.origin, "https:"), SameSite: http.SameSiteLaxMode, MaxAge: seconds})
}
func (l *login) start(w http.ResponseWriter, r *http.Request) {
	if !l.ready(w, r) {
		return
	}
	seed := random(32)
	l.cookie(w, "relay_login", seed, 300)
	http.Redirect(w, r, l.config.AuthCodeURL(digest("state"+seed), oidc.Nonce(digest("nonce"+seed)), oauth2.S256ChallengeOption(seed)), 303)
}
func (l *login) callback(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(l.cookieName("relay_login"))
	l.cookie(w, "relay_login", "", -1)
	q := r.URL.Query()
	if err != nil || len(c.Value) != 64 || q.Get("state") != digest("state"+c.Value) || q.Get("code") == "" {
		fail(w, 400, "Sign-in expired or cancelled. Return to Relay to retry.")
		return
	}
	if !l.ready(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	tok, err := l.config.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(c.Value))
	if err != nil {
		fail(w, 401, "Pocket ID sign-in failed")
		return
	}
	raw, _ := tok.Extra("id_token").(string)
	id, err := l.verifier.Verify(ctx, raw)
	if err != nil || id.Nonce != digest("nonce"+c.Value) || !l.allowed[id.Subject] {
		fail(w, 403, "This identity cannot administer Relay")
		return
	}
	key := random(32)
	l.mu.Lock()
	now := time.Now()
	for k, expiry := range l.sessions {
		if !expiry.expires.After(now) || !expiry.idle.After(now) {
			delete(l.sessions, k)
		}
	}
	l.sessions[digest(key)] = session{now.Add(8 * time.Hour), now.Add(30 * time.Minute), id.Subject}
	slog.Info("console login", "subject", id.Subject)
	l.mu.Unlock()
	l.cookie(w, "relay_session", key, 28800)
	http.Redirect(w, r, "/", 303)
}
func (l *login) authorized(r *http.Request, logout bool) bool {
	if r.Header.Get("X-Relay") != "console" || (r.Method != "GET" && r.Header.Get("Origin") != l.origin) {
		return false
	}
	c, err := r.Cookie(l.cookieName("relay_session"))
	if err != nil {
		return false
	}
	key := digest(c.Value)
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.sessions[key]
	now := time.Now()
	ok := s.expires.After(now) && s.idle.After(now)
	if logout || !ok {
		delete(l.sessions, key)
	} else if r.Header.Get("X-Relay-Active") == "1" || r.Method != "GET" {
		s.idle = now.Add(30 * time.Minute)
		l.sessions[key] = s
	}
	return ok
}
func (a *app) authRoutes(mux *http.ServeMux) {
	l := a.login
	mux.HandleFunc("GET /auth/mode", func(w http.ResponseWriter, r *http.Request) {
		respond(w, 200, map[string]bool{"oidc": l != nil, "authenticated": l != nil && l.authorized(r, false)})
	})
	if l == nil {
		return
	}
	mux.HandleFunc("GET /auth/login", l.start)
	mux.HandleFunc("GET /auth/callback", l.callback)
	mux.HandleFunc("POST /auth/revoke", func(w http.ResponseWriter, r *http.Request) {
		if !l.authorized(r, false) {
			fail(w, 401, "Session expired")
			return
		}
		l.mu.Lock()
		clear(l.sessions)
		l.mu.Unlock()
		slog.Info("all sessions revoked")
		l.cookie(w, "relay_session", "", -1)
		respond(w, 200, true)
	})
	mux.HandleFunc("POST /auth/logout", func(w http.ResponseWriter, r *http.Request) {
		if !l.authorized(r, true) {
			fail(w, 401, "Session expired")
			return
		}
		l.cookie(w, "relay_session", "", -1)
		respond(w, 200, true)
	})
}

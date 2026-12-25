package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"
)

func TestPocketLogin(t *testing.T) {
	const origin = "https://relay.example"
	const issuer = "https://identity.example"
	a, err := load(t.TempDir(), adminKey, "https://ha.example", "private")
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seed := r.FormValue("code_verifier")
		if len(seed) != 64 {
			t.Error("missing PKCE verifier")
		}
		payload, _ := json.Marshal(map[string]any{"iss": issuer, "aud": "relay", "exp": time.Now().Add(time.Hour).Unix(), "nonce": digest("nonce" + seed), "sub": r.FormValue("code")})
		signed, err := signer.Sign(payload)
		if err != nil {
			t.Error(err)
			return
		}
		raw, _ := signed.CompactSerialize()
		respond(w, 200, map[string]string{"access_token": "unused", "id_token": raw})
	}))
	defer upstream.Close()
	a.login = &login{origin: origin, allowed: map[string]bool{"admin": true}, sessions: map[string]session{},
		config:   oauth2.Config{ClientID: "relay", Endpoint: oauth2.Endpoint{AuthURL: issuer + "/authorize", TokenURL: upstream.URL}},
		verifier: oidc.NewVerifier(issuer, &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}, &oidc.Config{ClientID: "relay"})}
	h := a.console()
	call(t, h, adminKey, "GET", "/admin/state", "", 401)
	start := httptest.NewRecorder()
	h.ServeHTTP(start, httptest.NewRequest("GET", "/auth/login", nil))
	u, _ := url.Parse(start.Header().Get("Location"))
	cookie := start.Result().Cookies()[0]
	if !cookie.Secure || !cookie.HttpOnly || u.Query().Get("code_challenge") != oauth2.S256ChallengeFromVerifier(cookie.Value) {
		t.Fatal("insecure flow")
	}
	request := func(method, path, source string, c *http.Cookie, status int) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		r.AddCookie(c)
		r.Header.Set("X-Relay", "console")
		r.Header.Set("Origin", source)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("got %d want %d: %s", w.Code, status, w.Body.String())
		}
		return w
	}
	request("GET", "/auth/callback?state=bad&code=admin", "", cookie, 400)
	path := "/auth/callback?state=" + u.Query().Get("state") + "&code="
	request("GET", path+"other", "", cookie, 403)
	w := request("GET", path+"admin", "", cookie, 303)
	session := w.Result().Cookies()[1]
	request("GET", "/admin/state", "", session, 200)
	request("POST", "/admin/clients", "https://other.example", session, 401)
	request("POST", "/auth/logout", origin, session, 200)
	request("GET", "/admin/state", "", session, 401)
}

func TestSessionControls(t *testing.T) {
	l := &login{origin: "https://relay.example", sessions: map[string]session{}}
	req := httptest.NewRequest("GET", "/admin/state", nil)
	req.AddCookie(&http.Cookie{Name: "__Host-relay_session", Value: "example"})
	now := time.Now()
	id := digest("example")
	l.sessions[id] = session{now.Add(time.Hour), now.Add(time.Minute), "admin"}
	if l.authorized(req, false) {
		t.Fatal("missing header accepted")
	}
	req.Header.Set("X-Relay", "console")
	if !l.authorized(req, false) || !l.sessions[id].idle.Equal(now.Add(time.Minute)) {
		t.Fatal("poll extended idle session")
	}
	req.Header.Set("X-Relay-Active", "1")
	if !l.authorized(req, false) || l.sessions[id].idle.Before(now.Add(29*time.Minute)) {
		t.Fatal("user activity not recorded")
	}
	l.sessions[id] = session{now.Add(time.Hour), now.Add(-time.Minute), "admin"}
	if l.authorized(req, false) {
		t.Fatal("idle session accepted")
	}
}

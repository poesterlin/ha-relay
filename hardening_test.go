package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLearningLimitsAndRotation(t *testing.T) {
	dir := t.TempDir()
	start := func() *app {
		a, err := load(dir, adminKey, "https://demo.invalid", "private")
		if err != nil {
			t.Fatal(err)
		}
		a.demo = true
		return a
	}
	a := start()
	var c struct{ ID, Token string }
	json.Unmarshal([]byte(call(t, a.console(), adminKey, "POST", "/admin/clients", `{"name":"Sample"}`, 200)), &c)
	path := "/admin/clients/" + c.ID
	p := "/api/states/sensor.outdoor"
	api := http.HandlerFunc(a.proxy)
	call(t, api, c.Token, "GET", p, "", 403)
	call(t, a.console(), adminKey, "PATCH", path, `{"learning":true}`, 200)
	call(t, api, c.Token, "GET", p, "", 200)
	call(t, api, c.Token, "POST", p, `{"state":"22"}`, 403)
	call(t, a.console(), adminKey, "POST", "/admin/rules", `{"client":"`+c.ID+`","action":"deny","method":"GET","path":"`+p+`"}`, 200)
	call(t, api, c.Token, "GET", p, "", 403)
	a.noLearning = true
	call(t, api, c.Token, "GET", "/api/", "", 403)
	call(t, a.console(), adminKey, "PATCH", path, `{"learning":true}`, 403)
	a.noLearning = false
	a.db.Clients[0].Learning = true
	a.db.Clients[0].Until = time.Now().Add(-time.Minute)
	if err := a.save(a.db); err != nil {
		t.Fatal(err)
	}
	a = start()
	api = a.proxy
	call(t, api, c.Token, "GET", "/api/", "", 403)
	call(t, a.console(), adminKey, "POST", "/admin/rules", `{"client":"`+c.ID+`","action":"allow","method":"GET","path":"/api/"}`, 200)
	old := c.Token
	json.Unmarshal([]byte(call(t, a.console(), adminKey, "POST", "/admin/rotate/"+c.ID, "", 200)), &c)
	call(t, api, old, "GET", "/api/", "", 401)
	call(t, api, c.Token, "GET", "/api/", "", 200)
}
func TestGuardAndResponse(t *testing.T) {
	for _, domain := range []string{"script", "shell_command", "scene", "lock", "automation", "hassio", "alarm_control_panel", "homeassistant", "switch"} {
		if guard("POST", "/api/services/"+domain+"/turn_on", "light.hall") == "" {
			t.Fatal(domain)
		}
	}
	if guard("POST", "/api/states/person.owner", "") == "" {
		t.Fatal("unsafe state")
	}
	data, err := filterState([]byte(`{"state":"idle","attributes":{"access_token":"secret","entity_picture":"secret","latitude":42,"friendly_name":"Porch"},"context":{"user_id":"secret"}}`))
	if err != nil || strings.Contains(string(data), "secret") || strings.Contains(string(data), "latitude") || !strings.Contains(string(data), "Porch") {
		t.Fatal("unexpected state fields")
	}
}
func TestSourceLimits(t *testing.T) {
	a := &app{proxyIP: "192.0.2.3"}
	r := httptest.NewRequest("GET", "/api/", nil)
	r.Header.Set("X-Forwarded-For", "192.0.2.9, 192.0.2.8")
	if a.source(r) != "" {
		t.Fatal("accepted untrusted source")
	}
	r.RemoteAddr = "192.0.2.3:1234"
	if a.source(r) != "192.0.2.8" {
		t.Fatal("incorrect source")
	}
	for range 120 {
		code, done := a.traffic.enter("one")
		if code != 0 {
			t.Fatal(code)
		}
		done()
	}
	if code, _ := a.traffic.enter("one"); code != 429 {
		t.Fatal(code)
	}
	if code, _ := a.traffic.enter("two"); code != 0 {
		t.Fatal(code)
	}
}
func TestOIDCRequired(t *testing.T) {
	t.Setenv("AUTH_MODE", "oidc")
	t.Setenv("OIDC_CLIENT_ID", "")
	if _, err := configureLogin(); err == nil {
		t.Fatal("silent fallback")
	}
}

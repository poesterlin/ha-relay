package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

const adminKey = "test-admin-12345678901234567890123456789"

func call(t *testing.T, h http.Handler, key, method, path, body string, want int) string {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+key)
	r.Header.Set("X-Forwarded-For", "192.0.2.1")
	r.Header.Set("Cookie", "unsafe")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != want {
		t.Fatalf("%s %s: got %d %s, want %d", method, path, w.Code, w.Body, want)
	}
	return w.Body.String()
}
func create(t *testing.T, a *app) (string, string) {
	var c struct{ ID, Token string }
	s := call(t, a.console(), adminKey, "POST", "/admin/clients", `{"name":"Weather"}`, 200)
	if json.Unmarshal([]byte(s), &c) != nil || c.Token == "" {
		t.Fatal("missing token")
	}
	call(t, a.console(), adminKey, "PATCH", "/admin/clients/"+c.ID, `{"learning":false}`, 200)
	return c.ID, c.Token
}
func TestLifecycle(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "Bearer upstream" || r.Header.Get("Cookie") != "" || r.Header.Get("X-Forwarded-For") != "" {
			t.Error("wrong upstream headers")
		}
		w.Header().Set("Set-Cookie", "foo=bar")
		_, _ = w.Write([]byte(`[{"entity_id":"private"}]`))
	}))
	defer upstream.Close()
	dir := t.TempDir()
	a, err := load(dir, adminKey, upstream.URL, "upstream")
	if err != nil {
		t.Fatal(err)
	}
	id, key := create(t, a)
	api := http.HandlerFunc(a.proxy)
	call(t, a.console(), key, "GET", "/admin/state", "", 401)
	call(t, api, adminKey, "GET", "/api/", "", 401)
	path := "/api/services/light/turn_on"
	body := `{"entity_id":"light.porch"}`
	call(t, api, key, "POST", path, body, 403)
	allow := `{"client":"` + id + `","action":"allow","method":"POST","path":"` + path + `","entity":"light.porch"}`
	call(t, a.console(), adminKey, "POST", "/admin/rules", allow, 200)
	call(t, a.console(), adminKey, "POST", "/admin/rules", allow, 409)
	for _, bad := range []string{`{"entity_id":"all"}`, `{"entity_id":["light.porch"]}`, `{"entity_id":"light.porch","area_id":"all"}`, body + body, strings.Repeat("x", 17000)} {
		call(t, api, key, "POST", path, bad, 400)
	}
	for _, p := range []string{path + "?x=1", path + "/", path + "/../turn_on", "/api/services/light/%74urn_on", "/api/websocket", "/admin/state"} {
		call(t, api, key, "POST", p, body, 400)
	}
	call(t, api, key, "POST", path, `{"entity_id":"light.other"}`, 403)
	if got := call(t, api, key, "POST", path, body, 200); got != "[]" {
		t.Fatal("leaked service results")
	}
	call(t, a.console(), adminKey, "POST", "/admin/rules", strings.Replace(allow, "allow", "deny", 1), 200)
	a, err = load(dir, adminKey, upstream.URL, "upstream")
	if err != nil {
		t.Fatal(err)
	}
	api = a.proxy
	call(t, api, key, "POST", path, body, 403)
	if hits.Load() != 1 {
		t.Fatal("unexpected upstream call")
	}
	state := call(t, a.console(), adminKey, "GET", "/admin/state", "", 200)
	if !strings.Contains(state, "explicit deny") || strings.Contains(state, key) || strings.Contains(state, digest(key)) || strings.Contains(state, "area_id") {
		t.Fatal("unsafe or missing audit data")
	}
	call(t, a.console(), adminKey, "DELETE", "/admin/rules/"+a.db.Rules[1].ID, "", 200)
	call(t, api, key, "POST", path, body, 200)
	call(t, a.console(), adminKey, "DELETE", "/admin/clients/"+id, "", 200)
	call(t, api, key, "POST", path, body, 401)
	if len(a.db.Rules) != 0 {
		t.Fatal("orphaned rules")
	}
}
func TestStates(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			http.Redirect(w, r, "/other", 302)
			return
		}
		w.WriteHeader(201)
		_, _ = w.Write([]byte(`{"state":"22"}`))
	}))
	defer upstream.Close()
	a, err := load(t.TempDir(), adminKey, upstream.URL, "upstream")
	if err != nil {
		t.Fatal(err)
	}
	id, key := create(t, a)
	api := http.HandlerFunc(a.proxy)
	p := "/api/states/sensor.temp"
	for _, m := range []string{"GET", "POST"} {
		call(t, a.console(), adminKey, "POST", "/admin/rules", `{"client":"`+id+`","action":"allow","method":"`+m+`","path":"`+p+`"}`, 200)
	}
	call(t, api, key, "GET", p, "", 502)
	call(t, api, key, "POST", p, `{"state":22,"attributes":{"unit_of_measurement":"C"}}`, 201)
	call(t, api, key, "POST", p, `{"state":22,"entity_id":"sensor.other"}`, 400)
	call(t, api, key, "POST", p+"2", `{"state":"sensitive"}`, 403)
	if strings.Contains(call(t, a.console(), adminKey, "GET", "/admin/state", "", 200), "sensitive") {
		t.Fatal("logged state")
	}
	for i := 4; i < 60; i++ {
		call(t, api, key, "GET", "/api/", "", 403)
	}
	call(t, api, key, "GET", "/api/", "", 429)
}

func TestClientIsolationAndStorageFailure(t *testing.T) {
	a, err := load(t.TempDir(), adminKey, "https://demo.invalid", "upstream")
	if err != nil {
		t.Fatal(err)
	}
	a.demo = true
	id, key := create(t, a)
	var other struct{ Token string }
	response := call(t, a.console(), adminKey, "POST", "/admin/clients", `{"name":"Other"}`, 200)
	if err = json.Unmarshal([]byte(response), &other); err != nil {
		t.Fatal(err)
	}
	call(t, a.console(), adminKey, "POST", "/admin/rules", `{"client":"`+id+`","action":"allow","method":"GET","path":"/api/"}`, 200)
	api := http.HandlerFunc(a.proxy)
	call(t, a.console(), adminKey, "PATCH", "/admin/clients/"+a.db.Clients[1].ID, `{"learning":false}`, 200)
	call(t, api, other.Token, "GET", "/api/", "", 403)
	call(t, api, key, "GET", "/api/", "", 200)
	a.file = t.TempDir() + "/missing/relay.json"
	call(t, api, key, "GET", "/api/", "", 503)
	call(t, a.console(), adminKey, "DELETE", "/admin/clients/"+id, "", 500)
	if a.db.Keys[digest(key)] != id {
		t.Fatal("failed commit changed clients")
	}
}

func TestConcurrentRequests(t *testing.T) {
	a, err := load(t.TempDir(), adminKey, "https://demo.invalid", "upstream")
	if err != nil {
		t.Fatal(err)
	}
	a.demo = true
	id, key := create(t, a)
	call(t, a.console(), adminKey, "POST", "/admin/rules", `{"client":"`+id+`","action":"allow","method":"GET","path":"/api/"}`, 200)
	done := make(chan int, 12)
	for range 12 {
		go func() {
			r := httptest.NewRequest("GET", "/api/", nil)
			r.Header.Set("Authorization", "Bearer "+key)
			w := httptest.NewRecorder()
			a.proxy(w, r)
			done <- w.Code
		}()
	}
	for range 12 {
		if <-done != 200 {
			t.Error("request failed")
		}
	}
	if len(a.db.Events) != 12 {
		t.Fatal("lost activity")
	}
	for _, e := range a.db.Events {
		if e.Status != 200 {
			t.Fatal("incomplete audit record")
		}
	}
}

func TestLearningAndLock(t *testing.T) {
	dir := t.TempDir()
	start := func() *app {
		a, err := load(dir, adminKey, "https://demo.invalid", "upstream")
		if err != nil {
			t.Fatal(err)
		}
		a.demo = true
		return a
	}
	a := start()
	var c struct{ ID, Token string }
	json.Unmarshal([]byte(call(t, a.console(), adminKey, "POST", "/admin/clients", `{"name":"Garage","learning":true}`, 200)), &c)
	path := "/admin/clients/" + c.ID
	get := func(p string, status int) { call(t, http.HandlerFunc(a.proxy), c.Token, "GET", p, "", status) }
	get("/api/", 200)
	get("/api/websocket", 400)
	if !a.db.Events[1].Learning || a.db.Events[1].Name != "Garage" {
		t.Fatal("missing learning metadata")
	}
	call(t, a.console(), adminKey, "PATCH", path, `{"name":"Workshop"}`, 200)
	for _, v := range []struct{ action, path string }{{"allow", "/api/"}, {"deny", "/api/states/light.hall"}} {
		call(t, a.console(), adminKey, "POST", "/admin/rules", `{"client":"`+c.ID+`","action":"`+v.action+`","method":"GET","path":"`+v.path+`"}`, 200)
	}
	get("/api/states/light.hall", 403)
	call(t, a.console(), adminKey, "PATCH", path, `{"learning":false}`, 200)
	a = start()
	get("/api/", 200)
	get("/api/states/light.hall", 403)
	get("/api/states/light.room", 403)
	call(t, a.console(), adminKey, "DELETE", path, "", 200)
	if a.db.Events[0].Name != "Workshop" {
		t.Fatal("lost client name")
	}
}

func TestOneUpstreamCredentialAcrossClients(t *testing.T) {
	const secret = "home-assistant-server-only"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if bearer(r) != secret {
			t.Error("wrong credential reached Home Assistant")
		}
		_, _ = w.Write([]byte(`{"message":"API running."}`))
	}))
	defer upstream.Close()
	a, err := load(t.TempDir(), adminKey, upstream.URL, secret)
	if err != nil {
		t.Fatal(err)
	}
	api := http.HandlerFunc(a.proxy)
	call(t, api, secret, "GET", "/api/", "", 401)
	tokens := map[string]bool{}
	for _, name := range []string{"Kitchen", "Office"} {
		var c struct{ Token string }
		response := call(t, a.console(), adminKey, "POST", "/admin/clients", `{"name":"`+name+`","learning":true}`, 200)
		if json.Unmarshal([]byte(response), &c) != nil || c.Token == "" || tokens[c.Token] || strings.Contains(response, secret) {
			t.Fatal("client credential not independent")
		}
		tokens[c.Token] = true
		call(t, api, c.Token, "GET", "/api/", "", 200)
	}
	state := call(t, a.console(), adminKey, "GET", "/admin/state", "", 200)
	if strings.Contains(state, secret) {
		t.Fatal("exposed server token")
	}
	for token := range tokens {
		if strings.Contains(state, token) {
			t.Fatal("exposed client token")
		}
	}
}

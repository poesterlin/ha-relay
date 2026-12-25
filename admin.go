package main

import (
	"crypto/subtle"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"
)

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384))
	d.DisallowUnknownFields()
	return d.Decode(v) == nil && d.Decode(new(any)) == io.EOF
}
func (a *app) manage(w http.ResponseWriter, r *http.Request) {
	if a.login != nil {
		if !a.login.authorized(r, false) {
			fail(w, 401, "Sign in with Pocket ID")
			return
		}
	} else if subtle.ConstantTimeCompare([]byte(bearer(r)), []byte(a.admin)) != 1 {
		fail(w, 401, "Invalid admin token")
		return
	}
	a.mu.Lock()
	d := a.db
	if r.Method == "GET" && r.URL.Path == "/admin/state" {
		// Snapshot before writing to a potentially slow connection.
		buf, _ := json.Marshal(d.State)
		a.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(buf)
		return
	}
	defer a.mu.Unlock()
	result := map[string]string{"ok": "true"}
	switch {
	case r.Method == "POST" && r.URL.Path == "/admin/clients":
		var in struct {
			Name string `json:"name"`
		}
		if !decode(w, r, &in) {
			fail(w, 400, "Invalid name")
			return
		}
		name := strings.TrimSpace(in.Name)
		if name == "" || len(name) > 100 {
			fail(w, 400, "Name must be 1–100 bytes")
			return
		}
		for _, c := range d.Clients {
			if strings.EqualFold(name, c.Name) {
				fail(w, 409, "Name already in use")
				return
			}
		}
		id, key := random(12), random(32)
		d.Clients = append(d.Clients, Client{ID: id, Name: name, Created: time.Now().UTC(), Learning: true})
		d.Keys = maps.Clone(d.Keys)
		d.Keys[digest(key)] = id
		result = map[string]string{"id": id, "token": key}
	case r.Method == "PATCH" && strings.HasPrefix(r.URL.Path, "/admin/clients/"):
		id := strings.TrimPrefix(r.URL.Path, "/admin/clients/")
		i := slices.IndexFunc(d.Clients, func(c Client) bool { return c.ID == id })
		if i < 0 {
			fail(w, 404, "Unknown client")
			return
		}
		var update struct {
			Learning *bool   `json:"learning"`
			Name     *string `json:"name"`
		}
		if !decode(w, r, &update) || (update.Learning == nil && update.Name == nil) {
			fail(w, 400, "Specify a name or mode")
			return
		}
		d.Clients = slices.Clone(d.Clients)
		if update.Learning != nil {
			d.Clients[i].Learning = *update.Learning
		}
		if update.Name != nil {
			name := strings.TrimSpace(*update.Name)
			if name == "" || len(name) > 100 {
				fail(w, 400, "Name must be 1–100 bytes")
				return
			}
			for _, c := range d.Clients {
				if c.ID != id && strings.EqualFold(name, c.Name) {
					fail(w, 409, "Name already in use")
					return
				}
			}
			d.Clients[i].Name = name
		}
	case r.Method == "POST" && r.URL.Path == "/admin/rules":
		var rule Rule
		if !decode(w, r, &rule) || !valid(rule.Method, rule.Path, rule.Entity) || (rule.Action != "allow" && rule.Action != "deny") {
			fail(w, 400, "Invalid exact route, action or entity")
			return
		}
		if !slices.ContainsFunc(d.Clients, func(c Client) bool { return c.ID == rule.Client }) {
			fail(w, 400, "Unknown client")
			return
		}
		rule.ID = ""
		for _, old := range d.Rules {
			old.ID = ""
			if old == rule {
				fail(w, 409, "Rule already exists")
				return
			}
		}
		rule.ID = random(12)
		d.Rules = append(d.Rules, rule)
		result["id"] = rule.ID
	case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/admin/clients/"):
		id := strings.TrimPrefix(r.URL.Path, "/admin/clients/")
		d.Clients = slices.DeleteFunc(slices.Clone(d.Clients), func(c Client) bool { return c.ID == id })
		if len(d.Clients) == len(a.db.Clients) {
			fail(w, 404, "Unknown client")
			return
		}
		d.Keys = maps.Clone(d.Keys)
		maps.DeleteFunc(d.Keys, func(_ string, v string) bool { return v == id })
		d.Rules = slices.DeleteFunc(slices.Clone(d.Rules), func(v Rule) bool { return v.Client == id })
	case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/admin/rules/"):
		id := strings.TrimPrefix(r.URL.Path, "/admin/rules/")
		d.Rules = slices.DeleteFunc(slices.Clone(d.Rules), func(v Rule) bool { return v.ID == id })
		if len(d.Rules) == len(a.db.Rules) {
			fail(w, 404, "Unknown rule")
			return
		}
	default:
		fail(w, 404, "Unknown endpoint")
		return
	}
	if a.save(d) != nil {
		fail(w, 500, "Could not persist change")
		return
	}
	respond(w, 200, result)
}

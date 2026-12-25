package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
)

const part = "[a-z0-9_]{1,100}"

var (
	entityPattern = regexp.MustCompile("^" + part + "[.]" + part + "$")
	statePath     = regexp.MustCompile("^/api/states/" + part + "[.]" + part + "$")
	servicePath   = regexp.MustCompile("^/api/services/" + part + "/" + part + "$")
)

func valid(method, path, entity string) bool {
	switch {
	case method == "GET":
		return entity == "" && (path == "/api/" || statePath.MatchString(path))
	case method == "POST" && statePath.MatchString(path):
		return entity == ""
	case method == "POST" && servicePath.MatchString(path):
		return entityPattern.MatchString(entity)
	}
	return false
}

// Only canonical, validated JSON is sent upstream, never the incoming bytes.
func prepare(w http.ResponseWriter, r *http.Request, e *Event) ([]byte, string) {
	e.Path = "[unsupported]"
	if r.Method != "POST" && r.Method != "GET" {
		e.Method = "OTHER"
		return nil, "unsupported method"
	}
	e.Method = r.Method
	p := r.URL.Path
	if r.RequestURI != p || r.URL.IsAbs() || r.Header.Get("Upgrade") != "" || r.Header.Get("Content-Encoding") != "" {
		return nil, "unsupported request"
	}
	if !valid(e.Method, p, "") && !(e.Method == "POST" && servicePath.MatchString(p)) {
		return nil, "unsupported path"
	}
	e.Path = p
	if e.Method == "GET" {
		if r.ContentLength != 0 {
			return nil, "unexpected body"
		}
		return nil, ""
	}
	var obj map[string]any
	if !decode(w, r, &obj) {
		return nil, "invalid JSON or body over 16 KiB"
	}
	if servicePath.MatchString(p) {
		id, _ := obj["entity_id"].(string)
		if !entityPattern.MatchString(id) {
			return nil, "single entity_id required"
		}
		e.Entity = id
		if len(obj) != 1 {
			return nil, "only entity_id supported"
		}
	} else {
		if v, ok := obj["state"].(string); ok && len(v) > 255 {
			return nil, "State exceeds 255 bytes"
		}
		if attrs, ok := obj["attributes"].(map[string]any); ok && len(attrs) != len(safeAttributes(attrs)) {
			return nil, "Unsupported sensor attributes"
		}
		switch obj["state"].(type) {
		case string, bool, float64:
		default:
			return nil, "scalar state required"
		}
		for k, val := range obj {
			if k == "state" {
				continue
			}
			if _, ok := val.(map[string]any); k != "attributes" || !ok {
				return nil, "invalid state fields"
			}
		}
	}
	if reason := guard(e.Method, p, e.Entity); reason != "" {
		return nil, reason
	}
	b, _ := json.Marshal(obj)
	return b, ""
}

func (a *app) policy(e Event) string {
	reason := "no matching rule"
	for _, rule := range a.db.Rules {
		if rule.Client == e.Client && rule.Method == e.Method && rule.Path == e.Path && rule.Entity == e.Entity {
			if rule.Action == "deny" {
				return "explicit deny"
			}
			if rule.Action == "allow" {
				reason = ""
			}
		}
	}
	return reason
}
func (a *app) record(e Event) error {
	d := a.db
	for _, c := range d.Clients {
		if c.ID == e.Client {
			e.Name = c.Name
			break
		}
	}
	d.Events = append([]Event{e}, d.Events[:min(499, len(d.Events))]...)
	return a.save(d)
}
func (a *app) authorize(key string, e *Event, invalid string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.db.Keys[key] != e.Client {
		return 401
	}
	a.expire()
	e.Time = time.Now().UTC()
	e.Decision = "deny"
	e.Reason = invalid
	e.Status = 400
	if invalid == "" {
		e.Status = 403

		e.Learning = slices.ContainsFunc(a.db.Clients, func(c Client) bool { return c.ID == e.Client && c.Learning })
		e.Reason = a.policy(*e)
		if e.Learning && e.Reason == "no matching rule" && e.Method == "GET" && safeRead(e.Path) {
			e.Reason = ""
		}
		if e.Reason == "" {
			e.Status = 0
			e.Decision = "allow"
			e.Reason = "forwarding"
		}
	}
	if a.record(*e) != nil {
		return 503
	}
	return e.Status
}
func (a *app) finish(e Event, status int) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	d := a.db
	for i, v := range d.Events {
		if v.Time == e.Time && v.Client == e.Client && v.Status == 0 {
			d.Events = slices.Clone(d.Events)
			d.Events[i].Status = status
			d.Events[i].Reason = "matched rule"
			if e.Learning {
				d.Events[i].Reason = "learning mode"
			}
			if status == 502 {
				d.Events[i].Reason = "upstream error"
			}
			return a.save(d)
		}
	}
	return nil
}
func (a *app) identify(key string) (string, int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	id, ok := a.db.Keys[key]
	if !ok {
		return "", 401
	}
	now := time.Now()
	v := a.limits[id]
	if now.Sub(v.start) >= time.Minute {
		v = window{start: now}
	}
	v.count++
	a.limits[id] = v
	if v.count > 60 {
		if v.count == 61 {
			_ = a.record(Event{Time: now.UTC(), Client: id, Decision: "deny", Status: 429, Reason: "rate limit", Method: "OTHER", Path: "[rate limit]"})
		}
		return "", 429
	}
	return id, 0
}
func (a *app) proxy(w http.ResponseWriter, r *http.Request) {
	source := a.source(r)
	if source == "" {
		fail(w, 403, "Untrusted source")
		return
	}
	code, release := a.traffic.enter(source)
	if code != 0 {
		fail(w, code, "Too many requests")
		return
	}
	defer release()
	key := digest(bearer(r))
	id, status := a.identify(key)
	if status != 0 {
		slog.Warn("client authentication or rate failure", "source", source, "status", status)
		fail(w, status, http.StatusText(status))
		return
	}
	e := Event{Client: id, Source: source}
	defer func() { slog.Info("request", "event", e) }()
	body, invalid := prepare(w, r, &e)
	if code := a.authorize(key, &e, invalid); code != 0 {
		fail(w, code, http.StatusText(code))
		return
	}
	status, data := a.forward(r, e, body)
	e.Status = status
	e.Reason = "forwarded"
	if err := a.finish(e, status); err != nil {
		log.Print("failed to persist upstream status")
	}
	if status >= 400 {
		fail(w, status, "upstream request failed")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}
func (a *app) forward(r *http.Request, e Event, body []byte) (int, []byte) {
	if a.demo {
		if e.Path == "/api/" {
			return 200, []byte(`{"message":"API running."}`)
		}
		if servicePath.MatchString(e.Path) {
			return 200, []byte("[]")
		}
		if e.Method == "POST" {
			return 200, body
		}
		b, _ := json.Marshal(map[string]string{"entity_id": strings.TrimPrefix(e.Path, "/api/states/"), "state": "demo"})
		return 200, b
	}
	req, err := http.NewRequestWithContext(r.Context(), e.Method, a.origin+e.Path, bytes.NewReader(body))
	if err != nil {
		return 502, nil
	}
	req.Header.Set("Authorization", "Bearer "+a.secret)
	req.Header.Set("Content-Type", "application/json")
	res, err := a.http.Do(req)
	if err != nil {
		return 502, nil
	}
	defer res.Body.Close()
	if res.StatusCode >= 400 {
		return res.StatusCode, nil
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return 502, nil
	}
	// HA service results may contain unrelated state changes.
	if strings.HasPrefix(e.Path, "/api/services/") {
		return 200, []byte("[]")
	}
	const maxReply = 1 << 20
	data, err := io.ReadAll(io.LimitReader(res.Body, maxReply+1))
	if err != nil || len(data) > maxReply || !json.Valid(data) {
		return 502, nil
	}
	if statePath.MatchString(e.Path) {
		data, err = filterState(data)
		if err != nil {
			return 502, nil
		}
	}
	return res.StatusCode, data
}

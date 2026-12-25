package main

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

// Learning grants temporary access to low-risk reads only. All writes still
// require an explicit rule, even when a client is learning.
func (c *Client) learn(enabled bool) {
	c.Learning = enabled
	c.Until = time.Time{}
	if enabled {
		c.Until = time.Now().UTC().Add(30 * time.Minute)
	}
}
func (a *app) expire() {
	for i, c := range a.db.Clients {
		if c.Learning && (a.noLearning || !time.Now().Before(c.Until)) {
			a.db.Clients[i].learn(false)
			slog.Info("learning ended", "client", c.ID)
		}
	}
}
func safeRead(path string) bool {
	return path == "/api/" || strings.HasPrefix(path, "/api/states/sensor.") || strings.HasPrefix(path, "/api/states/binary_sensor.")
}
func guard(method, path, entity string) string {
	if method != "POST" {
		return ""
	}
	if statePath.MatchString(path) {
		if !strings.HasPrefix(path, "/api/states/sensor.") {
			return "Only sensor updates are supported"
		}
		return ""
	}
	if servicePath.MatchString(path) {
		parts := strings.Split(path, "/")
		switch parts[3] {
		case "light", "switch", "input_boolean":
		default:
			return "Service outside safety limits"
		}
		if (parts[4] != "turn_on" && parts[4] != "turn_off") || !strings.HasPrefix(entity, parts[3]+".") {
			return "Choose on or off for a matching device"
		}
	}
	return ""
}
func safeAttributes(attrs map[string]any) map[string]string {
	result := map[string]string{}
	for _, k := range []string{"unit_of_measurement", "friendly_name", "device_class", "state_class"} {
		if v, ok := attrs[k].(string); ok && len(v) <= 128 {
			result[k] = v
		}
	}
	return result
}
func filterState(data []byte) ([]byte, error) {
	var out struct {
		Entity     string         `json:"entity_id,omitempty"`
		State      any            `json:"state"`
		Attributes map[string]any `json:"attributes"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	switch out.State.(type) {
	case string, bool, float64:
	default:
		return nil, fmt.Errorf("invalid state")
	}
	return json.Marshal(map[string]any{"entity_id": out.Entity, "state": out.State, "attributes": safeAttributes(out.Attributes)})
}

type traffic struct {
	mu     sync.Mutex
	byIP   map[string]window
	active map[string]int
}

func (t *traffic) enter(ip string) (int, func()) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.byIP == nil {
		t.byIP = map[string]window{}
		t.active = map[string]int{}
	}
	now := time.Now()
	if len(t.byIP) >= 4096 {
		for k, v := range t.byIP {
			if now.Sub(v.start) >= time.Minute {
				delete(t.byIP, k)
			}
		}
		if _, ok := t.byIP[ip]; !ok && len(t.byIP) >= 4096 {
			return 429, nil
		}
	}
	v := t.byIP[ip]
	if now.Sub(v.start) >= time.Minute {
		v = window{start: now}
	}
	v.count++
	t.byIP[ip] = v
	if v.count > 120 || t.active[ip] >= 16 {
		if v.count == 121 {
			slog.Warn("source throttled", "source", ip)
		}
		return 429, nil
	}
	t.active[ip]++
	return 0, func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.active[ip]--
		if t.active[ip] == 0 {
			delete(t.active, ip)
		}
	}
}
func peer(r *http.Request) string {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	return host
}
func (a *app) source(r *http.Request) string {
	ip := peer(r)
	if a.proxyIP == "" {
		return ip
	}
	if ip != a.proxyIP {
		return ""
	}
	// The final proxy appends its peer. Never trust a client-supplied prefix.
	chain := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	last := strings.TrimSpace(chain[len(chain)-1])
	if last == a.proxyIP && len(chain) > 1 {
		last = strings.TrimSpace(chain[len(chain)-2])
	}
	if addr, err := netip.ParseAddr(last); err == nil {
		return addr.Unmap().String()
	}
	return ip
}
func healthcheck() {
	client := http.Client{Timeout: 3 * time.Second}
	res, err := client.Get("http://" + env("HEALTH_ADDR", "127.0.0.1:8787") + "/auth/mode")
	if err != nil || res.StatusCode != 200 {
		os.Exit(1)
	}
	res.Body.Close()
}

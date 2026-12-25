package main

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
)

// Keep a bounded, append-only log independent of the UI's recent activity.
type auditFile struct {
	mu   sync.Mutex
	path string
}

func (f *auditFile) Write(b []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if st, err := os.Stat(f.path); err == nil && st.Size() >= 16<<20 {
		if err = os.Rename(f.path, f.path+".1"); err != nil {
			return 0, err
		}
	}
	out, err := os.OpenFile(f.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return 0, err
	}
	defer out.Close()
	return out.Write(b)
}
func startAudit(dir string) {
	w := io.MultiWriter(os.Stdout, &auditFile{path: filepath.Join(dir, "audit.jsonl")})
	slog.SetDefault(slog.New(slog.NewJSONHandler(w, nil)))
}

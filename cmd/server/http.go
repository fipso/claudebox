package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"claudebox"
)

type spawnRequest struct {
	Shell       string               `json:"shell,omitempty"`
	Mounts      []claudebox.MountSpec `json:"mounts,omitempty"`
	LANRanges   []string             `json:"lan_ranges,omitempty"`
	ProxyPort   int                  `json:"proxy_port,omitempty"`
	MountHome   bool                 `json:"mount_home,omitempty"`
	Env         []string             `json:"env,omitempty"`
}

type sandboxResponse struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	Shell     string    `json:"shell,omitempty"`
}

type sandboxEntry struct {
	ID        string                `json:"id"`
	CreatedAt time.Time             `json:"created_at"`
	Shell     string                `json:"shell,omitempty"`
	Config    claudebox.SandboxConfig `json:"config"`
}

type shellHolder struct {
	shell string
}

func (s *server) httpHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok\n"))
	})

	mux.Handle("POST /sandboxes", s.authed(http.HandlerFunc(s.handleSpawn)))
	mux.Handle("GET /sandboxes", s.authed(http.HandlerFunc(s.handleList)))
	mux.Handle("GET /sandboxes/{id}", s.authed(http.HandlerFunc(s.handleGet)))
	mux.Handle("DELETE /sandboxes/{id}", s.authed(http.HandlerFunc(s.handleDelete)))

	return mux
}

func (s *server) authed(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if !strings.HasPrefix(auth, prefix) || strings.TrimPrefix(auth, prefix) != s.token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func (s *server) handleSpawn(w http.ResponseWriter, r *http.Request) {
	var req spawnRequest
	if r.ContentLength > 0 {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json: "+err.Error(), http.StatusBadRequest)
			return
		}
	}

	shell := req.Shell
	if shell == "" {
		shell = claudebox.DefaultShell()
	}

	cfg := claudebox.SandboxConfig{
		ExtraEnv:       req.Env,
		AllowedLAN:     req.LANRanges,
		ProxyAllowPort: req.ProxyPort,
		MountHome:      req.MountHome,
		ExtraMounts:    req.Mounts,
	}

	sb, err := claudebox.NewSandbox(cfg)
	if err != nil {
		http.Error(w, "create sandbox: "+err.Error(), http.StatusInternalServerError)
		return
	}

	e := s.registry.add(sb)
	s.shells.Lock()
	s.shells.m[e.id] = shell
	s.shells.Unlock()

	resp := sandboxResponse{ID: e.id, CreatedAt: e.created, Shell: shell}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

func (s *server) handleList(w http.ResponseWriter, r *http.Request) {
	list := s.registry.list()
	out := make([]sandboxEntry, 0, len(list))
	for _, e := range list {
		s.shells.RLock()
		shell := s.shells.m[e.id]
		s.shells.RUnlock()
		out = append(out, sandboxEntry{
			ID:        e.id,
			CreatedAt: e.created,
			Shell:     shell,
			Config:    e.sandbox.Config(),
		})
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

func (s *server) handleGet(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	e := s.registry.get(id)
	if e == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	s.shells.RLock()
	shell := s.shells.m[e.id]
	s.shells.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(sandboxEntry{
		ID:        e.id,
		CreatedAt: e.created,
		Shell:     shell,
		Config:    e.sandbox.Config(),
	})
}

func (s *server) handleDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	e := s.registry.remove(id)
	if e == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	s.shells.Lock()
	delete(s.shells.m, id)
	s.shells.Unlock()
	go e.sandbox.Close()
	w.WriteHeader(http.StatusNoContent)
}

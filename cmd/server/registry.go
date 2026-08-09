package main

import (
	"crypto/rand"
	"encoding/base32"
	"strings"
	"sync"
	"time"

	"claudebox"
)

type registry struct {
	mu        sync.RWMutex
	sandboxes map[string]*entry
}

type entry struct {
	id      string
	sandbox *claudebox.Sandbox
	created time.Time
}

func newRegistry() *registry {
	return &registry{sandboxes: map[string]*entry{}}
}

func (r *registry) add(sb *claudebox.Sandbox) *entry {
	id := newID()
	e := &entry{id: id, sandbox: sb, created: time.Now()}
	r.mu.Lock()
	r.sandboxes[id] = e
	r.mu.Unlock()
	return e
}

func (r *registry) get(id string) *entry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.sandboxes[id]
}

func (r *registry) remove(id string) *entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.sandboxes[id]
	if !ok {
		return nil
	}
	delete(r.sandboxes, id)
	return e
}

func (r *registry) list() []*entry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*entry, 0, len(r.sandboxes))
	for _, e := range r.sandboxes {
		out = append(out, e)
	}
	return out
}

func (r *registry) shutdown() {
	r.mu.Lock()
	all := r.sandboxes
	r.sandboxes = map[string]*entry{}
	r.mu.Unlock()
	for _, e := range all {
		e.sandbox.Close()
	}
}

var idEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

func newID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return strings.ToLower(idEncoding.EncodeToString(b[:]))
}

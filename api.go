package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
)

// APIServer exposes policy operations over HTTP.
type APIServer struct {
	store  *PolicyStore
	listen string
}

func NewAPIServer(store *PolicyStore, listen string) *APIServer {
	return &APIServer{store: store, listen: listen}
}

func (a *APIServer) Start() error {
	mux := http.NewServeMux()

	// Policy routes
	mux.HandleFunc("/api/v1/policies", a.handlePolicies)
	mux.HandleFunc("/api/v1/policies/", a.handlePolicy)

	// Tag/group routes
	mux.HandleFunc("/api/v1/tags", a.handleTags)

	// Health
	mux.HandleFunc("/api/v1/health", a.handleHealth)

	log.Printf("fwctl listening on %s", a.listen)
	return http.ListenAndServe(a.listen, mux)
}

// ---- Handlers ----

// GET  /api/v1/policies              → list all policies
// GET  /api/v1/policies?paused=true  → list only paused policies
// GET  /api/v1/policies?action=block → filter by action
// GET  /api/v1/policies?type=category
func (a *APIServer) handlePolicies(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		jsonError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	policies, err := a.store.ListPolicies()
	if err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Apply query filters
	q := r.URL.Query()
	if v := q.Get("paused"); v == "true" {
		policies = filterPolicies(policies, func(p Policy) bool { return p.Paused })
	} else if v == "false" {
		policies = filterPolicies(policies, func(p Policy) bool { return !p.Paused })
	}
	if v := q.Get("action"); v != "" {
		policies = filterPolicies(policies, func(p Policy) bool {
			return strings.EqualFold(p.Action, v)
		})
	}
	if v := q.Get("type"); v != "" {
		policies = filterPolicies(policies, func(p Policy) bool {
			return strings.EqualFold(p.Type, v)
		})
	}
	if v := q.Get("app"); v != "" {
		policies = filterPolicies(policies, func(p Policy) bool {
			return strings.Contains(strings.ToLower(p.AppName), strings.ToLower(v))
		})
	}

	jsonOK(w, map[string]interface{}{
		"count":    len(policies),
		"policies": policies,
	})
}

// GET    /api/v1/policies/{pid}         → get single policy
// POST   /api/v1/policies/{pid}/pause   → pause policy
// POST   /api/v1/policies/{pid}/resume  → resume policy
// POST   /api/v1/policies/{pid}/toggle  → flip current state
func (a *APIServer) handlePolicy(w http.ResponseWriter, r *http.Request) {
	// Parse path: /api/v1/policies/{pid}[/action]
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/policies/")
	parts := strings.SplitN(path, "/", 2)
	pid := parts[0]
	action := ""
	if len(parts) == 2 {
		action = parts[1]
	}

	if pid == "" {
		jsonError(w, http.StatusBadRequest, "missing policy id")
		return
	}

	switch {
	case action == "" && r.Method == http.MethodGet:
		a.getPolicy(w, pid)

	case action == "pause" && r.Method == http.MethodPost:
		a.pausePolicy(w, pid)

	case action == "resume" && r.Method == http.MethodPost:
		a.resumePolicy(w, pid)

	case action == "toggle" && r.Method == http.MethodPost:
		a.togglePolicy(w, pid)

	default:
		jsonError(w, http.StatusNotFound, fmt.Sprintf("unknown route: %s %s", r.Method, r.URL.Path))
	}
}

func (a *APIServer) getPolicy(w http.ResponseWriter, pid string) {
	p, err := a.store.GetPolicy(pid)
	if err != nil {
		jsonError(w, http.StatusNotFound, err.Error())
		return
	}
	jsonOK(w, p)
}

func (a *APIServer) pausePolicy(w http.ResponseWriter, pid string) {
	if err := a.store.PausePolicy(pid); err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	p, _ := a.store.GetPolicy(pid)
	jsonOK(w, map[string]interface{}{
		"ok":      true,
		"message": fmt.Sprintf("policy %s paused", pid),
		"policy":  p,
	})
}

func (a *APIServer) resumePolicy(w http.ResponseWriter, pid string) {
	if err := a.store.ResumePolicy(pid); err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	p, _ := a.store.GetPolicy(pid)
	jsonOK(w, map[string]interface{}{
		"ok":      true,
		"message": fmt.Sprintf("policy %s resumed", pid),
		"policy":  p,
	})
}

func (a *APIServer) togglePolicy(w http.ResponseWriter, pid string) {
	p, err := a.store.GetPolicy(pid)
	if err != nil {
		jsonError(w, http.StatusNotFound, err.Error())
		return
	}
	if p.Paused {
		a.resumePolicy(w, pid)
	} else {
		a.pausePolicy(w, pid)
	}
}

// GET /api/v1/tags → all groups/tags referenced by policies
func (a *APIServer) handleTags(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		jsonError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	tags, err := a.store.ListTags()
	if err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	jsonOK(w, map[string]interface{}{
		"count": len(tags),
		"tags":  tags,
	})
}

// GET /api/v1/health
func (a *APIServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	// Try a quick Redis ping
	_, err := a.store.r.Do("PING")
	if err != nil {
		jsonError(w, http.StatusServiceUnavailable, "redis unavailable: "+err.Error())
		return
	}
	jsonOK(w, map[string]string{"status": "ok"})
}

// ---- Helpers ----

func filterPolicies(ps []Policy, fn func(Policy) bool) []Policy {
	out := make([]Policy, 0, len(ps))
	for _, p := range ps {
		if fn(p) {
			out = append(out, p)
		}
	}
	return out
}

func jsonOK(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(v)
}

func jsonError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"ok":    false,
		"error": msg,
	})
}

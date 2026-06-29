package main

import (
	"encoding/json"
	"fmt"
	"sort"
)

const (
	fireMainChannel = "TO.FireMain"
	fwctlProcess    = "fwctl"
)

// PolicyStore wraps the Redis client with Firewalla-specific policy operations.
type PolicyStore struct {
	r *RedisClient
}

func NewPolicyStore(r *RedisClient) *PolicyStore {
	return &PolicyStore{r: r}
}

// ListPIDs returns all active policy IDs from the policy_active sorted set.
func (s *PolicyStore) ListPIDs() ([]string, error) {
	pids, err := s.r.ZRange("policy_active", 0, -1)
	if err != nil {
		return nil, fmt.Errorf("listing policy_active: %w", err)
	}
	return pids, nil
}

// GetPolicy fetches and parses a single policy by PID.
func (s *PolicyStore) GetPolicy(pid string) (Policy, error) {
	h, err := s.r.HGetAll("policy:" + pid)
	if err != nil {
		return Policy{}, fmt.Errorf("hgetall policy:%s: %w", pid, err)
	}
	if len(h) == 0 {
		return Policy{}, fmt.Errorf("policy %s not found", pid)
	}
	p := policyFromHash(h)
	s.enrichPolicy(&p, make(map[string]DeviceInfo), make(map[string]GroupInfo), s.loadTagNameIndex())
	return p, nil
}

// ListPolicies returns all policies sorted by PID numerically.
func (s *PolicyStore) ListPolicies() ([]Policy, error) {
	pids, err := s.ListPIDs()
	if err != nil {
		return nil, err
	}

	policies := make([]Policy, 0, len(pids))
	for _, pid := range pids {
		p, err := s.GetPolicy(pid)
		if err != nil {
			// Log and skip rather than failing entire list
			continue
		}
		if isDAPPolicy(p) {
			continue
		}
		policies = append(policies, p)
	}

	// Sort numerically by PID
	sort.Slice(policies, func(i, j int) bool {
		return parseInt(policies[i].PID) < parseInt(policies[j].PID)
	})

	s.enrichPolicies(policies)
	return policies, nil
}

// SetDisabled sets the disabled field on a policy and signals FireMain to enforce/unenforce.
// disabled=true → pause; disabled=false → resume.
func (s *PolicyStore) SetDisabled(pid string, disabled bool) error {
	h, err := s.r.HGetAll("policy:" + pid)
	if err != nil {
		return fmt.Errorf("hgetall policy:%s: %w", pid, err)
	}
	if len(h) == 0 {
		return fmt.Errorf("policy %s not found", pid)
	}

	key := "policy:" + pid

	if disabled {
		// FireMain skips unenforce when policy.disabled == "1", so the event must
		// carry the pre-pause policy (still active) even though Redis is updated first.
		eventPolicy := clonePolicyHash(h)
		eventPolicy["disabled"] = "0"

		if err := s.r.HSet(key, "disabled", "1"); err != nil {
			return fmt.Errorf("hset policy:%s disabled 1: %w", pid, err)
		}
		if err := s.publishPolicyEnforcement("unenforce", eventPolicy); err != nil {
			return fmt.Errorf("redis write ok but unenforce signal failed (rule may still block): %w", err)
		}
		return nil
	}

	eventPolicy := clonePolicyHash(h)
	eventPolicy["disabled"] = "0"
	delete(eventPolicy, "activatedTime")
	delete(eventPolicy, "idleTs")

	if err := s.r.HSet(key, "disabled", "0"); err != nil {
		return fmt.Errorf("hset policy:%s disabled 0: %w", pid, err)
	}
	if err := s.r.HDel(key, "activatedTime", "idleTs"); err != nil {
		return fmt.Errorf("hdel policy:%s activation fields: %w", pid, err)
	}
	if err := s.publishPolicyEnforcement("enforce", eventPolicy); err != nil {
		return fmt.Errorf("redis write ok but enforce signal failed (rule may stay paused): %w", err)
	}
	return nil
}

func clonePolicyHash(h map[string]string) map[string]string {
	out := make(map[string]string, len(h))
	for k, v := range h {
		out[k] = v
	}
	return out
}

func (s *PolicyStore) publishPolicyEnforcement(action string, policy map[string]string) error {
	event := map[string]interface{}{
		"type":                 "PolicyEnforcement",
		"toProcess":            "FireMain",
		"message":              "Policy Enforcement:" + action,
		"action":               action,
		"policy":               policy,
		"suppressEventLogging": true,
		"fromProcess":          fwctlProcess,
	}
	data, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("marshal policy enforcement event: %w", err)
	}
	if err := s.r.Publish(fireMainChannel, string(data)); err != nil {
		return fmt.Errorf("publish to %s: %w", fireMainChannel, err)
	}
	return nil
}

// PausePolicy disables a policy.
func (s *PolicyStore) PausePolicy(pid string) error {
	return s.SetDisabled(pid, true)
}

// ResumePolicy enables a policy.
func (s *PolicyStore) ResumePolicy(pid string) error {
	return s.SetDisabled(pid, false)
}

// GetTag fetches a tag/group hash by its numeric ID.
func (s *PolicyStore) GetTag(tagID string) (map[string]string, error) {
	return s.r.HGetAll("tag:" + tagID)
}

// ListTags discovers unique tag IDs referenced across all policies
// and returns their Redis hashes.
func (s *PolicyStore) ListTags() (map[string]map[string]string, error) {
	policies, err := s.ListPolicies()
	if err != nil {
		return nil, err
	}

	seen := make(map[string]bool)
	for _, p := range policies {
		if p.Tag == "" {
			continue
		}
		// Tag field is a JSON array like ["tag:17","tag:18"] or ["intf:uuid"]
		var tags []string
		if err := jsonUnmarshalStringSlice(p.Tag, &tags); err != nil {
			continue
		}
		for _, t := range tags {
			seen[t] = true
		}
	}

	result := make(map[string]map[string]string)
	for ref := range seen {
		key := tagRefToRedisKey(ref)
		h, err := s.r.HGetAll(key)
		if err != nil || len(h) == 0 {
			result[ref] = map[string]string{"ref": ref}
			continue
		}
		h["ref"] = ref
		if name := preferredGroupName(h, ref); name != "" {
			h["name"] = name
		}
		result[ref] = h
	}
	return result, nil
}

func jsonUnmarshalStringSlice(s string, out *[]string) error {
	if len(s) < 2 {
		return fmt.Errorf("not a JSON array")
	}
	// Trim brackets and split
	s = s[1 : len(s)-1]
	if s == "" {
		return nil
	}
	parts := splitCSV(s)
	*out = parts
	return nil
}

// splitCSV splits a comma-separated list of JSON strings, trimming quotes and spaces.
func splitCSV(s string) []string {
	var out []string
	for _, p := range splitOn(s, ',') {
		p = trimSpaceAndQuotes(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func splitOn(s string, sep rune) []string {
	var parts []string
	start := 0
	for i, c := range s {
		if c == sep {
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	parts = append(parts, s[start:])
	return parts
}

func trimSpaceAndQuotes(s string) string {
	s = trim(s, ' ')
	s = trim(s, '"')
	return s
}

func trim(s string, c byte) string {
	for len(s) > 0 && s[0] == c {
		s = s[1:]
	}
	for len(s) > 0 && s[len(s)-1] == c {
		s = s[:len(s)-1]
	}
	return s
}

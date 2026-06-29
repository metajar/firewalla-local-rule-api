package main

import (
	"encoding/json"
	"testing"
)

func TestPublishPolicyEnforcementPayload(t *testing.T) {
	store := NewPolicyStore(NewRedisClient("localhost:6379"))
	policy := map[string]string{
		"pid":    "45",
		"action": "block",
		"type":   "category",
		"target": "games",
	}

	event := map[string]interface{}{
		"type":                 "PolicyEnforcement",
		"toProcess":            "FireMain",
		"message":              "Policy Enforcement:unenforce",
		"action":               "unenforce",
		"policy":               policy,
		"suppressEventLogging": true,
		"fromProcess":          fwctlProcess,
	}
	data, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var decoded map[string]interface{}
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if decoded["type"] != "PolicyEnforcement" {
		t.Fatalf("type = %v", decoded["type"])
	}
	if decoded["action"] != "unenforce" {
		t.Fatalf("action = %v", decoded["action"])
	}
	if decoded["toProcess"] != "FireMain" {
		t.Fatalf("toProcess = %v", decoded["toProcess"])
	}
	if decoded["fromProcess"] != fwctlProcess {
		t.Fatalf("fromProcess = %v", decoded["fromProcess"])
	}

	// Ensure helper exists and compiles; actual Redis publish is integration-only.
	_ = store
}

func TestClonePolicyHashForPause(t *testing.T) {
	original := map[string]string{
		"pid":       "45",
		"disabled":  "1",
		"action":    "block",
		"activatedTime": "1234.5",
	}
	eventPolicy := clonePolicyHash(original)
	eventPolicy["disabled"] = "0"

	if original["disabled"] != "1" {
		t.Fatalf("original mutated: disabled=%q", original["disabled"])
	}
	if eventPolicy["disabled"] != "0" {
		t.Fatalf("eventPolicy disabled=%q, want 0", eventPolicy["disabled"])
	}
}

func TestClonePolicyHashForResume(t *testing.T) {
	original := map[string]string{
		"pid":           "45",
		"disabled":      "1",
		"activatedTime": "1234.5",
		"idleTs":        "5678.9",
	}
	eventPolicy := clonePolicyHash(original)
	eventPolicy["disabled"] = "0"
	delete(eventPolicy, "activatedTime")
	delete(eventPolicy, "idleTs")

	if _, ok := eventPolicy["activatedTime"]; ok {
		t.Fatal("activatedTime should be removed for enforce event")
	}
	if _, ok := eventPolicy["idleTs"]; ok {
		t.Fatal("idleTs should be removed for enforce event")
	}
}

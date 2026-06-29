package main

import "testing"

func TestTagRefToRedisKey(t *testing.T) {
	tests := map[string]string{
		"tag:17":                                      "tag:uid:17",
		"tag:18":                                      "tag:uid:18",
		"intf:c1eb6eae-7658-4dc8-bdd4-f565a688f119": "network:uuid:c1eb6eae-7658-4dc8-bdd4-f565a688f119",
		"deviceTag:3":                                 "deviceTag:uid:3",
		"userTag:5":                                   "userTag:uid:5",
	}
	for ref, want := range tests {
		if got := tagRefToRedisKey(ref); got != want {
			t.Errorf("tagRefToRedisKey(%q) = %q, want %q", ref, got, want)
		}
	}
}

func TestPreferredGroupName(t *testing.T) {
	if got := preferredGroupName(map[string]string{"name": "Teens"}, "tag:18"); got != "Teens" {
		t.Fatalf("group name = %q, want Teens", got)
	}
	if got := preferredGroupName(map[string]string{"intf": "br1"}, "intf:abc"); got != "br1" {
		t.Fatalf("intf name = %q, want br1", got)
	}
	if got := preferredGroupName(map[string]string{"name": "5CBA33D9-D2C4-48F4-A59E-2B761CA4A4A9"}, "tag:20"); got != "" {
		t.Fatalf("UUID name should be ignored, got %q", got)
	}
}

func TestLooksLikeUUID(t *testing.T) {
	if !looksLikeUUID("5CBA33D9-D2C4-48F4-A59E-2B761CA4A4A9") {
		t.Fatal("expected UUID match")
	}
	if looksLikeUUID("Teens") {
		t.Fatal("Teens is not a UUID")
	}
	if looksLikeUUID("20") {
		t.Fatal("20 is not a UUID")
	}
}

func TestHumanNameFromTagHash(t *testing.T) {
	h := map[string]string{
		"name": "5CBA33D9-D2C4-48F4-A59E-2B761CA4A4A9",
		"label": "Kids Room",
	}
	if got := humanNameFromTagHash(h); got != "Kids Room" {
		t.Fatalf("label fallback = %q, want Kids Room", got)
	}
}

package main

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// Policy mirrors the fields Firewalla stores in policy:<pid> Redis hashes.
type Policy struct {
	PID       string `json:"pid"`
	Action    string `json:"action"`
	Type      string `json:"type"`
	Target    string `json:"target"`
	Direction string `json:"direction"`
	Disabled  bool   `json:"disabled"`
	Paused    bool   `json:"paused"` // alias for disabled, friendlier name

	// Scope / targeting
	Scope        string       `json:"scope,omitempty"`         // JSON array of MACs
	ScopeDevices []DeviceInfo `json:"scope_devices,omitempty"` // resolved device names
	Tag          string       `json:"tag,omitempty"`           // JSON array of tag/intf refs
	TagGroups    []GroupInfo  `json:"tag_groups,omitempty"`    // resolved group names
	AppName string `json:"app_name,omitempty"`
	AppUID  string `json:"app_uid,omitempty"`
	Purpose string `json:"purpose,omitempty"`

	// Metadata
	Timestamp         float64 `json:"timestamp,omitempty"`
	ActivatedTime     float64 `json:"activated_time,omitempty"`
	LastActivatedTime float64 `json:"last_activated_time,omitempty"`
	UpdatedTime       float64 `json:"updated_time,omitempty"`
	HitCount          int64   `json:"hit_count,omitempty"`
	LastHitTs         float64 `json:"last_hit_ts,omitempty"`

	// QoS extras
	QDisc            string `json:"qdisc,omitempty"`
	TrafficDirection string `json:"traffic_direction,omitempty"`
	Priority         string `json:"priority,omitempty"`
	RateLimit        string `json:"rate_limit,omitempty"`

	// DNS extras
	Resolver string `json:"resolver,omitempty"`

	// Raw fields not mapped above
	Raw map[string]string `json:"raw,omitempty"`

	// Computed human-friendly summary
	Summary string `json:"summary"`
}

// policyFromHash converts a Redis HGETALL map into a Policy struct.
func policyFromHash(h map[string]string) Policy {
	p := Policy{
		PID:       h["pid"],
		Action:    h["action"],
		Type:      h["type"],
		Target:    h["target"],
		Direction: h["direction"],
		AppName:   h["app_name"],
		AppUID:    h["app_uid"],
		Purpose:   h["purpose"],
		Scope:     h["scope"],
		Tag:       h["tag"],
		QDisc:     h["qdisc"],
		TrafficDirection: h["trafficDirection"],
		Priority:  h["priority"],
		RateLimit: h["rateLimit"],
		Resolver:  h["resolver"],
	}

	// disabled field: "1" = paused, "0" or absent = active
	if h["disabled"] == "1" {
		p.Disabled = true
		p.Paused = true
	}

	p.Timestamp = parseFloat(h["timestamp"])
	p.ActivatedTime = parseFloat(h["activatedTime"])
	p.LastActivatedTime = parseFloat(h["lastActivatedTime"])
	p.UpdatedTime = parseFloat(h["updatedTime"])
	p.HitCount = parseInt(h["hitCount"])
	p.LastHitTs = parseFloat(h["lastHitTs"])

	// Stash any unmapped fields in Raw for full visibility
	known := map[string]bool{
		"pid": true, "action": true, "type": true, "target": true,
		"direction": true, "disabled": true, "app_name": true, "app_uid": true,
		"purpose": true, "scope": true, "tag": true, "qdisc": true,
		"trafficDirection": true, "priority": true, "rateLimit": true,
		"resolver": true, "timestamp": true, "activatedTime": true,
		"lastActivatedTime": true, "updatedTime": true, "hitCount": true,
		"lastHitTs": true, "lastHitFlow": true, "dnsmasq_only": true,
		"upnp": true, "trust": true, "targetList": true, "useBf": true,
		"seq": true, "aid": true, "reason": true, "alarm_type": true,
		"alarmTimestamp": true, "alarmMessage": true, "if.target": true,
		"if.type": true, "target_name": true, "target_ip": true,
		"matchAppId": true, "category": true, "method": true,
		"autoDeleteWhenExpires": true, "app_uid_name": true,
	}
	raw := make(map[string]string)
	for k, v := range h {
		if !known[k] && v != "" {
			raw[k] = v
		}
	}
	if len(raw) > 0 {
		p.Raw = raw
	}

	p.Summary = summarizePolicy(p)
	return p
}

// isDAPPolicy reports Device Access Portal internal rules (not user-facing).
func isDAPPolicy(p Policy) bool {
	if strings.EqualFold(p.Purpose, "dap") {
		return true
	}
	if strings.HasPrefix(strings.ToLower(p.Target), "dap_") {
		return true
	}
	return false
}

// summarizePolicy builds a one-line human description.
func summarizePolicy(p Policy) string {
	action := p.Action
	if action == "" {
		action = "?"
	}

	target := p.Target
	if p.AppName != "" {
		target = p.AppName
	}
	if target == "" {
		target = p.Type
	}

	scope := "all devices"
	if len(p.ScopeDevices) > 0 {
		scope = formatScopeDevices(p.ScopeDevices)
	} else if p.Scope != "" {
		var macs []string
		if err := json.Unmarshal([]byte(p.Scope), &macs); err == nil && len(macs) > 0 {
			scope = "device " + macs[0]
			if len(macs) > 1 {
				scope += " +" + strconv.Itoa(len(macs)-1)
			}
		}
	} else if len(p.TagGroups) > 0 {
		scope = formatTagGroups(p.TagGroups)
	} else if p.Tag != "" {
		scope = "group " + p.Tag
	}

	status := "active"
	if p.Paused {
		status = "PAUSED"
	}

	lastHit := ""
	if p.LastHitTs > 0 {
		t := time.Unix(int64(p.LastHitTs), 0)
		lastHit = " | last hit " + t.Format("Jan 2 15:04")
	}

	hits := ""
	if p.HitCount > 0 {
		hits = " | hits " + strconv.FormatInt(p.HitCount, 10)
	}

	return action + " " + target + " [" + p.Type + "] → " + scope + " [" + status + "]" + hits + lastHit
}

func parseFloat(s string) float64 {
	if s == "" {
		return 0
	}
	f, _ := strconv.ParseFloat(s, 64)
	return f
}

func parseInt(s string) int64 {
	if s == "" {
		return 0
	}
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

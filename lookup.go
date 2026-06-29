package main

import (
	"encoding/json"
	"regexp"
	"strings"
)

// DeviceInfo is a resolved device from a scope MAC address.
type DeviceInfo struct {
	MAC  string `json:"mac"`
	Name string `json:"name,omitempty"`
	IP   string `json:"ip,omitempty"`
}

// GroupInfo is a resolved tag or interface group reference.
type GroupInfo struct {
	Ref  string `json:"ref"`
	Name string `json:"name,omitempty"`
}

var uuidPattern = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func looksLikeUUID(s string) bool {
	return uuidPattern.MatchString(strings.TrimSpace(s))
}

func (s *PolicyStore) GetDevice(mac string) DeviceInfo {
	info := DeviceInfo{MAC: mac}
	h, err := s.r.HGetAll("host:mac:" + mac)
	if err != nil || len(h) == 0 {
		return info
	}
	info.Name = preferredDeviceName(h)
	info.IP = deviceIP(h)
	return info
}

func (s *PolicyStore) GetGroup(ref string) GroupInfo {
	return s.getGroup(ref, nil)
}

func (s *PolicyStore) getGroup(ref string, idx map[string]string) GroupInfo {
	info := GroupInfo{Ref: ref}
	if idx != nil {
		if name, ok := idx[ref]; ok && name != "" {
			info.Name = name
			return info
		}
	}

	key := tagRefToRedisKey(ref)
	if strings.HasPrefix(ref, "intf:") {
		h, err := s.r.HGetAll(key)
		if err == nil && len(h) > 0 {
			info.Name = preferredGroupName(h, ref)
		}
		return info
	}

	if name := s.resolveTagDisplayName(key, make(map[string]bool)); name != "" {
		info.Name = name
		return info
	}

	if uid := tagUIDFromRef(ref); uid != "" && !looksLikeUUID(uid) {
		info.Name = "Group " + uid
	}
	return info
}

func (s *PolicyStore) loadTagNameIndex() map[string]string {
	idx := make(map[string]string)
	sets := []struct {
		activeKey string
		refPrefix string
		uidPrefix string
	}{
		{"tag:group:active", "tag:", "tag:uid:"},
		{"tag:user:active", "userTag:", "userTag:uid:"},
		{"tag:device:active", "deviceTag:", "deviceTag:uid:"},
		{"tag:ssid:active", "ssidTag:", "ssidTag:uid:"},
	}
	for _, set := range sets {
		uids, err := s.r.SMembers(set.activeKey)
		if err != nil {
			continue
		}
		for _, uid := range uids {
			name := s.resolveTagDisplayName(set.uidPrefix+uid, make(map[string]bool))
			if name == "" {
				continue
			}
			idx[set.refPrefix+uid] = name
			idx[uid] = name
		}
	}
	return idx
}

func (s *PolicyStore) resolveTagDisplayName(redisKey string, visited map[string]bool) string {
	if visited[redisKey] {
		return ""
	}
	visited[redisKey] = true

	h, err := s.r.HGetAll(redisKey)
	if err != nil || len(h) == 0 {
		return ""
	}

	if name := humanNameFromTagHash(h); name != "" {
		return name
	}

	if aff := h["affiliatedTag"]; aff != "" {
		affKey := tagUIDToRedisKey(h["type"], aff)
		if name := s.resolveTagDisplayName(affKey, visited); name != "" {
			return name
		}
	}

	return ""
}

func tagUIDFromRef(ref string) string {
	if i := strings.LastIndex(ref, ":"); i >= 0 {
		return ref[i+1:]
	}
	return ref
}

func tagUIDToRedisKey(tagType, uid string) string {
	switch tagType {
	case "user":
		return "userTag:uid:" + uid
	case "device":
		return "deviceTag:uid:" + uid
	case "ssid":
		return "ssidTag:uid:" + uid
	default:
		return "tag:uid:" + uid
	}
}

// tagRefToRedisKey maps policy tag references to Firewalla Redis hash keys.
// Policies store refs like "tag:17" but group data lives at "tag:uid:17".
func tagRefToRedisKey(ref string) string {
	switch {
	case strings.HasPrefix(ref, "tag:"):
		return "tag:uid:" + strings.TrimPrefix(ref, "tag:")
	case strings.HasPrefix(ref, "deviceTag:"):
		return "deviceTag:uid:" + strings.TrimPrefix(ref, "deviceTag:")
	case strings.HasPrefix(ref, "userTag:"):
		return "userTag:uid:" + strings.TrimPrefix(ref, "userTag:")
	case strings.HasPrefix(ref, "ssidTag:"):
		return "ssidTag:uid:" + strings.TrimPrefix(ref, "ssidTag:")
	case strings.HasPrefix(ref, "intf:"):
		return "network:uuid:" + strings.TrimPrefix(ref, "intf:")
	default:
		return ref
	}
}

func preferredGroupName(h map[string]string, ref string) string {
	if name := humanNameFromTagHash(h); name != "" {
		return name
	}
	// Network profiles use the interface name as their display label.
	if strings.HasPrefix(ref, "intf:") {
		if n := h["intf"]; n != "" {
			return n
		}
	}
	return ""
}

func humanNameFromTagHash(h map[string]string) string {
	for _, key := range []string{"name", "cloudName", "label", "displayName", "ssid", "description"} {
		if n := h[key]; n != "" && !looksLikeUUID(n) {
			return n
		}
	}
	return ""
}

func (s *PolicyStore) enrichPolicy(p *Policy, devices map[string]DeviceInfo, groups map[string]GroupInfo, tagIndex map[string]string) {
	if p.Scope != "" {
		var macs []string
		if err := jsonUnmarshalStringSlice(p.Scope, &macs); err == nil {
			for _, mac := range macs {
				if d, ok := devices[mac]; ok {
					p.ScopeDevices = append(p.ScopeDevices, d)
					continue
				}
				d := s.GetDevice(mac)
				devices[mac] = d
				p.ScopeDevices = append(p.ScopeDevices, d)
			}
		}
	}

	if p.Tag != "" {
		var refs []string
		if err := jsonUnmarshalStringSlice(p.Tag, &refs); err == nil {
			for _, ref := range refs {
				if g, ok := groups[ref]; ok {
					p.TagGroups = append(p.TagGroups, g)
					continue
				}
				g := s.getGroup(ref, tagIndex)
				groups[ref] = g
				p.TagGroups = append(p.TagGroups, g)
			}
		}
	}

	p.Summary = summarizePolicy(*p)
}

func (s *PolicyStore) enrichPolicies(policies []Policy) {
	devices := make(map[string]DeviceInfo)
	groups := make(map[string]GroupInfo)
	tagIndex := s.loadTagNameIndex()
	for i := range policies {
		s.enrichPolicy(&policies[i], devices, groups, tagIndex)
	}
}

func preferredDeviceName(h map[string]string) string {
	if n := h["name"]; n != "" {
		return n
	}
	if n := h["cloudName"]; n != "" {
		return n
	}
	if detect := h["detect"]; detect != "" {
		var d map[string]interface{}
		if json.Unmarshal([]byte(detect), &d) == nil {
			if n := nestedString(d, "cloud", "name"); n != "" {
				return n
			}
			if n := nestedString(d, "bonjour", "name"); n != "" {
				return n
			}
			if n, ok := d["name"].(string); ok && n != "" {
				return n
			}
			if n, ok := d["model"].(string); ok && n != "" {
				return n
			}
		}
	}
	for _, key := range []string{"dhcpName", "dnsmasq.dhcp.leaseName", "bonjourName", "sambaName", "hostname", "nbtName", "modelName"} {
		if n := h[key]; n != "" {
			return n
		}
	}
	if n := h["macVendor"]; n != "" && !strings.EqualFold(n, "unknown") {
		return n
	}
	return ""
}

func deviceIP(h map[string]string) string {
	if ip := h["ipv4Addr"]; ip != "" {
		return ip
	}
	return h["ipv4"]
}

func nestedString(m map[string]interface{}, keys ...string) string {
	cur := m
	for i, k := range keys {
		v, ok := cur[k]
		if !ok {
			return ""
		}
		if i == len(keys)-1 {
			s, _ := v.(string)
			return s
		}
		cur, ok = v.(map[string]interface{})
		if !ok {
			return ""
		}
	}
	return ""
}

func formatScopeDevices(devices []DeviceInfo) string {
	if len(devices) == 0 {
		return ""
	}
	parts := make([]string, 0, len(devices))
	for _, d := range devices {
		label := d.MAC
		if d.Name != "" {
			label = d.Name
		}
		parts = append(parts, label)
	}
	out := strings.Join(parts, ", ")
	if len(devices) > 1 {
		return "devices " + out
	}
	return "device " + out
}

func formatTagGroups(groups []GroupInfo) string {
	if len(groups) == 0 {
		return ""
	}
	parts := make([]string, 0, len(groups))
	for _, g := range groups {
		label := g.Ref
		if g.Name != "" {
			label = g.Name
		}
		parts = append(parts, label)
	}
	return "group " + strings.Join(parts, ", ")
}

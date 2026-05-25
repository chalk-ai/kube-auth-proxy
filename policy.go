package main

import (
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
	"k8s.io/apiserver/pkg/endpoints/request"
)

type Rule struct {
	Verbs        []string `yaml:"verbs,omitempty"`
	Resources    []string `yaml:"resources,omitempty"`
	APIGroups    []string `yaml:"apiGroups,omitempty"`
	Subresources []string `yaml:"subresources,omitempty"`
	Namespaces   []string `yaml:"namespaces,omitempty"`
	Note         string   `yaml:"note,omitempty"`
}

type Config struct {
	Listen string `yaml:"listen"`
	Deny   []Rule `yaml:"deny"`
}

func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config: %w", err)
	}
	var c Config
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8443"
	}
	return &c, nil
}

// Decide returns ("", "") if the request is allowed, or ("DENY", reason) if it should be blocked.
// Non-resource requests (e.g. /healthz, /version, /api, /apis discovery) are always allowed —
// they don't mutate state and kubectl needs them.
func (c *Config) Decide(ri *request.RequestInfo) (decision string, reason string) {
	if !ri.IsResourceRequest {
		return "", ""
	}
	for i := range c.Deny {
		r := &c.Deny[i]
		if r.matches(ri) {
			return "DENY", r.describe(ri)
		}
	}
	return "", ""
}

func (r *Rule) matches(ri *request.RequestInfo) bool {
	if !matchAny(r.Verbs, ri.Verb) {
		return false
	}
	if !matchAny(r.Resources, ri.Resource) {
		return false
	}
	// APIGroups: core group is "".  Match "" explicitly when listed, "*" matches anything.
	if !matchAnyGroup(r.APIGroups, ri.APIGroup) {
		return false
	}
	if len(r.Subresources) > 0 && !matchAny(r.Subresources, ri.Subresource) {
		return false
	}
	if len(r.Namespaces) > 0 && !matchAny(r.Namespaces, ri.Namespace) {
		return false
	}
	return true
}

func matchAny(patterns []string, val string) bool {
	if len(patterns) == 0 {
		return true
	}
	for _, p := range patterns {
		if p == "*" || p == val {
			return true
		}
	}
	return false
}

func matchAnyGroup(patterns []string, val string) bool {
	if len(patterns) == 0 {
		return true
	}
	for _, p := range patterns {
		if p == "*" {
			return true
		}
		if p == val {
			return true
		}
	}
	return false
}

func (r *Rule) describe(ri *request.RequestInfo) string {
	parts := []string{fmt.Sprintf("verb=%s resource=%s", ri.Verb, ri.Resource)}
	if ri.APIGroup != "" {
		parts = append(parts, "group="+ri.APIGroup)
	}
	if ri.Subresource != "" {
		parts = append(parts, "subresource="+ri.Subresource)
	}
	if r.Note != "" {
		parts = append(parts, "note="+r.Note)
	}
	return strings.Join(parts, " ")
}

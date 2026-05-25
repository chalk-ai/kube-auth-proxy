package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apiserver/pkg/endpoints/request"
)

// TestPolicy_DeniesDestructiveVerbs verifies the deny rules block delete/patch/update
// while leaving reads and creates alone.  We build a RequestInfoFactory the same way
// proxy.go does and exercise Decide directly so we don't need a real upstream.
func TestPolicy_DeniesDestructiveVerbs(t *testing.T) {
	cfg := &Config{
		Deny: []Rule{
			{Verbs: []string{"delete", "deletecollection", "patch", "update"}, Resources: []string{"*"}, APIGroups: []string{"*"}},
			{Verbs: []string{"create", "get"}, Resources: []string{"pods"}, APIGroups: []string{""}, Subresources: []string{"exec", "attach", "portforward"}},
		},
	}
	rif := &request.RequestInfoFactory{
		APIPrefixes:          sets.NewString("api", "apis"),
		GrouplessAPIPrefixes: sets.NewString("api"),
	}

	cases := []struct {
		name, method, path string
		wantDeny           bool
	}{
		{"list pods", "GET", "/api/v1/namespaces/default/pods", false},
		{"get pod", "GET", "/api/v1/namespaces/default/pods/foo", false},
		{"create configmap", "POST", "/api/v1/namespaces/default/configmaps", false},
		{"delete pod", "DELETE", "/api/v1/namespaces/default/pods/foo", true},
		{"patch deployment", "PATCH", "/apis/apps/v1/namespaces/default/deployments/foo", true},
		{"put (update) service", "PUT", "/api/v1/namespaces/default/services/foo", true},
		{"deletecollection pods", "DELETE", "/api/v1/namespaces/default/pods", true},
		{"exec into pod", "POST", "/api/v1/namespaces/default/pods/foo/exec", true},
		{"watch pods", "GET", "/api/v1/namespaces/default/pods?watch=true", false},
		{"healthz", "GET", "/healthz", false},
		{"discovery", "GET", "/apis", false},
		{"get pod log", "GET", "/api/v1/namespaces/default/pods/foo/log", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			ri, err := rif.NewRequestInfo(req)
			if err != nil {
				t.Fatalf("RequestInfo: %v", err)
			}
			decision, reason := cfg.Decide(ri)
			gotDeny := decision == "DENY"
			if gotDeny != tc.wantDeny {
				t.Fatalf("decision=%q reason=%q  (verb=%s resource=%s sub=%s grp=%s) want deny=%v",
					decision, reason, ri.Verb, ri.Resource, ri.Subresource, ri.APIGroup, tc.wantDeny)
			}
		})
	}
}

// TestProxy_EndToEnd spins up a stub "upstream" kube server and a proxy in front of it,
// then verifies that allowed requests reach the upstream and denied requests don't.
func TestProxy_EndToEnd(t *testing.T) {
	var upstreamHits int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits++
		_, _ = io.WriteString(w, "upstream-ok:"+r.Method+" "+r.URL.Path)
	}))
	defer upstream.Close()

	// Write a minimal kubeconfig that points at the stub.
	dir := t.TempDir()
	kc := filepath.Join(dir, "kubeconfig")
	kubeconfig := "" +
		"apiVersion: v1\n" +
		"kind: Config\n" +
		"clusters:\n" +
		"- name: stub\n" +
		"  cluster:\n" +
		"    server: " + upstream.URL + "\n" +
		"    insecure-skip-tls-verify: true\n" +
		"contexts:\n" +
		"- name: stub\n" +
		"  context:\n" +
		"    cluster: stub\n" +
		"    user: stub\n" +
		"users:\n" +
		"- name: stub\n" +
		"  user:\n" +
		"    token: fake\n" +
		"current-context: stub\n"
	if err := os.WriteFile(kc, []byte(kubeconfig), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &Config{
		Deny: []Rule{
			{Verbs: []string{"delete", "patch", "update"}, Resources: []string{"*"}, APIGroups: []string{"*"}},
		},
	}
	handler, _, err := NewProxy(kc, cfg)
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	front := httptest.NewServer(handler)
	defer front.Close()

	client := front.Client()

	// allowed: GET pod
	resp, err := client.Get(front.URL + "/api/v1/namespaces/default/pods/foo")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.HasPrefix(string(body), "upstream-ok:GET") {
		t.Fatalf("expected upstream pass-through, got %d %q", resp.StatusCode, body)
	}

	// denied: DELETE pod
	req, _ := http.NewRequest("DELETE", front.URL+"/api/v1/namespaces/default/pods/foo", nil)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "denied by proxy policy") {
		t.Fatalf("expected 403, got %d %q", resp.StatusCode, body)
	}

	// denied: upgrade attempt
	req, _ = http.NewRequest("POST", front.URL+"/api/v1/namespaces/default/pods/foo/exec", nil)
	req.Header.Set("Upgrade", "SPDY/3.1")
	req.Header.Set("Connection", "Upgrade")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected upgrade to be denied with 403, got %d", resp.StatusCode)
	}

	if upstreamHits != 1 {
		t.Fatalf("expected upstream to receive exactly 1 hit (the allowed GET), got %d", upstreamHits)
	}
}

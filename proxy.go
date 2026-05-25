package main

import (
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"

	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

func NewProxy(kubeconfigPath string, cfg *Config) (http.Handler, string, error) {
	restCfg, err := clientcmd.BuildConfigFromFlags("", kubeconfigPath)
	if err != nil {
		return nil, "", fmt.Errorf("loading kubeconfig: %w", err)
	}

	upstream, err := url.Parse(restCfg.Host)
	if err != nil {
		return nil, "", fmt.Errorf("parsing upstream host %q: %w", restCfg.Host, err)
	}

	transport, err := rest.TransportFor(restCfg)
	if err != nil {
		return nil, "", fmt.Errorf("building upstream transport: %w", err)
	}

	rp := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			req.URL.Scheme = upstream.Scheme
			req.URL.Host = upstream.Host
			req.Host = upstream.Host
			// Strip client-supplied auth; the upstream transport injects the real credential.
			req.Header.Del("Authorization")
		},
		Transport: transport,
		// -1 means flush on every write — needed for watch/log streaming when the
		// auto-detection (Content-Length: -1, text/event-stream) doesn't fire.
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Printf("upstream error: %v", err)
			http.Error(w, "upstream error: "+err.Error(), http.StatusBadGateway)
		},
	}

	rif := &request.RequestInfoFactory{
		APIPrefixes:          sets.NewString("api", "apis"),
		GrouplessAPIPrefixes: sets.NewString("api"),
	}

	handler := policyMiddleware(rp, rif, cfg)
	return handler, upstream.String(), nil
}

func policyMiddleware(next http.Handler, rif *request.RequestInfoFactory, cfg *Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ri, err := rif.NewRequestInfo(r)
		if err != nil {
			http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
			return
		}

		// Block HTTP upgrade attempts (covers SPDY exec/attach/portforward and websockets).
		if isUpgrade(r) {
			log.Printf("DENY  upgrade  %s %s", r.Method, r.URL.Path)
			http.Error(w, "protocol upgrades are not permitted by this proxy", http.StatusForbidden)
			return
		}

		if decision, reason := cfg.Decide(ri); decision == "DENY" {
			logReq("DENY ", r, ri)
			log.Printf("       reason: %s", reason)
			http.Error(w, "denied by proxy policy: "+reason, http.StatusForbidden)
			return
		}

		logReq("allow", r, ri)
		next.ServeHTTP(w, r)
	})
}

func logReq(decision string, r *http.Request, ri *request.RequestInfo) {
	if !ri.IsResourceRequest {
		log.Printf("%s  %-6s %s  (non-resource)", decision, r.Method, r.URL.Path)
		return
	}
	tgt := ri.Resource
	if ri.Subresource != "" {
		tgt += "/" + ri.Subresource
	}
	if ri.APIGroup != "" {
		tgt = ri.APIGroup + "." + tgt
	}
	loc := ""
	if ri.Namespace != "" {
		loc = " ns=" + ri.Namespace
	}
	if ri.Name != "" {
		loc += " name=" + ri.Name
	}
	log.Printf("%s  %-6s %s %s%s", decision, r.Method, ri.Verb, tgt, loc)
}

func isUpgrade(r *http.Request) bool {
	if r.Header.Get("Upgrade") != "" {
		return true
	}
	for _, c := range r.Header.Values("Connection") {
		for _, tok := range strings.Split(c, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
				return true
			}
		}
	}
	return false
}

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// openAPIMethods are the operation keys a path item may use. Other keys
// (parameters, summary) are not operations.
var openAPIMethods = map[string]bool{
	"get": true, "post": true, "put": true, "patch": true,
	"delete": true, "head": true, "options": true, "trace": true,
}

func openAPIDoc(t *testing.T) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(openAPIDocument, &doc); err != nil {
		t.Fatalf("openapi.json: %v", err)
	}
	return doc
}

func openAPIPaths(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()
	paths, ok := doc["paths"].(map[string]any)
	if !ok {
		t.Fatal("paths is not an object")
	}
	return paths
}

// TestOpenAPIMatchesRoutes fails when a registered route has no spec entry,
// or a spec entry has no route. The /api/ catch-all is not part of the document.
func TestOpenAPIMatchesRoutes(t *testing.T) {
	doc := openAPIDoc(t)
	paths := openAPIPaths(t, doc)

	a := New(Config{SetupCode: "setup-code-123456", InsecureCookies: true})
	a.Handler()

	routes := map[string]bool{}
	for _, pattern := range a.Routes() {
		if pattern == "/api/" {
			continue
		}
		method, path, hasMethod := strings.Cut(pattern, " ")
		if !hasMethod {
			t.Errorf("route %q has no method and is not the 404 catch-all", pattern)
			continue
		}
		routes[pattern] = true
		item, ok := paths[path].(map[string]any)
		if !ok {
			t.Errorf("openapi.json has no path %s", path)
			continue
		}
		if _, ok := item[strings.ToLower(method)]; !ok {
			t.Errorf("openapi.json path %s has no %s", path, strings.ToLower(method))
		}
	}

	for path, raw := range paths {
		item, ok := raw.(map[string]any)
		if !ok {
			t.Errorf("paths[%s] is not an object", path)
			continue
		}
		for method := range item {
			if !openAPIMethods[method] {
				continue
			}
			pattern := strings.ToUpper(method) + " " + path
			if !routes[pattern] {
				t.Errorf("openapi.json has %s with no route", pattern)
			}
		}
	}
}

// TestOpenAPIServed checks that the document is public JSON.
func TestOpenAPIServed(t *testing.T) {
	a := New(Config{SetupCode: "setup-code-123456", InsecureCookies: true})
	req := httptest.NewRequest(http.MethodGet, "/api/openapi.json", nil)
	rec := httptest.NewRecorder()
	a.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("content type %q, want application/json", ct)
	}
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("body: %v", err)
	}
	if doc["openapi"] != "3.1.0" {
		t.Fatalf("openapi %v, want 3.1.0", doc["openapi"])
	}
}

// TestOpenAPIRequiredSchemas checks the nine operations whose response
// schemas are required.
func TestOpenAPIRequiredSchemas(t *testing.T) {
	paths := openAPIPaths(t, openAPIDoc(t))
	required := []struct{ method, path string }{
		{"get", "/api/hosts"},
		{"get", "/api/hosts/{id}"},
		{"get", "/api/hosts/{id}/containers"},
		{"get", "/api/incidents"},
		{"get", "/api/alerts"},
		{"get", "/api/hosts/{id}/image-updates"},
		{"get", "/api/hosts/{id}/changes"},
		{"post", "/api/tokens"},
		{"get", "/api/tokens"},
	}
	for _, op := range required {
		pathItem, _ := paths[op.path].(map[string]any)
		operation, _ := pathItem[op.method].(map[string]any)
		responses, _ := operation["responses"].(map[string]any)
		var body map[string]any
		for _, code := range []string{"200", "201"} {
			if resp, ok := responses[code].(map[string]any); ok {
				body = resp
				break
			}
		}
		if body == nil {
			t.Errorf("%s %s: no 200 or 201 response", strings.ToUpper(op.method), op.path)
			continue
		}
		content, _ := body["content"].(map[string]any)
		media, _ := content["application/json"].(map[string]any)
		if _, ok := media["schema"]; !ok {
			t.Errorf("%s %s: 200/201 has no application/json schema", strings.ToUpper(op.method), op.path)
		}
	}
}

package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

func TestPublishBarbicanBundle(t *testing.T) {
	for _, auth := range []string{"applicationCredential", "password"} {
		payload, _, _ := testPayload(t)
		var created int
		var deleted []string
		var server *httptest.Server
		server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/identity/v3/auth/tokens" && r.Method == http.MethodPost {
				var envelope struct {
					Auth struct {
						Identity struct {
							Methods               []string
							ApplicationCredential map[string]string `json:"application_credential"`
							Password              struct{ User map[string]any }
						}
						Scope struct{ Project map[string]any }
					}
				}
				if err := json.NewDecoder(r.Body).Decode(&envelope); err != nil {
					t.Error(err)
				}
				if auth == "applicationCredential" {
					if !reflect.DeepEqual(envelope.Auth.Identity.Methods, []string{"application_credential"}) || envelope.Auth.Identity.ApplicationCredential["id"] != "app" ||
						envelope.Auth.Identity.ApplicationCredential["secret"] != "credential" {
						t.Error("wrong application credential")
					}
				} else if !reflect.DeepEqual(envelope.Auth.Identity.Methods, []string{"password"}) || envelope.Auth.Identity.Password.User["name"] != "alice" ||
					envelope.Auth.Identity.Password.User["password"] != "credential" || envelope.Auth.Scope.Project["id"] != "project" {
					t.Error("wrong password scope")
				}
				w.Header().Set("X-Subject-Token", "test-keystone-token")
				w.WriteHeader(http.StatusCreated)
				json.NewEncoder(w).Encode(map[string]any{"token": map[string]any{"expires_at": "2030-12-08T18:00:00Z", "catalog": []any{
					map[string]any{"id": "service", "name": "barbican", "type": "key-manager", "endpoints": []any{
						map[string]any{"interface": "public", "region": "RegionOne", "region_id": "RegionOne", "url": server.URL + "/barbican"},
					}},
				}}})
				return
			}
			if r.Header.Get("X-Auth-Token") != "test-keystone-token" {
				t.Error("missing Keystone token")
			}
			switch r.Method + " " + r.URL.Path {
			case "GET /barbican/":
				w.Write([]byte(`{"versions":[{"id":"v1","status":"CURRENT"}]}`))
			case "GET /barbican/v1/secrets":
				if r.URL.Query().Get("name") != "example.com." {
					t.Error("wrong secret name filter")
				}
				json.NewEncoder(w).Encode(map[string]any{"total": 4, "secrets": []any{
					map[string]any{"name": "example.com.", "secret_ref": server.URL + "/barbican/v1/secrets/11111111-1111-1111-1111-111111111111", "secret_type": "opaque"},
					map[string]any{"name": "example.com.", "secret_ref": server.URL + "/barbican/v1/secrets/22222222-2222-2222-2222-222222222222", "secret_type": "opaque"},
					map[string]any{"name": "related.example.com.", "secret_ref": server.URL + "/barbican/v1/secrets/33333333-3333-3333-3333-333333333333", "secret_type": "opaque"},
					map[string]any{"name": "example.com.", "secret_ref": server.URL + "/barbican/v1/secrets/55555555-5555-5555-5555-555555555555", "secret_type": "opaque"},
				}})
			case "GET /barbican/v1/containers":
				json.NewEncoder(w).Encode(map[string]any{"total": 1, "containers": []any{
					map[string]any{"secret_refs": []any{map[string]any{"secret_ref": server.URL + "/barbican/v1/secrets/55555555-5555-5555-5555-555555555555"}}},
				}})
			case "GET /barbican/v1/secrets/11111111-1111-1111-1111-111111111111/consumers":
				w.Write([]byte("{\"total\":0,\"consumers\":[]}"))
			case "GET /barbican/v1/secrets/22222222-2222-2222-2222-222222222222/consumers":
				w.Write([]byte("{\"total\":1,\"consumers\":[{}]}"))
			case "POST /barbican/v1/secrets":
				created++
				var body map[string]string
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				if body["name"] != "example.com." || body["payload_content_type"] != "application/octet-stream" || body["payload_content_encoding"] != "base64" {
					t.Error("wrong PKCS#12 secret metadata")
				}
				data, err := base64.StdEncoding.DecodeString(body["payload"])
				if err != nil {
					t.Error(err)
				}
				key, cert, cas, err := pkcs12.DecodeChain(data, "")
				if err != nil || key == nil || cert == nil || cert.Subject.CommonName != "example.com" || len(cas) != 1 {
					t.Error("expected PKCS#12 to contain leaf, CA, and private key")
				}
				if created == 1 {
					w.WriteHeader(http.StatusBadGateway)
					w.Write([]byte("test-keystone-token"))
					return
				}
				w.WriteHeader(http.StatusCreated)
				json.NewEncoder(w).Encode(map[string]string{"secret_ref": server.URL + "/barbican/v1/secrets/44444444-4444-4444-4444-444444444444"})
			case "DELETE /barbican/v1/secrets/11111111-1111-1111-1111-111111111111":
				if created != 2 {
					t.Error("deletion attempted before successful creation")
				}
				deleted = append(deleted, r.URL.Path)
				w.WriteHeader(http.StatusNoContent)
			default:
				t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		access := map[string]any{"authUrl": server.URL + "/identity/v3", "authentication": auth, "applicationCredentialId": "app",
			"applicationCredentialSecret": "credential", "username": "alice", "password": "credential", "projectId": "project",
			"region": "RegionOne", "allowInsecureConnections": true}
		config := map[string]any{"deleteOldSecrets": true}
		if _, err := process(t, access, config, &payload); err == nil || strings.Contains(err.Error(), "test-keystone-token") {
			t.Fatal("expected sanitized upload error")
		}
		if len(deleted) != 0 {
			t.Fatal("failed upload deleted a secret")
		}
		result, err := process(t, access, config, &payload)
		if err != nil || result == nil || result.Deploy == nil || !strings.Contains(result.Deploy.ExtendedDataJSON, "44444444") {
			t.Fatalf("retry: %v", err)
		}
		server.Close()
		if len(deleted) != 1 {
			t.Fatalf("expected only one unreferenced exact-name secret removed, got %d", len(deleted))
		}
	}
}

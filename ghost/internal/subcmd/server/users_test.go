package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/hquip/agent_ai/pkg/config"
	"github.com/hquip/agent_ai/pkg/core"
)

func TestAdminUserEndpointsCRUDAndAuth(t *testing.T) {
	dir := t.TempDir()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	if err := core.InitDB(); err != nil {
		t.Fatal(err)
	}

	srv := &server{dbReady: true, cfg: &config.Config{}, store: newRunStore(5), authToken: "admin-token"}
	mux := http.NewServeMux()
	srv.registerProjectRoutes(mux)
	secured := srv.withAuth(mux)
	unauthorized := projectAPIRequest(t, secured, http.MethodGet, "/api/admin/users", nil)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("missing auth status=%d body=%s", unauthorized.Code, unauthorized.Body.String())
	}

	request := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatal(err)
			}
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Authorization", "Bearer admin-token")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp := httptest.NewRecorder()
		secured.ServeHTTP(resp, req)
		return resp
	}

	created := request(http.MethodPost, "/api/admin/users", map[string]any{
		"username": "admin", "display_name": "Platform Admin", "email": "admin@example.test",
		"role": "admin", "password": "correct-horse-1",
	})
	if created.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", created.Code, created.Body.String())
	}
	var user core.User
	if err := json.Unmarshal(created.Body.Bytes(), &user); err != nil {
		t.Fatal(err)
	}
	if user.ID < 1 || user.Role != "admin" || user.Username != "admin" {
		t.Fatalf("unexpected created user: %+v", user)
	}
	if bytes.Contains(created.Body.Bytes(), []byte("correct-horse-1")) || bytes.Contains(created.Body.Bytes(), []byte("password_hash")) {
		t.Fatal("password material leaked in user response")
	}

	analyst := request(http.MethodPost, "/api/users", map[string]any{
		"username": "analyst", "role": "analyst", "password": "analyst-pass-1",
	})
	if analyst.Code != http.StatusCreated {
		t.Fatalf("alias create status=%d body=%s", analyst.Code, analyst.Body.String())
	}
	list := request(http.MethodGet, "/api/admin/users?page=1&page_size=1", nil)
	var page core.UserPage
	if err := json.Unmarshal(list.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if list.Code != http.StatusOK || page.Total != 2 || page.TotalPages != 2 || len(page.Items) != 1 {
		t.Fatalf("unexpected user page: status=%d page=%+v", list.Code, page)
	}

	patch := request(http.MethodPatch, "/api/admin/users/"+strconv.Itoa(user.ID), map[string]any{
		"display_name": "Root Admin", "password": "new-admin-pass-1",
	})
	if patch.Code != http.StatusOK {
		t.Fatalf("patch status=%d body=%s", patch.Code, patch.Body.String())
	}
	get := request(http.MethodGet, "/api/admin/users/"+strconv.Itoa(user.ID), nil)
	if get.Code != http.StatusOK || !bytes.Contains(get.Body.Bytes(), []byte("Root Admin")) {
		t.Fatalf("get after patch status=%d body=%s", get.Code, get.Body.String())
	}
	reset := request(http.MethodPost, "/api/admin/users/"+strconv.Itoa(user.ID)+"/reset-password", map[string]any{"new_password": "reset-admin-pass-1"})
	if reset.Code != http.StatusOK {
		t.Fatalf("reset password status=%d body=%s", reset.Code, reset.Body.String())
	}
	if _, err := core.AuthenticateUser("admin", "reset-admin-pass-1"); err != nil {
		t.Fatalf("reset password did not take effect: %v", err)
	}

	// The only active admin cannot be demoted or disabled until a backup admin
	// exists; this is enforced in the storage layer and surfaced as 409.
	demote := request(http.MethodPatch, "/api/admin/users/"+strconv.Itoa(user.ID), map[string]any{"role": "viewer"})
	if demote.Code != http.StatusConflict {
		t.Fatalf("last admin demote status=%d body=%s", demote.Code, demote.Body.String())
	}
	missing := request(http.MethodGet, "/api/admin/users/9999", nil)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("missing user status=%d body=%s", missing.Code, missing.Body.String())
	}

	// Keep the test database path explicit so this test also verifies InitDB's
	// user table is created in a fresh working directory.
	if _, err := os.Stat(filepath.Join(dir, "data", "sessions.db")); err != nil {
		t.Fatalf("database was not created: %v", err)
	}
}

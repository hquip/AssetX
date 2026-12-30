package server

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/hquip/agent_ai/pkg/core"
)

type adminUserWriteRequest struct {
	Username    *string `json:"username"`
	DisplayName *string `json:"display_name"`
	Email       *string `json:"email"`
	Role        *string `json:"role"`
	Status      *string `json:"status"`
	Password    *string `json:"password"`
	NewPassword *string `json:"new_password"`
}

func (s *server) registerUserRoutes(mux *http.ServeMux) {
	// /api/admin/users is the canonical administrator endpoint. The shorter
	// alias is retained for API clients that used the earlier prototype.
	mux.HandleFunc("/api/admin/users", s.handleAdminUsers)
	mux.HandleFunc("/api/admin/users/", s.handleAdminUserResource)
	mux.HandleFunc("/api/users", s.handleAdminUsers)
	mux.HandleFunc("/api/users/", s.handleAdminUserResource)
}

func (s *server) adminUsersDBAvailable(w http.ResponseWriter) bool {
	if s.dbReady {
		return true
	}
	writeError(w, http.StatusServiceUnavailable, "user database not initialized")
	return false
}

func (s *server) handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	if !s.adminUsersDBAvailable(w) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		page, pageSize, err := parseProjectPage(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		users, err := core.ListUsersPage(page, pageSize)
		if err != nil {
			writeUserStorageError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, users)
	case http.MethodPost:
		var body adminUserWriteRequest
		if err := decodeProjectJSON(w, r, &body); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		user, err := createAdminUser(body)
		if err != nil {
			writeUserStorageError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, user)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func adminUserPathID(path, prefix string) (int, string, error) {
	rest := strings.TrimPrefix(path, prefix)
	rest = strings.Trim(rest, "/")
	if rest == "" {
		return 0, "", fmt.Errorf("user id required")
	}
	parts := strings.Split(rest, "/")
	id, err := strconv.Atoi(parts[0])
	if err != nil || id < 1 {
		return 0, "", fmt.Errorf("invalid user id")
	}
	operation := ""
	if len(parts) > 1 {
		if len(parts) != 2 {
			return 0, "", fmt.Errorf("not found")
		}
		operation = parts[1]
	}
	return id, operation, nil
}

func (s *server) handleAdminUserResource(w http.ResponseWriter, r *http.Request) {
	if !s.adminUsersDBAvailable(w) {
		return
	}
	prefix := "/api/admin/users/"
	if strings.HasPrefix(r.URL.Path, "/api/users/") {
		prefix = "/api/users/"
	}
	id, operation, err := adminUserPathID(r.URL.Path, prefix)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if operation != "" {
		if operation != "disable" && operation != "reset-password" {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		if operation == "disable" {
			if r.Method != http.MethodPost {
				writeError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			if err := disableAdminUser(id); err != nil {
				writeUserStorageError(w, err)
				return
			}
		} else {
			if r.Method != http.MethodPost {
				writeError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			var body struct {
				Password    string `json:"password"`
				NewPassword string `json:"new_password"`
			}
			if err := decodeProjectJSON(w, r, &body); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			password := body.Password
			if body.NewPassword != "" {
				if password != "" && password != body.NewPassword {
					writeError(w, http.StatusBadRequest, "password and new_password conflict")
					return
				}
				password = body.NewPassword
			}
			if password == "" {
				writeError(w, http.StatusBadRequest, "password is required")
				return
			}
			current, getErr := core.GetUser(id)
			if getErr != nil {
				writeUserStorageError(w, getErr)
				return
			}
			if _, updateErr := core.UpdateUser(id, current.Username, current.DisplayName, current.Email, current.Role, current.Status, password); updateErr != nil {
				writeUserStorageError(w, updateErr)
				return
			}
		}
		user, getErr := core.GetUser(id)
		if getErr != nil {
			writeUserStorageError(w, getErr)
			return
		}
		writeJSON(w, http.StatusOK, user)
		return
	}
	switch r.Method {
	case http.MethodGet:
		user, err := core.GetUser(id)
		if err != nil {
			writeUserStorageError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, user)
	case http.MethodPatch:
		var body adminUserWriteRequest
		if err := decodeProjectJSON(w, r, &body); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		current, err := core.GetUser(id)
		if err != nil {
			writeUserStorageError(w, err)
			return
		}
		user, err := updateAdminUser(id, current, body)
		if err != nil {
			writeUserStorageError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, user)
	case http.MethodDelete:
		if err := core.DeleteUser(id); err != nil {
			writeUserStorageError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": id})
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func createAdminUser(body adminUserWriteRequest) (core.User, error) {
	password := body.Password
	if password == nil {
		password = body.NewPassword
	}
	if body.Username == nil || password == nil {
		return core.User{}, fmt.Errorf("username and password are required")
	}
	if body.Password != nil && body.NewPassword != nil && *body.Password != *body.NewPassword {
		return core.User{}, fmt.Errorf("password and new_password conflict")
	}
	role, status := "viewer", "active"
	if body.Role != nil {
		role = *body.Role
	}
	if body.Status != nil {
		status = *body.Status
	}
	displayName, email := "", ""
	if body.DisplayName != nil {
		displayName = *body.DisplayName
	}
	if body.Email != nil {
		email = *body.Email
	}
	return core.CreateUser(*body.Username, displayName, email, role, status, *password)
}

func updateAdminUser(id int, current core.User, body adminUserWriteRequest) (core.User, error) {
	username, displayName, email, role, status := current.Username, current.DisplayName, current.Email, current.Role, current.Status
	if body.Username != nil {
		username = *body.Username
	}
	if body.DisplayName != nil {
		displayName = *body.DisplayName
	}
	if body.Email != nil {
		email = *body.Email
	}
	if body.Role != nil {
		role = *body.Role
	}
	if body.Status != nil {
		status = *body.Status
	}
	password := ""
	if body.Password != nil {
		password = *body.Password
	}
	if body.NewPassword != nil {
		if body.Password != nil && *body.Password != *body.NewPassword {
			return core.User{}, fmt.Errorf("password and new_password conflict")
		}
		password = *body.NewPassword
	}
	return core.UpdateUser(id, username, displayName, email, role, status, password)
}

func disableAdminUser(id int) error {
	current, err := core.GetUser(id)
	if err != nil {
		return err
	}
	if current.Status == "disabled" {
		return nil
	}
	_, err = core.UpdateUser(id, current.Username, current.DisplayName, current.Email, current.Role, "disabled", "")
	return err
}

func writeUserStorageError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, core.ErrUserNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, core.ErrUserExists):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, core.ErrLastAdmin):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, core.ErrInvalidPasswd), errors.Is(err, core.ErrInvalidUser):
		writeError(w, http.StatusBadRequest, err.Error())
	default:
		// Preserve validation messages for API clients; hide database details.
		message := strings.ToLower(err.Error())
		if strings.HasPrefix(message, "username ") || strings.Contains(message, "must contain") ||
			strings.Contains(message, "password") || strings.Contains(message, "role must") ||
			strings.Contains(message, "status must") || strings.Contains(message, "display name") ||
			strings.Contains(message, "email") || strings.Contains(message, "control character") ||
			strings.Contains(message, "too long") {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "user storage error")
	}
}

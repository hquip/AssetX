package core

import (
	"errors"
	"strings"
	"testing"
)

func TestUserStorageCRUDPasswordAndLastAdminGuard(t *testing.T) {
	useTemporaryStorage(t)
	if err := InitDB(); err != nil {
		t.Fatal(err)
	}
	admin, err := CreateUser("admin", "Platform Admin", "admin@example.test", "admin", "active", "correct-horse-1")
	if err != nil {
		t.Fatal(err)
	}
	if admin.ID < 1 || admin.Role != "admin" || admin.Status != "active" {
		t.Fatalf("unexpected admin: %+v", admin)
	}
	if _, err := CreateUser("ADMIN", "duplicate", "", "viewer", "active", "correct-horse-2"); !errors.Is(err, ErrUserExists) {
		t.Fatalf("case-insensitive duplicate error=%v", err)
	}
	analyst, err := CreateUser("analyst", "Analyst", "", "analyst", "active", "analyst-pass-1")
	if err != nil {
		t.Fatal(err)
	}
	page, err := ListUsersPage(1, 1)
	if err != nil || page.Total != 2 || page.TotalPages != 2 || len(page.Items) != 1 {
		t.Fatalf("user pagination: err=%v page=%+v", err, page)
	}
	if strings.Contains(strings.ToLower(page.Items[0].Username), "password") {
		t.Fatal("user view unexpectedly contains password data")
	}
	if _, err := AuthenticateUser("admin", "wrong-password"); !errors.Is(err, ErrInvalidPasswd) {
		t.Fatalf("wrong password error=%v", err)
	}
	verified, err := AuthenticateUser("ADMIN", "correct-horse-1")
	if err != nil || verified.ID != admin.ID || verified.LastLoginAt == nil {
		t.Fatalf("authenticate failed: err=%v user=%+v", err, verified)
	}
	if _, err := UpdateUser(analyst.ID, analyst.Username, analyst.DisplayName, analyst.Email, "viewer", "active", "new-analyst-pass"); err != nil {
		t.Fatal(err)
	}
	if _, err := AuthenticateUser("analyst", "new-analyst-pass"); err != nil {
		t.Fatalf("updated password did not work: %v", err)
	}
	if err := updateUserLastAdminForTest(admin.ID); err == nil {
		t.Fatal("last admin was allowed to be disabled")
	} else if !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("last admin error=%v", err)
	}
	secondAdmin, err := CreateUser("admin2", "Second", "", "admin", "active", "second-admin-pass")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UpdateUser(admin.ID, admin.Username, admin.DisplayName, admin.Email, "viewer", "disabled", ""); err != nil {
		t.Fatalf("disable first admin with backup failed: %v", err)
	}
	if err := DeleteUser(admin.ID); err != nil {
		t.Fatalf("delete disabled admin failed: %v", err)
	}
	if err := DeleteUser(admin.ID); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("repeated delete error=%v", err)
	}
	if err := DeleteUser(secondAdmin.ID); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("last remaining admin delete error=%v", err)
	}
}

func updateUserLastAdminForTest(id int) error {
	user, err := GetUser(id)
	if err != nil {
		return err
	}
	_, err = UpdateUser(id, user.Username, user.DisplayName, user.Email, user.Role, "disabled", "")
	return err
}

func TestUserStorageRejectsWeakPasswordsAndMissingUsers(t *testing.T) {
	useTemporaryStorage(t)
	if err := InitDB(); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateUser("short", "", "", "viewer", "active", "short"); !errors.Is(err, ErrInvalidPasswd) {
		t.Fatalf("weak password error=%v", err)
	}
	if _, err := GetUser(999); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("missing user error=%v", err)
	}
	if err := DeleteUser(999); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("missing delete error=%v", err)
	}
}

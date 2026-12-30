package core

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

var (
	ErrUserNotFound  = errors.New("user not found")
	ErrUserExists    = errors.New("user already exists")
	ErrLastAdmin     = errors.New("cannot remove the last active administrator")
	ErrInvalidUser   = errors.New("invalid user")
	ErrInvalidPasswd = errors.New("invalid password")
)

var userRoles = map[string]struct{}{
	"admin": {}, "analyst": {}, "viewer": {},
}

var userStatuses = map[string]struct{}{
	"active": {}, "disabled": {},
}

// User is the public, password-free representation of a dashboard account.
type User struct {
	ID          int        `json:"id"`
	Username    string     `json:"username"`
	DisplayName string     `json:"display_name"`
	Email       string     `json:"email,omitempty"`
	Role        string     `json:"role"`
	Status      string     `json:"status"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	LastLoginAt *time.Time `json:"last_login_at,omitempty"`
}

type UserPage struct {
	Items      []User `json:"items"`
	Page       int    `json:"page"`
	PageSize   int    `json:"page_size"`
	Total      int    `json:"total"`
	TotalPages int    `json:"total_pages"`
}

func normalizeUsername(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 128 {
		return "", fmt.Errorf("%w: username must contain 1-128 characters", ErrInvalidUser)
	}
	if hasUserControlCharacter(value) || strings.ContainsAny(value, "\r\n\t") {
		return "", fmt.Errorf("%w: username contains control characters", ErrInvalidUser)
	}
	return value, nil
}

func normalizeUserText(label, value string, max int) (string, error) {
	value = strings.TrimSpace(value)
	if len(value) > max || strings.IndexByte(value, 0) >= 0 {
		return "", fmt.Errorf("%w: %s is too long", ErrInvalidUser, label)
	}
	if hasUserControlCharacter(value) {
		return "", fmt.Errorf("%w: %s contains control characters", ErrInvalidUser, label)
	}
	return value, nil
}

func normalizeUserRole(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if _, ok := userRoles[value]; !ok {
		return "", fmt.Errorf("%w: role must be admin, analyst, or viewer", ErrInvalidUser)
	}
	return value, nil
}

func normalizeUserStatus(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if _, ok := userStatuses[value]; !ok {
		return "", fmt.Errorf("%w: status must be active or disabled", ErrInvalidUser)
	}
	return value, nil
}

func normalizePassword(value string) error {
	if len(value) < 8 || len(value) > 256 {
		return ErrInvalidPasswd
	}
	if strings.IndexByte(value, 0) >= 0 || hasUserControlCharacter(value) {
		return ErrInvalidPasswd
	}
	return nil
}

func hasUserControlCharacter(value string) bool {
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func hashUserPassword(password string) (string, error) {
	if err := normalizePassword(password); err != nil {
		return "", err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", fmt.Errorf("hash user password: %w", err)
	}
	return string(hash), nil
}

func scanUser(row interface{ Scan(...any) error }) (User, error) {
	var user User
	var createdAt, updatedAt, lastLogin string
	if err := row.Scan(&user.ID, &user.Username, &user.DisplayName, &user.Email, &user.Role,
		&user.Status, &createdAt, &updatedAt, &lastLogin); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return user, ErrUserNotFound
		}
		return user, err
	}
	user.CreatedAt = parseDBTime(createdAt)
	user.UpdatedAt = parseDBTime(updatedAt)
	if strings.TrimSpace(lastLogin) != "" {
		parsed := parseDBTime(lastLogin)
		user.LastLoginAt = &parsed
	}
	return user, nil
}

func userByID(db interface{ QueryRow(string, ...any) *sql.Row }, id int) (User, error) {
	if id < 1 {
		return User{}, ErrUserNotFound
	}
	return scanUser(db.QueryRow(`SELECT id,username,display_name,email,role,status,created_at,updated_at,
		COALESCE(last_login_at,'') FROM users WHERE id=?`, id))
}

func CreateUser(username, displayName, email, role, status, password string) (User, error) {
	var err error
	if username, err = normalizeUsername(username); err != nil {
		return User{}, err
	}
	if displayName, err = normalizeUserText("display name", displayName, 256); err != nil {
		return User{}, err
	}
	if email, err = normalizeUserText("email", email, 320); err != nil {
		return User{}, err
	}
	if role, err = normalizeUserRole(role); err != nil {
		return User{}, err
	}
	if status, err = normalizeUserStatus(status); err != nil {
		return User{}, err
	}
	passwordHash, err := hashUserPassword(password)
	if err != nil {
		return User{}, err
	}
	db, err := openDB()
	if err != nil {
		return User{}, err
	}
	defer db.Close()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := db.Exec(`INSERT INTO users(username,display_name,email,role,status,password_hash,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?)`, username, displayName, email, role, status, passwordHash, now, now)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return User{}, ErrUserExists
		}
		return User{}, fmt.Errorf("insert user: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return User{}, fmt.Errorf("read user id: %w", err)
	}
	return userByID(db, int(id))
}

func GetUser(id int) (User, error) {
	db, err := openDB()
	if err != nil {
		return User{}, err
	}
	defer db.Close()
	return userByID(db, id)
}

func ListUsersPage(page, pageSize int) (UserPage, error) {
	page, pageSize = normalizePage(page, pageSize)
	db, err := openDB()
	if err != nil {
		return UserPage{}, err
	}
	defer db.Close()
	var total int
	if err := db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&total); err != nil {
		return UserPage{}, fmt.Errorf("count users: %w", err)
	}
	rows, err := db.Query(`SELECT id,username,display_name,email,role,status,created_at,updated_at,
		COALESCE(last_login_at,'') FROM users ORDER BY username COLLATE NOCASE,id LIMIT ? OFFSET ?`,
		pageSize, (page-1)*pageSize)
	if err != nil {
		return UserPage{}, fmt.Errorf("list users: %w", err)
	}
	defer rows.Close()
	items := make([]User, 0, pageSize)
	for rows.Next() {
		user, scanErr := scanUser(rows)
		if scanErr != nil {
			return UserPage{}, fmt.Errorf("scan user: %w", scanErr)
		}
		items = append(items, user)
	}
	if err := rows.Err(); err != nil {
		return UserPage{}, fmt.Errorf("iterate users: %w", err)
	}
	return UserPage{Items: items, Page: page, PageSize: pageSize, Total: total, TotalPages: totalPages(total, pageSize)}, nil
}

// UpdateUser updates metadata and, when password is non-empty, replaces the
// password hash. It refuses changes that would remove the last active admin.
func UpdateUser(id int, username, displayName, email, role, status, password string) (User, error) {
	var err error
	if username, err = normalizeUsername(username); err != nil {
		return User{}, err
	}
	if displayName, err = normalizeUserText("display name", displayName, 256); err != nil {
		return User{}, err
	}
	if email, err = normalizeUserText("email", email, 320); err != nil {
		return User{}, err
	}
	if role, err = normalizeUserRole(role); err != nil {
		return User{}, err
	}
	if status, err = normalizeUserStatus(status); err != nil {
		return User{}, err
	}
	passwordHash := ""
	if password != "" {
		passwordHash, err = hashUserPassword(password)
		if err != nil {
			return User{}, err
		}
	}
	db, err := openDB()
	if err != nil {
		return User{}, err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return User{}, fmt.Errorf("begin update user: %w", err)
	}
	defer tx.Rollback()
	var oldRole, oldStatus string
	if err := tx.QueryRow(`SELECT role,status FROM users WHERE id=?`, id).Scan(&oldRole, &oldStatus); errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrUserNotFound
	} else if err != nil {
		return User{}, fmt.Errorf("load user: %w", err)
	}
	if oldRole == "admin" && oldStatus == "active" && (role != "admin" || status != "active") {
		var admins int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM users WHERE role='admin' AND status='active'`).Scan(&admins); err != nil {
			return User{}, fmt.Errorf("count active admins: %w", err)
		}
		if admins <= 1 {
			return User{}, ErrLastAdmin
		}
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	var result sql.Result
	if passwordHash == "" {
		result, err = tx.Exec(`UPDATE users SET username=?,display_name=?,email=?,role=?,status=?,updated_at=? WHERE id=?`,
			username, displayName, email, role, status, now, id)
	} else {
		result, err = tx.Exec(`UPDATE users SET username=?,display_name=?,email=?,role=?,status=?,password_hash=?,updated_at=? WHERE id=?`,
			username, displayName, email, role, status, passwordHash, now, id)
	}
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return User{}, ErrUserExists
		}
		return User{}, fmt.Errorf("update user: %w", err)
	}
	if affected, _ := result.RowsAffected(); affected == 0 {
		return User{}, ErrUserNotFound
	}
	if err := tx.Commit(); err != nil {
		return User{}, fmt.Errorf("commit update user: %w", err)
	}
	return GetUser(id)
}

func DeleteUser(id int) error {
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin delete user: %w", err)
	}
	defer tx.Rollback()
	var role, status string
	if err := tx.QueryRow(`SELECT role,status FROM users WHERE id=?`, id).Scan(&role, &status); errors.Is(err, sql.ErrNoRows) {
		return ErrUserNotFound
	} else if err != nil {
		return fmt.Errorf("load user: %w", err)
	}
	if role == "admin" && status == "active" {
		var admins int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM users WHERE role='admin' AND status='active'`).Scan(&admins); err != nil {
			return fmt.Errorf("count active admins: %w", err)
		}
		if admins <= 1 {
			return ErrLastAdmin
		}
	}
	res, err := tx.Exec(`DELETE FROM users WHERE id=?`, id)
	if err != nil {
		return fmt.Errorf("delete user: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return ErrUserNotFound
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit delete user: %w", err)
	}
	return nil
}

// AuthenticateUser is available for a future session-token login flow and
// keeps password verification in the storage boundary. Disabled users never
// authenticate successfully.
func AuthenticateUser(username, password string) (User, error) {
	username, err := normalizeUsername(username)
	if err != nil || password == "" {
		return User{}, ErrInvalidPasswd
	}
	db, err := openDB()
	if err != nil {
		return User{}, err
	}
	defer db.Close()
	var user User
	var hash, createdAt, updatedAt, lastLogin string
	err = db.QueryRow(`SELECT id,username,display_name,email,role,status,password_hash,created_at,updated_at,
		COALESCE(last_login_at,'') FROM users WHERE username=? COLLATE NOCASE`, username).
		Scan(&user.ID, &user.Username, &user.DisplayName, &user.Email, &user.Role, &user.Status, &hash, &createdAt, &updatedAt, &lastLogin)
	if errors.Is(err, sql.ErrNoRows) || bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil || user.Status != "active" {
		return User{}, ErrInvalidPasswd
	}
	user.CreatedAt, user.UpdatedAt = parseDBTime(createdAt), parseDBTime(updatedAt)
	now := time.Now().UTC()
	user.LastLoginAt = &now
	if _, err := db.Exec(`UPDATE users SET last_login_at=?,updated_at=updated_at WHERE id=?`, now.Format(time.RFC3339Nano), user.ID); err != nil {
		return User{}, fmt.Errorf("update user login time: %w", err)
	}
	return user, nil
}

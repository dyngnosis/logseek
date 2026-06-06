package main

import (
	"database/sql"
	"os"
	"time"
)

// RetentionPolicy describes the global log auto-delete configuration.
type RetentionPolicy struct {
	ID          int
	RetainDays  int
	Enabled     bool
	LastRunAt   *time.Time
	LastDeleted int
	UpdatedAt   time.Time
}

// RetentionStats is returned by the GET /admin/retention endpoint.
type RetentionStats struct {
	Policy      RetentionPolicy
	EligibleNow int
}

type User struct {
	ID           int
	Username     string
	PasswordHash string
	Role         string
	CreatedAt    time.Time
}

type Session struct {
	ID        int
	UserID    int
	Token     string
	CreatedAt time.Time
}

type LogFile struct {
	ID         int
	UserID     int
	Filename   string
	StoredPath string
	Size       int64
	UploadedAt time.Time
	LineCount  int
}

type SearchHistory struct {
	ID          int
	UserID      int
	LogID       int
	Pattern     string
	ResultCount int
	SearchedAt  time.Time
	LogFilename string
}

type AdminStats struct {
	TotalUsers    int
	TotalFiles    int
	TotalDiskUsed int64
	Users         []AdminUser
	Files         []AdminFile
}

type AdminUser struct {
	ID        int
	Username  string
	Role      string
	CreatedAt time.Time
	FileCount int
}

type AdminFile struct {
	ID         int
	Filename   string
	Username   string
	Size       int64
	UploadedAt time.Time
}

func initDB(db *sql.DB) error {
	schema := `
CREATE TABLE IF NOT EXISTS users (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	username TEXT UNIQUE NOT NULL,
	password_hash TEXT NOT NULL,
	role TEXT DEFAULT 'user',
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS sessions (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER NOT NULL,
	token TEXT UNIQUE NOT NULL,
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS log_files (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER NOT NULL,
	filename TEXT NOT NULL,
	stored_path TEXT NOT NULL,
	size INTEGER,
	uploaded_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS search_history (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER,
	log_id INTEGER,
	pattern TEXT,
	result_count INTEGER,
	searched_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS retention_policy (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	retain_days INTEGER NOT NULL DEFAULT 90,
	enabled INTEGER NOT NULL DEFAULT 0,
	last_run_at DATETIME,
	last_deleted INTEGER NOT NULL DEFAULT 0,
	updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
INSERT OR IGNORE INTO retention_policy (id, retain_days, enabled) VALUES (1, 90, 0);
`
	_, err := db.Exec(schema)
	return err
}

func getRetentionPolicy(db *sql.DB) (*RetentionPolicy, error) {
	rp := &RetentionPolicy{}
	err := db.QueryRow(
		"SELECT id, retain_days, enabled, last_run_at, last_deleted, updated_at FROM retention_policy WHERE id = 1",
	).Scan(&rp.ID, &rp.RetainDays, &rp.Enabled, &rp.LastRunAt, &rp.LastDeleted, &rp.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return rp, nil
}

func setRetentionPolicy(db *sql.DB, days int, enabled bool) error {
	_, err := db.Exec(
		`UPDATE retention_policy SET retain_days = ?, enabled = ?, updated_at = CURRENT_TIMESTAMP WHERE id = 1`,
		days, enabled,
	)
	return err
}

// runRetentionSweep deletes log_files older than retain_days and removes their
// stored files on disk. Returns the number of records deleted.
func runRetentionSweep(db *sql.DB, uploadDir string, days int) (int, error) {
	rows, err := db.Query(
		`SELECT id, stored_path FROM log_files WHERE uploaded_at < datetime('now', ? || ' days')`,
		-days,
	)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	type entry struct {
		id   int
		path string
	}
	var targets []entry
	for rows.Next() {
		var e entry
		if err := rows.Scan(&e.id, &e.path); err != nil {
			return 0, err
		}
		targets = append(targets, e)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}

	deleted := 0
	for _, e := range targets {
		if _, err := db.Exec("DELETE FROM log_files WHERE id = ?", e.id); err != nil {
			continue
		}
		db.Exec("DELETE FROM search_history WHERE log_id = ?", e.id)
		_ = removeFile(e.path)
		deleted++
	}

	_, _ = db.Exec(
		`UPDATE retention_policy SET last_run_at = CURRENT_TIMESTAMP, last_deleted = ? WHERE id = 1`,
		deleted,
	)
	return deleted, nil
}

// removeFile is a thin wrapper so tests can stub it out.
var removeFile = func(path string) error {
	return removeOnDisk(path)
}

func removeOnDisk(path string) error {
	return os.Remove(path)
}

func getUserByUsername(db *sql.DB, username string) (*User, error) {
	u := &User{}
	err := db.QueryRow(
		"SELECT id, username, password_hash, role, created_at FROM users WHERE username = ?",
		username,
	).Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.CreatedAt)
	if err != nil {
		return nil, err
	}
	return u, nil
}

func getUserByID(db *sql.DB, id int) (*User, error) {
	u := &User{}
	err := db.QueryRow(
		"SELECT id, username, password_hash, role, created_at FROM users WHERE id = ?",
		id,
	).Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.CreatedAt)
	if err != nil {
		return nil, err
	}
	return u, nil
}

func getSessionUser(db *sql.DB, token string) (*User, error) {
	var userID int
	err := db.QueryRow(
		"SELECT user_id FROM sessions WHERE token = ?", token,
	).Scan(&userID)
	if err != nil {
		return nil, err
	}
	return getUserByID(db, userID)
}

func getLogFiles(db *sql.DB, userID int) ([]LogFile, error) {
	rows, err := db.Query(
		"SELECT id, user_id, filename, stored_path, size, uploaded_at FROM log_files WHERE user_id = ? ORDER BY uploaded_at DESC",
		userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var files []LogFile
	for rows.Next() {
		var f LogFile
		if err := rows.Scan(&f.ID, &f.UserID, &f.Filename, &f.StoredPath, &f.Size, &f.UploadedAt); err != nil {
			return nil, err
		}
		files = append(files, f)
	}
	return files, rows.Err()
}

func getSearchHistory(db *sql.DB, userID int) ([]SearchHistory, error) {
	rows, err := db.Query(`
		SELECT sh.id, sh.user_id, sh.log_id, sh.pattern, sh.result_count, sh.searched_at,
		       COALESCE(lf.filename, '[deleted]')
		FROM search_history sh
		LEFT JOIN log_files lf ON lf.id = sh.log_id
		WHERE sh.user_id = ?
		ORDER BY sh.searched_at DESC
		LIMIT 20`,
		userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var history []SearchHistory
	for rows.Next() {
		var s SearchHistory
		if err := rows.Scan(&s.ID, &s.UserID, &s.LogID, &s.Pattern, &s.ResultCount, &s.SearchedAt, &s.LogFilename); err != nil {
			return nil, err
		}
		history = append(history, s)
	}
	return history, rows.Err()
}

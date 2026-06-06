package main

import (
	"bufio"
	"database/sql"
	"os"
	"strings"
	"time"
)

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
`
	_, err := db.Exec(schema)
	return err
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

// SearchResult holds a matching line plus surrounding context.
type SearchResult struct {
	LineNum int
	Line    string
	Before  []string
	After   []string
}

// searchLogFile scans the file at path for lines matching pattern, returning
// up to limit results each with contextLines lines of context before and after.
func searchLogFile(path, pattern string, contextLines, limit int) ([]SearchResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	// Read the whole file into a line buffer so we can extract context windows.
	// Pre-allocate a reasonable initial capacity; the slice will grow as needed.
	lines := make([]string, 0, 4096)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}

	// Collect indices of matching lines.
	matchIndices := make([]int, 0)
	for i, l := range lines {
		if strings.Contains(l, pattern) {
			matchIndices = append(matchIndices, i)
		}
	}

	// Cap to the requested limit.
	if limit > 0 && len(matchIndices) > limit {
		matchIndices = matchIndices[:limit]
	}

	// Build result slice.  We pre-allocate the context slices to exactly
	// contextLines entries so callers get consistent slice lengths.
	results := make([]SearchResult, 0, len(matchIndices))
	for _, idx := range matchIndices {
		before := make([]string, contextLines)
		for j := 0; j < contextLines; j++ {
			lineIdx := idx - contextLines + j
			if lineIdx >= 0 {
				before[j] = lines[lineIdx]
			}
		}

		after := make([]string, contextLines)
		for j := 0; j < contextLines; j++ {
			lineIdx := idx + 1 + j
			if lineIdx < len(lines) {
				after[j] = lines[lineIdx]
			}
		}

		results = append(results, SearchResult{
			LineNum: idx + 1,
			Line:    lines[idx],
			Before:  before,
			After:   after,
		})
	}

	return results, nil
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

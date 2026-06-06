package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type Handler struct {
	app *App
	cfg *Config
}

func NewHandler(app *App, cfg *Config) *Handler {
	return &Handler{app: app, cfg: cfg}
}

func (h *Handler) render(w http.ResponseWriter, tmplName string, data map[string]interface{}) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.app.templates.ExecuteTemplate(w, tmplName, data); err != nil {
		http.Error(w, "Template error: "+err.Error(), 500)
	}
}

func (h *Handler) currentUser(r *http.Request) *User {
	cookie, err := r.Cookie("session")
	if err != nil {
		return nil
	}
	user, err := getSessionUser(h.app.db, cookie.Value)
	if err != nil {
		return nil
	}
	return user
}

// Index redirects to dashboard or login
func (h *Handler) Index(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if h.currentUser(r) != nil {
		http.Redirect(w, r, "/dashboard", 302)
		return
	}
	http.Redirect(w, r, "/login", 302)
}

// Register handles user registration
func (h *Handler) Register(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		h.render(w, "register.html", map[string]interface{}{})
		return
	}

	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")

	var errMsg string
	if len(username) < 3 || len(username) > 32 {
		errMsg = "Username must be 3-32 characters"
	} else if len(password) < 6 {
		errMsg = "Password must be at least 6 characters"
	}

	if errMsg != "" {
		h.render(w, "register.html", map[string]interface{}{"Error": errMsg})
		return
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		h.render(w, "register.html", map[string]interface{}{"Error": "Server error"})
		return
	}

	_, err = h.app.db.Exec(
		"INSERT INTO users (username, password_hash) VALUES (?, ?)",
		username, string(hash),
	)
	if err != nil {
		h.render(w, "register.html", map[string]interface{}{"Error": "Username already taken"})
		return
	}

	http.Redirect(w, r, "/login?registered=1", 302)
}

// Login handles authentication
func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		data := map[string]interface{}{}
		if r.URL.Query().Get("registered") == "1" {
			data["Success"] = "Account created! Please log in."
		}
		h.render(w, "login.html", data)
		return
	}

	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")

	user, err := getUserByUsername(h.app.db, username)
	if err != nil || bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)) != nil {
		h.render(w, "login.html", map[string]interface{}{"Error": "Invalid username or password"})
		return
	}

	token, err := generateToken()
	if err != nil {
		h.render(w, "login.html", map[string]interface{}{"Error": "Server error"})
		return
	}

	_, err = h.app.db.Exec(
		"INSERT INTO sessions (user_id, token) VALUES (?, ?)",
		user.ID, token,
	)
	if err != nil {
		h.render(w, "login.html", map[string]interface{}{"Error": "Server error"})
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "session",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Expires:  time.Now().Add(24 * time.Hour),
	})
	http.Redirect(w, r, "/dashboard", 302)
}

// Logout destroys the session
func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("session")
	if err == nil {
		h.app.db.Exec("DELETE FROM sessions WHERE token = ?", cookie.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:    "session",
		Value:   "",
		Path:    "/",
		Expires: time.Unix(0, 0),
		MaxAge:  -1,
	})
	http.Redirect(w, r, "/login", 302)
}

// Dashboard shows summary info
func (h *Handler) Dashboard(w http.ResponseWriter, r *http.Request) {
	user := h.currentUser(r)
	if user == nil {
		http.Redirect(w, r, "/login", 302)
		return
	}

	files, _ := getLogFiles(h.app.db, user.ID)
	history, _ := getSearchHistory(h.app.db, user.ID)

	var totalSize int64
	for _, f := range files {
		totalSize += f.Size
	}

	h.render(w, "dashboard.html", map[string]interface{}{
		"User":        user,
		"FileCount":   len(files),
		"TotalSize":   totalSize,
		"RecentFiles": files,
		"History":     history,
	})
}

// Logs lists all uploaded log files
func (h *Handler) Logs(w http.ResponseWriter, r *http.Request) {
	user := h.currentUser(r)
	if user == nil {
		http.Redirect(w, r, "/login", 302)
		return
	}

	files, err := getLogFiles(h.app.db, user.ID)
	if err != nil {
		http.Error(w, "Database error", 500)
		return
	}

	h.render(w, "logs.html", map[string]interface{}{
		"User":  user,
		"Files": files,
	})
}

// UploadLog handles log file uploads
func (h *Handler) UploadLog(w http.ResponseWriter, r *http.Request) {
	user := h.currentUser(r)
	if user == nil {
		http.Redirect(w, r, "/login", 302)
		return
	}

	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/logs", 302)
		return
	}

	r.ParseMultipartForm(32 << 20)
	file, header, err := r.FormFile("logfile")
	if err != nil {
		http.Error(w, "Failed to read uploaded file", 400)
		return
	}
	defer file.Close()

	// Sanitize filename
	origName := filepath.Base(header.Filename)
	if origName == "" || origName == "." {
		origName = "upload.log"
	}

	// Store with timestamp prefix to avoid collisions
	storedName := fmt.Sprintf("%d_%s", time.Now().UnixNano(), origName)
	storedPath := filepath.Join(h.app.uploadDir, storedName)

	dst, err := os.Create(storedPath)
	if err != nil {
		http.Error(w, "Failed to save file", 500)
		return
	}
	defer dst.Close()

	size, err := io.Copy(dst, file)
	if err != nil {
		os.Remove(storedPath)
		http.Error(w, "Failed to write file", 500)
		return
	}

	_, err = h.app.db.Exec(
		"INSERT INTO log_files (user_id, filename, stored_path, size) VALUES (?, ?, ?, ?)",
		user.ID, origName, storedPath, size,
	)
	if err != nil {
		os.Remove(storedPath)
		http.Error(w, "Database error", 500)
		return
	}

	http.Redirect(w, r, "/logs", 302)
}

// ViewLog displays paginated log file contents
func (h *Handler) ViewLog(w http.ResponseWriter, r *http.Request) {
	user := h.currentUser(r)
	if user == nil {
		http.Redirect(w, r, "/login", 302)
		return
	}

	logID, _ := strconv.Atoi(r.FormValue("id"))
	page, _ := strconv.Atoi(r.FormValue("page"))
	if page < 1 {
		page = 1
	}
	const linesPerPage = 100

	var logFile LogFile
	err := h.app.db.QueryRow(
		"SELECT id, user_id, filename, stored_path, size, uploaded_at FROM log_files WHERE id = ? AND user_id = ?",
		logID, user.ID,
	).Scan(&logFile.ID, &logFile.UserID, &logFile.Filename, &logFile.StoredPath, &logFile.Size, &logFile.UploadedAt)
	if err != nil {
		http.Error(w, "Log file not found", 404)
		return
	}

	f, err := os.Open(logFile.StoredPath)
	if err != nil {
		http.Error(w, "Could not open file", 500)
		return
	}
	defer f.Close()

	var allLines []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		allLines = append(allLines, scanner.Text())
	}

	totalLines := len(allLines)
	totalPages := (totalLines + linesPerPage - 1) / linesPerPage
	if totalPages == 0 {
		totalPages = 1
	}
	if page > totalPages {
		page = totalPages
	}

	start := (page - 1) * linesPerPage
	end := start + linesPerPage
	if end > totalLines {
		end = totalLines
	}

	var pageLines []string
	if totalLines > 0 {
		pageLines = allLines[start:end]
	}

	logFile.LineCount = totalLines

	h.render(w, "view_log.html", map[string]interface{}{
		"User":       user,
		"LogFile":    logFile,
		"Lines":      pageLines,
		"Page":       page,
		"TotalPages": totalPages,
		"StartLine":  start + 1,
	})
}

// SearchLog searches log file using grep
func (h *Handler) SearchLog(w http.ResponseWriter, r *http.Request) {
	user := h.currentUser(r)
	if user == nil {
		http.Redirect(w, r, "/login", 302)
		return
	}

	logID, _ := strconv.Atoi(r.FormValue("log_id"))
	pattern := r.FormValue("pattern")

	// Validate inputs
	if pattern == "" || len(pattern) > 200 {
		http.Error(w, "Pattern must be 1-200 characters", 400)
		return
	}

	var logFile LogFile
	err := h.app.db.QueryRow(
		"SELECT id, user_id, filename, stored_path, size, uploaded_at FROM log_files WHERE id = ? AND user_id = ?",
		logID, user.ID,
	).Scan(&logFile.ID, &logFile.UserID, &logFile.Filename, &logFile.StoredPath, &logFile.Size, &logFile.UploadedAt)
	if err != nil {
		http.Error(w, "Log file not found", 404)
		return
	}

	cmd := fmt.Sprintf("grep -n '%s' %s", pattern, logFile.StoredPath)
	out, err := exec.Command("sh", "-c", cmd).Output()

	// Store search in history
	h.app.db.Exec(
		"INSERT INTO search_history (user_id, log_id, pattern, result_count) VALUES (?, ?, ?, ?)",
		user.ID, logID, pattern, strings.Count(string(out), "\n"),
	)

	results := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(results) == 1 && results[0] == "" {
		results = nil
	}

	h.render(w, "search_results.html", map[string]interface{}{
		"User":    user,
		"LogFile": logFile,
		"Pattern": pattern,
		"Results": results,
		"Error":   err != nil,
	})
}

// DownloadLog streams a log file to the client
func (h *Handler) DownloadLog(w http.ResponseWriter, r *http.Request) {
	user := h.currentUser(r)
	if user == nil {
		http.Redirect(w, r, "/login", 302)
		return
	}

	logID, _ := strconv.Atoi(r.FormValue("id"))

	var logFile LogFile
	err := h.app.db.QueryRow(
		"SELECT id, user_id, filename, stored_path, size, uploaded_at FROM log_files WHERE id = ? AND user_id = ?",
		logID, user.ID,
	).Scan(&logFile.ID, &logFile.UserID, &logFile.Filename, &logFile.StoredPath, &logFile.Size, &logFile.UploadedAt)
	if err != nil {
		http.Error(w, "Log file not found", 404)
		return
	}

	f, err := os.Open(logFile.StoredPath)
	if err != nil {
		http.Error(w, "Could not open file", 500)
		return
	}
	defer f.Close()

	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, logFile.Filename))
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Content-Length", strconv.FormatInt(logFile.Size, 10))
	io.Copy(w, f)
}

// DeleteLog removes a log file
func (h *Handler) DeleteLog(w http.ResponseWriter, r *http.Request) {
	user := h.currentUser(r)
	if user == nil {
		http.Redirect(w, r, "/login", 302)
		return
	}

	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/logs", 302)
		return
	}

	logID, _ := strconv.Atoi(r.FormValue("id"))

	var logFile LogFile
	err := h.app.db.QueryRow(
		"SELECT id, user_id, filename, stored_path, size, uploaded_at FROM log_files WHERE id = ? AND user_id = ?",
		logID, user.ID,
	).Scan(&logFile.ID, &logFile.UserID, &logFile.Filename, &logFile.StoredPath, &logFile.Size, &logFile.UploadedAt)
	if err != nil {
		http.Error(w, "Log file not found", 404)
		return
	}

	h.app.db.Exec("DELETE FROM log_files WHERE id = ?", logID)
	h.app.db.Exec("DELETE FROM search_history WHERE log_id = ?", logID)
	os.Remove(logFile.StoredPath)

	http.Redirect(w, r, "/logs", 302)
}

// Admin shows admin panel (admin only)
func (h *Handler) Admin(w http.ResponseWriter, r *http.Request) {
	user := h.currentUser(r)
	if user == nil {
		http.Redirect(w, r, "/login", 302)
		return
	}
	if user.Role != "admin" {
		http.Error(w, "Forbidden", 403)
		return
	}

	// Get all users with file counts
	userRows, err := h.app.db.Query(`
		SELECT u.id, u.username, u.role, u.created_at,
		       COUNT(lf.id) as file_count
		FROM users u
		LEFT JOIN log_files lf ON lf.user_id = u.id
		GROUP BY u.id
		ORDER BY u.created_at DESC
	`)
	if err != nil {
		http.Error(w, "Database error", 500)
		return
	}
	defer userRows.Close()

	var adminUsers []AdminUser
	for userRows.Next() {
		var au AdminUser
		if err := userRows.Scan(&au.ID, &au.Username, &au.Role, &au.CreatedAt, &au.FileCount); err != nil {
			continue
		}
		adminUsers = append(adminUsers, au)
	}

	// Get all files with owner info
	fileRows, err := h.app.db.Query(`
		SELECT lf.id, lf.filename, u.username, lf.size, lf.uploaded_at
		FROM log_files lf
		JOIN users u ON u.id = lf.user_id
		ORDER BY lf.uploaded_at DESC
	`)
	if err != nil {
		http.Error(w, "Database error", 500)
		return
	}
	defer fileRows.Close()

	var adminFiles []AdminFile
	var totalDisk int64
	for fileRows.Next() {
		var af AdminFile
		if err := fileRows.Scan(&af.ID, &af.Filename, &af.Username, &af.Size, &af.UploadedAt); err != nil {
			continue
		}
		totalDisk += af.Size
		adminFiles = append(adminFiles, af)
	}

	var totalUsers int
	h.app.db.QueryRow("SELECT COUNT(*) FROM users").Scan(&totalUsers)

	h.render(w, "admin.html", map[string]interface{}{
		"User":       user,
		"AdminUsers": adminUsers,
		"AdminFiles": adminFiles,
		"TotalUsers": totalUsers,
		"TotalFiles": len(adminFiles),
		"TotalDisk":  totalDisk,
	})
}

// retentionRouter dispatches GET and POST requests to the appropriate handler.
func (h *Handler) retentionRouter(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		h.GetRetentionPolicy(w, r)
	case http.MethodPost:
		h.SetRetentionPolicy(w, r)
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

// GetRetentionPolicy returns the current retention policy and eligible-file count.
func (h *Handler) GetRetentionPolicy(w http.ResponseWriter, r *http.Request) {
	if h.cfg.AdminSecret != "" && r.Header.Get("X-Admin-Secret") != h.cfg.AdminSecret {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	policy, err := getRetentionPolicy(h.app.db)
	if err != nil {
		http.Error(w, "Database error", http.StatusInternalServerError)
		return
	}

	var eligible int
	h.app.db.QueryRow(
		`SELECT COUNT(*) FROM log_files WHERE uploaded_at < datetime('now', ? || ' days')`,
		-policy.RetainDays,
	).Scan(&eligible)

	stats := RetentionStats{Policy: *policy, EligibleNow: eligible}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(stats)
}

// SetRetentionPolicy updates the global retention policy.
func (h *Handler) SetRetentionPolicy(w http.ResponseWriter, r *http.Request) {
	if h.cfg.AdminSecret != "" && r.Header.Get("X-Admin-Secret") != h.cfg.AdminSecret {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		RetainDays int  `json:"retain_days"`
		Enabled    bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON body", http.StatusBadRequest)
		return
	}
	if req.RetainDays < 1 {
		http.Error(w, "retain_days must be >= 1", http.StatusBadRequest)
		return
	}

	if err := setRetentionPolicy(h.app.db, req.RetainDays, req.Enabled); err != nil {
		http.Error(w, "Database error", http.StatusInternalServerError)
		return
	}

	policy, _ := getRetentionPolicy(h.app.db)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(policy)
}

// RunRetentionSweep manually triggers the retention sweep.
func (h *Handler) RunRetentionSweep(w http.ResponseWriter, r *http.Request) {
	if h.cfg.AdminSecret != "" && r.Header.Get("X-Admin-Secret") != h.cfg.AdminSecret {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	policy, err := getRetentionPolicy(h.app.db)
	if err != nil {
		http.Error(w, "Database error", http.StatusInternalServerError)
		return
	}
	if !policy.Enabled {
		http.Error(w, "Retention policy is disabled", http.StatusConflict)
		return
	}

	deleted, err := runRetentionSweep(h.app.db, h.app.uploadDir, policy.RetainDays)
	if err != nil {
		http.Error(w, "Sweep error: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]int{"deleted": deleted})
}

// formatSize is used as a template helper (also defined here for use in template funcmap)
func formatSize(size int64) string {
	if size < 1024 {
		return fmt.Sprintf("%d B", size)
	} else if size < 1024*1024 {
		return fmt.Sprintf("%.1f KB", float64(size)/1024)
	}
	return fmt.Sprintf("%.1f MB", float64(size)/(1024*1024))
}

// Dummy reference to template to avoid import cycle
var _ = template.HTML("")

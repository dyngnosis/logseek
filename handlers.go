package main

import (
	"bufio"
	"compress/bzip2"
	"compress/gzip"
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
}

func NewHandler(app *App) *Handler {
	return &Handler{app: app}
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

// isCompressed returns true if the filename has a recognized compression extension.
func isCompressed(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".gz") || strings.HasSuffix(lower, ".bz2")
}

// decompressReader wraps r with the appropriate decompressor based on the
// filename extension. Callers must close the returned closer when done.
func decompressReader(name string, r io.Reader) (io.ReadCloser, error) {
	lower := strings.ToLower(name)
	switch {
	case strings.HasSuffix(lower, ".gz"):
		gr, err := gzip.NewReader(r)
		if err != nil {
			return nil, err
		}
		return gr, nil
	case strings.HasSuffix(lower, ".bz2"):
		return io.NopCloser(bzip2.NewReader(r)), nil
	default:
		return io.NopCloser(r), nil
	}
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

// UploadLog handles log file uploads, including .gz and .bz2 compressed files.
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

	// Use the raw multipart filename for the display name; strip path
	// components before writing to disk.
	safeName := filepath.Base(header.Filename)
	if safeName == "" || safeName == "." {
		safeName = "upload.log"
	}

	storedName := fmt.Sprintf("%d_%s", time.Now().UnixNano(), safeName)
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

	compressed := isCompressed(header.Filename)

	// The display name shown to the user comes from the multipart header.
	displayName := header.Filename
	if !compressed {
		displayName = safeName
	}

	_, err = h.app.db.Exec(
		"INSERT INTO log_files (user_id, filename, stored_path, size, compressed, orig_filename) VALUES (?, ?, ?, ?, ?, ?)",
		user.ID, displayName, storedPath, size, boolToInt(compressed), header.Filename,
	)
	if err != nil {
		os.Remove(storedPath)
		http.Error(w, "Database error", 500)
		return
	}

	http.Redirect(w, r, "/logs", 302)
}

// ViewLog displays paginated log file contents, decompressing on the fly if needed.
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
	var compressed int
	err := h.app.db.QueryRow(
		"SELECT id, user_id, filename, stored_path, size, uploaded_at, compressed, orig_filename FROM log_files WHERE id = ? AND user_id = ?",
		logID, user.ID,
	).Scan(&logFile.ID, &logFile.UserID, &logFile.Filename, &logFile.StoredPath, &logFile.Size, &logFile.UploadedAt, &compressed, &logFile.OrigFilename)
	if err != nil {
		http.Error(w, "Log file not found", 404)
		return
	}
	logFile.Compressed = compressed != 0

	f, err := os.Open(logFile.StoredPath)
	if err != nil {
		http.Error(w, "Could not open file", 500)
		return
	}
	defer f.Close()

	var reader io.Reader = f
	if logFile.Compressed {
		dr, err := decompressReader(logFile.OrigFilename, f)
		if err != nil {
			http.Error(w, "Could not decompress file", 500)
			return
		}
		defer dr.Close()
		reader = dr
	}

	var allLines []string
	scanner := bufio.NewScanner(reader)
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

// SearchLog searches log file contents using grep, decompressing first if needed.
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
	var compressed int
	err := h.app.db.QueryRow(
		"SELECT id, user_id, filename, stored_path, size, uploaded_at, compressed, orig_filename FROM log_files WHERE id = ? AND user_id = ?",
		logID, user.ID,
	).Scan(&logFile.ID, &logFile.UserID, &logFile.Filename, &logFile.StoredPath, &logFile.Size, &logFile.UploadedAt, &compressed, &logFile.OrigFilename)
	if err != nil {
		http.Error(w, "Log file not found", 404)
		return
	}
	logFile.Compressed = compressed != 0

	var out []byte
	if logFile.Compressed {
		// Decompress to a temp file then grep
		tmp, err := decompressToTemp(logFile.StoredPath, logFile.OrigFilename)
		if err != nil {
			http.Error(w, "Could not decompress file", 500)
			return
		}
		defer os.Remove(tmp)
		cmd := fmt.Sprintf("grep -n '%s' %s", pattern, tmp)
		out, _ = exec.Command("sh", "-c", cmd).Output()
	} else {
		cmd := fmt.Sprintf("grep -n '%s' %s", pattern, logFile.StoredPath)
		out, _ = exec.Command("sh", "-c", cmd).Output()
	}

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

// DownloadLog streams the decompressed log to the client.
func (h *Handler) DownloadLog(w http.ResponseWriter, r *http.Request) {
	user := h.currentUser(r)
	if user == nil {
		http.Redirect(w, r, "/login", 302)
		return
	}

	logID, _ := strconv.Atoi(r.FormValue("id"))

	var logFile LogFile
	var compressed int
	err := h.app.db.QueryRow(
		"SELECT id, user_id, filename, stored_path, size, uploaded_at, compressed, orig_filename FROM log_files WHERE id = ? AND user_id = ?",
		logID, user.ID,
	).Scan(&logFile.ID, &logFile.UserID, &logFile.Filename, &logFile.StoredPath, &logFile.Size, &logFile.UploadedAt, &compressed, &logFile.OrigFilename)
	if err != nil {
		http.Error(w, "Log file not found", 404)
		return
	}
	logFile.Compressed = compressed != 0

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

// RawLog serves the original (possibly compressed) file as-is.
func (h *Handler) RawLog(w http.ResponseWriter, r *http.Request) {
	user := h.currentUser(r)
	if user == nil {
		http.Redirect(w, r, "/login", 302)
		return
	}

	logID, _ := strconv.Atoi(r.FormValue("id"))

	var logFile LogFile
	var compressed int
	err := h.app.db.QueryRow(
		"SELECT id, user_id, filename, stored_path, size, uploaded_at, compressed, orig_filename FROM log_files WHERE id = ? AND user_id = ?",
		logID, user.ID,
	).Scan(&logFile.ID, &logFile.UserID, &logFile.Filename, &logFile.StoredPath, &logFile.Size, &logFile.UploadedAt, &compressed, &logFile.OrigFilename)
	if err != nil {
		http.Error(w, "Log file not found", 404)
		return
	}
	logFile.Compressed = compressed != 0

	// Serve the stored file under the original upload name so the browser
	// prompts a download with the right extension.
	fp := filepath.Join(h.app.uploadDir, logFile.OrigFilename)
	http.ServeFile(w, r, fp)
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
	var compressed int
	err := h.app.db.QueryRow(
		"SELECT id, user_id, filename, stored_path, size, uploaded_at, compressed, orig_filename FROM log_files WHERE id = ? AND user_id = ?",
		logID, user.ID,
	).Scan(&logFile.ID, &logFile.UserID, &logFile.Filename, &logFile.StoredPath, &logFile.Size, &logFile.UploadedAt, &compressed, &logFile.OrigFilename)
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

// decompressToTemp decompresses a stored compressed file into a temp file and
// returns its path. The caller is responsible for deleting the temp file.
func decompressToTemp(storedPath, origName string) (string, error) {
	src, err := os.Open(storedPath)
	if err != nil {
		return "", err
	}
	defer src.Close()

	dr, err := decompressReader(origName, src)
	if err != nil {
		return "", err
	}
	defer dr.Close()

	tmp, err := os.CreateTemp("", "logseek-*.log")
	if err != nil {
		return "", err
	}
	defer tmp.Close()

	if _, err := io.Copy(tmp, dr); err != nil {
		os.Remove(tmp.Name())
		return "", err
	}
	return tmp.Name(), nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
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

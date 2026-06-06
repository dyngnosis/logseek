package main

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"golang.org/x/crypto/bcrypt"
)

type App struct {
	db        *sql.DB
	templates *template.Template
	uploadDir string
}

func main() {
	cfg := loadConfig()

	if err := os.MkdirAll(cfg.UploadDir, 0755); err != nil {
		log.Fatalf("failed to create upload dir: %v", err)
	}

	db, err := sql.Open("sqlite3", cfg.DatabasePath)
	if err != nil {
		log.Fatalf("failed to open db: %v", err)
	}
	defer db.Close()

	if err := initDB(db); err != nil {
		log.Fatalf("failed to init db: %v", err)
	}

	if err := seedAdmin(db); err != nil {
		log.Fatalf("failed to seed admin: %v", err)
	}

	// Parse templates
	tmplDir := "templates"
	funcMap := template.FuncMap{
		"add": func(a, b int) int { return a + b },
		"sub": func(a, b int) int { return a - b },
		"mul": func(a, b int) int { return a * b },
		"div": func(a, b int) int {
			if b == 0 {
				return 0
			}
			return a / b
		},
		"mod": func(a, b int) int {
			if b == 0 {
				return 0
			}
			return a % b
		},
		"seq": func(start, end int) []int {
			var result []int
			for i := start; i <= end; i++ {
				result = append(result, i)
			}
			return result
		},
		"formatSize": func(size int64) string {
			if size < 1024 {
				return fmt.Sprintf("%d B", size)
			} else if size < 1024*1024 {
				return fmt.Sprintf("%.1f KB", float64(size)/1024)
			}
			return fmt.Sprintf("%.1f MB", float64(size)/(1024*1024))
		},
		"trimPrefix": strings.TrimPrefix,
		"safeHTML":   func(s string) template.HTML { return template.HTML(s) },
	}

	pattern := filepath.Join(tmplDir, "*.html")
	tmpl, err := template.New("").Funcs(funcMap).ParseGlob(pattern)
	if err != nil {
		log.Fatalf("failed to parse templates: %v", err)
	}

	app := &App{
		db:        db,
		templates: tmpl,
		uploadDir: cfg.UploadDir,
	}

	h := NewHandler(app, cfg)

	// Daily retention sweep — runs at midnight each day when policy is enabled.
	go func() {
		for {
			now := time.Now()
			next := time.Date(now.Year(), now.Month(), now.Day()+1, 0, 0, 0, 0, now.Location())
			time.Sleep(time.Until(next))

			policy, err := getRetentionPolicy(db)
			if err != nil || !policy.Enabled {
				continue
			}
			n, err := runRetentionSweep(db, cfg.UploadDir, policy.RetainDays)
			if err != nil {
				log.Printf("retention sweep error: %v", err)
			} else {
				log.Printf("retention sweep: deleted %d log file(s) older than %d days", n, policy.RetainDays)
			}
		}
	}()

	mux := http.NewServeMux()
	mux.HandleFunc("/", h.Index)
	mux.HandleFunc("/register", h.Register)
	mux.HandleFunc("/login", h.Login)
	mux.HandleFunc("/logout", h.Logout)
	mux.HandleFunc("/dashboard", h.Dashboard)
	mux.HandleFunc("/logs", h.Logs)
	mux.HandleFunc("/logs/upload", h.UploadLog)
	mux.HandleFunc("/logs/view", h.ViewLog)
	mux.HandleFunc("/logs/search", h.SearchLog)
	mux.HandleFunc("/logs/download", h.DownloadLog)
	mux.HandleFunc("/logs/delete", h.DeleteLog)
	mux.HandleFunc("/admin", h.Admin)
	mux.HandleFunc("/admin/retention", h.retentionRouter)
	mux.HandleFunc("/admin/retention/run", h.RunRetentionSweep)

	addr := ":" + cfg.Port
	log.Printf("Logseek listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}

func seedAdmin(db *sql.DB) error {
	var count int
	err := db.QueryRow("SELECT COUNT(*) FROM users WHERE username = 'admin'").Scan(&count)
	if err != nil {
		return err
	}
	if count > 0 {
		return nil
	}
	hash, err := bcrypt.GenerateFromPassword([]byte("admin123"), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	_, err = db.Exec(
		"INSERT INTO users (username, password_hash, role) VALUES ('admin', ?, 'admin')",
		string(hash),
	)
	return err
}

func generateToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

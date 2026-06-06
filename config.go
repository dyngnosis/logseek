package main

import "os"

// Config holds runtime configuration loaded from environment variables.
type Config struct {
	DatabasePath string
	UploadDir    string
	Port         string
	AdminSecret  string // optional; set ADMIN_SECRET to require a header on admin API routes
}

func loadConfig() *Config {
	cfg := &Config{
		DatabasePath: envOr("DATABASE_PATH", "./logseek.db"),
		UploadDir:    envOr("UPLOAD_DIR", "./uploads"),
		Port:         envOr("PORT", "3004"),
		AdminSecret:  os.Getenv("ADMIN_SECRET"),
	}
	return cfg
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

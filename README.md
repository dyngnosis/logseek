# Logseek

A self-hosted log file search and analysis web application built with Go.

## Features

- User registration and login with bcrypt-hashed passwords
- Cookie-based sessions stored in SQLite
- Upload, view (paginated), download, and delete log files
- Search log file contents using grep patterns
- Search history per user
- Admin panel: all users, all files, disk usage

## Quick Start

### Docker Compose

```bash
docker compose up --build
```

Open http://localhost:3004 — default credentials: `admin` / `admin123`

### Local Development

Requirements: Go 1.22+, GCC (for CGO/SQLite)

```bash
go mod tidy
go run .
```

## Project Structure

```
logseek/
  main.go          # Server setup, DB init, seeding
  handlers.go      # HTTP handlers
  models.go        # Structs and DB helpers
  templates/       # HTML templates (Bootstrap 5)
  go.mod / go.sum
  Dockerfile
  docker-compose.yml
```

## Database Schema

```sql
users         — id, username, password_hash, role, created_at
sessions      — id, user_id, token, created_at
log_files     — id, user_id, filename, stored_path, size, uploaded_at
search_history — id, user_id, log_id, pattern, result_count, searched_at
```

## License

MIT

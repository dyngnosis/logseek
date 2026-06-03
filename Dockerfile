FROM golang:1.22-alpine AS builder
RUN apk add --no-cache gcc musl-dev sqlite-dev
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 go build -o logseek .

FROM alpine:3.19
RUN apk add --no-cache grep sqlite-libs
WORKDIR /app
COPY --from=builder /app/logseek .
COPY --from=builder /app/templates ./templates
RUN mkdir -p /data/uploads /data
ENV DATABASE_PATH=/data/logseek.db UPLOAD_DIR=/data/uploads
EXPOSE 3004
CMD ["./logseek"]

set shell := ["bash", "-euo", "pipefail", "-c"]

default:
    @just --list

# Install pre-commit and pre-push git hooks
hooks:
    pre-commit install --hook-type pre-commit --hook-type pre-push

# Run pre-commit hooks on all files
hooks-run:
    pre-commit run --all-files

# Run pre-push hooks on all files
hooks-push:
    pre-commit run --hook-stage pre-push --all-files

# Format all Go files (gci + gofumpt via golangci-lint)
fmt:
    golangci-lint fmt ./...

# Run golangci-lint (includes govet, staticcheck, gocritic, sloglint, etc.)
lint:
    golangci-lint run ./...

# Run vulnerability scan
vuln:
    govulncheck ./...

# Build the Go binary
build:
    go build -trimpath -o rbldnsd .

# Run Go tests with gotestsum and race detector
test:
    gotestsum --format testname -- -race ./...

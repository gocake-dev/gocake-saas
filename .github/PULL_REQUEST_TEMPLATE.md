## Summary
<!-- Briefly describe what this PR implements and why. -->

Closes #

## Verification
- [ ] `gofmt` clean, `go build ./...`, `go vet ./...`
- [ ] `./scripts/check-boundaries.sh` passes (vendored JS SHA-256 + zero cross-plugin imports)
- [ ] `golangci-lint run ./...` passes
- [ ] `go test -race -count=1 ./...` passes (SQLite, PostgreSQL, MySQL/MariaDB)
- [ ] `go run ./cmd/cake inspect --json` produces valid JSON

## Security & Plugin Isolation Notes
<!-- Note any migrations, CSRF exemptions, CSP rules, tenant scoping, or port interfaces added. -->

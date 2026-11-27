# gpt-share-scout development guide

Source `.local/env.sh` before running Go, DuckDB, or lint commands. The script prepends `.local/bin` and configures the workspace Go cache.

All network and external-process helpers accept `context.Context` as their first argument, use explicit deadlines, and wrap returned errors with operation context. HTTP clients must set connection, TLS handshake, response-header, and dial timeouts. DuckDB child processes remove `CODEX_CI` from their environment so the CLI works across supported DuckDB versions.

Run `make verify` before submitting changes. The local end-to-end check is `bash scripts/e2e_local.sh`.

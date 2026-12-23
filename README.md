# HYDRA Obfuscation API

A small, hardened web service around the HYDRA Lua/Luau obfuscator. It has
no frontend: only JSON API routes. It runs the bundled `hydra` executable
with `--oneline` and returns the obfuscated script.

- **API key auth** for `/api/*` (keys are generated on `/admin`, stored only
  as SHA-256 hashes in SQLite, and shown exactly once).
- **Admin password auth** for `/admin/*` (stored as a scrypt hash in
  `config.toml`, never in plaintext).
- **SQLite database** for keys and job metadata. Scripts and obfuscated
  output are never stored.
- **No frontend, no CORS**, no docs UI, no files served from disk.
- **Render ready**: `render.yaml` with a persistent disk for the database.

## Requirements

- Python 3.11 or newer
- Render account (for deployment)

## Project layout

```
web/
├── app/
│   ├── __main__.py     # python -m app entry point
│   ├── main.py         # routes and app factory
│   ├── auth.py         # API key / admin password dependencies
│   ├── config.py       # typed config.toml loader
│   ├── db.py           # SQLite schema and queries
│   ├── hashing.py      # key generation, SHA-256, scrypt
│   ├── middleware.py   # body size limit, security headers
│   ├── models.py       # request/response schemas
│   ├── obfuscator.py   # sandboxed hydra subprocess
│   └── ratelimit.py    # in-memory sliding window limiter
├── executable/
│   ├── hydra           # Linux x86_64 build (used by Render)
│   ├── hydra-macos     # macOS arm64 build (local development)
│   └── linux/          # Luau 0.749 toolchain for Linux (hydra needs it)
│       ├── luau
│       ├── luau-ast
│       └── luau-compile
├── tests/test_api.py
├── config.toml
├── render.yaml
├── requirements.txt
└── requirements-dev.txt
```

## Local development

```bash
cd web
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
python -m app
```

The server listens on `0.0.0.0:10000` (from `config.toml`). On macOS the
service automatically uses `executable/hydra-macos`; on Linux it uses
`executable/hydra`.

Run the tests from the `web/` directory:

```bash
python -m pytest -q
```

## Configuration

Everything lives in `config.toml`. **The service does not read environment
variables** - this is intentional.

| Section | Purpose |
| --- | --- |
| `[server]` | Bind host and port (`10000` is Render's default). |
| `[database]` | SQLite file path, relative to the project root. |
| `[admin]` | scrypt hash of the admin password. |
| `[obfuscator]` | Executable paths, timeout, max script size, concurrency. |
| `[rate_limit]` | Per-minute / per-5-minute limits. |

Rotate the admin password:

```bash
cd web
python -m app.hashing password   # prints a new scrypt hash
# paste it into config.toml -> [admin] password_hash, then commit and redeploy
```

`data/` (the SQLite database) is git-ignored.

## API

All request and response bodies are JSON. There is no frontend and no
cookie/session auth.

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/api/health` | none | Health check used by Render. |
| `POST` | `/api/v1/obfuscate` | `X-API-Key` | Obfuscate a script (single-line output). |
| `POST` | `/admin/keys` | `X-Admin-Password` | Create an API key (returned once). |
| `GET` | `/admin/keys` | `X-Admin-Password` | List keys (prefixes and metadata only). |
| `DELETE` | `/admin/keys/{id}` | `X-Admin-Password` | Revoke a key. |
| `GET` | `/admin/diagnostics` | `X-Admin-Password` | Check the deploy: executable, Luau tools, and a live test obfuscation. |

### Create an API key

```bash
curl -X POST https://YOUR-SERVICE.onrender.com/admin/keys \
  -H "X-Admin-Password: YOUR_ADMIN_PASSWORD" \
  -H "Content-Type: application/json" \
  -d '{"name": "my-tool"}'
```

Response (`201`):

```json
{
  "id": 1,
  "name": "my-tool",
  "key": "hydra_sk_...",
  "prefix": "hydra_sk_abcd1234",
  "created_at": "2026-01-01T00:00:00+00:00"
}
```

Copy the `key` now - it cannot be retrieved again (only its SHA-256 hash is
stored).

### Obfuscate

```bash
curl -X POST https://YOUR-SERVICE.onrender.com/api/v1/obfuscate \
  -H "X-API-Key: hydra_sk_..." \
  -H "Content-Type: application/json" \
  -d '{"script": "local x = 1\nprint(x + 2)"}'
```
curl -X POST https://hydra-web-sd2a.onrender.com/api/v1/obfuscate \
  -H "X-API-Key: hydra_sk_3D29SseQpJ29zOJDOWDsj3Lh87WrSSIqVbyXNRXSuDA" \
  -H "Content-Type: application/json" \
  -d '{"script": "print"yo"' }
Response (`200`):

```json
{
  "job_id": 1,
  "code": "local llIlllIIIlIIlllllIIlll=...",
  "duration_ms": 84
}
```

Errors: `401` bad/missing key, `413` script or body too large, `422`
script could not be obfuscated (the detail names the reason), `429` rate
limited, `503` all workers busy, `504` obfuscation timed out.

The service retries failed builds with progressively simpler HYDRA settings
(base profile, then base with no VVM junk), so scripts that trip a strong
profile still get obfuscated. Scripts that are not valid Lua/Luau cannot be
obfuscated and return `422` with a clear reason.

### List / revoke keys

```bash
curl https://YOUR-SERVICE.onrender.com/admin/keys \
  -H "X-Admin-Password: YOUR_ADMIN_PASSWORD"

curl -X DELETE https://YOUR-SERVICE.onrender.com/admin/keys/1 \
  -H "X-Admin-Password: YOUR_ADMIN_PASSWORD"
```

## Security notes

- API keys are 256-bit random tokens; only their SHA-256 hash is stored.
  Lookup is constant-shape and keys never appear in logs.
- The admin password is verified with scrypt (memory-hard) using
  `hashlib.scrypt`; the plaintext password is never stored.
- `hydra` runs as a child process with a fixed argument list (no shell), a
  stripped environment, a private temporary directory, a timeout, and - on
  Linux - CPU, address-space, file-size and file-descriptor limits via
  `prlimit`. The whole process group is killed on timeout.
- Request bodies are capped both by `Content-Length` and while streaming.
- SQLite access uses parameterized statements only.
- Rate limits protect the obfuscator, admin auth and invalid key attempts.
- No script content is persisted; only SHA-256 hashes, sizes and timings.
- Responses include `nosniff`, `DENY` framing, no-referrer, no-store and a
  restrictive CSP.

The service is designed to run as a **single instance** (SQLite plus a
persistent disk). Do not scale it to multiple instances; the disk cannot be
shared and rate limits are per process.

## Deploy to Render

### 1. Create and push the GitHub repository

Make `web/` its own repository (recommended, so `render.yaml` is at the
repository root):

```bash
cd web
git init
git add .
git commit -m "HYDRA obfuscation API"
git branch -M main

# Create an empty repo on GitHub first (no README, no .gitignore), then:
git remote add origin git@github.com:hydraobfobf/hydra-web.git
git push -u origin main
```

Or with the GitHub CLI:

```bash
cd web
gh repo create hydra-web --private --source=. --remote=origin --push
```

### 2. Deploy

**Option A - Blueprint (uses `render.yaml`)**

1. In the Render Dashboard: **New > Blueprint**.
2. Connect the GitHub repository and apply the blueprint.
3. Render creates the web service plus a 1 GB persistent disk mounted at
   `/opt/render/project/src/data` (where `data/hydra.db` lives).

**Option B - Manual web service**

1. **New > Web Service**, pick the repository.
2. Language: **Python**.
3. Build Command:
   `pip install -r requirements.txt && chmod +x executable/hydra executable/linux/luau executable/linux/luau-ast executable/linux/luau-compile`
4. Start Command: `python -m app`
5. Health Check Path: `/api/health`
6. Add a **Disk**: mount path `/opt/render/project/src/data`, 1 GB.

### Render notes

- The service listens on port `10000`, Render's default `PORT`. If you change
  the port in the Render dashboard, update `[server] port` in `config.toml`.
- A persistent disk requires a paid instance type. On the free plan there is
  no disk, so the SQLite database (and all API keys) is wiped on every
  deploy/restart - use a paid plan or an external database for persistence.
- Attaching a disk disables zero-downtime deploys: expect a few seconds of
  downtime per deploy.
- `.python-version` pins Python `3.12`. If Render does not pick it up, set
  the Python version in the service settings.
- Back up `data/hydra.db` (or rely on Render's daily disk snapshots).

### Troubleshooting a deploy

If every request fails, check which code is live and what the server sees:

```bash
curl https://YOUR-SERVICE.onrender.com/api/health
# {"status":"ok","version":"1.1.0"}  <- empty/no version means an old deploy

curl https://YOUR-SERVICE.onrender.com/admin/diagnostics \
  -H "X-Admin-Password: YOUR_ADMIN_PASSWORD"
```

`/admin/diagnostics` reports the executable and Luau toolchain paths and runs
a real test obfuscation. If `test_obfuscation.ok` is false, its `reason` says
what failed. A `422` response from `/api/v1/obfuscate` also includes the
reason in `detail`.

## The `hydra` executable

`executable/hydra` is a Linux x86_64 build of the HYDRA obfuscator (from
this repository's Rust source), suitable for Render. `executable/hydra-macos`
is included for local development on Apple Silicon.

HYDRA requires the Luau toolchain (`luau`, `luau-ast`, `luau-compile`) to
run. The Linux builds (Luau 0.749, as recommended by HYDRA) are committed in
`executable/linux/` and passed to hydra with `--bin-dir` (configured in
`config.toml`). On macOS, `macos_bin_dir` is empty, so hydra uses its own
default search (e.g. the HYDRA repository's `binaries/macos`).

If you rebuild HYDRA, replace the binary and keep the executable bit:

```bash
# On Linux:
cargo build --release --target x86_64-unknown-linux-gnu
cp target/x86_64-unknown-linux-gnu/release/hydra web/executable/hydra
chmod +x web/executable/hydra
```

The `render.yaml` build command also runs `chmod +x` on the binaries in case
the executable bit is lost when the repository is cloned.

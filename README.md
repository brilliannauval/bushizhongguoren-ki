# SecureBox

SecureBox is an educational web application for saving a user's profile and files, then comparing three legacy cipher implementations. It combines a static browser interface with a versioned FastAPI API, background processing, and private object storage.

**Use synthetic data only.** The project is an assignment/demo, not a production personal-data service, end-to-end encrypted vault, or legal-compliance certification. Do not upload real ID cards, account credentials, or other sensitive information. RC4 and DES are obsolete and are included for comparison only.

## Features

- Local account registration, sign-in, profile snapshots, and account deletion.
- Owner-scoped file upload, listing, ciphertext preview/download, and deletion.
- Publication discovery, access requests, approval, encrypted key-package exchange, and revocable grants.
- Self-signed RSA PDF signing, encrypted signed-copy storage, download, and verification.
- Background jobs create AES, DES, and RC4 comparison variants and report benchmark results.
- The browser UI is served by FastAPI; the API is versioned under `/api/v1`.
- Docker Compose uses PostgreSQL and a private Docker volume. Running directly with Python uses SQLite and a local object directory by default.
- Input checks validate the filename, extension, declared MIME type, file signature, and relevant document structure before processing.

### Data handled by the demo

The app stores account usernames and password verifiers, session/security metadata, optional profile fields (contact email, phone, address, date of birth, and national ID), uploaded files, publication metadata, access requests, encrypted key material, and job/benchmark metadata. Identity cards and uploaded documents can contain highly sensitive personal information even when the rest of the app is configured securely. Use fabricated values and sample files only.

## Tech Stack

| Area | Technology |
|---|---|
| API and app server | Python 3.13 container, FastAPI, Starlette, Uvicorn |
| Browser UI | HTML, CSS, and JavaScript; no frontend build step |
| Database and migrations | PostgreSQL 16 in local Compose, SQLAlchemy, Alembic |
| Local gateway | NGINX in Docker Compose; it proxies requests to FastAPI |
| File storage | Private local object directory or Docker volume |
| Cryptography | x86-64 assembly routines with PyCryptodome as a labeled fallback; PyCryptodome also provides AES-GCM envelopes |
| File validation | Pillow for images, pypdf for PDFs, bounded ZIP/XML checks for DOCX/XLSX, and `ffprobe` for MP4 |
| Tests | pytest and FastAPI/httpx test clients |

The Docker image compiles the native shared library from the assembly source. The generated `libcrypto_asm.so` is a build artifact; keep the source files and `Makefile` in version control instead.

## How the application is arranged

```text
Browser -- FastAPI (direct Python) or NGINX then FastAPI (Docker Compose)
FastAPI -- SQLite or PostgreSQL
        -- private object directory
        -- background worker and isolated crypto subprocess
```

In the local Compose setup, NGINX is the only published container. FastAPI serves the UI and API behind it. The worker runs with the FastAPI service and uses database-backed job records. The cryptography routines run in a separate child process so a native fault can be contained and the operation retried with the labeled Python backend.

### Project structure

```text
securebox/
  api/                 Routes, request schemas, auth dependencies, middleware, errors
  domain/              Domain-level errors
  jobs/                Upload, benchmark, expiry, and cleanup worker logic
  services/            Reusable item/profile/sharing operations
  crypto_ext/          DB-free A2 sharing and A3 PDF-signing primitives
  crypto_vault.py      Local adapter that persists only wrapped key material
  vault.py             Optional HTTP vault client and shared vault contract
  static/              Browser UI, privacy page, styles, and JavaScript
  crypto_asm/          Assembly source, Python bindings, and Makefile
  config.py            Environment configuration and startup validation
  crypto.py            Backend selection, subprocess isolation, fallback, benchmarks
  database.py          SQLAlchemy engine and database sessions
  envelope.py          AES-GCM object/metadata envelopes and key wrapping
  main.py              FastAPI application composition and static UI mounting
  models.py            Database models
  security.py          Password/session and rate-limit helpers
  storage.py           Private local object storage
  validation.py        Upload validation
migrations/            Alembic migration environment and schema revisions
nginx/                 Local reverse-proxy configuration
scripts/               Local startup and container entrypoint scripts
tests/                 API, validation, crypto, readiness, and security tests
Dockerfile             Multi-stage image build; compiles assembly in the build stage
compose.yaml           Local PostgreSQL, FastAPI, and NGINX services
requirements.txt       Pinned Python dependencies
alembic.ini            Alembic configuration
pytest.ini             pytest configuration
```

## Encryption model and limitations

For each accepted file or profile snapshot, the worker creates three comparison variants:

| Label | Comparison algorithm |
|---|---|
| AES | AES-128-CBC with PKCS#7 padding |
| DES | DES-CBC with PKCS#7 padding |
| RC4 | RC4 stream cipher |

The comparison ciphertext, its algorithm key/IV material, temporary upload data, and private metadata are protected with AES-256-GCM. Payload envelopes use a random data-encryption key wrapped by `KEK_V1`; metadata is encrypted directly with `KEK_V1`. This authenticated layer protects stored bytes and metadata. The application server holds the wrapping key and processes plaintext, so this is **not end-to-end encryption**.

Assignment 2 sharing encrypts each approved copy with a grant-specific AES-256-GCM key and wraps that key for the recipient's RSA-2048 public key. The local vault adapter stores private keys and grant keys only as authenticated envelopes protected by a separate `KEY_KEK_V1`. The publisher exports the `.sbkey` package and sends it to the requester through a separate channel. The server validates imports and opens content, so sharing is server-managed rather than end-to-end encrypted.

AES-CBC by itself does not authenticate ciphertext. DES and RC4 are broken/obsolete choices and must not protect real data. Do not use benchmark results as a security comparison. Assembly is used only when the runtime is Linux x86-64, the required AES-NI/SSE4.1 CPU flags are present, and native known-answer checks pass. Otherwise the app uses PyCryptodome and labels the backend. A successful image build does not prove the deployment CPU supports the assembly path; check `/api/v1/health` and its `assembly_ready`, `assembly_status`, and `crypto_backend` values before presenting assembly measurements.

### Accepted uploads

The extension, MIME type, and actual file structure must agree. The app applies these per-file caps:

| Type | Extensions | Maximum size |
|---|---|---:|
| Image | `.jpg`, `.jpeg`, `.png` | 5 MiB |
| PDF | `.pdf` | 10 MiB |
| Word | `.docx` | 10 MiB |
| Excel | `.xlsx` | 10 MiB |
| Video | `.mp4` | 20 MiB |

MP4 validation requires `ffprobe`; the current checks also limit video duration to 10 minutes and dimensions to 1920×1080. Office documents are checked for unsafe/external content and archive expansion limits. Profile snapshots are limited to 64 KiB. A configurable total upload limit and per-user storage quota may impose lower limits.

## Run locally with Docker

### Requirements

- Docker Engine or Docker Desktop with Docker Compose v2.
- A shell that can run the repository scripts. On Windows, use WSL2 or another Unix-compatible shell.
- Python 3 in that shell to generate the initial `.env`.
- An x86-64 Docker build environment: the current Dockerfile compiles x86-64 assembly and is not an ARM-native image build.

From the project root, start the full stack:

```sh
./scripts/dev-up.sh
```

On its first run, the script creates a private, mode-600 `.env` with local database and application secrets, then builds and starts PostgreSQL, FastAPI, and NGINX. The default browser address is [http://localhost:8080](http://localhost:8080); the script prints the actual address if you configure another port. Local registration is open for convenience. Use synthetic data only.

Useful commands:

```sh
docker compose ps
docker compose logs -f securebox
docker compose down
```

`docker compose down` keeps the database and file volumes. To permanently erase local demo data as well, run `docker compose down --volumes`. If port 8080 is already occupied, set `SECUREBOX_HTTP_PORT=8081` in the local `.env` and run `docker compose up --build -d` again.

The local stack stores PostgreSQL and objects in Docker volumes. Keep those volumes and `.env` private. If Docker reports an overlapping subnet, set `SECUREBOX_DOCKER_SUBNET`, `SECUREBOX_GATEWAY_IP`, `SECUREBOX_APP_IP`, and `SECUREBOX_DB_IP` in `.env` to an unused private subnet and addresses within it.

## Run directly on Windows with PowerShell

Use Python 3.12 (64-bit). From the project root, create a virtual environment and install the dependencies once:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Start the app from PowerShell:

```powershell
.\.venv\Scripts\python.exe .\scripts\dev-up.py
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000) and press `Ctrl+C` in PowerShell to stop the server. The launcher runs Alembic migrations and saves development keys in `var/windows.env`. Keep that file alongside the SQLite database in `var/securebox.db` and the objects in `var/objects` to preserve access across restarts.

## Run directly with Python on Linux or WSL2

For the complete local feature set, use Python 3.12+, Linux x86-64, GNU Make/GCC, and FFmpeg (which provides `ffprobe`). The assembly build targets Linux x86-64. On unsupported CPU/OS combinations, the application can use the PyCryptodome fallback.

On Ubuntu/WSL, install system tools, create a virtual environment, install Python packages, and build the native library:

```sh
sudo apt-get update
sudo apt-get install -y build-essential ffmpeg
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
make -C securebox/crypto_asm
```

Configure a local SQLite database and object directory. Generate and keep stable development keys if you want existing local objects to remain readable after restarting the app:

```sh
mkdir -p var/objects
export APP_ENV=development
export DATABASE_URL=sqlite:///./var/securebox.db
export OBJECT_DIR=./var/objects
export KEK_V1="$(python -c 'import base64,secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("="))')"
export RATE_LIMIT_PEPPER_V1="$(python -c 'import base64,secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("="))')"
alembic upgrade head
uvicorn securebox.main:app --reload
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000). In development, missing `KEK_V1`, `KEY_KEK_V1`, and `RATE_LIMIT_PEPPER_V1` are generated temporarily at startup; encrypted data and private signing keys may become unreadable after a restart if you do not set persistent values. Keep local database and object files private.

## Configuration reference

Docker Compose supplies the development settings. For local development, the app reads these environment variables:

| Variable | Purpose and requirement |
|---|---|
| `APP_ENV` | Use `development` locally. Both launchers set it. |
| `DATABASE_URL` | Defaults to local SQLite. Docker Compose supplies the local PostgreSQL URL. |
| `OBJECT_DIR` | Local private object directory; defaults to `./var/objects`. |
| `KEK_V1` | Persistent base64url encoding of exactly 32 random bytes. Required outside development. Back it up separately from database/object backups; losing or rotating it without migration makes stored data unreadable. |
| `KEY_KEK_V1` | Persistent base64url encoding of exactly 32 random bytes, distinct from `KEK_V1`. Wraps private encryption/signing and grant keys. Back it up separately; losing it makes those keys unreadable. |
| `RATE_LIMIT_PEPPER_V1` | Persistent base64url encoding of exactly 32 random bytes. Required outside development. |
| `VAULT_BASE_URL` / `VAULT_SERVICE_TOKEN` | Optional external vault endpoint and service token. Configure both to use the HTTP vault; otherwise the local crypto adapter is used. |
| `REGISTRATION_MODE` | `open`, `invite`, or `closed`; defaults to `open` for local development. |
| `INVITATION_CODE` | Invitation code for `invite` registration. |
| `MAX_UPLOAD_BYTES` | Global upload cap; defaults to 20 MiB. Per-format limits in this README still apply. |
| `USER_STORAGE_LIMIT_BYTES` | Per-user storage limit; defaults to 100 MiB. |
| `ITEM_TTL_DAYS` | Item retention period; defaults to 30 days. |
| `BACKUP_RETENTION_DAYS` | Retention value shown in the privacy information; defaults to 30 days. The app does not create or schedule backups. |
| `CONTROLLER_NAME`, `PRIVACY_CONTACT` | Name and contact displayed on the privacy page. |

Never commit populated environment files, credentials, wrapping keys, or database/object data.

## API and testing

- Interactive OpenAPI: `/api/docs`
- OpenAPI JSON: `/api/openapi.json`
- Readiness and runtime crypto status: `/api/v1/health`
- Public runtime and privacy information: `/api/v1/config`, `/api/v1/privacy`
- Main API groups: `/api/v1/auth/*`, `/api/v1/me`, `/api/v1/me/profile`, `/api/v1/files`, `/api/v1/items/*`, `/api/v1/publications/*`, `/api/v1/requests/*`, `/api/v1/grants/*`, `/api/v1/me/keys`, `/api/v1/signatures/*`, `/api/v1/jobs/*`, and `/api/v1/benchmark-runs/*`.

To sign a stored PDF, register a key with `POST /api/v1/me/keys` using `{"password":"...","purpose":"signing"}`, then sign it with `POST /api/v1/items/{item_id}/signatures`. The signed copy is stored separately under `KEK_V1`; use `GET /api/v1/signatures/{signature_id}/download` and `/verify` to retrieve and verify it. Signatures are not automatically included when sharing the original item through Assignment 2; signed copies must be downloaded and uploaded as a separate item before sharing.

The API uses same-origin session cookies and CSRF checks for state-changing browser requests. User records and objects are owner-scoped. Passwords are stored as password verifiers, not plaintext. Do not put private data or secrets in issue reports, screenshots, or logs.

Run the test suite from the repository root after installing `requirements.txt`:

```sh
python -m pytest -q
```

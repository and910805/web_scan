# WeakScan

WeakScan is a website and API weak-scanning platform built as an async job system.

- `backend/`: Django + DRF API, Celery tasks, credits, PDF reporting
- `frontend/`: Next.js dashboard for submitting scans and polling status
- `scanner/`: reserved for future source-code scanning work
- `Dockerfile`: backend image for Django web and Celery worker
- `docker-compose.yml`: local development stack

## Reading a report responsibly

A completed job tells you that processing ended. It does not establish that a service is secure. A reviewer should record which observations were confirmed, which are still uncertain and which parts of the agreed scope were outside the review.

Before sharing a PDF, remove private URLs, identifiers, credentials and any customer information. Keep unredacted reports in an approved location with a named owner and a retention period. The [roadmap](ROADMAP.md) describes planned work, which may differ from the current release.

## What It Does

Current scan modes:

- `web`: baseline website checks
- `api`: baseline API checks

Current checks include:

- HTTP status and response inspection
- security headers
- TLS certificate inspection
- cookie attribute checks (`Secure`, `HttpOnly`, `SameSite`)
- dangerous HTTP method detection
- HTTP to HTTPS redirect checks
- verbose error disclosure checks
- common sensitive paths such as `/.env` and `/.git/config`
- common discovery files such as `robots.txt` and `sitemap.xml`
- common API/docs paths such as `/swagger` and `/openapi.json`
- basic CORS signals for API scans
- historical comparison against the previous completed scan
- API schema analysis for exposed OpenAPI or Swagger documents
- ignore rules for accepted findings
- scheduled rescans
- notification hooks for scan completion

This is not a full OWASP scanner yet. It is a lightweight async weak-scan platform intended to be extended.

Roadmap and implementation status:

- see [ROADMAP.md](./ROADMAP.md)

## Architecture

- `frontend` sends scan requests to Django
- Django creates a `ScanJob`
- Celery worker runs the scan in the background
- results are stored in PostgreSQL
- PDF report is generated and exposed through the API

## API Flow

1. Authenticate with JWT via `POST /api/auth/token/`
2. Submit a scan via `POST /api/scans/`
3. Poll `GET /api/scans/{id}/`
4. Download `GET /api/scans/{id}/report/`

Example request:

```json
{
  "project_name": "customer-portal",
  "scan_type": "web",
  "target_url": "https://example.com"
}
```

## Local Development

1. Copy `.env.example` to `.env`
2. Keep real secrets only in local env files such as `.env` or `.env.local`
3. Do not commit or push any file that contains real credentials, tokens, or production URLs. Only commit `.env.example` with placeholder values.
4. Start services:

```bash
docker compose up --build
```

5. Run migrations and create an admin user:

```bash
docker compose exec web python manage.py migrate
docker compose exec web python manage.py createsuperuser
```

Local URLs:

- Frontend: `http://localhost:3000`
- Backend API: `http://localhost:8000/api`

## Zeabur Deployment

Create these services first:

1. `PostgreSQL`
2. `Redis`

Then create these app services:

1. `web`
2. `worker`
3. `frontend`

### Web Service

- Root Directory: `/`
- Build source: repository root
- Uses repo root `Dockerfile`
- Public: yes
- Start Command:

```bash
sh /app/backend/scripts/start-web.sh
```

Required env:

```env
DATABASE_URL=postgresql://<user>:<password>@<host>:<port>/<db>
REDIS_URL=redis://:<password>@<host>:<port>/0
CELERY_BROKER_URL=redis://:<password>@<host>:<port>/0
CELERY_RESULT_BACKEND=redis://:<password>@<host>:<port>/1
DJANGO_SECRET_KEY=<your-secret>
DJANGO_DEBUG=False
DJANGO_ALLOWED_HOSTS=your-backend-domain
CORS_ALLOWED_ORIGINS=https://your-frontend-domain
DEFAULT_USER_CREDITS=1
```

Notes:

- `DJANGO_ALLOWED_HOSTS` does not include `https://`
- `CORS_ALLOWED_ORIGINS` must include `https://`

### Worker Service

- Root Directory: `/`
- Build source: repository root
- Uses repo root `Dockerfile`
- Public: no
- Start Command:

```bash
sh /app/backend/scripts/start-worker.sh
```

Required env:

```env
DATABASE_URL=postgresql://<user>:<password>@<host>:<port>/<db>
REDIS_URL=redis://:<password>@<host>:<port>/0
CELERY_BROKER_URL=redis://:<password>@<host>:<port>/0
CELERY_RESULT_BACKEND=redis://:<password>@<host>:<port>/1
DJANGO_SECRET_KEY=<same-secret-as-web>
DJANGO_DEBUG=False
DJANGO_ALLOWED_HOSTS=your-backend-domain
DEFAULT_USER_CREDITS=1
CELERY_CONCURRENCY=4
```

### Frontend Service

- Root Directory: `frontend`
- Build source: `frontend/`
- Use the `frontend/Dockerfile`
- Public: yes
- Do not use repo root `Dockerfile`
- Start command is already defined by the frontend Docker image

Required env:

```env
NEXT_PUBLIC_API_BASE_URL=https://your-backend-domain/api
NEXT_PUBLIC_GOOGLE_CLIENT_ID=your-google-oauth-client-id
```

Important notes:

- The frontend service should be deployed through `zeabur.json` or by explicitly selecting `frontend/Dockerfile`
- This avoids Zeabur Node auto-detection paths that may try to run `npm update -g npm`
- If you create the service manually, keep `frontend` as the Root Directory

## Example Zeabur Mapping

If your domains are:

- frontend: `https://web-scan-front.zeabur.app`
- backend: `https://web-scan-web.zeabur.app`

Then use:

```env
DJANGO_ALLOWED_HOSTS=web-scan-web.zeabur.app
CORS_ALLOWED_ORIGINS=https://web-scan-front.zeabur.app
NEXT_PUBLIC_API_BASE_URL=https://web-scan-web.zeabur.app/api
NEXT_PUBLIC_GOOGLE_CLIENT_ID=<your-google-client-id>
```

Backend auth env:

```env
GOOGLE_OAUTH_CLIENT_ID=<same-google-client-id>
```

## Authentication

Available endpoints:

- `POST /api/auth/register/`
- `POST /api/auth/token/`
- `POST /api/auth/token/refresh/`
- `POST /api/auth/google/`
- `GET /api/auth/me/`

Scan management endpoints:

- `GET /api/scans/`
- `POST /api/scans/`
- `GET /api/scans/trends/`
- `GET /api/scans/{id}/`
- `GET /api/scans/{id}/report/`
- `GET /api/ignore-rules/`
- `POST /api/ignore-rules/`
- `GET /api/scheduled-scans/`
- `POST /api/scheduled-scans/`
- `POST /api/scheduled-scans/run_due/`
- `GET /api/notification-hooks/`
- `POST /api/notification-hooks/`

Frontend pages:

- `/login`
- `/register`

## Google OAuth Setup

You need to create the Google OAuth client yourself in Google Cloud Console.

Recommended type:

- OAuth Client Type: `Web application`

Authorized JavaScript origins:

- `https://web-scan-front.zeabur.app`
- `http://localhost:3000`

Authorized redirect URIs:

- not required for the current Google Identity Services button flow

Use the generated client id in both:

- `GOOGLE_OAUTH_CLIENT_ID` on backend
- `NEXT_PUBLIC_GOOGLE_CLIENT_ID` on frontend

## Credits

- each scan deducts 1 credit
- new users receive `DEFAULT_USER_CREDITS` and the default starter value is `1`

## Scheduled Scan Runner

To enqueue due recurring scans manually:

```bash
python backend/manage.py run_scheduled_scans
```

## Payment Webhook

Placeholder endpoint:

- `POST /api/payments/ecpay/webhook/`

This endpoint exists, but production-safe ECPay validation and credit top-up logic still need to be implemented.

## Current Limits

- current scanner is baseline only
- no OWASP ZAP integration yet
- no SonarQube-style source-code scanning yet
- frontend currently expects a JWT access token pasted manually

## Next Recommended Steps

1. Add a proper login flow in the frontend
2. Add OWASP ZAP integration as an advanced scan mode
3. Add issue detail pages instead of summary-only reporting
4. Add payment top-up logic for credits

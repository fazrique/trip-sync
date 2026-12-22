# trip-sync

Sync server for the Trip planner. One JSON document per trip code, saved with a version number so two phones
can't overwrite each other blindly. No accounts: whoever has the link has the trip.

- `GET /t/<code>` → `{version, state}`
- `PUT /t/<code>` with `{version, state}` → `{version}` or **409** with the newer document

Deploy on Railway (New project → GitHub repo → Generate domain). Add a **Volume** at `/app/data` so trips survive redeploys.
Put the domain into `index.html` of the Trip page (`const API = "https://…"`).

## Free hosting without a disk (Render)
Render's free web service has no persistent disk, so use a free Upstash Redis for storage:
1. upstash.com → sign in with GitHub → Create database (Redis, free, any region) → copy **UPSTASH_REDIS_REST_URL** and **UPSTASH_REDIS_REST_TOKEN** from the REST API box.
2. Render → your service → Environment → add both variables → Save (it redeploys).
3. `GET /` shows `"storage":"upstash"` when it's on. Without the variables it falls back to a local file (fine on your laptop or Fly.io with a volume).

# CLAUDE.md

Notes for AI coding assistants working on TrackITk12, a Flask device check-out tracker for K-12 schools. See README.md for features and setup.

## Stack

- Python 3.12, Flask 3.1, Flask-SQLAlchemy, Flask-Login, Flask-WTF (CSRF on everywhere), Flask-Limiter, Flask-Mail, Flask-APScheduler, Flask-Migrate (Alembic), Bootstrap 5 templates.
- Dependencies are managed with **uv** (`pyproject.toml` + `uv.lock`). Use `uv add` / `uv remove`, never pip. There is no requirements.txt.
- Entry point: `main.py` (`create_app()`, `load_user`, scheduler start). Config: `config.py` (`development`, `production`, `testing`, chosen by `FLASK_ENV`).
- Almost all routes live in one blueprint in `application/routes.py`. Models in `application/models.py`, forms in `application/forms.py`, encryption/hash helpers in `application/utils.py`, scheduled jobs in `application/scheduled_jobs.py`.

## Commands

```bash
uv sync                                   # install dependencies
flask --app main.py run                   # dev server (port 5000; use --port 5001 if taken)
uv run pytest -q                          # run the test suite
flask --app main.py db migrate -m "..."   # create a migration
flask --app main.py db upgrade            # apply migrations
python copy2production.py --dry-run       # preview copying committed changes to ../trackitk12
```

## The database is shared — be careful

The dev folder (`trackitk12_dev`) and the production folder (`../trackitk12`) point at the **same MySQL database** through their `.env` files. Running `db upgrade`, `db downgrade`, seed scripts or any write against the configured database changes production data. Ask the user before doing any of these; prefer letting them run migrations themselves. Test migrations against a scratch SQLite database instead.

The full migration chain does not run on an empty SQLite database (an early migration alters `device` before it exists). To test a new migration: `db.create_all()`, drop the new column, `flask db stamp <previous revision>`, then upgrade/downgrade.

## Secrets

- Never print, log or copy `.env` values into output. `.env` is never committed and never copied to production by `copy2production.py`.
- `ENCRYPTION_KEY` encrypts saved PII and FTP credentials (Fernet). It falls back to `SECRET_KEY`. It must never change once data exists, or that data can't be decrypted. Emails are looked up by HMAC hash, not by the encrypted value.

## Deploying

`copy2production.py` copies files changed in recent commits to `../trackitk12`, with backups in `../trackitk12_deploy_backups/`. It refuses to run if dev has uncommitted changes or if production files were edited in place. Commit only when the user asks.

## Conventions

### Line endings
Many files use **CRLF** (e.g. `application/models.py` and several templates such as `base.html`, `login.html`, `patrons.html`, `users.html`); others use LF. Keep each file's existing line endings when editing — don't let a script rewrite a CRLF file as LF.

### Access control
- Roles are checked by role **name**, never by role id: `current_user.is_admin` ("admin") and `current_user.is_tech_role` ("specialist" or "technician"). In routes, call `is_admin()` / `is_tech_role()`, which abort with 403. Other users are "staff".
- Devices list, device search/export, Check-Out Station and Collection are admin + tech only. Only admins save user accounts; techs may view Edit User for themselves and their own site.
- **Non-admins are locked to their own site.** Use the helpers at the top of `routes.py` rather than filtering by hand:
  - `_site_limit()` — the user's site id, or `None` for admins.
  - `_site_filter_arg()` — the site filter for list/dashboard pages (forced to own site for non-admins).
  - `_require_site_access(site_id)` — 403 if the record belongs to another site.
  - `_visible_sites()`, `_visible_patrons()`, `_assignable_patron(patron_id)`.
- Query-string ids go through `_id_arg()`. Deleting something still referenced uses `_in_use_message()` to refuse with a message instead of failing.

### Sessions and login
- `User.get_id()` returns `"<id>:<token>"`, where the token is derived from the password hash. `main.load_user` rejects inactive users and stale tokens, so a password change or deactivation ends other sessions. After a user changes **their own** password, call `_refresh_own_session()` so they stay signed in.
- Every login failure uses `LOGIN_FAILED_MESSAGE` (don't reveal whether an account exists). Lockout: `LOCKOUT_ATTEMPTS` / `LOCKOUT_MINUTES`, stored in `User.locked_until`.
- Log Out is POST-only (a form with `csrf_token`), never a link.

### Templates and JavaScript
- The Content Security Policy uses a per-request nonce: every inline `<script>` needs `nonce="{{ csp_nonce }}"`. Inline event handlers (`onclick=`, `onsubmit=` ...) are blocked — attach listeners in a nonced script.
- When JavaScript builds HTML from data (patron names, file names, server messages), escape it with the page's `esc()` helper before inserting it.
- Don't add third-party scripts; the CSP blocks them.
- Every POST form needs `{{ csrf_token() }}` (or `form.hidden_tag()`).

### Devices
- Checked out = `assigned_to_id` set and `return_at` empty. Checking in sets `return_at` and keeps `assigned_to_id` (history of who had it). Overdue = checked out and `due_date` before today. Use the helpers `_checked_out()`, `_overdue()`, `_today()` and `_device_list_query()` so list, export, and reminders agree.
- Device conditions come from `DEVICE_CONDITIONS` in `forms.py` (shared by the form and CSV import).
- Assign, return and check-in actions write a `DeviceHistory` row.

### Imports and exports
- Patron imports (manual upload, FTP button, scheduled FTP) all go through `_import_patrons()`; bad rows are skipped and reported. User imports go through `_import_users()`, which validates every row before saving. FTP imports go through `_ftp_import()`.
- CSV exports pass every value through `_csv_safe()` (formula-injection guard).
- Column reference for uploads: `docs/bulk-upload-reference.md` — update it when import columns change.

### Scheduler
`_start_scheduler()` in `main.py` takes a file lock (`instance/scheduler.lock`) so only one worker runs jobs; it is skipped in tests and when `RUN_SCHEDULER=false`. Jobs run outside a request, so they must use `scheduler.app.app_context()`.

## Tests

- `tests/conftest.py` provides the `app` (in-memory SQLite, CSRF and rate limits off), `client`, `db_objs` (factory for sites, users, patrons, devices…) and `login_as(app, client, user_id)` fixtures/helpers.
- Add a test for every bug fix or feature, in the matching file (`test_bug_fixes.py`, `test_risky_behavior.py`, `test_new_features.py`, `test_security.py`, `test_routes.py`). Keep the whole suite passing.

## Changelog

Add an entry to the top of `CHANGELOG.md` for user-visible changes (Keep a Changelog style: Added / Changed / Fixed / Security). The app shows the newest `## [x.y.z]` version from the changelog as its version number, so keep that heading format.

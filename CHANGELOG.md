# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).


## [2006.0.12] - 2026-12-12

> **Upgrade notes**
> - Run `flask --app main.py db upgrade` — two new migrations add `user.locked_until` (`9c1d2e3f4a5b`) and `device.due_date` (`a7b8c9d0e1f2`). Dev and production share one database, so run it once.
> - Run `uv sync` — `dotenv` was replaced with `python-dotenv`.
> - Everyone is signed out once after upgrading (sessions now carry a password-bound token; old sessions are rejected).
> - Set `ENCRYPTION_KEY` in `.env` to the **current** `SECRET_KEY` value on an existing install. Saved PII and FTP credentials are encrypted with it, so it must never change once data exists; after that, `SECRET_KEY` can be rotated on its own.
> - Use `python copy2production.py` (see README) to copy committed changes to the production folder.

### Added
- **Due dates and overdue devices**: devices have an optional due date, set when adding/editing a device, when assigning from the patron page, on the Check-Out Station, or by a `due_date` column in the device CSV import. Devices still checked out after their due date are overdue: the dashboard shows an alert banner with the count, the Devices list has an "Overdue" status filter and a Due column, and the patron page shows each device's due date.
- **Overdue reminder emails**: an "Email Reminders" button on the Devices list (with the Overdue filter applied) sends one email per patron listing all their overdue devices, over a single SMTP connection. Patrons without an email address are skipped and counted in the result message.
- **CSV export**: "Export CSV" buttons on the Devices and Patrons lists download exactly the rows the current search and filters show. Values that a spreadsheet would run as a formula (starting with `=`, `+`, `-`, `@`) are prefixed with an apostrophe, and the file opens in Excel with accents intact.
- **Check-Out Station** (sidebar, admins and technicians): a scan-driven page for handing out devices fast — scan or type a patron badge, then scan device serials or asset tags one after another. The due date stays set between scans, and a list of your recent check-outs is shown.
- **Collection** (sidebar, admins and technicians): an end-of-year return page. Scan a device to check it in; the page shows how many devices are returned vs. still out since a chosen start date (default: two weeks ago), broken down by site and grade, plus a list of outstanding devices.
- **Account lockout**: 5 failed logins lock the account for 15 minutes. Admins can unlock it early from Edit User.
- **Scheduled FTP import** (sites, users and patrons CSVs) now actually runs on the days/times configured on the Organization page (it was saved but never executed), records the last run time and status, and logs failures in the upload history.
- Scheduler runs in only one Gunicorn worker (lock file `instance/scheduler.lock`); set `RUN_SCHEDULER=false` in any other copy of the app that shares the same database.
- `copy2production.py`: copies files changed in recent commits from the dev folder to the production folder, with a dry run, backups of every replaced file, and refusal to overwrite files edited directly in production. Never copies `.env`, `instance/`, the virtualenv, databases or uploads.
- Tests for every fix and feature below (146 tests).

### Changed
- **Site restriction**: non-admin users only see and change devices, patrons, users and dashboard data for their own site. "All Sites" is offered to admins only.
- **Role access**: the Devices list, device search, device export, Check-Out Station and Collection are for admins and technicians only; staff accounts no longer see them.
- Technicians can view, but not save, Edit User — and only for themselves or users at their own site. Only admins change user accounts.
- Checking a device in keeps the link to the patron who returned it (only the return date is set), so device history shows who had it last.
- Assigning, returning and checking in devices is now recorded in the device history.
- Every failed login shows the same message ("Login failed. Please check your credentials…", which also explains the lockout), whether the account doesn't exist, is inactive, locked, or the password is wrong, so the login page no longer reveals which emails have accounts.
- Log Out is now a button that submits a form (POST) instead of a link, so another site can't sign users out by embedding the link.
- Device conditions are one shared list (New, Used, Damaged, Refurbished) used by the device form and the CSV import; devices with an older condition value keep it when edited.
- The patron CSV import, manual patron upload and FTP import share one code path: bad rows are skipped and listed (row number, badge ID, reasons) instead of failing the whole file.
- User CSV import checks every row (including that the role exists) before saving anything.
- Users missing from a user import are deactivated as before, except admins and the person running the import.
- Deleting a category, site, role or user that is still in use is refused with a message saying what uses it, instead of an error page.
- Replaced the `dotenv` package with `python-dotenv`.

### Fixed
- The checkbox checkmark (e.g. "Currently repairing") never appeared when checked — it used an icon font the app doesn't load. It's now drawn with CSS.
- Changing your own password (Profile, Change Password, Edit User) no longer signs you out.
- Deactivating a user, or changing their password, now ends their existing sessions.
- Editing a device: a duplicate serial number is caught with a message instead of a database error, and leaving the check-out date blank keeps the existing date.
- Return Device on a device that isn't assigned goes back to the Devices list instead of failing.
- An email failure when saving a user no longer loses the save; a warning is shown instead.
- Unlocking a user also clears the failed-login count.
- File names, patron names and import messages are HTML-escaped wherever JavaScript writes them into the page, so a crafted value can't run script.
- Removed a third-party script (GitHub buttons) from the footer that the security policy blocked anyway.
- Leftover "AssistITk12" branding replaced with "TrackITk12".

### Security
- Session cookies are tied to the user's password: changing a password or deactivating the account invalidates every other session.
- `ENCRYPTION_KEY` is now separate from `SECRET_KEY`; the app refuses to start in production if either is the default development value.
- CSV exports are protected against spreadsheet formula injection.


## [2006.0.11] - 2026-09-19

### Changed
- Dashboard card order: "Expired Devices" (formerly "Devices Expiring Soon") now appears before "Most Common Device Issues"; "Most Common Device Issues" now sits next to "Devices In Repair" (swapped with "Device Categories", which moved down next to "Expired Devices").
- "Devices Expiring Soon" is now "Expired Devices": scoped to laptops only, and to devices already past their expiration date instead of also including ones expiring within the next 90 days.
- "Most Common Device Issues" is now a pie chart instead of a paginated table, showing the 5 most common issues individually with everything else grouped into an "Others" slice, colored with the same palette as the stat cards' icons above it.

### Fixed
- On mobile/tablet, opening the sidebar drawer showed the top bar's logo sitting on top of the drawer's first menu item instead of behind the drawer. Cause: the logo shared a `z-index` with the hamburger button that was only needed to keep the button clickable above the open drawer. Moved that elevated `z-index` to just the button, so the logo now stacks normally and the drawer covers it like everything else on the page when open.


## [2006.0.10] - 2026-09-18

### Changed
- The mobile navigation menu (below 1024px) is now the actual sidebar sliding in as a drawer over a dimmed backdrop, instead of a separate, hand-maintained flat list of links that had to be kept in sync with the real sidebar. Same logo, icons, admin Settings section, and Log Out button as desktop — one navigation to maintain instead of two. Tapping a link, tapping the backdrop, or pressing Escape closes it.
- The sidebar drawer's own header logo duplicated the one already shown in the top bar on mobile/tablet, so it's now hidden there — leaving one logo, which is centered on the page instead of sitting in the leftover space next to the hamburger button. (The first attempt at this only appeared to move the hamburger button and left the logo in place; the bar's mobile logo/button row is now a 3-column layout — spacer, centered logo, button — so the logo centers against the full bar width instead of a box sized to its own content.)

### Fixed
- The mobile-drawer change above broke the desktop layout: the new backdrop element, inserted between the sidebar and the page content in the markup, broke a CSS selector (`.sidenav + .main-content`) that only matched when those two were *immediately* adjacent siblings — so the page content stopped shifting right to make room for the sidebar on any screen size, and the sidebar sat on top of the page. Changed the selector to match any later sibling instead of only the immediate next one, so it no longer depends on exact DOM adjacency.

### Added
- Dashboard has two new sections: "Most Common Device Issues" (repair issues ranked by frequency, using the Repair Issues tracker) and "Devices Expiring Soon" (devices expiring within 90 days or already past their expiration date, most-overdue first). Both respect the existing site/grade/role/category filters like the rest of the dashboard.

### Fixed
- Getting redirected to the login page (e.g. after a session expires, or visiting a page while logged out) flashed Flask-Login's default "Please log in to access this page." message. Suppressed it — the redirect to login still happens, just silently.
- Resizing the browser window turned the sidebar white. Cause: a leftover resize handler from the original dashboard template, meant to sync the sidebar's color with a "sidenav configurator" this app never had — with that configurator UI absent, the handler unconditionally forced the sidebar to white on every resize. Removed it; the sidebar keeps its dark color at any window size now.
- Removing that handler uncovered a second, pre-existing layout bug it had been visually masking: the sidebar becomes visible above 1024px wide, but the page content only shifted right to make room for it above 1200px wide — so between those two widths, the sidebar sat on top of and covered the left ~240px of every page (previously invisible since both were briefly white). The content-shift breakpoint now matches the sidebar's own, so there's no gap between them.
- **Critical**: the entire top navbar — including the mobile hamburger menu button — was invisible on any screen narrower than 992px. Bootstrap collapses `.navbar-collapse` by default below its breakpoint unless something adds `.show` to it, and nothing in this app ever did (the real working mobile menu is a separate, custom mechanism). Combined with the sidebar already being hidden below 1024px, this meant phones and narrow tablets had no way to open navigation at all. The bar is now always rendered, with the desktop "Hello, user" block hidden on mobile so it doesn't crowd the hamburger row.
- The sticky Save/Back action bar on Edit Device, and the equivalent bar on the six other add/edit forms (Users, Sites, Patrons), could overflow into a page-wide horizontal scrollbar on narrow phones since the row never wrapped. All seven now wrap gracefully instead.
- A repair issue description entered as one long unbroken word/token (e.g. a pasted error string) could overflow the Repair Issues transfer list on mobile. Long tokens now wrap instead.


## [2006.0.9] - 2026-09-17

### Added
- Edit Device now has a "Repair Issues" tab: a two-column transfer list for tracking device issues. Technicians can log new issues, multi-select issues in either column, and move them between "Device Issues" (open) and "Fixed Issues" with the arrow controls. Changes save immediately in the background — no page reload needed.

### Changed
- New repair issues are now logged by picking from a dropdown of common issues (cracked screen, battery not holding a charge, won't power on, etc.) instead of free-text entry, for more consistent reporting.


## [2006.0.] - 2026-09-16
- update import files

### Fixed
- The dashboard's Devices In Repair table already had a whole-row click that goes to the device's edit page; the "Assigned To" link added in 2006.0.8 competed with that on this one table, diverting clicks on the patron's name to the patron page instead. Reverted to plain text there so the whole row consistently goes to the device page — the devices list and Edit Device page keep the patron link since they don't have a row-level click to conflict with.
- The Content-Security-Policy tightening in 2006.0.5 removed `unsafe-inline` from `script-src`, which silently disabled every inline `onclick="..."` attribute in the app (nonces cover `<script>` blocks, not inline event handler attributes) — this had been quietly broken in every environment since that release. Affected: clicking a row in the dashboard's Device Categories and Devices In Repair tables, both tables' pagination arrows, the password-visibility toggle on the forced password-change page, and the "Save Settings" button on the FTP import tab. All converted to `addEventListener` calls inside the existing nonce'd `<script>` blocks, which do run correctly.
- Same root cause also silently disabled every filter and "items per page" dropdown across the app (23 instances across Dashboard, Devices, Patrons, Users, Categories, Notifications, Sites, and Roles), the notification Active/Inactive toggle, the FTP "enable automatic import" checkbox, and the "mark as returned" confirmation prompt on the Patron Details page. All converted to `addEventListener`; the dropdowns now share one generic handler (`select.auto-submit`) instead of duplicating the fix per page.
- On Edit Device, assigning a patron to a device that had previously been returned appeared to silently fail — the patron did save, but the page then showed "Unassigned" again. Cause: picking a patron never cleared the device's old return date, and a fix earlier this week made the Assigned To display hide the patron on any device with a return date set (treating it as already returned). Selecting a patron in the search modal now also clears the return date, since assigning someone means the device is checked out again.



## [2006.0.8] - 2026-09-15

### Added
- Devices now support an optional expiration date (warranty/lifecycle) — added to the add/edit device forms, the devices list, change history tracking, and the devices.csv bulk-upload format.

### Changed
- The Edit Device page now groups Assignment, Repair Comments, and Change History into tabs instead of one long scrolling page. Device Information stays visible above the tabs. Posting a repair comment now happens via a background request instead of a full form submission, since it lives inside the same tab group as the device-edit form.
- The "Assigned To" patron name now links to that patron's details page on the devices list and the Edit Device Assignment tab, wherever the viewer has permission to see it.

### Fixed
- The devices.csv bulk-upload reference table still documented the old, incorrect `device_condition` values (`Used`, `Not Turning On`, etc.) after the underlying validator was fixed to accept the real values (`good`, `broken_screen`, etc.) — the table now matches. Also fixed a stale example site name and a `return_at` sample value that didn't match the required `YYYY-MM-DD` format.
- Fixed an off-by-one `colspan` on the devices list's empty-state row.
- "Assigned To" could still show a patron's name for a device that had already been returned, if the record was left with both a patron and a return date set (possible via CSV import or manual edit) — now shows Unassigned/N/A in that case everywhere it's displayed, and saving the Edit Device form now clears the stale assignment to match.


## [2006.0.7] - 2026-09-14

### Added
- Site records now support optional city, state, zip, and principal contact info (name, email, phone) — added to the add/edit site forms, the sites list, and the sites.csv bulk-upload format. Principal email/phone are encrypted at rest like other PII in the app.

### Changed
- The sites.csv bulk-upload reference table documents the new optional columns (`sitecity`, `sitestate`, `sitezip`, `prnfirstn`, `prnlastn`, `email`, `phone`).

### Fixed
- The Sites, Users, and Devices bulk-upload template download buttons pointed to nonexistent files (a `download/` vs `downloads/` path typo, and one wrong filename) and always 404'd; all three now point to real, working template files.
- Bulk device upload rejected every row regardless of its condition value — the validator's accepted list didn't match the actual condition values used by the app.
- The Users bulk-upload template previously listed a real user account and real site names; since that upload path deactivates any active user missing from the file, re-uploading it unedited would have silently deactivated all real users. Templates now use non-colliding example data.


## [2006.0.6] - 2026-08-16

### Added
- About modal, opened by clicking the footer copyright notice, showing the app name, description, version, and copyright year.

### Changed
- Sidebar logo is now centered.
- About modal's version number is now read from this changelog at runtime instead of being hardcoded in the template.


## [2006.0.5] - 2026-08-09

### Security
- Authorization checks now consistently use role-name based checks (`is_admin` / `is_tech_role`) instead of hard-coded role IDs, closing gaps that let non-admins change roles, reset other users' passwords, or edit other admin/tech accounts.
- Patron search endpoint now requires authentication with an appropriate role.
- Login no longer leaks whether an email is registered via response-timing differences.
- Added per-request CSP nonce for inline scripts and tightened `script-src` accordingly.


## [2006.0.4] - 2026-08-09

### Changed
- Refreshed dashboard and navigation theme colors and spacing.


## [2006.0.3] - 2026-06-17

### Fixed
- Export button no longer broken by the Content Security Policy (script/img sources adjusted to allow the export library and generated file downloads).


## [2006.0.2] - 2026-06-17

### Security
- Rate limited the change-password endpoint.
- Removed user emails from application logs; sensitive log messages now reference user IDs instead.
- Restricted role changes on the edit-user form to admins only.

### Added
- Hard 16 MB limit on request body size.


## [2006.0.1] - 2026-06-17

### Added
- Dedicated `ENCRYPTION_KEY` setting for encrypting stored PII (emails, phone numbers, mail credentials), separate from `SECRET_KEY` so the session/CSRF key can be rotated without breaking decryption of existing data.
- Startup validation that rejects default/placeholder `SECRET_KEY` and `ENCRYPTION_KEY` values in production.


## [2006.0.0] - 2026-05-02

### Added
- Initial project structure and application scaffolding.
- User authentication (login/logout).
- Models for users, roles, sites, tickets, and notifications.
- CRUD routes and forms for all models.
- Base HTML templates and includes (header, footer, nav).
- Static files structure: CSS, JS, images, uploads.


---
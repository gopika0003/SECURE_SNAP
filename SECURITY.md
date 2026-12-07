# SecureSnap: Security Implementation

This document maps the cybersecurity framework described in the project brief to
what is actually implemented in this codebase, with the evidence used to verify
each control.

Every finding below was confirmed by running the application, not by reading the
code alone. Commands are reproducible against a local instance.

---

## 1. Threat Modeling

Assets worth protecting in a stock photo marketplace, and the threats against
them. STRIDE categories are given for each.

| # | Asset | Threat | STRIDE | Status |
|---|-------|--------|--------|--------|
| T1 | Original image files | Downloaded without payment | Information Disclosure | Fixed |
| T2 | Original image files | Another user downloads someone else's purchase | Elevation of Privilege | Fixed |
| T3 | User accounts | Password brute force | Spoofing | Fixed |
| T4 | User accounts | Account enumeration from login errors | Information Disclosure | Fixed |
| T5 | Session cookies | Theft via JavaScript or network sniffing | Spoofing | Fixed |
| T6 | Session state | Forged logout via cross-site request | Tampering | Fixed |
| T7 | Application secrets | API key and DB password exposed in source | Information Disclosure | Fixed |
| T8 | Session tokens | Forgery using a known SECRET_KEY | Spoofing | Fixed |
| T9 | All requests | Cross-site request forgery on state changes | Tampering | Already covered by Django |
| T10 | Database | SQL injection | Tampering | Already covered by the ORM |
| T11 | Rendered pages | Stored or reflected XSS | Tampering | Already covered by autoescaping |
| T12 | Security events | No record of attacks for later review | Repudiation | Fixed |
| T13 | Admin account | Password brute force against the admin panel | Spoofing | Fixed |
| T14 | Admin panel | A distinct error confirms a valid credential pair | Information Disclosure | Fixed |
| T15 | Blocked account | Stored session outlives the decision to block | Spoofing | Fixed |
| T16 | Audit records | Erased by deleting the account they describe | Repudiation | Fixed |
| T17 | Customer accounts | Destroyed using a hijacked admin session alone | Elevation of Privilege | Fixed |
| T18 | Admin actions | No queryable record of which admin did what | Repudiation | Fixed |
| T19 | Storefront | Staff account transacts as a customer | Elevation of Privilege | Fixed |

T13 to T19 cover the admin panel, which was added after the first review pass.
They are documented in section 9.

---

## 2. The critical finding: paywall bypass (T1)

**Severity: Critical. OWASP A01:2021 Broken Access Control.**

The entire product is images sold for money. Before this fix, every original
image was reachable by anyone, with no account at all:

```
$ curl -o /dev/null -w "%{http_code} %{size_download}\n" \
    http://127.0.0.1:8765/media/images/circuit_board.jpg
200 20713
```

`MEDIA_ROOT` was published as a static directory in `securesnap/urls.py`. The
ownership check in `download_image` was written correctly, but it was irrelevant
because the same bytes were served from a second, unprotected URL. A user could
browse the catalogue, copy any image path, and take the full-resolution file
without paying.

### The fix

1. `MEDIA_URL` is no longer served statically (`securesnap/urls.py`). Originals
   now sit outside any publicly served path.
2. Two access-controlled views replace it:
   - `images.views.preview_image` requires login and returns a **downscaled,
     watermarked** JPEG generated in memory. The original never leaves the server.
   - `purchases.views.download_image` returns the original **only** to a user
     with a verified `Purchase` row for that image.
3. Templates reference `{% url 'image_preview' %}` instead of
   `image_file.url`, so no page leaks a direct media path.

Owners of an image receive it through `preview_image` without the watermark, so
buyers still see a clean copy after purchase.

### Verification

```
anon cannot fetch original from /media/            HTTP 404
logged-in user still cannot fetch /media/ directly HTTP 404
preview served to logged-in user                   HTTP 200
download denied before purchase                    HTTP 404
download allowed after purchase                    HTTP 200
watermarked preview is smaller than the original   original=116955B preview=96292B
other user cannot download an image they did not buy HTTP 404
```

The last line is threat T2: a second account requesting another user's purchased
image receives 404, not 403, so image IDs cannot be probed to learn which exist.

---

## 3. Security Requirements Analysis

Requirements derived from the threat model and from Django's own deployment
checklist (`manage.py check --deploy`), which is the concrete industry standard
applied here.

Before this work the checklist reported **6 issues**. With `DEBUG=False` it now
reports **0**:

```
$ DEBUG=False python manage.py check --deploy
System check identified no issues (0 silenced).
```

In development (`DEBUG=True`) five warnings remain by design, because HSTS, SSL
redirection and secure-only cookies cannot apply over plain HTTP on localhost.
Each of those settings is bound to `not DEBUG`, so a production deploy is
hardened by changing one environment variable and nothing else.

---

## 4. Secure Development Practices

**Secrets removed from source code (T7, T8).** `settings.py` previously
contained a live Pexels API key, the database password, and Django's
auto-generated `django-insecure-` `SECRET_KEY`. Since `SECRET_KEY` signs session
cookies and password-reset tokens, a known value allows session forgery.

All of these now load from `.env` via `python-decouple`, which was already a
declared dependency but had never been wired up:

```python
SECRET_KEY = config('SECRET_KEY')
DEBUG = config('DEBUG', default=False, cast=bool)
PEXELS_API_KEY = config('PEXELS_API_KEY', default='')
```

A fresh 50-character `SECRET_KEY` was generated. `.env` is listed in
`.gitignore`, and `.env.example` documents the required keys without values.

> **Action still required:** the original Pexels API key was committed in source
> and must be treated as compromised. Rotate it at https://www.pexels.com/api/.

**Dead copies of the pre-fix configuration were deleted.** A `settings.py` and a
`urls.py` were still sitting in the project root, left behind when the project
was reorganised into the `securesnap/` package. Nothing imported them, so they
had no effect at runtime, but they were not harmless:

* the stale `settings.py` still contained the hardcoded `django-insecure-`
  `SECRET_KEY` and the database password, which is exactly what moving secrets
  to `.env` was meant to remove;
* the stale `urls.py` still contained
  `static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)`, the line
  responsible for the critical paywall bypass in section 2.

A fixed vulnerability that survives as an unused copy in the repository is one
edit away from returning, and a leaked secret is leaked whether or not the file
that holds it is imported. Both files were removed; `manage.py check` and the
test suite confirm nothing depended on them.

**Controls already provided by the framework**, which the report can claim
legitimately because they are active and verified:

- SQL injection (T10): all data access goes through the Django ORM. No raw SQL
  or string-built queries exist in the project.
- XSS (T11): Django templates autoescape by default. The only use of `|safe` is
  on Django's own password-validator help text, which is framework-generated and
  not user input.
- CSRF (T9): `CsrfViewMiddleware` is enabled and every state-changing form
  carries `{% csrf_token %}`.
- Clickjacking: `X_FRAME_OPTIONS = 'DENY'`.

---

## 5. Authentication and Authorization

**Brute-force protection (T3).** `accounts/throttle.py` counts failed logins per
username and client IP in the cache. After `LOGIN_MAX_ATTEMPTS` (default 5) the
pair is locked out for `LOGIN_LOCKOUT_SECONDS` (default 300).

The check runs *before* the password is validated, so a locked-out attacker is
refused even when they eventually guess correctly. Verified:

```
attempt 1: 4 attempt(s) remaining
attempt 2: 3 attempt(s) remaining
attempt 3: 2 attempt(s) remaining
attempt 4: 1 attempt(s) remaining
attempt 5: Too many failed attempts. Please try again in a few minutes.

then, with the CORRECT password while locked out:
           Too many failed attempts. Please try again in a few minutes.
```

**Account enumeration (T4).** Failed logins return one message regardless of
whether the username exists, so an attacker cannot use the error text to
discover valid accounts.

**Logout CSRF (T6).** `logout_view` was reachable by GET, meaning any third-party
page could log a user out with nothing more than
`<img src="http://site/accounts/logout/">`. It is now `@require_POST` and the
navbar submits a CSRF-protected form. Verified: `GET /accounts/logout/` returns
`405 Method Not Allowed`.

**Password policy.** Django's four validators are enforced (minimum length,
not common, not entirely numeric, not similar to personal information) and the
rules are now displayed on the registration form, rendered from
`AUTH_PASSWORD_VALIDATORS` so the text cannot drift from what is enforced.

**Password storage.** Django hashes with PBKDF2-SHA256 by default, with a
per-user salt. No plaintext or reversible password storage exists.

**Authorization.** Every view that touches user data is wrapped in
`login_required_message`. Object-level authorization is enforced in the query
itself rather than after the fact:

```python
Purchase.objects.get(user=request.user, image__pk=pk, is_verified=True)
```

A user who never bought the image matches no row and receives 404.

---

## 6. Data Protection and Encryption

**In transit.** `SECURE_SSL_REDIRECT`, `SECURE_HSTS_SECONDS` (1 year),
`SECURE_HSTS_INCLUDE_SUBDOMAINS` and `SECURE_HSTS_PRELOAD` activate whenever
`DEBUG` is off, forcing HTTPS and instructing browsers to refuse plaintext.

**Session cookies (T5).**

| Setting | Value | Purpose |
|---|---|---|
| `SESSION_COOKIE_HTTPONLY` | True | JavaScript cannot read the session cookie |
| `SESSION_COOKIE_SECURE` | `not DEBUG` | Cookie is never sent over plain HTTP |
| `CSRF_COOKIE_SECURE` | `not DEBUG` | Same for the CSRF token |
| `SESSION_COOKIE_SAMESITE` | Lax | Blocks cross-site cookie attachment |
| `SESSION_COOKIE_AGE` | 3600 | Idle sessions expire after one hour |
| `SESSION_EXPIRE_AT_BROWSER_CLOSE` | True | Session does not outlive the browser |

**At rest.** Passwords are hashed (PBKDF2-SHA256). Application secrets are held
in `.env` outside version control. Original images are protected by access
control rather than encryption, which is the appropriate mechanism here: the
server must serve the bytes to legitimate buyers, so encrypting them at rest
would not change who can obtain them.

**Payment data.** The checkout page collects UPI, card, net banking and wallet
details for demonstration only. **No payment data is stored, logged, or
transmitted anywhere.** No `Payment` model exists and no payment field is
written to the database. This is deliberate and is the correct posture for PCI
DSS: the strongest way to satisfy the standard is not to handle cardholder data
at all. A production build would delegate to a PCI-compliant provider such as
Razorpay or Stripe, where card details go directly to the provider and the
application only ever sees a token.

---

## 7. Continuous Monitoring and Incident Response

A dedicated `securesnap.security` logger writes to `logs/security.log`
(configured in `settings.py`), giving an audit trail that answers "who tried
what, from where, and when". Recorded events:

| Event | Meaning |
|---|---|
| `LOGIN_SUCCESS` | Successful authentication |
| `LOGIN_FAILED` | Failed attempt, with running count |
| `LOGIN_LOCKOUT` | Threshold reached, account/IP locked |
| `LOGIN_BLOCKED` | Request refused while locked out |
| `REGISTER_SUCCESS` | New account created |
| `LOGOUT` | Session ended |
| `DOWNLOAD_OK` | Original file released to a verified owner |
| `DOWNLOAD_DENIED` | Download attempted without a purchase |
| `ADMIN_LOGIN_SUCCESS` | Admin signed in to the panel |
| `ADMIN_LOGIN_DENIED` | Correct password, but the account is not staff |
| `ADMIN_LOGIN_BLOCKED` | Admin login refused while locked out |
| `ADMIN_BLOCK_USER` / `ADMIN_UNBLOCK_USER` | Access withdrawn or restored |
| `ADMIN_DELETE_USER` | Account destroyed |
| `ADMIN_DELETE_DENIED` | Deletion refused, step-up password was wrong |

Sample output:

```
2026-08-04 17:55:35,594 INFO LOGIN_FAILED user=audituser ip=127.0.0.1 attempt=1/5
2026-08-04 17:55:35,785 INFO LOGIN_SUCCESS user=audituser ip=127.0.0.1
```

`DOWNLOAD_DENIED` is the highest-value signal: repeated entries for one account
across many image IDs indicate someone enumerating the catalogue for unpaid
files, which is exactly the attack this project set out to prevent.

This is the data source a SIEM would ingest. Full SIEM deployment (Splunk, ELK)
is infrastructure rather than application code and is out of scope here; the
application's responsibility is to emit structured, parseable security events,
which it now does.

**Two database-backed logs sit alongside the file.** A text log is good for
forensic reading and bad for answering questions. The same events are therefore
also written to models that can be filtered, counted and paginated:

| Model | Contents | Where it is read |
|---|---|---|
| `accounts.UserActivity` | Customer events: logins, failed logins, registrations, purchases, downloads, denied downloads. Records IP, user agent and a free-text detail. | Admin dashboard, filterable by action and username |
| `accounts.AdminAuditLog` | Privileged actions taken in the admin panel | `/accounts/admin/audit/` |

The dashboard reads today's counts straight off `UserActivity`, so failed logins
and denied downloads are visible as numbers on arrival rather than only after
someone opens a log file. Section 9 covers the admin log in detail.

---

## 8. Compliance and Audit

**Automated audit.** `python manage.py check --deploy` is Django's own security
audit and is the repeatable check for this project: 6 issues before, 0 after
(with `DEBUG=False`).

**PCI DSS.** Satisfied by scope reduction: the application stores no cardholder
data. See section 6.

**GDPR.** Personal data collected is limited to username, email, and password
hash, which is data minimisation in practice. Rights of access and erasure are
not yet implemented as self-service endpoints; a data export view and an account
deletion view are the natural next step.

---

## 9. Administrative Security

The admin panel at `/accounts/admin/` is a second front door with far more
authority than the customer one: it can read every account's history, cut off
access, and destroy data. The controls below treat it accordingly. Every claim
here is covered by a test in `accounts/tests.py`, which runs with
`python manage.py test accounts`.

### 9.1 The admin login is the highest-value target (T13, T14)

The panel's login is a separate view from the customer login, and when it was
first written it inherited none of the customer login's protection. Two rules
now apply to it.

**Throttling on its own scope.** `accounts/throttle.py` takes a `scope`
argument, so admin attempts are counted under a different cache key than
customer attempts. The admin scope is deliberately tighter:

| Scope | Max attempts | Lockout |
|---|---|---|
| Customer login | 5 | 5 minutes |
| Admin login | 3 | 15 minutes |

Separate scopes matter in both directions: exhausting the customer allowance
must not lock the admin out of their own panel during an incident, and hammering
the admin door must not be disguised as ordinary customer traffic.

**One rejection message.** The first version answered "This login is for admins
only" when the password was correct but the account was not staff, and "Invalid
credentials" otherwise. The difference confirms a working username and password
to anyone who tries one, which is the enumeration problem (T4) that the customer
login already avoids. Every rejection now returns `Invalid credentials.` The
distinction is not lost, it is moved: a valid non-staff attempt is recorded as
`admin_login_denied` in the audit log, where a reviewer can see it and the
attacker cannot.

### 9.2 Blocking ends access now, not eventually (T15)

Setting `is_active = False` stops future logins, and Django's `ModelBackend`
refuses to resolve a session belonging to an inactive user, so a blocked user is
anonymous on their very next request. What Django does **not** do is delete the
stored session. Two consequences follow, and `revoke_user_sessions` in
`accounts/sessions.py` addresses both:

* The session row is a live credential for an account that has been judged
  untrusted, and it sits in the database until it expires.
* Unblocking the account hands that session straight back. The user's original
  cookie starts working again, including a session an attacker opened before the
  block, which is the opposite of what the admin intended when they lifted it.

Blocking now deletes every session belonging to the account, and the dashboard
reports how many were ended.

### 9.3 The audit trail outlives the account (T16)

`UserActivity.user` was a `CASCADE` foreign key, so deleting a suspicious
account also deleted the record of everything it had done. That is backwards:
the moment an account is worth deleting is the moment its history is worth
keeping.

The field is now `SET_NULL`, and the username is snapshotted onto every record
when it is written. After a deletion the events remain, attributed to the
username, and the dashboard marks them `account deleted`. The same change makes
it possible to record failed logins for usernames that do not exist at all,
which is where brute-force attempts show up.

### 9.4 Deletion requires more than a session (T17)

Deleting an account is the one irreversible action in the panel. It now runs
through a confirmation page that states exactly what will and will not be
removed, and it requires the admin to re-enter **their own password**. A session
left open on an unattended machine, or one taken over by an attacker, is not
sufficient on its own. A failed attempt is recorded as `delete_denied` rather
than silently ignored.

Staff accounts are also out of reach of the panel entirely: they are excluded
from the user list, and the detail, block and delete routes return 404 for them,
so one admin cannot use the panel to remove another.

### 9.5 A separate log for privileged actions (T18)

`logs/security.log` is a text file, which is fine for reading after an incident
but cannot be filtered or paginated. Admin actions now also write to an
`AdminAuditLog` table, viewable at `/accounts/admin/audit/`, recording actor,
action, target, detail, IP and timestamp:

| Action | When it is recorded |
|---|---|
| `admin_login` | Successful admin sign-in |
| `admin_login_failed` | Wrong credentials at the admin door |
| `admin_login_denied` | Correct password, account is not staff |
| `admin_lockout` | Attempt refused because the scope is locked out |
| `block` / `unblock` | Access withdrawn or restored, with sessions revoked |
| `delete` | Account destroyed, with the count of records retained |
| `delete_denied` | Deletion refused because the step-up password was wrong |

Actor and target are stored as text as well as foreign keys, so an entry stays
readable after either account is deleted. Both audit models are registered in
Django's admin as read-only with add and change permissions denied: audit
records are evidence, and evidence that can be edited is not evidence.

### 9.6 Staff do not shop (T19)

An admin account has no business holding a cart or buying images, and an account
that can do both is harder to reason about when reviewing the logs. The
storefront views are wrapped in a `customer_only` decorator that redirects staff
to the dashboard. Hiding the links in the navigation is presentation only, so
the rule is enforced in the views as well: an admin who types `/images/` or
`/purchases/cart/` is sent back.

### 9.7 A blocked user is told they are blocked

Generic login errors are right for wrong passwords, and wrong for an account
that has been deliberately switched off: the person is left retrying credentials
that will never work. The login now says so explicitly, but only after the
password has been checked.

That ordering is the whole control. Someone who supplies the correct password
has already proved the account is theirs, so naming the reason tells them
nothing they did not know. Someone guessing passwords still receives
`Invalid username or password`, so the notice cannot be used to discover which
usernames exist or which have been blocked. The attempt still counts toward the
lockout, so this does not become an unthrottled way to test passwords against a
blocked account.

### 9.8 The throttle key cannot be chosen by the caller

Both lockouts count failures per username **and** client IP, so the IP has to be
something the attacker cannot pick. `client_ip` read `X-Forwarded-For` from every
request, and that header is caller-supplied: sending a new value each time gives
a new cache key each time, and the counter never reaches the limit. The lockout
would appear to work in testing and never fire in practice.

The header is now honoured only when `TRUSTED_PROXY` is set, which declares that
something in front of the app writes it. Directly exposed, the app uses
`REMOTE_ADDR`, which the client cannot forge.

### Verification

```
$ python manage.py test accounts
Ran 30 tests in 12.0s
OK
```

Covering, among others: admin lockout after 3 attempts refuses the correct
password; customer and admin lockout scopes are independent; valid non-staff
credentials and wrong credentials produce identical output; blocking deletes the
session row; unblocking does not revive the old session; deletion keeps the
activity records and requires the admin's password; staff accounts are
unreachable through the panel; staff are redirected away from every storefront
page.

---

## Summary of changes

| Area | File | Change |
|---|---|---|
| Paywall bypass | `securesnap/urls.py` | Stopped serving `MEDIA_URL` statically |
| Protected preview | `images/views.py`, `images/urls.py` | Added watermarked `preview_image` view |
| Template leaks | 4 templates | Use `image_preview` instead of `image_file.url` |
| Object authorization | `purchases/views.py` | Ownership enforced in query, denials logged |
| Secrets | `securesnap/settings.py`, `.env`, `.env.example`, `.gitignore` | All secrets moved to environment |
| Brute force | `accounts/throttle.py`, `accounts/views.py` | Per user and IP lockout |
| Logout CSRF | `accounts/views.py`, `templates/base.html` | POST-only logout |
| Transport and cookies | `securesnap/settings.py` | HSTS, SSL redirect, secure and HttpOnly cookies |
| Audit logging | `securesnap/settings.py`, views | `logs/security.log` |
| Password rules | `templates/accounts/register.html` | Policy shown from validators |
| Admin brute force | `accounts/throttle.py`, `accounts/views.py` | Scoped throttling, 3 attempts then 15 minutes |
| Admin enumeration | `accounts/views.py` | One rejection message for every failure path |
| Session revocation | `accounts/sessions.py`, `accounts/views.py` | Blocking and deleting end stored sessions |
| Audit trail retention | `accounts/models.py`, migration `0002` | `UserActivity.user` is SET_NULL with a username snapshot |
| Step-up auth | `accounts/views.py`, `templates/accounts/admin_confirm_delete.html` | Deletion re-checks the admin's own password |
| Admin audit log | `accounts/models.py`, `templates/accounts/admin_audit_log.html` | Queryable record of every privileged action |
| Read-only evidence | `accounts/admin.py` | Both audit models denied add and change permissions |
| Role separation | `accounts/decorators.py`, `images/views.py`, `purchases/views.py` | `customer_only` keeps staff out of the storefront |
| Admin self-protection | `accounts/views.py` | Staff accounts unreachable through the panel |
| Forgeable throttle key | `accounts/throttle.py`, `settings.py` | `X-Forwarded-For` only trusted behind a declared proxy |
| Blocked-account feedback | `accounts/views.py` | Reason shown only once the password is verified |
| Test suite | `accounts/tests.py` | 30 tests covering the controls above |

## Known gaps

Stated honestly rather than claimed:

- The Pexels API key committed to source still needs rotating.
- OAuth and JWT are listed in the brief but are not implemented. JWT in
  particular would be a downgrade for a server-rendered Django application:
  Django's signed session cookies are already stronger for this architecture,
  since a stolen JWT cannot be revoked before it expires.
- GDPR access and erasure endpoints are not built.
- Login throttling uses the default in-memory cache, which is per-process. A
  multi-process deployment needs a shared cache such as Redis for the limit to
  hold globally. This now applies to the admin lockout as well, where it matters
  more.
- The admin panel has no second factor. Step-up re-authentication before deletion
  raises the cost of a hijacked session but is still the same password; TOTP
  would be the real answer.
- Deleting an account keeps its activity records but still cascades its purchase
  and cart rows, so what someone bought is lost even though the fact that they
  downloaded it survives.
- The audit models are append-only by convention and by admin permissions, not by
  database grants. An attacker with database access could still rewrite them.
- Payment is simulated. No real gateway integration exists.

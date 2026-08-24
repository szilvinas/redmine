# Personal Access Tokens (PATs) for Redmine API

This document describes the design, implementation, security model, and verification of Personal Access Tokens (PATs) for Redmine.

---

## 1. Approach & Architectural Design

### Option A: Dedicated Model (`PersonalAccessToken`) + SHA-256 Hashing
We selected **Option A: Dedicated Model** over extending Redmine's legacy `Token` table.

#### Rationale
- **Separation of Concerns:** Redmine's legacy `Token` table is heavily multiplexed for ephemeral actions (`autologin`, `feeds`, `recovery`, `register`, `session`, `twofa_backup_code`) with varying lifecycles and retention limits.
- **Dedicated Schema & Metadata:** PATs require rich metadata such as human-readable `name`, distinct `expires_at`, `last_used_at` telemetry timestamps, and `token_hash`. Storing these in a dedicated `personal_access_tokens` table avoids polluting the legacy `tokens` schema with nullable columns and complex index combinations.
- **Security Isolation:** By isolating PAT storage in `personal_access_tokens` and enforcing SHA-256 hashing at the model layer, we ensure that API credentials are cryptographically protected without risking regression or accidental exposure in legacy token cleanup routines (`Token.destroy_expired`).

---

## 2. Architecture & Security Trade-offs

### Cryptographic Security & Hash Storage
1. **One-Way SHA-256 Hashing:** Raw token strings are never stored in plaintext in the database. Only the SHA-256 hex digest (`token_hash`) is persisted. In the event of a database breach or SQL injection vulnerability, stored hashes cannot be reversed to authenticate API requests.
2. **Entropy & Generation:** Tokens are generated using `SecureRandom.hex(20)` (160 bits of cryptographic randomness / 40 hexadecimal characters). With 160 bits of entropy, collisions and rainbow-table attacks are practically impossible.
3. **Write-Once / In-Memory Exposure:** The raw token value is populated in the `@raw_token` attribute only in-memory upon initial generation/creation. Once the record is saved and reloaded from the database, `@raw_token` returns `nil`.
4. **Timing Attack Prevention:** Token authentication verifies token hashes using `ActiveSupport::SecurityUtils.secure_compare` to ensure constant-time comparison.
5. **Database Indexing:** A unique index is created on `personal_access_tokens.token_hash` ensuring O(1) fast indexed lookups while enforcing global token uniqueness.

### Backward Compatibility
- Existing legacy `Token`-based API keys (`action: "api"`) continue to function across all authentication channels (`X-Redmine-API-Key`, `?key=...`, HTTP Basic Auth).
- `User.find_by_api_key(key)` checks `PersonalAccessToken.find_active_user(key)` first and falls back to `Token.find_active_user("api", key)`.

### Supported Authentication Methods
API requests can supply a PAT via any of the following channels:
1. **HTTP Header:** `X-Redmine-API-Key: <raw_pat>`
2. **Query Parameter:** `https://redmine.example.com/users/current.json?key=<raw_pat>`
3. **Bearer Authorization Header:** `Authorization: Bearer <raw_pat>`
4. **HTTP Basic Authentication:** Username = `<raw_pat>`, Password = anything (e.g. `X` or empty)

---

## 3. What is Implemented vs Deferred

### Implemented (`Done`)
- [x] **Database Migration:** `CreatePersonalAccessTokens` migration creating `personal_access_tokens` table with:
  - `user_id` (foreign key to `users`, indexed, non-null)
  - `name` (string, non-null)
  - `token_hash` (string, non-null, unique indexed)
  - `expires_at` (datetime, nullable)
  - `last_used_at` (datetime, nullable)
  - `created_at` and `updated_at` (timestamps)
- [x] **ActiveRecord Model (`PersonalAccessToken`):**
  - Secure random token generation (`SecureRandom.hex(20)`)
  - Automatic SHA-256 hash generation on create
  - Validation for `user_id`, `name`, and `token_hash` uniqueness
  - Expiration evaluation (`expired?`, `active?`)
  - Telemetry tracking (`touch_last_used` / `update_column(:last_used_at, Time.current)`)
  - Active & Expired scopes (`PersonalAccessToken.active`, `PersonalAccessToken.expired`)
  - Constant-time verification (`find_token`, `find_active_user`, `authenticate`)
- [x] **API Authentication Integration (`ApplicationController` & `User`):**
  - Extended `ApplicationController#find_current_user` to authenticate PATs via `X-Redmine-API-Key`, `?key=...`, `Authorization: Bearer <PAT>`, and HTTP Basic Auth.
  - Expired PATs or PATs belonging to locked/inactive users are rejected with `401 Unauthorized`.
  - Successful API requests update `last_used_at` timestamp.
  - Admin user switching (`X-Redmine-Switch-User`) functions with PAT authentication.
  - Seamless fallback for legacy `Token` API keys.
- [x] **Test Suites:**
  - Unit tests in `test/unit/personal_access_token_test.rb` (17 tests, 72 assertions)
  - User model tests in `test/unit/user_test.rb` (146 tests, 396 assertions)
  - Integration tests in `test/integration/api_test/personal_access_tokens_api_test.rb` (18 tests, 43 assertions)

### Deferred
- **Rate Limiting:** Granular rate limiting per PAT or per IP (recommended via `Rack::Attack`).
- **Token Scopes:** Fine-grained permissions per token (e.g., `issues:read`, `projects:write`).
- **Web UI Management:** Dedicated UI views in account settings (`/my/personal_access_tokens`) for self-service token creation, copying (display once), naming, and revocation.
- **Revocation / Audit Webhooks:** Outbound webhook alerts when tokens are generated, used from a new IP, or revoked.

---

## 4. How to Run & Verify

### Running Database Migrations
```bash
bundle exec rake db:migrate RAILS_ENV=test
```

### Running Test Suites
```bash
# Run Personal Access Token unit tests
bundle exec ruby -I. -Itest test/unit/personal_access_token_test.rb

# Run Personal Access Token API integration tests
bundle exec ruby -I. -Itest test/integration/api_test/personal_access_tokens_api_test.rb

# Run User unit tests
bundle exec ruby -I. -Itest test/unit/user_test.rb

# Run Authentication integration tests (legacy + PAT)
bundle exec ruby -I. -Itest test/integration/api_test/authentication_test.rb
```

### Manual Verification via Rails Console
```ruby
# Start console
bundle exec rails console

# 1. Create a PAT
user = User.find(1)
pat = PersonalAccessToken.create!(user: user, name: "CI Pipeline Token", expires_at: 30.days.from_now)

# View the raw token (only available in memory now)
raw_token = pat.raw_token
puts "Raw Token: #{raw_token}"
puts "Stored SHA256 Hash: #{pat.token_hash}"

# 2. Verify lookup
authenticated_user = PersonalAccessToken.find_active_user(raw_token)
puts "Authenticated user: #{authenticated_user.login}"
puts "Last used at updated: #{pat.reload.last_used_at}"
```

### Manual Verification via `curl`
```bash
# 1. Authenticate with X-Redmine-API-Key header
curl -X GET http://localhost:3000/users/current.json \
  -H "X-Redmine-API-Key: <RAW_PAT>"

# 2. Authenticate with Bearer token
curl -X GET http://localhost:3000/users/current.json \
  -H "Authorization: Bearer <RAW_PAT>"

# 3. Authenticate with Query Parameter
curl -X GET "http://localhost:3000/users/current.json?key=<RAW_PAT>"

# 4. Authenticate with HTTP Basic Auth
curl -u "<RAW_PAT>:X" http://localhost:3000/users/current.json
```

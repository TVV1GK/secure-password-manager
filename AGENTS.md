# AGENTS.md

Working agreement for agents and contributors in this repository.

## 1. What this project is

A security-focused password manager, built as a university thesis. The deliverable is a **system of two halves**:

| Half | Stack | Status |
| --- | --- | --- |
| [`backend/`](backend/) | Spring Boot 4.1.1, Java 25, PostgreSQL 18, Maven, Flyway | Functional: registration, SRP login, 2FA, vault sync |
| [`android/`](android/) | Kotlin, Jetpack Compose, Android Keystore | **Not started** |

The thesis requires, end to end: end-to-end encryption (E2EE), 2FA, cross-device vault sync, biometric unlock, inactivity auto-lock, Android Keystore-backed local protection, vault CRUD with search/sort, password generator, TOTP generation, offline mode. Treat that list as the roadmap; do not silently drop items from it.

**Division of trust.** The server never sees plaintext vault data or the user's password. Authentication is SRP-6a (RFC 5054, 2048-bit group, SHA-256), so only a verifier is sent. Vault payloads are opaque client-encrypted blobs; the server stores and synchronizes them but cannot read them. The one exception is the TOTP secret, which the server must hold in order to verify codes — it is stored AES-GCM-encrypted with the account ID as associated data. Keep it that way: never add a code path that needs the master password or plaintext vault contents on the server.

## 2. Repository layout

```
.
├── AGENTS.md / README.md
├── .env / .env.example                 # root compose variables (ports, Postgres superuser creds)
├── docker-compose.yaml                 # dev: live-reloading backend + JDWP 5005 + adminer + mailpit
├── .tools/                             # git-ignored local tooling (see §7)
│   ├── check_localization_keys.py      # messages.properties <-> messages_hu.properties parity check for backend
│   ├── drop_all_tables.sql             # nukes the dev schema when Flyway history is in the way
│   └── srp-simulator.html              # browser SRP-6a client, useful when poking the login endpoints
└── backend/
    ├── pom.xml / mvnw / mvnw.cmd
    ├── .env / .env.example             # native + plain-docker variables
    ├── .env.docker.example             # variables for `docker-compose.yaml` (SMTP -> mailpit)
    ├── pgp-signing-key.asc             # dev-only generated key ring, git-ignored (*.asc)
    ├── src/main/java/hu/urvdvy/secure_password_manager/
    │   ├── configurations/             # profiles, locales, scheduling, property records
    │   │   ├── properties/             # one @ConfigurationProperties record per `spm.*` subtree
    │   │   ├── scheduling/             # Scheduling + SchedulingConfig (fixed-delay housekeeping)
    │   │   └── security/               # SecurityConfig, session/principal plumbing, PGP key, prod guards
    │   ├── controllers/                # thin HTTP layer, paths under /api/v1
    │   ├── dtos/                       # request/response records, grouped by feature
    │   ├── entities/                   # JPA entities; composite @IdClass keys for per-account rows
    │   ├── exceptions/                 # ApiException family + ApiExceptionHandler
    │   ├── helpers/                    # AuthenticatedAccountResolver, SessionResolver, HexUtil
    │   ├── repositories/               # Spring Data JPA interfaces
    │   ├── services/                   # interface + Impl pairs, grouped by feature
    │   └── validators/                 # @MaxBytes and friends
    ├── src/main/resources/
    │   ├── application.properties      # every property, with `${ENV:default}` placeholders
    │   ├── application-dev.properties / application-prod.properties
    │   ├── db/migration/               # Flyway V1..V26 — never edit a released migration
    │   ├── messages/messages.properties + messages_hu.properties
    │   ├── META-INF/additional-spring-configuration-metadata.json
    │   └── templates/{html,plain-text}/*.ftl   # FreeMarker mail templates
    └── src/test/                       # JUnit 5 + Mockito; needs the `test-db` Postgres service
```

## 3. Running it

Everything goes through Docker Compose; the backend container runs Maven itself, so no local JDK is required for development.

```bash
cp .env.example .env && cp backend/.env.docker-dev.example backend/.env   # then fill in the blanks
docker compose -f docker-compose.dev.yaml up -d
```

| Service | URL / port |
| --- | --- |
| Backend API | `http://localhost:${BACKEND_PORT}` (8080) |
| JDWP debugger | `localhost:${DEBUG_PORT}` (5005) |
| Adminer (db + test-db) | `http://localhost:${ADMINER_PORT}` (8081) |
| Mailpit UI / SMTP | `http://localhost:${MAILPIT_UI_PORT}` (8025) / `localhost:${MAILPIT_SMTP_PORT}` (1025) |
| Actuator health | `http://localhost:8081/actuator/health` (management port, bound to 127.0.0.1) |

The `db` (5432) and `test-db` (5433) networks are declared `internal: true`; only the backend and adminer join them. Tests are pointed at `test-db` through `TEST_DB_*` variables set by the compose file, so **the test suite does not own its schema** — it shares whatever `test-db` holds and Flyway migrates it on first boot.

```bash
# tests (from the host, against the compose test-db)
docker compose -f docker-compose.yaml exec backend mvn -B test
# or directly, when a JDK 25 + Maven are available
cd backend && ./mvnw test
```

## 4. How the backend is put together

### Request pipeline

1. **`ProfileValidator`** (`EnvironmentPostProcessor`, registered in `spring.factories`) rejects a missing or unknown profile before the context starts.
2. **Spring Session JDBC** (`spring_session` table, V9) keeps the `SecurityContext` in Postgres, so sessions survive restarts.
3. **`SecurityConfig`** disables CSRF and form login, keeps `IF_REQUIRED` session creation, and authorizes by path pattern:
   - `/actuator/health` — public.
   - `/api/v1/auth/register/**` — anonymous **or** carrying the pending-2FA authority.
   - `/api/v1/auth/login/2fa` and `/2fa/challenge` — must carry `PendingTwoFactorAuthenticationToken.AUTHORITY`.
   - `/api/v1/auth/login/**` — anonymous or pending-2FA.
   - `GET /api/v1/auth/2fa` — `authenticated()` (settings stay readable during a pending login).
   - `/api/v1/auth/2fa/**` — `fullyAuthenticated()`.
   - everything else — `fullyAuthenticated()`.
4. **`PendingTwoFactorExpiryFilter`** runs right after `SecurityContextHolderFilter` and drops an expired pending-2FA context in place, then lets the request continue; the authorization rules answer the caller.
5. **`ApiExceptionHandler`** (`@RestControllerAdvice`) maps `ApiException`/`AttemptException`, `DataAccessException`, validation failures, and unknown endpoints/methods onto the localized error DTOs. Exception causes are attached only under the `dev` profile.

### Authentication flow

```
POST /api/v1/auth/register/modulus   -> signed SRP modulus (PGP)
POST /api/v1/auth/register           -> email + srpSalt + srpVerifier; sends an email verification code
POST /api/v1/auth/login/init         -> { salt, serverPublicValue }  (deterministic fake salt for unknown emails)
POST /api/v1/auth/login/complete     -> { M2, twoFactorRequired?, twoFactorSettings? }
     no 2FA   -> session now holds a fully-authenticated AccountPrincipal
     with 2FA -> session holds a PendingTwoFactorAuthenticationToken (authority-gated endpoints only)
POST /api/v1/auth/login/2fa/challenge -> triggers the method (email sends a code; TOTP/recovery codes do not)
POST /api/v1/auth/login/2fa           -> verifies the code, then promotes the session to the real principal
DELETE /api/v1/logout                 -> full logout (SecurityContextLogoutHandler + session invalidation)
```

2FA settings live under `GET|PATCH|DELETE /api/v1/auth/2fa`, with enrolment/confirmation and the
email-method toggle under `/api/v1/auth/2fa/{totp,email}`.

`SrpServerExchange` is stored as a session attribute and carries its own expiry (`spm.login.timeout`). Failed attempts are counted per email in `login_attempts` with a rolling window; `AttemptException` carries `triesLeft` and `retryAfter` so the client can render the cooldown. Every successful login goes through `SessionResolver`, which rotates the session ID (`request.changeSessionId()`) when linking a principal.

### Two-factor authentication

Methods are pluggable: each implements `TwoFactorMethod` and is looked up by name through `TwoFactorMethodRegistry`, with `TwoFactorMethodDeserializer` resolving the `"method"` field of `TwoFactorRequest`. Three methods exist:

| Method | Enabled by | Challenge | Secret at rest |
| --- | --- | --- | --- |
| `TOTP` | `POST /api/v1/auth/2fa/totp/enroll` → `PUT /confirm` (pending secret lives in the session) | no | `accounts.encrypted_totp_secret`, AES-GCM + account ID as AAD |
| `EMAIL` | `POST /api/v1/auth/2fa/email/enable` | yes — sends a code | `accounts.email_two_factor_enabled` |
| `RECOVERY_CODE` | provisioned when another method is enabled | no | hashed in `two_factor_recovery_codes` |

Recovery codes are generated only while at least one other method is enabled, and `syncRecoveryCodes` disables the recovery-code method when it would be the only one left. Each method carries its own `TwoFactorAttemptPolicy` (window + max attempts) enforced by `TwoFactorAttemptService`, which also implements `Scheduling` for cleanup.

### Vault sync

`vault_items` holds one opaque `data` blob per `(id, account_id)`, capped at 32 KiB by a check constraint. `vault_events` is an append-only per-account log with a monotonically increasing `version` and `UNIQUE (account_id, version)`.

- `GET /api/v1/vault` — full snapshot plus the head event ID.
- `GET /api/v1/vault/sync?lastEventId=<uuid>` — everything after a given event ID; replaying the log
  collapses create/replace/delete per item so a client converges in one round trip. The cursor is a
  **non-required query parameter**. When the caller is more than
  `VaultServiceImpl.MAX_EVENTS_BEHIND_BEFORE_FULL_SYNC` (250) events behind, it sends back the queried events with `fullSync = false`; the client must request until it's caught up. The flag is the only thing that distinguishes the two answers.
- `POST /api/v1/vault/{itemId}` — create (409 on an existing ID).
- `PUT /api/v1/vault/{itemId}` — replace, requires the client's `lastEventId`.
- `DELETE /api/v1/vault/{itemId}` — delete, requires the client's `lastEventId`.

### Email

`SmtpMailerService` renders both a plain-text and an HTML FreeMarker template (`services/mail/template`) and is a no-op gate when `spm.mail.enabled=false` — it throws `FailedMailingException` instead, which callers surface as `503 error.emailVerification.serviceUnavailable`. `FreeMarkerTemplateRendererService` injects a `t(...)` method into every template so mail bodies come from the message bundles.

### Localization

`spring.messages.basename=messages/messages`, `fallback-to-system-locale=false`, and `AcceptHeaderLocaleResolver` with `en` (default) and `hu`. `LocalizationService.t(code, args)` resolves through the active locale and converts any `Duration` argument with `convertDurationToHumanReadable`. Validation messages use Bean Validation placeholders (`{max}`, `{min}`) and are interpolated by Hibernate Validator.

## 5. Configuration and secrets

Every setting is an `spm.*` key surfaced as an UPPER_SNAKE environment variable.

| Prefix | Record | Notes |
| --- | --- | --- |
| `spm.scheduling` | *(none)* | turned off in tests |
| `spm.mail` | `MailProperties` | `from` required when `enabled=true` |
| `spm.login` | `LoginProperties` | SRP session TTL, attempt window/limit, cleanup interval |
| `spm.email-verification` | `EmailVerificationProperties` | token TTL + max attempts, code TTL + cooldown, cleanup interval |
| `spm.pgp` | `PgpProperties` | passphrase always required; key file optional (generate + persist when absent) |
| `spm.security` | `SecurityProperties` | fake-salt HMAC key, secret-hash key, secret-encryption key |
| `spm.2fa` | `TwoFactorProperties` | cleanup interval; nested `Attempts` shared by all methods |
| `spm.2fa.totp` | `TotpProperties` | issuer (must be non-empty) + attempts |
| `spm.2fa.email` | `EmailTwoFactorProperties` | attempts |
| `spm.2fa.recovery-code` | `RecoveryCodeProperties` | attempts |

Rules that follow from this:

- Property records validate themselves in their compact constructor; a blank or non-positive value fails startup on purpose. Add new checks there, not in the service.
- `ProdSecretsConfig` additionally refuses to boot the `prod` profile unless `spring.security.user.password`, `spm.pgp.signing-key-passphrase`, `spm.security.fake-salt-secret-key`, `spm.security.secret-hash-key`, and `spm.security.secret-encryption-key` are all set to **at least 32 characters**. Encryption keys are derived from those passphrases with HKDF-SHA256, so length matters.
- `backend/.env` and `.env` are git-ignored, and `.tools/` is git-ignored too; never commit either, and never paste a real secret into a tracked file.
- Environment names and defaults must stay in sync across `application.properties`, `backend/.env.example`, `backend/.env.docker-dev.example`, and `META-INF/additional-spring-configuration-metadata.json`.

## 6. Conventions

- **Package by feature, not by layer.** A new capability gets `controllers/XController`, `dtos/x/…`, `services/x/XService` + `XServiceImpl`, `entities/X`, `repositories/XRepository`. Services are interface-first so they can be mocked in tests.
- **Lombok everywhere:** `@RequiredArgsConstructor` for constructor injection (no field `@Autowired`), `@Builder`/`@Getter`/`@Setter` on entities, `@FieldNameConstants` when a repository derives from a field name. Entities keep `@NoArgsConstructor(access = PROTECTED)` and `@AllArgsConstructor(access = PRIVATE)`.
- **Entities are scoped to an account** and use a composite `@IdClass` of `(id, account)` so an ID belonging to another account can never be looked up, only answered with a 404. Keep account ownership in the repository query, not in a post-hoc `if`.
- **Errors:** throw `ApiException` (or `AttemptException` when the client needs `triesLeft`/`retryAfter`) with a message from `LocalizationService`. Raw exceptions from the service layer surface as `500 error.unexpected`; `DataAccessException` is caught centrally and must not be re-mapped by hand.
- **Never edit a released Flyway migration.** Add `V<n+1>__describe_change.sql`. `ddl-auto=validate` means an entity that disagrees with the schema fails at boot, which is the intended safety net.
- **Localized text never appears in Java.** Every user-facing string lives in both `messages.properties` and `messages_hu.properties`; mail templates get theirs through the injected `t()` method.

## 7. Local tooling

`.tools/` is git-ignored, so these only exist on a machine where they were created:

```bash
python .tools/check_localization_keys.py    # message key + placeholder parity check
```

It collects every `ls.t(...)` call site, compares argument counts against both bundles, and reports keys that are missing or inconsistent. There is **no** `./tools/` directory — an older revision of this file pointed there.

## (Last.) Definition of done

For any change touching `backend/`:

1. If there are new tests, ensure they pass. Fix the broken ones. (`docker compose -f docker-compose.yaml exec backend mvn -B test`)
2. New user-facing text exists in both `messages.properties` and `messages_hu.properties`, with matching placeholder counts. Run `.tools/check_localization_keys.py` before committing.
3. New config properties are documented in `META-INF/additional-spring-configuration-metadata.json`, defaulted in `application.properties`, declared in a `ConfigurationProperties` record, exposed in `backend/.env.example`, and added to `ProdSecretsConfig` if they are secrets.
4. Convert the file endings to match the Operating System you are on (LF for Linux/macOS, CRLF for Windows — `.gitattributes` normalizes most of this).

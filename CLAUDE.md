# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

GCP Kit (`github.com/shouni/gcp-kit`) is a Go library (not a service) for building Cloud Run + Cloud Tasks
apps on GCP: Google OAuth2 session auth plus inbound OIDC verification, a generic Cloud Tasks enqueuer, a
generic Cloud Tasks worker handler, Firestore-backed job status and history, Cloud Logging-compatible
structured logging, and the serving lifecycle and health path. Six top-level packages (`auth` / `cloudlog` /
`cloudrun` / `jobstatus` / `tasks` / `worker`; `auth` has two children, `session` and `oidc`), each meant to
be imported independently.

Response writing plus `Accept` negotiation, browser-facing response headers, and the web/worker role
vocabulary never depended on GCP, so they live in `github.com/shouni/go-serve-kit`. **Neither module requires
the other, in either direction**, and that is deliberate: see `wantsJSON` under `auth/session`. The rule is
the boundary: what is GCP-specific belongs here, what is not belongs there.

## Commands

```bash
go build ./...                  # build
go vet ./...                    # vet
gofmt -l .                      # must print nothing (CI fails otherwise)
go test ./...                   # test
go test -shuffle=on -race ./... # what CI runs
go test ./auth/... -run TestName -v   # run a single test
go test ./... -cover            # per-package coverage summary
golangci-lint run ./...         # lint (config: .golangci.yml; CI uses the shared workflow's pinned version)
govulncheck ./...               # vulnerability scan (CI runs this too)
go run golang.org/x/exp/cmd/gorelease@latest   # what broke since the last tag, and the next version
```

CI (`.github/workflows/ci.yml`) is a thin caller of the shared `shouni/workflows/.github/workflows/go-ci.yml@v1`,
which runs build, vet, `gofmt -l`, `go test -shuffle=on -race`, golangci-lint, govulncheck, and a fuzz job.
**The fuzz targets are listed by package path in `ci.yml`'s `fuzz-targets`** — move a fuzz test to another
package and the job silently stops covering it, so update that list in the same commit. The Go version comes
from `go.mod`.

**Run `gorelease` before tagging.** It compares the module against its last tag and says both what broke and
what the next version has to be — including an exported symbol that only consumers' `_test.go` files use,
which a grep that skips test files misses. It is a release step rather than a CI job because it only means
anything at the moment the version is chosen, and because `ci.yml` stays a caller of the shared workflow
and nothing else.

**Breaking changes in `auth/session` and `auth/oidc` have shipped as minor versions** although `gorelease`
said v2: a v2 rewrites the import path in every consumer, for API nothing called. Check what actually calls
the API before using this as precedent.

## Architecture

### Package boundaries and why they're separate

- **`auth`**: the contract and the composition only — `Authenticator` (`Authenticate(w, r) (context.Context, error)`),
  the optional `Challenger`, the two sentinels, and `Require` / `Protected` (`ProtectedWith` for options).
  **Stdlib only**; the implementations live in the two child packages and depend on it, never the other way
  round. `VerifiedEmail` is here rather than in either child because login and service verification must
  apply the *same* standard to the `email_verified` claim — if one side loosens, that side can be used to
  claim someone else's address.
  - **`ErrNotAttempted` and `ErrNotConfigured` are separate on purpose.** The first means "not my caller"
    and lets `Protected` move on quietly. The second is a config error and must not hide inside a fallback:
    it surfaces as 500 under `Require`, and as a logged line under `Protected` (which still falls through,
    because stopping there would lock humans out until the service config is fixed).
  - **`Protected` lets the authenticator that was *actually attempted* answer.** A caller that presented a
    Bearer token and failed gets `oidc`'s RFC 6750 challenge; a browser that presented nothing falls through
    to the session handler's login redirect. Answering with the last one instead sends an HTML login page to
    an agent that asked for JSON.
  - Scanning continues past a decisive failure so that a caller holding both a bad token and a valid session
    is not locked out; the failure is only remembered, in case nothing else succeeds.
  - **That scan makes the order matter for successful requests too, not just failed ones.** `Authenticate`
    takes the `ResponseWriter` and some methods write to it (`session` clears a broken cookie), and those
    headers survive a later success — there is nothing to roll back to. Keep the browser-facing method
    last, or a Bearer call that also carries a stale cookie gets a `Set-Cookie` deleting it on its 200.
  - **Both challenges follow the specs rather than a house style.** `oidc` sends `WWW-Authenticate` on every
    401 (RFC 9110, Section 15.5.2 makes it a MUST — without it a client cannot learn the route takes Bearer)
    and splits `invalid_token` (401, refetch and retry) from `insufficient_scope` (403, refetching won't
    help), per RFC 6750, Section 3.1. `session` redirects only when the caller asked for a page; a JSON caller
    gets 401, because an HTML login form is not something an agent can act on. Rails, Spring Security and
    ASP.NET Core all negotiate the challenge the same way. `session`'s 401 carries no `WWW-Authenticate` —
    cookie auth has no registered scheme, and the Bearer challenge belongs to whoever accepts Bearer. The
    full response table is in the README ("Auth responses").
- **`auth/session`**: browser-facing OAuth2 login (with PKCE) + session + CSRF. `Handler` implements both
  `Authenticator` and `Challenger`; `Authenticate` covers session auth, CSRF verification and the CSRF
  context in one call, and `Challenge` decides the response — a redirect when the session is missing or the
  address fell off the allowlist, **403 when Origin or CSRF verification failed**. Redirecting the latter
  would hide whether a forged request was rejected or waved through.
  - **`Callback` reads the `error` query parameter before anything else.** A user who cancels on the
    consent screen, or a `prompt=none` round trip that needs interaction, comes back with `error=` and no
    `code`; proceeding to the token exchange would turn that into a 500 and an ERROR log line (which
    `cloudlog` maps to severity ERROR and log-based alerts pick up). It answers 403 with a WARN and clears
    the temporary cookies so the next login starts clean.
  - **`OpenFirestoreStore` owns the client; `NewFirestoreStore` takes one.** `OpenFirestoreStore` is the
    "open client → register closer → `NewFirestoreStore`" wiring every service repeated, so a service need
    not import the Firestore SDK for it. `OwnedFirestoreStore` is a `Store` and an `io.Closer`, mirroring
    `jobstatus.ClientFactory`'s ownership split.
  - **The session lives server-side; the cookie carries an opaque ID and nothing else.** So there are no
    session keys to configure and no cookie crypto to get wrong, and `Logout`, revocation and the ID
    rotation in `issueSession` all actually take effect. Stored values are `map[string]string` because this
    package stores only strings (the user's email and the CSRF token).
  - **`Config.Store` is required and has no default.** An in-process default would give each Cloud Run
    instance its own sessions and would look fine in development, where there is one instance.
    `NewMemoryStore` is opt-in and says what it is for.
  - **`Store` is `Load` / `Save` / `Delete` keyed by ID, and never sees HTTP.** The Handler owns the cookie —
    name, `Path=/`, `HttpOnly`, `SameSite=Lax`, `Secure` from `ServiceURL`, lifetime from `WithSessionMaxAge`
    (7 days by default, used for both the cookie and the stored entry) — so `Secure` and "MaxAge < 0 means
    delete" live in one place and a store fake is ten lines over a map.
  - **The Handler adopts a cookie's ID only when `Load` finds it.** The ID arrives in a cookie, so it is
    attacker-controlled; writing a session under an unknown ID lets an attacker choose the victim's session
    identifier. `loadSession` leaves `id` empty on `ErrNotFound` and lets `saveSession` mint one. The
    fixation tests plant a *well-formed* ID for this reason — a malformed one never reaches the store.
  - **The ID is checked for shape twice: by the Handler before `Load`, and by the Firestore store before
    it becomes a document path.** `Doc()` reads `/` as a separator, so an unchecked cookie can address a
    document outside the collection. `isValidSessionID` admits only what `newSessionID` mints; validating
    against our own shape rather than enumerating Firestore's rules is what makes it hold: 43 base64url
    characters cannot be `.`, `..`, or over the 1500-byte limit. The one exception is the reserved `__…__`
    form, which the shape does allow, so `newSessionID` mints until it passes — a random ID lands there
    about once in 17 million, and that login would fail to save with nothing to reproduce. The Handler's
    check is what keeps the memory and Firestore stores behaving the same for junk cookies; the store's
    check is there because `Store` is public API and the Handler is not its only possible caller.
  - **Expiry is checked on read, not left to Firestore's TTL policy**, which deletes up to 24 hours late.
    The policy still has to exist, or sessions accumulate forever — unlike cookies, stored sessions do not
    expire themselves.
  - **A store that cannot be reached is not a broken session.** `ErrStoreUnavailable` splits the two
    because the right response is opposite: a stored session that no longer decodes is cleared so the next
    login replaces it, while a Firestore blip must leave the cookie alone — clearing it turns a few seconds
    of backend trouble into a logout for everyone who happened to be browsing, and recovery does not undo
    it. `Challenge` answers 503 rather than a login redirect (the login page needs the same store), so the
    outage shows up in monitoring as a failing dependency instead of as silent churn.
    `TestStoreUnavailableKeepsTheSession` and `TestBrokenSessionClearsTheCookie` pin both halves.
  - **`Authenticate` reads the store once per request.** The session it loads is carried through CSRF
    verification and token minting. Every extra read is a billed Firestore read plus a round trip on the
    hot path, and re-reading looks harmless in tests because `NewMemoryStore` costs nothing.
    `TestAuthenticateReadsStoreOnce` fixes the count.
  - **`Config.ServiceURL` is the one URL, and `Routes()` is the one place the paths are registered.** The
    kit derives the redirect from `ServiceURL + callbackPath()` and registers `Routes()` from the same
    accessors, so the callback literal exists once; a caller-built `RedirectURL` plus a separately mounted
    route is two copies that `WithPaths` can only move one of, with the build still passing. `ServiceURL`
    must be an origin: a path there would reach the redirect but not the route match. `validatePaths`
    rejects colliding paths because `http.ServeMux` would panic on them.
  - **The cookie's `Secure` flag comes from `ServiceURL`'s scheme, and only from that.** `Secure` asks
    whether the transport is TLS; `scheme == https` is the whole answer. netarmor's `IsSecureServiceURL`
    answers a different question — "is http acceptable here?" (yes on localhost and a few dev hosts) — so
    the kit neither imports netarmor nor copies it.
  - **The post-login target rides in a cookie, not the session.** `/auth/login` is open to anyone, so
    stashing `redirect_to` in the session would let an unauthenticated caller create a stored session per
    request — a write anyone could repeat, kept for `MaxAge`. `DefaultRedirectCookie` has the same lifetime
    and `Path` as the state and PKCE cookies, and `Login` touches no store at all.
  - CSRF tokens are minted on GET only. Minting on a state-changing request would hand a valid token to a
    request that arrived without one.
  - Required settings are `Config` fields; everything optional is a `With*` option, matching how
    `netarmor` and `go-http-kit` are configured.
  - **`wantsJSON` in `authenticate.go` is a deliberate copy of `go-serve-kit`'s `respond.WantsJSON`.**
    `Challenge` needs it to answer a JSON caller with 401 instead of an HTML login redirect. Taking the
    dependency for this one call site was rejected on purpose, so the two are allowed to drift — this copy
    only has to keep answering "page or JSON" for this one branch, and it must keep setting `Vary: Accept`
    (`TestChallengeMatrix` in `auth/challenge_test.go` asserts it). Do not import go-serve-kit here to "fix"
    the duplication.
  - `WithCSRFToken` is exported for tests that render a template without running a full authentication
    round-trip; consumers' test files use it. **Count test files too before unexporting something.**
  - **`IssueSession` is `Callback`'s save without the redirect**, exported so no caller reimplements it.
    Both entry points go through one unexported `issueSession`, so the CSRF-token drop and the ID rotation
    cannot apply to one and not the other. Without it an app's tests build their own store and write
    `DefaultUserSessionKey` by hand — a copy of this package's format that keeps passing after the format
    changes. It does not verify identity (the caller's job) but does apply the allowlist.
- **`auth/oidc`**: inbound OIDC Bearer verification for service-to-service calls, `Verifier`. **One type,
  not two** — a Cloud Tasks call and an M2M call differ only in how they are composed, and that difference
  lives in `Require` vs `Protected`. It requires no OAuth2 config, so a worker-only process verifies inbound
  tokens without ever holding client secrets. An empty audience or allowlist is `ErrNotConfigured`, never
  "allow everyone" — and `New` returns that error rather than a `Verifier`, so a missing setting stops the
  process at startup. A route where machine callers are optional passes `nil` to `Protected`, which skips nil
  authenticators.
  - **`WithValidator` exists so an app's tests can exercise the Bearer path at all.** Without it the only
    way to hand `Protected` a verifier in a test is an unconfigured one, which sends every request through
    the `ErrNotConfigured` branch and never runs the path a real Bearer takes. It is a test seam, documented
    as one; a production caller has nothing to gain and everything to lose from a validator that does not
    check signatures.
- **`cloudlog`**: Cloud Logging-compatible `slog.HandlerOptions`, plus the trace-correlation middleware.
  slog's default `level`/`msg` keys are not the ones Cloud Logging reads (`severity`/`message`), so without
  `HandlerOptions` every entry shows as INFO in Logs Explorer and `slog.Error` never reaches a log-based
  alert. It deliberately does not choose the destination or the level — that part is not GCP-specific.
  - **`NewHandler` owns the composition order, because getting it wrong fails silently.** Drop the
    `slogctx.NewHandler` wrapper (go-utils) and nothing errors — `job_id` and the trace ID just stop
    appearing. `TestNewHandlerMatchesManualComposition` pins it against the hand-written form.
  - **It does not call `slog.SetDefault`.** Replacing the default logger is process-wide, so that line
    stays visible in the app's `main`.
  - **`ParseTraceContext` returns Cloud Logging's representation, not the header's.** `SPAN_ID` arrives in
    decimal (`.../1;o=1`) but `logging.googleapis.com/spanId` expects 16 hex digits, so passing the raw
    value through means span correlation silently never matches. Trace IDs are zero-padded to 32 hex digits.
  - **A trace context that isn't valid hex is dropped, never written.** The header is caller-controlled and
    Cloud Run forwards what it was handed; writing it unchecked into a reserved field lets anyone inject an
    arbitrary string or ride another request's trace.
- **`cloudrun`**: `Health` plus `Serve` — how a process takes requests and how it stops.
  - **`/healthz` is not the path.** On the default `*.run.app` domain the GFE treats it as reserved and
    answers a generic 404 before the request reaches the container. It works locally and 404s only once
    deployed, so `HealthPath` (`/health`) pins it and `TestHealthPath` guards it.
  - **`Health` reports the process, not its dependencies.** A failing health check gets the instance
    replaced, so reporting a downstream outage here just restarts the pod until the downstream recovers.
  - **Shutdown force-closes when the grace period runs out.** Returning while `Shutdown` is still stuck
    leaves the process holding connections until Cloud Run sends SIGKILL.
  - **No default `WriteTimeout`.** Worker handlers run for minutes; a default there cuts a healthy
    response in half. `ReadHeaderTimeout` does get one — Cloud Run scales on concurrency, so a few
    slow-header connections are enough to jam an instance.
  - It does not subscribe to signals. The caller passes a `signal.NotifyContext` ctx, so what counts as
    "time to stop" stays with the app.
  - **`Config.Listener` exists so testing the serve loop stays the kit's job.** Without it an app that
    wants to test its server has to keep its own copy of the loop. A port-0 listener also means tests need
    no poll-until-it-answers loop.
- **`tasks`**: `Enqueuer[T]` — Cloud Tasks enqueue with the OIDC token setup folded in, so no caller
  assembles the auth block itself. **`T` is a convention shared with `worker`, not something the compiler
  enforces** — the two live in separate packages (so a worker-only process does not link the Cloud Tasks
  client), so nothing stops `NewEnqueuer[A]` from being paired with `NewHandler[B]`. What `T` does buy is
  a fixed payload type inside the app. Do not "fix" this by having `worker` import `tasks`; the realistic
  failure is revision skew between the two Cloud Run services, which no type parameter can catch.
  - **`WorkerPath` exists because the target URL has to match the worker's route byte for byte.** Cloud
    Tasks delivers to exactly the string it was given, and the router matches exactly the pattern it
    registered, so a trailing slash turns every task into a 404 with nothing in the enqueue path to say so.
    The join (don't double an existing suffix, drop the trailing slash) is resolved once at construction.
    `Audience` still defaults to the bare `WorkerURL`, because the receiving side compares against the
    service URL, not the route.
  - **There is no `Queue[T]` interface.** Apps declare the interface they need at the point of use, which is
    the Go convention anyway; a speculative shared one was tried and nothing adopted it. Don't re-add one.
  - **`EnqueueWithName` treats `ALREADY_EXISTS` as success**, so a retried enqueue creates one task. That
    covers duplicate *creation* only — delivery is still at-least-once, which the worker has to handle.
    An empty `taskID` is an error there, because passing it through would silently create an unnamed task.
  - **`DispatchDeadline` is the worker's effective run-time limit, not a wait.** Unset means Cloud Tasks'
    10-minute default (`DefaultDispatchDeadline`), and no amount of Cloud Run `timeout` gets past it; values
    outside 15 s–30 min are rejected locally. The app's own pipeline timeout has to land strictly before it
    (the ladder is in the public-docs worker convention). **The kit does not check that ordering**: enqueue
    and worker are separate processes, so only the app's config knows both numbers, and its error has to name
    the env var. A kit-side helper was tried and not adopted; keep the check in the app.
  - The CreateTask RPC is given its own 20 s deadline because Cloud Tasks rejects a request whose deadline is
    more than 30 s out, and callers naturally pass the long job-lifetime context straight in.
- **`worker`**: `Handler[T]` — generic HTTP handler (implements `http.Handler`) that decodes a JSON body into
  `T` and calls a user-supplied `TaskExecutor[T]`. Deliberately has no dependency on `tasks` or `auth` — a
  worker endpoint is typically wrapped in `auth.Require(verifier)` at the router level, not internally.
  Executor errors marked with `worker.Permanent` (matching `ErrPermanent`) return 2xx so Cloud Tasks stops
  retrying; everything else returns 500 to trigger backoff. **A body that does not decode also returns 2xx**
  (logged as ERROR, task dropped): Cloud Tasks redelivers any non-2xx, 4xx included, and an unparsable body
  fails the same way every time.
  - **Decoding is lenient by default and `WithStrictJSON` must not become the default.** Web and worker are
    separate Cloud Run services, so during a rolling deploy the newer side sends fields the older side does
    not know. Under strict decoding such a task fails to decode and is dropped as above — the skew stops
    being survivable and starts eating tasks. The option is for pinning a payload shape on purpose, not for
    catching type drift.
  - **`Metadata` is read straight off caller-controlled headers.** `MetadataFromContext` reports `ok` for
    anything that sets `X-CloudTasks-TaskName`, so it says what the request claims, not who sent it.
    Confirming the caller is `auth.Require`'s job; treat `TaskName` as an idempotency key only on a route
    that verification already covers.
  - **The pprof goroutine label goes on with `pprof.Do`, never `SetGoroutineLabels` alone.** The latter does
    not restore on return, so net/http's keep-alive connection goroutine carries the previous task's name
    into the next request — and a traceback naming the wrong task is worse than one naming none.
  - **`Lifecycle[T, R]` owns the *order* of a job's life, not just the pieces.** It is a `TaskExecutor`
    that fixes `Prepare → Begin → Validate → Run → Finish`; apps fill in the hooks, and only `Run` is
    required. Why each step sits where it does is in the public-docs worker convention
    (`worker-convention.md`) and on the `Lifecycle` doc comment. What the kit's implementation must keep:
    - `Begin` returning `done=true` skips `Run` and `Finish` and returns success (redelivery of a finished
      job); returning an error calls nothing else and returns it as is.
    - A `Validate` failure is wrapped in `Permanent` by `Lifecycle` itself, so the app never has to.
    - **`Timeout` wraps `Run` only**, via `WithTimeoutCause(ErrTimedOut)`. `run` checks
      `context.Cause(runCtx)` and wraps the error in `timedOutError` (same shape as `permanentError`: text
      untouched, `errors.Is(err, ErrTimedOut)` true), because a plain `WithTimeout` makes the pipeline
      cut-off and a downstream client's own deadline the same `DeadlineExceeded`. The response stays 500:
      slow is not the same as permanent.
    - **`Finish` is called exactly once, on `context.WithoutCancel` bounded by `FinishTimeout`
      (`DefaultFinishTimeout`, 30 s), on success, failure and panic alike.** Routing success and failure
      through one function is what makes "detached only one of them" unwritable.
    - **A panic in `Validate` or `Run` is recovered and folded into `ErrPanicked`** so it still reaches
      `Finish`; `Validate` runs after `Begin` has written `running`, so it needs the same cover. It is not
      wrapped in `Permanent` — a panic is a defect, not bad input. On both paths `Finish` gets the zero `R`,
      so notifications must take the job ID from `task`, not from `result`.
    - `Labels` feeds `pprof.Do`, which since Go 1.27 also prints in a panic traceback's header — log
      correlation does not survive a panic, labels do.
- **`jobstatus`**: `Status` / `Store[T]` / `Recorder[T]` / `ClientFactory` — recording an async job's progress
  as a Firestore document, and listing history by query. Completes the trio with `tasks` (enqueue) and
  `worker` (receive). It belongs in this module because a Firestore adapter is GCP-specific.
  - **`IsTerminal` is the rerun-guard predicate; `Finished` / `InFlight` are the display ones.** `IsTerminal`
    is true only for `succeeded`, because `Begin` must let a `failed` job be retried by Cloud Tasks. But
    "stop polling" and "show as in progress" also need `failed` to count as done (queues run with
    `max_attempts = 1`), and re-deriving that per caller is how a failed job ends up shown as still running.
    Don't widen `IsTerminal`; use the other two.
  - **`Stamp` fills `QueuedAt` when it is zero.** History lists by `queued_at` descending, so a job whose
    enqueue path forgot the stamp would sink to the bottom. `Recorder` carries the previous value over before
    `Stamp` runs, so an existing timestamp is never overwritten.
  - **`Recorder.Begin` is atomic when the store can be.** If the `StatusStore` also satisfies `Modifier`
    (`*Store[T]` does, via `Store.Modify`), the read, the rerun check and the `running` write run in one
    Firestore transaction, so a `succeeded` written by another delivery in between is seen on retry and not
    rolled back. A fake or an app type wrapping `*Store` falls back to separate `Get` / `Save`; a wrapper
    should delegate `Modify` to keep atomicity. `Modify`'s `fn` may run several times, so keep it free of
    side effects. Neither path stops a redelivery arriving while the job is still running.
  - **`Record` never rolls a finished job back** (`rolledBack`): after `succeeded`, a `running` or `failed`
    record is skipped. `queued` is the exception, because only a new submission writes it and resubmitting
    under the same job ID is normal; rejecting it would make the rerun guard swallow the resubmission.
  - **`NewStore` / `NewRecorder` panic on a pointer type parameter** (`mustNotBePointer`). With `T = *X`, the
    `Stamper`, `Carrier` and `IsTerminal` assertions all fail silently: unstamped documents, no carry-over and
    a rerun guard that is always false, with no error.
  - **Listing is a query, which is the point of the package.** It replaces walking a bucket prefix, sorting
    job IDs in memory and hiding the cost behind a cache. The cost trade-offs of `List` (offset paging),
    `Latest` (no count) and `Count` (no reads), and why `WithField` is equality-only, are on their doc
    comments.
  - **`PageMeta` is an alias of `go-utils/paging.PageMeta`, and `List` gets its arithmetic from
    `paging.New`**, so every listing an M2M client reads through that one type agrees on the edge values
    (empty list's `total_pages`, page 1's `prev_page`). `jobstatus/paging_test.go` pins the values, as the
    contract this listing returns.

### File layout inside `auth`

Three packages, and the dependency runs one way only: `session` → `auth` ← `oidc`.

- `auth/`: `auth.go` (the contract and both composers), `claims.go` (the shared `email_verified` gate).
- `auth/session/`: `handler.go` (Config/Handler construction + allowlist normalisation), `options.go`
  (every optional setting), `handlers.go` (OAuth login/callback/logout and `Routes`), `session.go` (session
  load/save/clear, UserInfo lookup, authorization check, `IssueSession`, random tokens), `authenticate.go`
  (`Authenticate` / `Challenge` and what they need: origin check, CSRF verification, login redirect),
  `context.go` (context keys), `store.go` (the `Store` interface, session ID minting and validation, the
  memory store), `store_firestore.go` (the Firestore store and `OpenFirestoreStore`).
- `auth/oidc/`: `oidc.go` (the verifier and bearer extraction), `context.go` (the payload key).

There is no `utils.go` and no `internal/` — put a new helper next to what it serves. `internal/` would be
the right tool if the public packages shared something they wanted hidden, and they do not: what `session`
and `oidc` share is `auth`, which callers legitimately use to plug in their own methods.

### Conventions used throughout

- **Comments, doc comments, error/log/panic messages and test assertion messages are English**; do not mix
  Japanese back in. Go style applies to error strings (lowercase, no trailing punctuation, ST1005). Subtest
  names (`t.Run` names and table `name` fields) are English too; test fixture values may stay Japanese.
- **`README.md` is English and `README.ja.md` is its Japanese version; update the two together.** Both
  carry the language switch under the badges. The README structure follows the public-docs library README
  convention (`library-readme-convention.md`).
- **The README's feature list carries only what is expensive not to know.** Signatures belong in godoc and
  reasoning belongs in this file; a bullet that restates an API is noise, and the list stops being read at
  all once it reads like a reference.
- **Fail-closed by default**: empty allowlists (`session.Handler.allowedEmails`/`allowedDomains`,
  `oidc.Verifier.allowed`) deny everything rather than allow everything. Preserve this when touching
  authorization logic. `toLowerMap` drops whitespace-only entries so a list can't be "non-empty but allows
  nobody".
- **Optional settings get defaults, not errors**: what `WithPaths`, `WithStateMaxAge`, `WithSessionMaxAge` and
  `WithLogger` set is zero-value-safe. Tests build `Handler{}` struct literals directly, so read these
  through the accessors (`h.loginPath()`, `h.sessionMaxAge()`, `h.log()`) rather than the raw `cfg*` fields.
- **Config structs validated at construction**: `session.New` and `tasks.NewEnqueuer` take a `Config` struct
  and validate required fields / URL shape eagerly (`validateConfig`), not at first use.
- **Client interfaces for testability**: `tasks.Enqueuer` depends on an internal `taskClient` interface
  (not the concrete `*cloudtasks.Client`) specifically so tests can inject a fake via the unexported
  `newEnqueuerWithClient` constructor. `oidc.Verifier.validate` is a swappable func field for the same
  reason. Follow this pattern (interface/func-field seam + unexported constructor) rather than adding mocking
  frameworks.
- **Tests live in-package** and build structs like `session.Handler{}` directly via struct literals to reach
  unexported fields — there's no test-only exported constructor. Do the same for new tests rather than
  exporting fields just for testability. This is also why the path accessors resolve defaults lazily: a
  struct-literal `Handler` must still behave, matching the nil/zero-value tolerance the rest of the kit has.
- **`google.golang.org/grpc/status`/`codes`**: Cloud Tasks and Firestore errors are matched by gRPC status
  code (`tasks.EnqueueWithOptions`'s `codes.AlreadyExists`, `jobstatus.classify`, the Firestore session
  store's `Load`), not by string matching or sentinel errors from the client library.
- **Errors distinguish "not attempted" from "failed"**: `auth.ErrNotAttempted` lets callers use
  `errors.Is` to treat "no bearer token presented" as a normal fallback path (skip logging) versus an actual
  verification failure (log it).

### Security invariants worth preserving

- **A verified OIDC signature does not identify the caller.** `audience` is an arbitrary string, so any
  service account in any GCP project can mint a token for it. Every inbound OIDC path therefore checks the
  `email` claim against an allowlist. There is one implementation — `oidc.Verifier` — specifically so one
  caller shape can't be hardened while the other drifts. Don't reintroduce a second verification path or
  another entry point.
- **Authorization is evaluated per request, not once at login.** `Handler.Authenticate` re-checks
  `isAuthorized(email)` on every request, not just in `Callback`. If the allowlist were only consulted at
  login, an address removed from `AllowedEmails`/`AllowedDomains` would keep full access until the session
  expired (7 days by default) — deleting the stored session would work, but that requires knowing which one.
  Re-checking is what makes the allowlist an eviction mechanism on its own, and it costs one map lookup.
  `TestMiddlewareRejectsRevokedSession` guards it. Tests that drive an authenticated request through
  `Authenticate` must therefore give their `Handler` an allowlist (`testAllowedDomains()`).
- **An empty allowlist means "verify nothing successfully", not "allow everyone".** `oidc.New` refuses to
  build a `Verifier` without both an audience and a non-empty allowlist, so a misconfiguration surfaces at
  startup rather than after Cloud Tasks retries a task to exhaustion and drops it. `Authenticate` still
  re-checks (`configured()`), because a zero-value or nil `Verifier` can be composed without `New`, and it
  must answer `ErrNotConfigured` — 500 under `Require` — rather than let the request through.
- **`email_verified` is required everywhere** an email is accepted as an identity — ID token login, UserInfo
  API fallback, and OIDC verification. `auth.VerifiedEmail` is the single gate, and all three paths **call
  it** rather than restate it; restating the rule is how one side loosens. The UserInfo API spells the claim
  `verified_email` rather than `email_verified`, so that translation happens at the call site
  (`fetchUserEmail`); the judgement does not. `TestVerifiedEmail` covers the malformed shapes (missing,
  string, numeric, non-string email), all of which must fail closed.
- **Redirect targets go through `isSafeRelativePath`** (`auth/session/authenticate.go`) on both write and read.
  It rejects raw `//`-prefixed strings rather than trusting `url.Parse` (`//@/` parses to an empty host but
  is protocol-relative to browsers), plus backslashes and control characters. `FuzzIsSafeRelativePath` and
  `FuzzBuildLoginRedirectURL` guard the invariant; `auth/session/testdata/fuzz/` holds regression seeds.
- **Login rotates the session ID *and* deletes the pre-login entity.** `issueSession` empties the ID before
  saving so `saveSession` mints a new one: keeping it would hand an attacker who planted the ID a session now
  authenticated as the victim. It then deletes the entity under the old ID, because only authenticated
  sessions ever reach `Store.Save` (`issueSession` and CSRF token issuance), so leaving it would leave, on
  every re-login or account switch, a valid session that `Logout` cannot reach. A failed delete is a WARN,
  not a login failure. `TestSaveSessionAndRedirectRotatesSessionID` guards both.
- **`Logout` only ends this app's session, and by default that is barely visible.** It deletes the stored
  session, clears the cookie and redirects to `loginPath()`, which is the `Login` handler, which bounces to
  Google — and Google, with the user's SSO session still live and consent already granted, approves without
  asking. The user flickers and lands back signed in. `WithPrompt(PromptSelectAccount)` is what makes logout
  mean something; without it, "log out" does not hold on a shared machine. The kit never sends the user to
  Google's own logout, which would sign them out of Gmail and everything else.
  - **It is knowingly left without CSRF protection**, checking neither the method nor a token, so a
    cross-site request can clear someone's session. Accepted: the cost is that same round trip. It cannot
    be chained into signing a victim into another account either — `Callback` still requires the state
    cookie and PKCE verifier this server issued during that browser's own `Login`. Raise it again only
    with a consequence that outweighs the churn.

### Testing notes

Run `go test -cover ./...` for current numbers; every package but `jobstatus` sits in the mid-80s to high-90s.
The uncovered remainder in `tasks` is the thin `*cloudtasks.Client` wrapper and `NewEnqueuer`, which need
real GCP credentials.

**`jobstatus` sits lowest (around half) for the same reason, and that is the accepted position.** What is
uncovered there is the Firestore round trip itself — `Save`/`Get`/`Delete`/`Modify` and the iteration inside
`collect`/`count` — while the parts that hold judgement are covered: `filteredQuery` at 100%, the paging
arithmetic (in go-utils) at 100%. Unlike `tasks`, it binds the concrete `*firestore.Client` rather than an
interface, because Firestore's fluent API returns concrete types at every step and a seam would mean
abstracting the whole query builder while changing `NewStore`'s signature for every consumer. Covering the
round trip means the Firestore emulator, which needs a JRE and a gcloud component locally and has nowhere to
start in the shared CI workflow (its only injection point is `apt-packages`). Read the number as "the I/O is
untested", not as a gap to close by accident.

Fuzz targets live in `auth/session/fuzz_test.go` (`FuzzIsSafeRelativePath`, `FuzzBuildLoginRedirectURL`) and
`auth/oidc/fuzz_test.go` (`FuzzExtractBearerToken`), and run for the shared workflow's default `fuzz-time`
(20 s) each in CI. Run them longer when touching redirect or header parsing:
`go test ./auth/session/ -run '^$' -fuzz FuzzIsSafeRelativePath -fuzztime 2m`.

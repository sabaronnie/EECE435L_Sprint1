# Sprint II: running the engineering work

All nine services still share one code base. `python app.py` runs them together exactly as in Sprint I. Each directory in `microservices/` can also build, test, profile, and deploy its service separately: its `wsgi.py` sets `SERVICE_NAME`, so the process answers only that service's routes and returns 404 for all others. The services share one SQLite database, which is a Docker volume when deployed.

| # | Directory | Owner | Host port → container port |
| --- | --- | --- | --- |
| 1 | `users` | Ronnie Saba | 5101 → 8001 |
| 2 | `assets` | Ronnie Saba | 5102 → 8002 |
| 3 | `incidents` | Ronnie Saba | 5103 → 8003 |
| 4 | `threats` | Tracy Ghosn | 5104 → 8004 |
| 5 | `audit_logs` | Tracy Ghosn | 5105 → 8005 |
| 6 | `reports` | Tracy Ghosn | 5106 → 8006 |
| 7 | `vulnerabilities` | Farid Abi Doumit | 5107 → 8007 |
| 8 | `notifications` | Farid Abi Doumit | 5108 → 8008 |
| 9 | `playbooks` | Farid Abi Doumit | 5109 → 8009 |

## Requirements 1, 2, and 4: build, test, and profile

Use Python 3.11 or later and GNU Make. Create and activate a virtual environment, then run these commands from a service directory, such as `microservices/vulnerabilities`:

```bash
make install    # runtime and development dependencies
make test       # pytest with a temporary database for each test
make coverage   # coverage in the terminal and in htmlcov/
make build      # PyBuilder: clean, test with coverage, package, and create a wheel and sdist
make package    # the same build without the tests
make profile    # compare the Sprint I code with the optimized code
make clean
```

`make` on its own lists every target. PyBuilder runs with `--no-venvs` because its own virtual environments exceed the Windows path length limit, so it prints a warning about this. `pytest` from the repository root runs all nine suites.

`make profile` writes `profiling/results/comparison.md`, plus `cpu.txt` (cProfile), `lines.txt` (line_profiler), and `memory.txt` (memory_profiler) for each version. It stops if the two versions return different results. Run it on your own computer for the report, because timings depend on the machine. There is one optimization for each service:

| Service | Optimization |
| --- | --- |
| Users | Select only public columns and build dictionaries straight from the cursor |
| Assets | Index on `ip_address` |
| Incidents | Build dictionaries straight from the cursor instead of using `fetchall()` and `dict(Row)` |
| Threats | Escaped `LIKE` instead of `instr(lower(...))` |
| Audit logs | Convert all records in one pass |
| Reports | Calculate totals from grouped counts instead of running more queries |
| Vulnerabilities | Indexed prefix search for CVE identifiers |
| Notifications | One bulk insert instead of two queries for each recipient |
| Playbooks | One grouped join instead of two subqueries for each playbook |

## Requirement 3: Docker

Run from the repository root:

```bash
python scripts/generate_env.py    # creates .env with new secrets; never replaces an existing file
docker compose up --build -d
docker compose ps
docker compose exec users flask --app wsgi create-admin
docker compose logs vulnerabilities
docker compose stop vulnerabilities
docker compose start vulnerabilities
docker compose down               # keeps the data; adding -v deletes it
```

Each service directory also has `docker-build`, `docker-run`, `docker-status`, `docker-logs`, `docker-stop`, `docker-start`, and `docker-remove` targets for a standalone container. These use the same host port as Compose, so stop the Compose service first or choose another port, for example `make docker-run HOST_PORT=5207`. Standalone containers share a different volume and network from Compose.

With Compose, log in through port 5101. The token works with every service. The Sprint I Postman collections cannot run against Compose unchanged: each uses one address for requests to several services, so give each request the port of the service it calls. Compose also sets `MFA_ENFORCED=true`, so administrators must enroll in MFA before changing roles or account status, deleting users, or creating privileged accounts. To use their saved port 5000 addresses, run all the services together with `flask --app app run --port 5000`.

## Requirement 5: status codes

Every error has the same format, and `request_id` matches the `X-Request-ID` header and the server log:

```json
{"status": "error", "code": 404, "error": "Not Found", "message": "Asset not found", "request_id": "..."}
```

| Code | How to demonstrate it |
| --- | --- |
| 400 | Send malformed JSON, leave out a required field, or send an invalid value |
| 401 | Leave out the token, or send an invalid one |
| 403 | Use a valid token whose role is not allowed, such as a regular user listing assets |
| 404 | Request an ID that does not exist |
| 500 | Set `ENABLE_FAULT_INJECTION=true`, restart, and send the header `X-Fault-Injection: error`. The response hides the cause, and the server log has it |
| 503 | Run `docker compose exec vulnerabilities python scripts/hold_database_lock.py --seconds 30` and send a request with a valid token while the database is locked |

Fault injection is off by default, and the application will not start with it when `APP_ENV=production`. After changing `.env`, run `docker compose up -d`. The existing 409 (conflict) responses are unchanged, and 429 (rate limit) is new. `/health/live` shows that the process is running. `/health/ready` returns 503 when the database cannot be used; losing Redis is only reported as `degraded`.

## Requirement 6: professional enhancements

`{USERS}` and similar names stand for the service's existing Sprint I route prefix.

### Ronnie Saba

1. **Multi-factor authentication (Users).** Administrators use `POST {USERS}/mfa/enroll` (with their password), then `/mfa/confirm`, and later `/mfa/verify` or `/mfa/disable` (with a `code`). `GET {USERS}/mfa` shows the status. Changing a role or account status, deleting a user, or creating a privileged account requires verification within the last five minutes. Each code works once, and secrets are encrypted. `MFA_ENFORCED` makes enrollment mandatory; it is on in Compose and off otherwise, so Sprint I requests still work. If an administrator loses their device, run `flask --app app reset-mfa` (in Docker, use `--app wsgi`).
2. **Rate limiting (Users and Incidents).** Login is limited by address; MFA and incident creation are limited by user. Change the limits with `RATE_LIMIT_LOGIN`, `RATE_LIMIT_MFA`, and `RATE_LIMIT_INCIDENT_CREATE`, for example `3/60`. Use a low limit like that for demonstrations: login checks are slow on purpose, so 20 of them can cross into a new window, which resets the count. With Docker, all requests from the host may appear to come from one address.
3. **Caching (Assets).** The `X-Cache` header shows `MISS`, `HIT`, or `BYPASS`. Changing an asset or a user's profile clears the cache. Compose uses Redis, and a single local process uses memory. To measure it, run `python scripts/benchmark_cache.py`.

### Tracy Ghosn

1. **External threat feed (Threats).** `POST {THREATS}/feed/import` validates, normalizes, and attributes indicators. `GET {THREATS}/<id>/enrichments` shows what the feed reported. Existing records are never overwritten. The mock feed includes four invalid entries on purpose.
2. **Database indexing (Audit Logs).** `python scripts/explain_indexes.py` compares query plans and times before and after the change.
3. **Security analytics (Reports).** `GET {REPORTS}/analytics?days=30` returns daily trends, severity distribution, response times, the most affected assets, and open vulnerabilities, for administrators and auditors.

### Farid Abi Doumit

1. **Response recommendations (Vulnerabilities and Playbooks).** `GET {VULNERABILITIES}/recommendations?limit=10` ranks unresolved vulnerabilities from P1 to P4. `GET {PLAYBOOKS}/recommendations?incident_id=1` suggests playbooks. Every score includes its reasons. The rules are in `services/remediation.py` and `services/recommendations.py`.
2. **Third-party notification provider (Notifications).** Critical incident and vulnerability alerts are queued and sent by the worker or with `POST {NOTIFICATIONS}/deliveries/dispatch`. `GET {NOTIFICATIONS}/deliveries` shows each delivery's status, attempts, and last error. Failed deliveries can be sent again with `POST {NOTIFICATIONS}/deliveries/<id>/retry`.
3. **Incomplete-workflow alerts (Playbooks and Notifications).** `POST {NOTIFICATIONS}/workflow-alerts/scan`, or the worker, finds stalled response actions and unread high or critical notifications. Each situation causes one alert for each responsible user. `GET {NOTIFICATIONS}/workflow-alerts` lists the alerts. To demonstrate this quickly, set both `WORKFLOW_..._THRESHOLD_MINUTES` values to `0`.

The worker can send alerts and create reminders before you do it by hand. Stop it first with `docker compose stop notification-worker`. To run it once without Docker, use `flask --app app run-worker --once`.

### Making the mock providers fail

Send `PUT /control` with a body such as `{"mode": "timeout"}`, and use `{"mode": "ok"}` to recover. The secret values are in `.env`; hide them in screenshots.

| Mock | Address | Required header | Modes |
| --- | --- | --- | --- |
| Threat feed | `http://127.0.0.1:5191` | `X-API-Key: <THREAT_FEED_API_KEY>` | `ok`, `error`, `timeout`, `malformed`, `oversized`, `redirect` |
| Notification provider | `http://127.0.0.1:5192` | `Authorization: Bearer <NOTIFICATION_PROVIDER_TOKEN>` | `ok`, `error`, `timeout` |

`GET /v1/messages` on the notification provider lists the messages it received.

## Limitations

- The services are separate processes, but they share a code base and a database. SQLite allows one writer at a time, so this design is for one computer only.
- Traffic uses plain HTTP and is open only on the local computer. A real deployment needs TLS.
- If Redis is unavailable, cached reads go to the database and rate limits are counted separately in each process. If an update happens during the outage and Redis returns with its old data, cached assets can be out of date until their TTL expires (60 seconds by default).
- Rate limits use fixed windows, so a client can send up to twice the limit around the boundary between two windows.
- Alert delivery is at least once. The provider must use the idempotency key to ignore repeated messages.
- Response actions created in Sprint I have no recorded start time, so their waiting time begins when the database is first opened by Sprint II.

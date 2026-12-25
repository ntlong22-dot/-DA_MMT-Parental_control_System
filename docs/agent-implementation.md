# OGK Windows agent implementation notes

## Implemented core

- `coordinator.py` performs pairing, token refresh on 401, signed policy
  acceptance, heartbeat, command acknowledgement, and idempotent event upload.
- `policy.py` verifies RFC 8785 canonical JSON with Ed25519, rejects expired or
  downgraded documents, and evaluates schedules, app hashes, and domains.
- `runtime.py` runs active-use counting, quota warnings/grace, process scans,
  event sync, optional DNS, heartbeat, and WebSocket command delivery.
- `tray.py` displays an always-present child-facing window/tray icon, explains
  blocked applications, sends an additional-time request, and asks Windows for
  a non-forced graceful shutdown.
- `service.py` supervises the visible user-session process; it does not execute
  a hidden UI in Session 0.
- `dns_proxy.py` filters DNS UDP and TCP queries on loopback and can return
  SafeSearch A/AAAA responses. It does not reconfigure Windows network adapters.
- `store.py` encrypts tokens through DPAPI, queues events durably, remembers
  processed command IDs and granted time, stores daily use, and purges local
  events older than 90 days.

## Decisions

- Expired signed policy is fail-open. It no longer blocks apps or domains after
  expiry; the child sees a warning and heartbeat reports `needs_attention`.
- A screen-time lock is a visible topmost OGK screen, not `LockWorkStation`.
  This lets a child send a request or use the normal Windows shutdown flow.
  It is not a secure kiosk and does not defeat all OS-level bypasses.
- Shutdown uses `ExitWindowsEx` without force-closing apps. Windows/applications
  may veto or interrupt shutdown; if the machine is still running after 20
  seconds, the agent reports `needs_attention`.
- DNS starts only when explicitly enabled and requires an explicit numeric
  upstream IP. It only binds to `127.0.0.1`; the agent never changes DNS
  settings automatically.
- The online server time is advanced with a monotonic clock. A wall-clock jump
  is detected; after restart, the last server/wall anchors are restored to
  avoid accepting a backward clock change as a new day.
- Local offline event retention is 90 days. Event batches stay queued unless
  the server confirms all events accepted.

## Draft API decisions requiring server-team confirmation

1. The enrollment response's embedded signed policy must include `issued_at`,
   because it is part of the canonical signed fields. Current pairing fetches
   `GET /devices/policy` immediately after enrollment.
2. The child request currently sends an empty object to
   `POST /devices/unlock-requests`; device/child identity comes from the bearer
   token. The server should confirm that schema and return a successful JSON
   object.
3. No endpoint/command currently delivers a parent-requested local cache wipe.
   Add a signed deletion command and acknowledgement before claiming remote
   deletion is complete.
4. Heartbeat `status: needs_attention` should be visible to parents, including
   when a shutdown request is cancelled or blocked.
5. Confirm the Ed25519 key provisioning/rotation process and the expected
   certificate pin format. Pins are lowercase SHA-256 of the leaf certificate's
   DER bytes; TLS certificate/hostname verification remains enabled.
6. Decide how batches with partial acceptance are handled. The agent retains
   the full batch until `accepted == batch_size` and `rejected == 0`.

## Windows validation required

Run the app and service only in a disposable Windows 10/11 VM. Verify: child
pairing; visible tray and explanation; idle/locked desktop time exclusion;
10/5/1 warnings and save grace; app name/hash including renamed binary; command
latency; service recovery; shutdown veto reporting; offline queue/replay; DNS
UDP/TCP block and SafeSearch; and safe restore of any manually changed lab DNS
setting. Record M1–M6 measurements from the actual lab. No privileged service,
DNS change, or workstation lock was performed by the coding session.

## Known scope gaps

- Cache/token data currently lives in the interactive user's LocalAppData, with
  that user, SYSTEM, and Administrators ACL access. The final project requires
  a SYSTEM-owned ProgramData cache plus authenticated local service-to-tray IPC.
- The supervisor restarts the tray app but does not keep policy enforcement
  alive while that user process is unavailable.
- The dashboard/server must implement all API endpoints and the documented
  status/child-request semantics.
- No automated Windows integration run, Wireshark capture, DNS adapter change,
  or M1–M6 benchmark has been produced.

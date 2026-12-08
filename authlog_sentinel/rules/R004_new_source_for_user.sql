-- id: R004
-- name: Login from a new external source for this user
-- technique: T1078
-- tactic: Initial Access
-- severity: low
-- param: learning_sec = 604800
-- description: A successful login from an external IP this user has never logged in from
-- description: before. The first :learning_sec of the log (default 7 days) is a learning
-- description: period that builds each user's baseline and raises no alerts.
-- false_positives: Travel, a new home ISP address, or a phone hotspot. Expect these; the
-- false_positives: triage step is to confirm with the user, not to escalate straight away.
WITH bounds AS (SELECT MIN(ts) AS t0 FROM events)
SELECT s.src_ip       AS src_ip,
       s.user         AS users,
       s.host         AS host,
       s.ts           AS start_ts,
       s.ts           AS end_ts,
       1              AS event_count,
       1              AS distinct_users
FROM events s, bounds
WHERE s.event_type = 'auth_success'
  AND s.is_internal = 0
  AND s.ts >= bounds.t0 + :learning_sec
  AND NOT EXISTS (
        SELECT 1 FROM events p
        WHERE p.event_type = 'auth_success'
          AND p.user = s.user
          AND p.src_ip = s.src_ip
          AND p.ts < s.ts)
ORDER BY start_ts;

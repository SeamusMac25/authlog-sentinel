-- id: R003
-- name: Successful login after repeated failures
-- technique: T1110.001
-- tactic: Credential Access / Initial Access
-- severity: high
-- param: min_failures = 5
-- param: lookback_sec = 3600
-- description: A login succeeds from a source IP that had at least :min_failures failed
-- description: logins in the :lookback_sec seconds before it. This is the "the guessing worked" rule
-- description: and the most important one to triage fast.
-- false_positives: A real user who forgot a new password and got it right on the 6th try.
-- false_positives: Check the source against the user's known locations and ask them.
SELECT s.src_ip                     AS src_ip,
       s.user                       AS users,
       s.host                       AS host,
       MIN(f.ts)                    AS start_ts,
       s.ts                         AS end_ts,
       COUNT(f.id)                  AS event_count,
       COUNT(DISTINCT f.user)       AS distinct_users
FROM events s
JOIN events f
  ON f.event_type = 'auth_failure'
 AND f.src_ip = s.src_ip
 AND f.ts BETWEEN s.ts - :lookback_sec AND s.ts
WHERE s.event_type = 'auth_success'
GROUP BY s.id
HAVING COUNT(f.id) >= :min_failures
ORDER BY start_ts;

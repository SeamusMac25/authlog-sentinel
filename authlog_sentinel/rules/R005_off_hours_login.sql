-- id: R005
-- name: Off-hours login unusual for this user
-- technique: T1078
-- tactic: Initial Access
-- severity: low
-- param: night_start = 22
-- param: night_end = 6
-- param: min_history = 10
-- param: max_night_ratio = 0.05
-- param: learning_sec = 604800
-- description: A successful login between :night_start:00 and :night_end:00 (log local time) by
-- description: a user who has at least :min_history earlier logins and less than
-- description: :max_night_ratio of them at night. On-call admins and nightly jobs build a
-- description: night-time baseline and are not flagged.
-- false_positives: Someone working late once before a deadline. Confirm with the user.
WITH bounds AS (SELECT MIN(ts) AS t0 FROM events),
night AS (
    SELECT s.*,
           (SELECT COUNT(*) FROM events p
             WHERE p.event_type = 'auth_success' AND p.user = s.user AND p.ts < s.ts) AS prior,
           (SELECT AVG(CASE WHEN p.hour >= :night_start OR p.hour < :night_end THEN 1.0 ELSE 0.0 END)
              FROM events p
             WHERE p.event_type = 'auth_success' AND p.user = s.user AND p.ts < s.ts) AS night_ratio
    FROM events s, bounds
    WHERE s.event_type = 'auth_success'
      AND (s.hour >= :night_start OR s.hour < :night_end)
      AND s.ts >= bounds.t0 + :learning_sec
)
SELECT src_ip,
       user        AS users,
       host,
       ts          AS start_ts,
       ts          AS end_ts,
       1           AS event_count,
       1           AS distinct_users,
       prior,
       ROUND(night_ratio, 3) AS night_ratio
FROM night
WHERE prior >= :min_history
  AND night_ratio < :max_night_ratio
ORDER BY start_ts;

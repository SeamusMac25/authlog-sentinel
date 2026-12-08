-- id: R001
-- name: SSH brute force from a single source
-- technique: T1110.001
-- tactic: Credential Access
-- severity: medium
-- param: threshold = 10
-- param: window_sec = 300
-- param: gap_sec = 600
-- param: max_users = 3
-- description: One source IP fails to log in at least :threshold times inside any
-- description: :window_sec-second window, against at most :max_users usernames (password guessing,
-- description: not spraying). Failures separated by more than :gap_sec seconds start a new burst,
-- description: so one long attack becomes one alert instead of hundreds.
-- false_positives: A service account with a broken key or an old saved password retrying
-- false_positives: in a loop. Usually an internal source; check with the service owner.
WITH f AS (
    SELECT src_ip, user, host, ts,
           COUNT(*) OVER (PARTITION BY src_ip ORDER BY ts
                          RANGE BETWEEN :window_sec PRECEDING AND CURRENT ROW) AS rolling,
           ts - LAG(ts) OVER (PARTITION BY src_ip ORDER BY ts) AS gap
    FROM events
    WHERE event_type = 'auth_failure' AND src_ip IS NOT NULL
),
bursts AS (
    SELECT *,
           SUM(CASE WHEN gap IS NULL OR gap > :gap_sec THEN 1 ELSE 0 END)
               OVER (PARTITION BY src_ip ORDER BY ts ROWS UNBOUNDED PRECEDING) AS burst
    FROM f
)
SELECT src_ip,
       GROUP_CONCAT(DISTINCT user)  AS users,
       GROUP_CONCAT(DISTINCT host)  AS host,
       MIN(ts)                      AS start_ts,
       MAX(ts)                      AS end_ts,
       COUNT(*)                     AS event_count,
       COUNT(DISTINCT user)         AS distinct_users,
       MAX(rolling)                 AS peak_in_window
FROM bursts
GROUP BY src_ip, burst
HAVING MAX(rolling) >= :threshold
   AND COUNT(DISTINCT user) <= :max_users
ORDER BY start_ts;

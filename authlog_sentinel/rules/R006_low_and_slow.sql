-- id: R006
-- name: Low-and-slow brute force
-- technique: T1110.001
-- tactic: Credential Access
-- severity: medium
-- param: min_failures = 30
-- param: gap_sec = 1800
-- param: min_duration_sec = 3600
-- param: fast_threshold = 10
-- param: window_sec = 300
-- description: Catches guessing that stays under R001's speed limit: one source with at least
-- description: :min_failures failures spread over at least :min_duration_sec seconds, never reaching
-- description: :fast_threshold failures in :window_sec seconds (so it does not duplicate R001).
-- false_positives: A misconfigured cron job or monitoring check that retries a bad password
-- false_positives: every few minutes all day.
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
       COUNT(DISTINCT user)         AS distinct_users
FROM bursts
GROUP BY src_ip, burst
HAVING COUNT(*) >= :min_failures
   AND MAX(ts) - MIN(ts) >= :min_duration_sec
   AND MAX(rolling) < :fast_threshold
ORDER BY start_ts;

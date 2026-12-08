-- id: R002
-- name: Password spray from a single source
-- technique: T1110.003
-- tactic: Credential Access
-- severity: medium
-- param: min_users = 6
-- param: gap_sec = 900
-- description: One source IP fails against at least :min_users different usernames in one
-- description: burst (failures no more than :gap_sec seconds apart). Spraying tries a few common
-- description: passwords across many accounts to stay under per-account lockout limits.
-- false_positives: A shared jump box or NAT address where many real users mistype at once,
-- false_positives: or a vulnerability scanner you run yourself. Allowlist known scanners.
WITH f AS (
    SELECT src_ip, user, host, ts,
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
HAVING COUNT(DISTINCT user) >= :min_users
ORDER BY start_ts;

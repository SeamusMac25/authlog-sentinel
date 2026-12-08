-- id: R007
-- name: Direct remote login as root
-- technique: T1078.003
-- tactic: Privilege Escalation / Initial Access
-- severity: high
-- description: Any successful SSH login as root. Good practice (CIS-style hardening) is
-- description: PermitRootLogin no and admins using named accounts plus sudo, so a root login
-- description: means either a policy gap or an attacker with the root password or key.
-- false_positives: Break-glass access during an outage. That should be rare and ticketed.
SELECT src_ip,
       user     AS users,
       host,
       ts       AS start_ts,
       ts       AS end_ts,
       1        AS event_count,
       1        AS distinct_users
FROM events
WHERE event_type = 'auth_success'
  AND user = 'root'
ORDER BY start_ts;

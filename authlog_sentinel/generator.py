"""Synthetic SSH auth.log generator with labeled, injected attacks.

Everything here is made up on purpose:
  * usernames are fictional,
  * internal addresses use private 10.0.0.0/8 space,
  * "home" addresses use 100.64.0.0/10 (RFC 6598 shared address space),
  * attacker, scanner and hotel addresses use the RFC 5737 documentation
    ranges 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24.

No real person, host or IP address appears in the output. A fixed seed makes
every run produce the same log, so the published results can be reproduced.

The generator writes two files:
  * an OpenSSH-style syslog file (``auth.log``), and
  * a ground-truth file (``labels.json``) listing each injected attack, its
    source IPs, time span and the rules that are expected to catch it.
"""

from __future__ import annotations

import json
import random
import string
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
from pathlib import Path

HUMAN_USERS = [
    "alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi",
    "ivan", "judy", "kim", "liam", "maya", "noah", "olga", "pat",
    "quinn", "raj", "sara", "tom",
]
ON_CALL_ADMINS = ["alice", "raj"]
SERVICE_ACCOUNTS = {
    # name: (source ip, host, hours of day it logs in)
    "backup": ("10.0.5.10", "db01", [2]),
    "deploy": ("10.0.6.20", "app01", [9, 11, 14, 16]),
    "monitor": ("10.0.5.11", "app01", list(range(24))),
}
HOSTS = ["bastion01", "app01", "db01"]
EXPOSED_HOSTS = ["bastion01", "app01"]
SCANNER_NAMES = [
    "root", "admin", "test", "ubuntu", "oracle", "postgres", "user", "guest",
    "pi", "ftpuser", "git", "mysql", "support", "dev", "jenkins", "hadoop",
]
DOC_NETS = ["192.0.2", "198.51.100", "203.0.113"]


@dataclass
class Attack:
    attack_id: str
    type: str
    technique: str
    host: str
    src_ips: list[str]
    users: list[str]
    start: str = ""
    end: str = ""
    expected_rules: list[str] = field(default_factory=list)
    description: str = ""


class _Log:
    """Collects (timestamp, host, message) records and renders syslog lines."""

    def __init__(self, rng: random.Random):
        self.rng = rng
        self.records: list[tuple[datetime, int, str, int, str]] = []
        self._seq = 0
        self._pid = 1000

    def pid(self) -> int:
        self._pid += self.rng.randint(1, 40)
        if self._pid > 65000:
            self._pid = 1000
        return self._pid

    def add(self, ts: datetime, host: str, pid: int, msg: str) -> None:
        self._seq += 1
        self.records.append((ts, self._seq, host, pid, msg))

    def lines(self) -> list[str]:
        out = []
        for ts, _seq, host, pid, msg in sorted(self.records):
            out.append(
                f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S} {host} sshd[{pid}]: {msg}"
            )
        return out


class Generator:
    def __init__(self, seed: int = 42, start: datetime | None = None,
                 days: int = 14):
        self.rng = random.Random(seed)
        self.start = start or datetime(2026, 11, 2)  # a Monday
        self.days = days
        self.log = _Log(self.rng)
        self.attacks: list[Attack] = []
        self.uid = {u: 1001 + i for i, u in enumerate(HUMAN_USERS)}
        for i, s in enumerate(SERVICE_ACCOUNTS):
            self.uid[s] = 990 + i
        self.uid["root"] = 0
        self.office_ip = {u: f"10.10.1.{10 + i}" for i, u in enumerate(HUMAN_USERS)}
        self.home_ips = {
            u: [f"100.64.{i + 1}.{self.rng.randint(2, 250)}"
                for _ in range(self.rng.choice([1, 1, 2]))]
            for i, u in enumerate(HUMAN_USERS)
        }
        pool = [f"{net}.{h}" for net in DOC_NETS for h in range(1, 255)]
        self.rng.shuffle(pool)
        self._ext_pool = pool
        self.uid_counter = 0

    # ------------------------------------------------------------------ utils
    def _ext_ip(self) -> str:
        return self._ext_pool.pop()

    def _port(self) -> int:
        return self.rng.randint(32768, 65000)

    def _fingerprint(self) -> str:
        chars = string.ascii_letters + string.digits + "+/"
        return "".join(self.rng.choice(chars) for _ in range(43))

    def _day(self, n: int) -> datetime:
        return self.start + timedelta(days=n)

    # ------------------------------------------------------------ primitives
    def fail(self, ts, host, user, ip, valid=True, method="password"):
        pid, port = self.log.pid(), self._port()
        if not valid:
            self.log.add(ts, host, pid, f"Invalid user {user} from {ip} port {port}")
            ts = ts + timedelta(seconds=self.rng.randint(1, 2))
            self.log.add(ts, host, pid,
                         f"Failed {method} for invalid user {user} from {ip} port {port} ssh2")
        else:
            self.log.add(ts, host, pid,
                         f"Failed {method} for {user} from {ip} port {port} ssh2")
        if self.rng.random() < 0.5:
            closed = ts + timedelta(seconds=self.rng.randint(1, 3))
            who = f"invalid user {user}" if not valid else f"authenticating user {user}"
            self.log.add(closed, host, pid,
                         f"Connection closed by {who} {ip} port {port} [preauth]")
        return ts

    def success(self, ts, host, user, ip, method="publickey",
                duration_min: int | None = None):
        pid, port = self.log.pid(), self._port()
        suffix = f": ED25519 SHA256:{self._fingerprint()}" if method == "publickey" else ""
        self.log.add(ts, host, pid,
                     f"Accepted {method} for {user} from {ip} port {port} ssh2{suffix}")
        uid = self.uid.get(user, 1500)
        self.log.add(ts, host, pid,
                     f"pam_unix(sshd:session): session opened for user {user}(uid={uid}) by (uid=0)")
        dur = duration_min if duration_min is not None else self.rng.randint(5, 240)
        end = ts + timedelta(minutes=dur, seconds=self.rng.randint(0, 59))
        self.log.add(end, host, pid, f"Received disconnect from {ip} port {port}:11: disconnected by user")
        self.log.add(end, host, pid, f"Disconnected from user {user} {ip} port {port}")
        self.log.add(end, host, pid, f"pam_unix(sshd:session): session closed for user {user}")
        return ts

    # ---------------------------------------------------------- benign noise
    def benign_users(self):
        for d in range(self.days):
            day = self._day(d)
            weekday = day.weekday() < 5
            for u in HUMAN_USERS:
                if not weekday and self.rng.random() > 0.08:
                    continue
                for _ in range(self.rng.randint(1, 3)):
                    ts = day + timedelta(minutes=self.rng.randint(8 * 60, 18 * 60 + 30),
                                         seconds=self.rng.randint(0, 59))
                    ip = (self.rng.choice(self.home_ips[u])
                          if self.rng.random() < 0.25 else self.office_ip[u])
                    host = self.rng.choice(HOSTS)
                    method = "publickey" if self.rng.random() < 0.7 else "password"
                    if method == "password" and self.rng.random() < 0.04:
                        for _k in range(self.rng.randint(1, 2)):  # a typo or two
                            self.fail(ts, host, u, ip)
                            ts += timedelta(seconds=self.rng.randint(4, 15))
                    self.success(ts, host, u, ip, method)
            # on-call admins: occasional night logins (part of their baseline)
            for u in ON_CALL_ADMINS:
                if self.rng.random() < 0.3:
                    ts = day + timedelta(hours=self.rng.choice([22, 23, 0, 1, 2, 3, 4, 5]),
                                         minutes=self.rng.randint(0, 59))
                    if ts.hour < 6:
                        ts += timedelta(days=1)
                    if ts < self._day(self.days):
                        self.success(ts, "bastion01", u, self.rng.choice(self.home_ips[u]),
                                     "publickey", self.rng.randint(10, 60))

    def benign_services(self):
        for d in range(self.days):
            day = self._day(d)
            for name, (ip, host, hours) in SERVICE_ACCOUNTS.items():
                for h in hours:
                    ts = day + timedelta(hours=h, minutes=self.rng.randint(0, 4),
                                         seconds=self.rng.randint(0, 59))
                    self.success(ts, host, name, ip, "publickey", self.rng.randint(1, 3))

    def benign_internet_scanners(self, per_day: int = 25):
        """Low-volume internet background noise (1-3 tries per IP)."""
        scanner_ips = [self._ext_ip() for _ in range(120)]
        for d in range(self.days):
            day = self._day(d)
            for _ in range(per_day):
                ip = self.rng.choice(scanner_ips)
                ts = day + timedelta(seconds=self.rng.randint(0, 86399))
                for _k in range(self.rng.randint(1, 3)):
                    name = self.rng.choice(SCANNER_NAMES)
                    self.fail(ts, "bastion01", name, ip, valid=(name == "root"))
                    ts += timedelta(seconds=self.rng.randint(2, 20))

    def benign_tricky(self):
        """Benign events that a naive rule will flag (expected false positives)."""
        # 1. monitor service key rotated badly: rapid failures from an internal IP
        ts = self._day(9) + timedelta(hours=10, minutes=3)
        for _ in range(14):
            self.fail(ts, "app01", "monitor", "10.0.5.11", method="publickey")
            ts += timedelta(seconds=self.rng.randint(10, 25))
        # 2. user forgot a freshly reset password, then got it right
        ts = self._day(10) + timedelta(hours=9, minutes=12)
        ip = self.home_ips["kim"][0]
        for _ in range(6):
            self.fail(ts, "bastion01", "kim", ip)
            ts += timedelta(seconds=self.rng.randint(8, 30))
        self.success(ts, "bastion01", "kim", ip, "password")
        # 3. travelling staff log in from a hotel network (new external IP)
        for u, d in (("bob", 8), ("grace", 11), ("noah", 12)):
            hotel = self._ext_ip()
            for k in range(self.rng.randint(1, 3)):
                ts = self._day(d) + timedelta(hours=8 + 3 * k, minutes=self.rng.randint(0, 59))
                self.success(ts, "bastion01", u, hotel, "publickey")
        # 4. a user working very late once (off-hours, not on call)
        ts = self._day(12) + timedelta(hours=1, minutes=37)
        self.success(ts, "bastion01", "maya", self.home_ips["maya"][0], "publickey", 50)

    # --------------------------------------------------------------- attacks
    def _attack_time(self, lo_day=7, hi_day=None, hours=None) -> datetime:
        hi_day = hi_day if hi_day is not None else self.days - 1
        day = self._day(self.rng.randint(lo_day, hi_day - 1))
        hour = self.rng.choice(hours) if hours else self.rng.randint(0, 23)
        return day + timedelta(hours=hour, minutes=self.rng.randint(0, 59),
                               seconds=self.rng.randint(0, 59))

    def _record(self, kind, technique, host, ips, users, t0, t1, rules, desc):
        a = Attack(f"ATK-{len(self.attacks) + 1:03d}", kind, technique, host,
                   ips, sorted(set(users)), t0.isoformat(), t1.isoformat(), rules, desc)
        self.attacks.append(a)

    def attack_bruteforce(self):
        ip, host = self._ext_ip(), self.rng.choice(EXPOSED_HOSTS)
        user = self.rng.choice(["root", "admin", "ubuntu", self.rng.choice(HUMAN_USERS)])
        valid = user == "root" or user in HUMAN_USERS
        t0 = ts = self._attack_time()
        for _ in range(self.rng.randint(40, 200)):
            ts = self.fail(ts, host, user, ip, valid=valid)
            ts += timedelta(seconds=self.rng.randint(2, 8))
        self._record("brute_force", "T1110.001", host, [ip], [user], t0, ts, ["R001"],
                     f"rapid password guessing against '{user}'")

    def attack_spray(self):
        ip, host = self._ext_ip(), "bastion01"
        names = self.rng.sample(HUMAN_USERS, self.rng.randint(8, 15)) + \
            self.rng.sample(SCANNER_NAMES, self.rng.randint(5, 12))
        self.rng.shuffle(names)
        t0 = ts = self._attack_time()
        for name in names:
            for _ in range(self.rng.randint(1, 2)):
                ts = self.fail(ts, host, name, ip, valid=(name in HUMAN_USERS or name == "root"))
                ts += timedelta(seconds=self.rng.randint(20, 60))
        self._record("password_spray", "T1110.003", host, [ip], names, t0, ts, ["R002"],
                     f"one or two guesses each against {len(names)} usernames")

    def attack_compromise(self):
        ip, host = self._ext_ip(), "bastion01"
        user = self.rng.choice([u for u in HUMAN_USERS if u not in ON_CALL_ADMINS])
        t0 = ts = self._attack_time()
        for _ in range(self.rng.randint(30, 80)):
            ts = self.fail(ts, host, user, ip)
            ts += timedelta(seconds=self.rng.randint(2, 6))
        self.success(ts, host, user, ip, "password", self.rng.randint(15, 90))
        self._record("brute_force_success", "T1110.001", host, [ip], [user], t0, ts,
                     ["R001", "R003", "R004"],
                     f"brute force that ends in a successful login as '{user}'")

    def attack_slow_bruteforce(self):
        ip, host = self._ext_ip(), "bastion01"
        t0 = ts = self._attack_time(hours=list(range(0, 16)))
        for _ in range(self.rng.randint(60, 120)):
            ts = self.fail(ts, host, "root", ip)
            ts += timedelta(seconds=self.rng.randint(120, 400))
        self._record("slow_brute_force", "T1110.001", host, [ip], ["root"], t0, ts,
                     ["R006"], "low-and-slow guessing, one try every 2-7 minutes")

    def attack_offhours_valid_account(self):
        ip, host = self._ext_ip(), "bastion01"
        user = self.rng.choice([u for u in HUMAN_USERS if u not in ON_CALL_ADMINS + ["maya"]])
        t0 = self._attack_time(hours=[2, 3, 4])
        self.success(t0, host, user, ip, "password", self.rng.randint(20, 70))
        self._record("valid_account_offhours", "T1078", host, [ip], [user], t0, t0,
                     ["R004", "R005"],
                     f"stolen password for '{user}' used from a new IP at night")

    def attack_distributed_spray(self, n_ips: int = 30):
        host = "bastion01"
        ips = [self._ext_ip() for _ in range(n_ips)]
        t0 = ts = self._attack_time()
        users = []
        for ip in ips:
            for _ in range(self.rng.randint(1, 2)):
                u = self.rng.choice(HUMAN_USERS)
                users.append(u)
                self.fail(ts, host, u, ip)
                ts += timedelta(seconds=self.rng.randint(60, 240))
        self._record("distributed_spray", "T1110.003", host, ips, users, t0, ts, [],
                     f"{n_ips} IPs, 1-2 guesses each (designed to evade per-IP rules)")

    def attack_root_login(self):
        ip, host = self._ext_ip(), "bastion01"
        t0 = ts = self._attack_time()
        for _ in range(2):
            ts = self.fail(ts, host, "root", ip)
            ts += timedelta(seconds=self.rng.randint(3, 9))
        self.success(ts, host, "root", ip, "password", self.rng.randint(5, 30))
        self._record("root_login", "T1078.003", host, [ip], ["root"], t0, ts,
                     ["R004", "R007"], "direct remote login as root with a password")

    # ------------------------------------------------------------------ run
    def build(self):
        self.benign_users()
        self.benign_services()
        self.benign_internet_scanners()
        self.benign_tricky()
        for _ in range(6):
            self.attack_bruteforce()
        for _ in range(4):
            self.attack_spray()
        for _ in range(3):
            self.attack_compromise()
        for _ in range(2):
            self.attack_slow_bruteforce()
        for _ in range(2):
            self.attack_offhours_valid_account()
        self.attack_distributed_spray()
        self.attack_root_login()
        return self.log.lines(), self.attacks


def generate(out_dir: str | Path, seed: int = 42, days: int = 14) -> tuple[Path, Path]:
    """Write auth.log and labels.json into out_dir and return their paths."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    lines, attacks = Generator(seed=seed, days=days).build()
    log_path, label_path = out / "auth.log", out / "labels.json"
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    label_path.write_text(json.dumps(
        {"seed": seed, "days": days, "year": 2026,
         "attacks": [asdict(a) for a in attacks]}, indent=2), encoding="utf-8")
    return log_path, label_path

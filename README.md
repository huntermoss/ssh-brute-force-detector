# SSH Brute-Force Login Detector

A Python script that reads a Linux SSH log (`auth.log`) and flags IP addresses that look like they're guessing passwords. It also catches the worst case: an IP that failed a bunch of times and then **got in**.

## Why I built it
In my senior capstone I work on getting logs into Graylog and filtering out the noise. I wanted to understand what that kind of detection looks like at the most basic level, so I built a small version myself.

## How it works
1. **Parse the log** with regex. It pulls out every failed and successful login, along with the time, username, and IP.
2. **Group by IP** to see how many failures came from each address.
3. **Sliding time window**: an IP gets flagged if it hits a set number of failures (default 5) within a set time (default 10 minutes). This separates someone mistyping their password from an actual attack.
4. **Check for compromise**: if a flagged IP later logs in successfully, it's marked **CRITICAL**, because the attacker may have guessed the password.
5. **Rate severity**:
   - CRITICAL = failures followed by a successful login
   - HIGH = 3x the threshold or more
   - MEDIUM = just over the threshold

## Run it
No extra installs needed, just Python 3.

```
python brute_force_detector.py sample_auth.log --year 2026
```

Optional settings:
```
--threshold 5    failures needed to flag an IP
--window 10      time window in minutes
--year 2026      auth.log doesn't include the year
```

## Sample output
`sample_auth.log` is a made-up log I generated for testing. It has normal user logins, one fast brute-force attack, one slower attack that succeeds, and a scanner that only tries 3 times. The IPs come from ranges reserved for documentation, so none of them are real.

```
============================================================
BRUTE-FORCE DETECTION REPORT
============================================================
Failed logins:      70
Successful logins:  26
Unique failing IPs: 6
Rule: 5+ failures from one IP within 10 minutes
Suspicious IPs:     2

[CRITICAL] 198.51.100.23
  Failed attempts:  14 (peak 14 in 10 min)
  Active:           Dec 10 13:03:00 to 13:06:51
  Usernames tried:  backup
  !! SUCCESSFUL LOGIN as 'backup' at 13:07:16 after failures. Investigate now.

[HIGH] 203.0.113.77
  Failed attempts:  48 (peak 48 in 10 min)
  Active:           Dec 10 10:14:00 to 10:15:59
  Usernames tried:  admin, oracle, root, test

Recommended actions:
  - Block flagged IPs at the firewall (or use fail2ban to do it automatically)
  - For any CRITICAL finding: disable the account, reset its password, review what it did
  - Turn off password login for SSH and use keys instead
```

The scanner (3 attempts) and the normal users who mistyped a password once were correctly **not** flagged.

## What I learned
- Raw logs are noisy. The hard part is deciding what counts as suspicious without flagging normal users.
- A failed-then-successful login from the same IP is one of the most important things to alert on.
- Tools like fail2ban and SIEMs (Graylog, Splunk) do this same idea at scale.

## Next steps
- Look up the location of flagged IPs
- Export results to CSV for reporting
- Watch the log live instead of reading it once

## Built with
Python 3 (standard library only)

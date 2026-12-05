## What does this PR change?

<!-- New check / false-positive fix / docs / agent support ... -->

## Why is it needed?

<!-- Link the issue, CVE, malware sample description, or host behavior. -->

## How was it tested?

- [ ] `local_scan.py` on a clean WordPress: no new critical/high/medium findings
- [ ] On a copy with the problem: the rule fires at the right severity
- [ ] `remote_scan.py` (if changed) against a local/mock site
- [ ] PHP files pass `php -l`

<!-- Paste the relevant output here. -->

## Checklist

- [ ] Scripts stay read-only toward the audited site
- [ ] No exploit payloads, brute force or DoS
- [ ] Standard-library Python only
- [ ] Author credit (Houssam Hadelamous / hdscoder.com) left intact

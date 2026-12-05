# Agent instructions

This repository contains one agent skill: **`wp-security-audit/`**, a WordPress / WooCommerce security audit and hardening workflow.

## When to use it

Use the skill whenever the user wants to audit, secure, harden or pentest a WordPress or WooCommerce site (local or production, through FTP/SFTP/SSH or just a URL), asks whether their WordPress site is safe or hacked, or mentions symptoms such as spam redirects, unknown admin users, fake orders, Wordfence warnings, or plugin vulnerabilities.

## How to use it

1. Read `wp-security-audit/SKILL.md` completely before doing anything. It's the playbook: rules of engagement, steps, commands, triage and reporting.
2. Open the files in `wp-security-audit/references/` only when `SKILL.md` points you to them.
3. Run the scripts in `wp-security-audit/scripts/` with their full path. They need Python 3.8+ (standard library only) and, for the database audit, PHP CLI with `mysqli`.
4. Follow the rules in `SKILL.md` strictly:
   - authorized sites only
   - read-only until the user approves each change
   - never execute the audited site's code
   - credentials stay in a file outside the project
   - the report is private

## Working on the skill itself

If the user asks you to change the skill rather than use it:
- Keep `SKILL.md` under ~500 lines and put detail in `references/`.
- Scripts must stay standard-library Python (no new dependencies) and read-only toward the audited site.
- After changing a scanner rule, re-run it on a clean WordPress copy (expect no critical/high findings) and on a deliberately broken copy (expect detection) before committing.

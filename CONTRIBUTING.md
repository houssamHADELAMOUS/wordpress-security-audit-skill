# Contributing

Thanks for helping make WordPress sites safer. This repository is maintained by **Houssam Hadelamous** ([hdscoder.com](https://hdscoder.com)).

## How changes get in

- Nobody pushes directly to `main`. **All changes go through a pull request** from your fork.
- Every pull request is reviewed and approved by the maintainer before it is merged ([CODEOWNERS](.github/CODEOWNERS)).
- Not sure if an idea fits? Open an issue first: **"Missing check"** for detection ideas, **"Bug / false positive"** for problems.

## What is welcome

- **New detection rules:** a WordPress vulnerability class, malware family, or misconfiguration the skill misses.
- **False-positive fixes:** a rule that flags something harmless (include the plugin/theme and version).
- **Host-specific notes:** Hostinger, cPanel, Plesk, Kinsta, WP Engine, nginx setups, etc.
- **Agent compatibility:** install paths or instructions for more AI agents.
- **Docs:** clearer explanations, translations of the README.

## Rules for pull requests

1. **Scripts stay read-only toward the audited site.** Nothing may upload, delete, or modify remote files or databases.
2. **No exploit payloads, brute force or DoS** in any tool or document. This is a defensive project.
3. **Standard-library Python only** (3.8+). No new dependencies, except optional ones that are imported lazily, like `paramiko`.
4. **Never execute the audited site's code.**
5. **Test detection changes** before opening the PR:
   - run `local_scan.py` on a **clean** WordPress download: no new critical/high/medium findings
   - run it on a copy with the problem you're detecting: the new rule fires at the right severity
   - say in the PR what you tested and paste the relevant output
6. Keep `SKILL.md` short (playbook only); put detail in `references/`.
7. **Keep the author credit.** Don't remove or change the copyright, author lines or links to hdscoder.com.

## Commit style

Short imperative subject, e.g. `Add rule for fake favicon loaders`, `Fix false positive in Elementor uploads`.

By contributing, you agree that your contribution is released under the repository's [MIT License](LICENSE).

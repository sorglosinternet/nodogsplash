# Contributing

This is the sorglos fork of https://github.com/nodogsplash/nodogsplash.
The firmware builds the `prod` branch: the routingfeed pins one of its
commits with `PKG_SOURCE_VERSION`. `main` is not built.

## Commits

    conf: enable reading lines longer than MAX_BUF bytes

    <why the change is needed, in a few lines, wrapped at 72 columns>

    Fixes: sorglosinternet/firmware#<nr>

- Subject: `<module>: <what>`, lower case, no full stop. The module is the
  source file the change is about, e.g. `fw_nftables`, `state_file`,
  `auth.c`, `tests`.
- Body: the why, short. A body is optional for obvious changes.
- References at the end in one block: `Fixes:` or `Related:`, issues live
  in the firmware repo.
- Commit messages and code comments are in English.
- One logical change per commit, every commit in its final form: no fixup
  commits, no "see next commit".

## Pull requests

- One topic per PR and as few commits as it needs. Fixes and features in
  separate PRs.
- Branch from `prod` and open the PR against `prod`. If a PR needs another
  open PR, say so in its description.
- Rebase onto `prod` before asking for a review.
- `make` and `make tests` pass.
- Describe in the PR what was tested on which box and firmware.
- After the merge, pin the new commit in the routingfeed.

## Code

- As little code as possible, as much as necessary: the smallest fix at the
  cause, no helpers or options in advance, short comments that say why.

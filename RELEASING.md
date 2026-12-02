# Releasing tas_agent

Versions change only in a release PR. Feature and fix PRs add a line under
`## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md) and leave the version alone,
so `main` reports the last released version between releases. Packages are
only published from tags: a `.deb` built from `main` carries the released
version number and would not be upgraded by the real release.

## Choosing the version

Decide from the `[Unreleased]` section when you release, not per PR:

| Bump | When |
|-------|------|
| patch | only fixes, documentation or internal changes |
| minor | backwards-compatible additions (new flags, config keys, features) |
| major | anything that breaks the public surface: command-line flags, `config.toml` keys, the systemd / dracut / initramfs-tools integration, the LUKS binding layout |

The agent depends on the TAS REST API versions (`/kb/v0`, `/alphav1/certify`),
not on the TAS version number. When a release starts to need a newer TAS, say
so in its changelog entry; TAS records what it was verified with in its
`docs/COMPATIBILITY.md`.

## Release PR: `chore(release): X.Y.Z`

Dependency updates are deliberate: `Cargo.lock` is tracked and the packages
build with `--locked`, so refresh it with `cargo update` in its own PR (review
the diff, run the tests) before the release PR rather than inside it.

1. `Cargo.toml` (`version`), then `cargo check` so `Cargo.lock` follows;
   commit both.
2. `packaging/debian/changelog`: new top entry `tas-agent (X.Y.Z-1)`, e.g.
   `dch -c packaging/debian/changelog -v X.Y.Z-1 -D unstable "Release X.Y.Z; see CHANGELOG.md"`
   (needs `DEBFULLNAME`/`DEBEMAIL`). The Debian revision restarts at `-1` for
   every new version; bump it only for a packaging-only rebuild of the same
   version.
3. `packaging/rpm/tas-agent.spec`: `Version:` and a new `%changelog` entry for
   `X.Y.Z-1` (`Release:` stays `1%{?dist}`, same rule as above).
4. `CHANGELOG.md`: rename `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD` and add
   a new, empty `## [Unreleased]` above it.
5. `bash scripts/check_versions.sh`, `cargo fmt --check`, `cargo clippy`,
   `cargo test`. CI runs all of them and fails the PR if steps 1–4 disagree.
6. Merge into `main`.

## Tag and publish

1. GitHub → Releases → *Draft a new release*: create tag `vX.Y.Z` on `main`,
   title `tas_agent X.Y.Z`, notes = the `[X.Y.Z]` section of the changelog.
   Alternatively tag locally and pick the existing tag in the UI:
   `git tag -a vX.Y.Z -m "tas_agent X.Y.Z" && git push upstream vX.Y.Z`.
2. CI runs on the tag; `check_versions.sh` fails if the tag and the version
   disagree.
3. Build the packages from the tag (`git checkout vX.Y.Z`, then
   `./build.sh --deb` on the oldest Debian/Ubuntu release you intend to support,
   `./build.sh --rpm` on Fedora/RHEL), check the glibc floor with
   `dpkg-deb -I tas-agent_X.Y.Z-1_amd64.deb | grep Depends`, then
   `sha256sum *.deb *.rpm > SHA256SUMS` and attach the packages and
   `SHA256SUMS` to the release. State the glibc requirement in the notes.

## Hotfix for an earlier release

If `main` already carries unreleased features, branch `release/X.Y` from tag
`vX.Y.Z`, cherry-pick the fix, open the release PR against that branch, tag
from it and add the changelog entry to `main` as well. Otherwise release from
`main`.

# The customized rustyfiles

Branch `custom` is a customized copy of the official program ([gelenmedya/rustyfiles](https://github.com/gelenmedya/rustyfiles),
MIT, see `LICENSE`). It has releases of its own, and every PC it is installed on updates from those.

- **Where updates come from:** `REPO` in `crates/rf-app/src/installer.rs`, and nowhere else. Only versions named `-custom.N` are taken.
- **Official versions** are announced in Settings > About ("Official rustyfiles"), stable ones only, and never installed.
- **Version:** `<official version>-custom.<N>`. `1.3.3-custom.2` is the second release made from the official 1.3.3. After an
  official 1.4.0 is merged the next one is `1.4.0-custom.1`. Do not change `version` in `Cargo.toml` by hand: it is the official one.
- **Installed in** `%LOCALAPPDATA%\rustyfiles-custom`. Settings stay in `%APPDATA%\rustyfiles`, on each PC its own. Passwords in the
  archive vault can be read only by the Windows user who saved them.

## A customization

1. Make the change on `custom`, with a test for logic that can break. Do not run `cargo fmt`.
2. `cargo test -p rf-app -p rf-win -p rf-core`, then try it with `RUSTYFILES_CONFIG_DIR=<empty folder>` and `RUSTYFILES_MULTI_INSTANCE=1`.
   Build into another folder (`--target-dir target/try`) when `target\release\rustyfiles.exe` is running.
3. Give the owner a copy to try.
4. After their yes: release it (below).

A theme that every PC should have goes into `crates/rf-app/custom_themes/<name>/theme.toml` and into `SHIPPED` in
`crates/rf-app/src/themes.rs`. An installed copy writes it at install and at each update, unless it was changed on that PC.

## An official update

`official` is the remote of the official repository, `origin` the customized copy.

1. `git fetch official --tags`, and look at the newest stable release only (no `-beta`, no daily `main`).
2. Before merging, tell the owner in short: what is new, any security fix, what may clash with the custom changes
   (`git diff --stat <old tag>...<new tag>` against `git diff --stat <old tag>...custom`), and whether to take it. Wait for their yes.
3. `git merge v<version>` on `custom`, keep the custom changes, test as above, give a copy to try.
4. After their yes: release it.

After a merge check that `REPO`, `PACK_ID`, `takes()`, `manager()` and `check_official()` in `installer.rs` are still the custom ones, and that
no second source of updates came in (1.3.5 brought a repository for nightly builds; it was left out). Settings shows no channel to choose. (The tests
`only_our_own_releases_are_installed` and `the_release_is_packed_as_this_build` fail when they are not).

## A release

Nothing is published before the owner has approved that version.

1. `git push origin custom`
2. `git tag custom-v<version>` and `git push origin custom-v<version>`. Never push the official `v*` tags to `origin`: they start the
   official release workflow.
3. GitHub (`.github/workflows/custom-release.yml`) builds it into a **draft** release. Installed copies do not see a draft.
4. The owner may try that very setup (`rustyfiles-custom-win-Setup.exe` in the draft).
5. "Publish release" on the draft's page sends it out. Every PC looks every two hours, downloads it and applies it at the next start.

# Contributing

Feel free to contribute to this library.

_Important: this library tries to have similar file and code structure to the official go library, but it should not be
a straight copy_

What can you do?
- Check if there are any open issues that are interesting for you.
- Cover code by unit tests.
- Keep this library up to date with the original go library.
- Write documentation, examples, or tutorials.

We appreciate any help.
Thank you!

## Commit convention

Please follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) when creating a commit message.
On `main`, [Release Please](https://github.com/googleapis/release-please) proposes a patch for `fix:` and a minor
release for `feat:`. Breaking changes also bump the minor version while the library is at `0.x`.
On `maintenance/0.2`, backport only critical fixes. Releases on that branch are patch-only.

## Releasing

Do not bump the version or edit `CHANGELOG.md` by hand. The release configuration lives in
`release-please-config.json` and `.release-please-manifest.json`; the manifest holds the last released version.

1. After changes land on a release branch (`main` or a maintenance branch), release-please opens or updates a release
   pull request that bumps the version in `pyproject.toml` and the manifest and updates `CHANGELOG.md`.
2. Approve the CI run if GitHub prompts you, then review and merge the release pull request after checks pass.
   The release workflow creates the `vX.Y.Z` tag and GitHub release.
3. The release workflow then builds the distributions and publishes them to PyPI.

If a release was tagged but publishing failed, re-run it manually: start the `release.yaml` workflow via
*Run workflow* on the affected branch and enter the existing tag (`v0.3.0` on `main` or `v0.2.3` on `maintenance/0.2`) in the `tag` input. The
workflow builds and publishes that tag again without creating a new release.

# Releasing safe-redirect-check

Releases are published to npm by [`.github/workflows/release.yml`](.github/workflows/release.yml) when a GitHub release is published. It uses [npm trusted publishing](https://docs.npmjs.com/trusted-publishers): GitHub Actions proves to npm with a short-lived OIDC token that the release came from this repository and this workflow, so there is no npm token stored anywhere. npm adds a [provenance statement](https://docs.npmjs.com/generating-provenance-statements) to every version published this way.

## One-time setup on npmjs.com

These steps need a person; nothing in this repository can do them. npm only lets you configure a trusted publisher for a package that already exists, so the first version is published by hand.

1. **Create the npm account** at <https://www.npmjs.com/signup> if there is none yet. Then turn on two-factor authentication with a passkey or security key: **Account → Two-Factor Authentication**. Use a passkey rather than an authenticator app where you can; it cannot be phished.
2. **Check the name is still free:** `npm view @victor-studios/safe-redirect-check`. The scope belongs to the `victor-studios` npm account, so nobody else can take the name. (npm refused the unscoped name `safe-redirect-check` with 403 Forbidden on 16 December 2026.)
3. **Publish the first version from your own machine.** Use npm 11.5.1 or newer (`npm --version`).

   ```sh
   git clone https://github.com/victor-studios/safe-redirect-check.git
   cd safe-redirect-check
   git checkout vx.y.z           # the tag made in "Cutting a release", steps 1 and 2
   npm login                     # opens the browser; confirm with your passkey
   npm ci                        # also builds the package
   npm test
   npm publish --access public   # asks for your passkey again
   ```

   Prepare the version first with steps 1 and 2 of "Cutting a release" below, publish from its tag as shown, then do step 3 there (the GitHub release); the workflow sees the version is already on npm and skips publishing. This first version has no provenance statement, because only publishes from GitHub Actions get one. Every later version will.
4. **Add the trusted publisher** on the package page: **Settings → Trusted Publisher → GitHub Actions**, then:

   | Field | Value |
   | --- | --- |
   | Organization or user | `victor-studios` |
   | Repository | `safe-redirect-check` |
   | Workflow filename | `release.yml` |
   | Environment name | leave empty |

   Or from the command line with npm 11.15.0 or newer: `npm trust github @victor-studios/safe-redirect-check --repo victor-studios/safe-redirect-check --file release.yml --allow-publish`.

   A new trusted publisher has to complete a publish within 2 days or it expires, so do this step when you are ready to cut the next release.
5. **After the first release from GitHub Actions has worked**, lock the package down: **Settings → Publishing access → Require two-factor authentication and disallow tokens**. Trusted publishing keeps working; long-lived tokens no longer can publish.

## Cutting a release

1. On a branch, move the "Unreleased" entries in `CHANGELOG.md` under a new heading `## [x.y.z] - YYYY-MM-DD`, and set the version without creating a tag:

   ```sh
   npm version x.y.z --no-git-tag-version   # updates package.json and package-lock.json
   ```

   Open a pull request and merge it once CI is green.
2. Tag the merge commit on `main` and push the tag. The tag must be `v` plus the version in `package.json`; the workflow refuses anything else.

   ```sh
   git switch main && git pull
   git tag vx.y.z
   git push origin vx.y.z
   ```
3. Create the GitHub release from that tag, with the changelog section as the notes: on GitHub, **Releases → Draft a new release**, or

   ```sh
   gh release create vx.y.z --title vx.y.z --notes "<paste the changelog section>"
   ```

   Tick **Set as a pre-release** for versions like `1.0.0-rc.1`; those are published under the npm tag `next` instead of `latest`.
4. Publishing the release starts the **Release** workflow. It checks the tag, runs lint, type check, tests and build, then runs `npm publish`. If the version is already on npm (for example the first version, published by hand) it skips the publish step.
5. Check the result on <https://www.npmjs.com/package/@victor-studios/safe-redirect-check>: the new version should show a provenance badge linking back to the workflow run.

If a release fails after the tag is pushed, do not move or re-use the tag. Fix the problem on `main` and release the next patch version.

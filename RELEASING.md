# Publishing binCFI

[Python package](.github/workflows/publish.yml) builds a source archive, builds the
wheel from that archive, checks both with Twine, then installs the wheel into a clean
environment and runs the private-loader example. Pull requests run those checks only.

## One-time setup

Use a verified account with two-factor authentication on each index. The two sites
have separate accounts. Create the GitHub environments below in the repository
settings. For `pypi`, select **Selected branches and tags**, add a deployment rule
with **Ref type** set to **Tag** and pattern `v*`, and require a maintainer's approval.
A **Branch** rule alone will block release tags. Limit `testpypi` to the **Branch** `main`.

| Index | GitHub owner | Repository | Workflow filename | Environment |
| --- | --- | --- | --- | --- |
| [PyPI](https://pypi.org/manage/account/publishing/) | bincfi | binCFI | publish.yml | pypi |
| [TestPyPI](https://test.pypi.org/manage/account/publishing/) | bincfi | binCFI | publish.yml | testpypi |

On each index, set up a [pending GitHub publisher](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/)
for the project `bincfi` using the matching row. If the project already belongs to you,
add the publisher in its Publishing settings. The first successful upload creates a new
project. A pending publisher does not reserve the name. No PyPI token goes in GitHub.

## Releasing

1. Choose a fresh version. Update `pyproject.toml`, `src/bincfi/__init__.py`,
   `CITATION.cff` and the release status in the README and website. Run `uv lock`.
2. Check the release PR. To reproduce its package checks in a clean checkout on
   x86-64 Linux with Python 3.12, GCC and binutils, run the commands below. The
   smoke test needs an executable /tmp and permission to bind a local Unix socket.

   ```bash
   uv build --no-sources
   uvx twine check --strict dist/*
   python3.12 tests/packaging/smoke.py
   ```

3. After merging, optionally run **Actions → Python package → Run workflow** on
   `main` and check **Upload the tested distributions to TestPyPI**.
   Use a fresh version for each upload. Check the
   rendered description, then install in a fresh environment. Get dependencies from
   PyPI and the wheel alone from TestPyPI. Substitute the version under test.

   ```bash
   uv venv --python 3.12 /tmp/bincfi-test
   uv pip install --python /tmp/bincfi-test/bin/python 'capstone>=5' 'pyelftools>=0.31'
   uv pip install --python /tmp/bincfi-test/bin/python --no-deps --only-binary :all: \
       --index-url https://test.pypi.org/simple/ 'bincfi==VERSION'
   /tmp/bincfi-test/bin/bincfi --version
   ```

4. Publish a stable GitHub release at the reviewed commit with tag `vVERSION`.
   A tag push alone does not publish. The workflow checks the tag against the
   package version. Approve the `pypi` deployment after checking the commit and build.
   The final job attaches the published wheel and source archive to the release.
   If attachment alone fails, rerun just the failed job.
5. Verify the [PyPI page](https://pypi.org/project/bincfi/) and try the
   [installation guide](docs/installation.md) on a clean machine. Fix a published
   package by releasing a new version. PyPI does not allow overwriting uploaded files.

## Docker release candidates

Use a same-repository branch named `release/X.Y.Z` targeting `main`.
Update the default `BINCFI_VERSION` in the toolkit Dockerfile along with the
package version. Keep the branch current with main before merging. Recheck
after updating the branch. A different source tree requires a fresh candidate.

The Docker job skips ordinary and draft PRs. Marking a release PR ready,
reopening it or pushing to it runs the candidate checks. Review the
**Docker release candidate** job before merging. It builds a wheel from the
source archive, uses that wheel inside the toolkit, tests wait and deny and
checks the configured services with their original and protected loaders.
The candidate archive includes image tar files, SPDX inventories and a
manifest with the Git tree, wheel checksum, base digests, image IDs, package
versions, startup samples and checksums. Retention is 14 days.

### Select images in the release PR

Set `test` and `publish` in [the catalog](docker/catalog.toml). The toolkit
is always tested. Only tested services and the toolkit can be published.
Leave `publish = []` for a Python-only release. To publish, review third-party
licenses and redistribution obligations, preserve notices and make required
corresponding sources available. Set `source_url` to the reviewed HTTPS
sources and notices page. Automated SBOM and file checks cover only part of
this review.

Before the first image release, create a GitHub environment called `ghcr`.
Require a maintainer review and restrict deployments to tags matching `v*`.
Allow the repository workflow to create packages in the organization. For
existing packages, grant this repository write access. Ensure each name is
available and intended for public distribution. Making a package public is
irreversible. Never publish a private application or include secrets.

### Promote the tested images

Publishing a stable GitHub release runs **Publish release images** separately
from PyPI. A tag push alone does nothing. The resolver looks for a successful
run of the candidate workflow in this repository with the tagged tree. Check
the run and the release contents before approving the environment. The
publisher validates checksums, loads the tested archives and pushes versioned
tags. It never builds images. If a new package starts private, check the
package contents, make it public on GitHub and rerun the failed job. An
existing version tag with a different image ID stops promotion.

After anonymous digest pulls and smoke checks, the workflow attaches
`bincfi-images.json` and SPDX files to the GitHub release and advances
`latest`. Pages reads these assets to refresh the public catalog. Verify
the catalog and try a digest pull with an empty Docker config. If the catalog
build fails, rerun Pages. For rollback, redeploy the previously recorded
digest. If a multi-package update fails, check every tag against the previous
manifest. Restoring existing tags is best effort because GHCR updates each
package independently.

If no matching candidate remains, run **Docker release candidate** manually
on `main` with the existing stable tag, review the new report and rerun
**Publish release images** from its resolver. Do not change the release
tag. A conflicting published image requires a new patch release. There
are no scheduled rebuilds.

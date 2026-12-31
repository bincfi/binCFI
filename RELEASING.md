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

## Docker toolkit

The Docker toolkit is released independently of PyPI. Set the published binCFI
version in `docker/Dockerfile` and run `bash docker/test.sh` on x86-64 Linux.
The toolkit includes third-party binaries. Before distribution, review their
licenses, preserve notices and arrange to provide any required corresponding source.

After merging, run **Actions → Docker toolkit → Run workflow** on `main`.
The default run only tests. Select **Publish the tested toolkit to GHCR**
to push the tested toolkit image. The workflow summary gives the exact
`ghcr.io/bincfi/toolkit:<version>-r<run-id>` reference. Check package visibility
before announcing availability. Verify a pull with the intended permissions,
then pass the image by digest as `--build-arg TOOLKIT=ghcr.io/bincfi/toolkit@sha256:...`
to the [template](docker/Dockerfile.example). The example application images stay local.

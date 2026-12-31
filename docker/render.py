# SPDX-License-Identifier: BSD-2-Clause
"""Populate the Pages build from verified, stable GitHub release assets."""

import json
import os
import re
from pathlib import Path

from candidate import output
from catalog import PORTS, VERSION, app_tag


def releases():
    repo = os.environ["GITHUB_REPOSITORY"]
    pages = output("gh", "api", "--paginate", "--slurp", f"repos/{repo}/releases?per_page=100")
    for page in json.loads(pages):
        for item in page:
            tag = item["tag_name"]
            if item["draft"] or item["prerelease"] or not re.fullmatch("v" + VERSION, tag):
                continue
            if any(asset["name"] == "bincfi-images.json" for asset in item["assets"]):
                raw = output("gh", "release", "download", tag, "--pattern", "bincfi-images.json", "--output", "-")
                data = json.loads(raw)
                if tag != "v" + data["version"]:
                    raise ValueError("image manifest and release disagree")
                yield data, item["published_at"][:10]


def example(name, ref, revision):
    if name == "toolkit":
        return f"docker run --rm --network none {ref} --version", ""
    flags = "-p 127.0.0.1:8080:8080" if name == "nginx" else "--network none"
    compose = 'ports: ["127.0.0.1:8080:8080"]' if name == "nginx" else "network_mode: none"
    commands = f"""(
    set -euo pipefail
    cid=$(docker run -d --cap-drop ALL {flags} {ref})
    trap 'docker rm -f "$cid" >/dev/null' EXIT
    curl -fsSL https://raw.githubusercontent.com/bincfi/binCFI/{revision}/docker/cloud/check.py |
        docker exec -i "$cid" /opt/bincfi/bin/python3.12 -I - {name} wait
)"""
    return commands, f"""
```yaml
services:
  {name}:
    image: {ref}
    cap_drop: [ALL]
    {compose}
```
"""


def render(records):
    sections = {}
    for data, date in sorted(records, key=lambda pair: tuple(map(int, pair[0]["version"].split("."))), reverse=True):
        version = data["version"]
        base = f"https://github.com/bincfi/binCFI/releases/download/v{version}"
        revision = data["release_commit"]
        if not re.fullmatch(VERSION, version) or not re.fullmatch("[0-9a-f]{40}", revision):
            raise ValueError("invalid release metadata")
        source = data["catalog"]["source_url"]
        if not re.fullmatch(r"https://[a-zA-Z0-9./_~-]+", source) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date):
            raise ValueError("invalid source URL or date")
        for name, row in data["images"].items():
            ref = row["ref"]
            if (name not in {"toolkit", *PORTS} or
                    not re.fullmatch(f"ghcr.io/bincfi/{name}@sha256:[0-9a-f]{{64}}", ref)
                    or not re.fullmatch("[a-zA-Z0-9.+:~_-]+", row["application_version"])):
                raise ValueError("invalid catalog entry")
            body = sections.setdefault(name, [])
            if body:
                body.append(f"- [binCFI {version}]({base}/bincfi-images.json) · `{ref}`")
                continue
            commands, compose = example(name, ref, revision)
            body.append(f"## {name}\n\n**binCFI {version}** · {date} · {int(row['size']) / 1e6:.1f} MB")
            if name in PORTS:
                timing = row["startup_ms"]
                body.append(f"\nPackage `{row['application_version']}` · tag `{app_tag(name, row, version)}` · "
                            f"TCP {PORTS[name]}. Original startup {int(timing['original'])} ms, "
                            f"protected startup {int(timing['wait'])} ms.")
                body.append("\nThe test runs in a disposable container and removes it on exit.")
            body.append(f"""
```bash
docker pull {ref}
{commands}
```
{compose}
[Release manifest]({base}/bincfi-images.json) · [SPDX inventory]({base}/{name}.spdx.json) ·
[Verification run](https://github.com/bincfi/binCFI/actions/runs/{int(data['candidate_run'])}) · [Sources and notices]({source})

""")
    return "\n\n".join("\n".join(sections[name]) for name in sorted(sections))


if __name__ == "__main__":
    page = Path("docs/deploy/catalog/index.md")
    content = render(releases())
    if content:
        start, rest = page.read_text().split("<!-- RELEASE_IMAGES -->")
        end = rest.split("<!-- END_RELEASE_IMAGES -->")[1]
        page.write_text(start + content + end)
